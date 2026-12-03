//! `adctl uninstall`: remove units, the web service, the Ansible venv and the
//! managed repository. AD data (`data_root`), the DC image and the generated
//! secrets stay unless `--purge-data` is confirmed by typing the realm.

use std::path::Path;

use anyhow::{bail, Result};

use crate::answers::Answers;
use crate::cmd;
use crate::fsutil;
use crate::layout;
use crate::ui;

pub fn run(a: Option<&Answers>, purge_data: bool, confirm: Option<&str>) -> Result<()> {
    let data_root = a
        .map(|a| a.data_root.clone())
        .unwrap_or_else(|| crate::answers::DEFAULT_DATA_ROOT.into());
    let realm = a.map(|a| a.realm.clone());

    if purge_data {
        let Some(realm) = &realm else {
            bail!(
                "--purge-data needs the answers file ({}) to know the realm",
                layout::answers_file().display()
            );
        };
        let typed = match confirm {
            Some(c) => c.to_string(),
            None => {
                println!("This DELETES the AD database, SYSVOL and all secrets under {} for realm {realm}.", data_root.display());
                crate::answers::prompt(&format!("Type the realm ({realm}) to confirm"), "")?
            }
        };
        if typed != *realm {
            bail!("confirmation does not match the realm {realm}; nothing removed");
        }
    }

    ui::step("Stop and disable services");
    for unit in [
        "adctl.service",
        "samba-dc-backup.timer",
        "samba-dc.service",
        "samba-dc-network.service",
    ] {
        let loaded = cmd::systemctl(&["cat", unit])
            .map(|o| o.success())
            .unwrap_or(false);
        if !loaded {
            ui::skip(&format!("{unit} not present"));
            continue;
        }
        cmd::check(&["systemctl", "stop", unit], None)?;
        // generated (Quadlet) units cannot be disabled; removing the file is enough
        let _ = cmd::systemctl(&["disable", unit]);
        ui::changed(&format!("{unit} stopped"));
    }
    for c in [layout::CONTAINER, "samba-dc-provision", "samba-dc-join"] {
        if cmd::run(&["podman", "container", "exists", c], None)?.success() {
            cmd::run(&["podman", "rm", "-f", c], None)?;
            ui::changed(&format!("container {c} removed"));
        }
    }
    if cmd::run(&["podman", "network", "exists", layout::NETWORK], None)?.success() {
        cmd::run(&["podman", "network", "rm", "-f", layout::NETWORK], None)?;
        ui::changed(&format!("network {} removed", layout::NETWORK));
    }

    ui::step("Remove units, scripts, web admin, Ansible venv and repository");
    let files = [
        Path::new(layout::QUADLET_DIR).join("samba-dc.container"),
        Path::new(layout::QUADLET_DIR).join("samba-dc.network"),
        Path::new(layout::SYSTEMD_DIR).join("samba-dc-backup.service"),
        Path::new(layout::SYSTEMD_DIR).join("samba-dc-backup.timer"),
        layout::web_unit(),
        Path::new(layout::SBIN).join("samba-dc-provision"),
        Path::new(layout::SBIN).join("samba-dc-backup"),
        Path::new(layout::SBIN).join("samba-dc-sysvol-sync"),
        Path::new(layout::SAMBA_ETC).join("dc.env"),
        Path::new(layout::SAMBA_ETC).join("backup.env"),
        layout::service_env(),
    ];
    for f in files {
        if fsutil::remove_file(&f)? {
            ui::changed(&format!("removed {}", f.display()));
        }
    }
    for d in [
        Path::new(layout::OPT).to_path_buf(),
        layout::repo(),
        layout::state(),
    ] {
        if fsutil::remove_tree(&d)? {
            ui::changed(&format!("removed {}", d.display()));
        }
    }
    cmd::check(&["systemctl", "daemon-reload"], None)?;
    cmd::run(&["systemctl", "reset-failed"], None)?;

    ui::step("AD data and secrets");
    if purge_data {
        if fsutil::remove_tree(&data_root)? {
            ui::changed(&format!("DELETED {}", data_root.display()));
        }
        if fsutil::remove_tree(Path::new(layout::SAMBA_ETC))? {
            ui::changed(&format!("DELETED {}", layout::SAMBA_ETC));
        }
        if fsutil::remove_tree(Path::new(layout::ETC))? {
            ui::changed(&format!("DELETED {} (answers and secrets)", layout::ETC));
        }
        if fsutil::remove_file(Path::new(layout::BIN))? {
            ui::changed(&format!("removed {}", layout::BIN));
        }
    } else {
        ui::ok(&format!(
            "KEPT {} (AD database, SYSVOL, smb.conf)",
            data_root.display()
        ));
        ui::ok(&format!(
            "KEPT {} (answers, join account password) and {}",
            layout::ETC,
            layout::BIN
        ));
        ui::info("Re-run `adctl install --answers-file /etc/adctl/answers.toml` to reinstall over this data;");
        ui::info("`adctl uninstall --purge-data` deletes it (typed confirmation required).");
    }
    ui::info(
        "The DC image stays in podman storage (`podman rmi localhost/samba-ad-dc` to drop it).",
    );
    Ok(())
}
