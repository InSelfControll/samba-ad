//! The adctl web admin as a systemd service (`adctl serve`), configured for
//! the installed layout through /etc/adctl/adctl.env (ADCTL_* variables that
//! adctl-server's clap config reads).

use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use crate::answers::Answers;
use crate::cmd;
use crate::fsutil;
use crate::layout;
use crate::ui;

pub fn service_env(a: &Answers) -> String {
    let repo = layout::repo();
    format!(
        "# Managed by adctl install (values come from {answers}). adctl serve reads these.\n\
         ADCTL_BIND={bind}\n\
         ADCTL_REPO_ROOT={repo}\n\
         ADCTL_STATE_DIR={state}\n\
         ADCTL_INVENTORY={inv}\n\
         ADCTL_DCS={dc}\n\
         ADCTL_REALM={realm}\n\
         ADCTL_DOMAIN={domain}\n\
         ADCTL_ADMIN_GROUP={admins}\n\
         ADCTL_VIEWER_GROUP={viewers}\n\
         ADCTL_ANSIBLE_CMD={ansible}\n\
         ADCTL_BACKUP_CMD={sbin}/samba-dc-backup\n\
         ADCTL_BACKUP_DIR={data}/backup\n\
         ADCTL_BACKUP_ENV={samba_etc}/backup.env\n\
         ADCTL_ASKPASS={askpass}\n\
         ADCTL_GIT_EMAIL=adctl@{fqdn}\n\
         RUST_LOG=info\n\
         HOME=/root\n",
        answers = layout::answers_file().display(),
        bind = a.web_bind,
        repo = repo.display(),
        state = layout::state().display(),
        inv = layout::INVENTORY,
        dc = layout::CONTAINER,
        realm = a.realm,
        domain = a.domain(),
        admins = crate::seed::GROUP_ADMINS,
        viewers = crate::seed::GROUP_VIEWERS,
        ansible = layout::ansible_wrapper().display(),
        sbin = layout::SBIN,
        data = a.data_root.display(),
        samba_etc = layout::SAMBA_ETC,
        askpass = layout::askpass().display(),
        fqdn = a.dc_fqdn(),
    )
}

pub fn unit() -> String {
    format!(
        "# Managed by adctl install.\n\
         [Unit]\n\
         Description=adctl web admin (Samba AD)\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         # No dependency on samba-dc.service: the UI must come up and report a DC that is down.\n\n\
         [Service]\n\
         Type=simple\n\
         EnvironmentFile={env}\n\
         WorkingDirectory={repo}\n\
         ExecStart={bin} serve\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         # Hardening. Anything that creates a private mount namespace (ProtectSystem,\n\
         # PrivateTmp, ...) is NOT allowed here: podman exec/cp from inside such a\n\
         # namespace corrupts container overlay mounts created later.\n\
         NoNewPrivileges=yes\n\
         RestrictRealtime=yes\n\
         LockPersonality=yes\n\
         UMask=0077\n\
         LimitNOFILE=16384\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        env = layout::service_env().display(),
        repo = layout::repo().display(),
        bin = layout::BIN,
    )
}

/// The running adctl.service still executes a binary that has since been
/// replaced on disk (an upgrade by a re-run of the installer).
fn service_runs_stale_binary() -> bool {
    let Ok(out) = cmd::run(
        &[
            "systemctl",
            "show",
            "adctl.service",
            "-p",
            "MainPID",
            "--value",
        ],
        None,
    ) else {
        return false;
    };
    let pid = out.stdout.trim();
    if pid.is_empty() || pid == "0" {
        return false;
    }
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| p.to_string_lossy().ends_with(" (deleted)"))
        .unwrap_or(false)
}

/// Copy this very binary to /usr/local/sbin/adctl (unless it already is).
/// Returns whether the installed file changed.
pub fn install_binary() -> Result<bool> {
    let me = std::env::current_exe().context("current_exe")?;
    let me = std::fs::canonicalize(&me)?;
    let dest = Path::new(layout::BIN);
    if std::fs::canonicalize(dest)
        .map(|d| d == me)
        .unwrap_or(false)
    {
        ui::ok(&format!("{} is this binary", layout::BIN));
        return Ok(false);
    }
    let data = std::fs::read(&me)?;
    let changed = fsutil::write_if_changed(dest, &data, 0o755)?;
    ui::changed_or_ok(
        changed,
        &format!("{} ({} MiB)", layout::BIN, data.len() / (1024 * 1024)),
    );
    Ok(changed)
}

pub fn install(a: &Answers) -> Result<()> {
    let new_binary = install_binary()?;
    fsutil::ensure_dir(Path::new(layout::ETC), 0o700)?;
    fsutil::ensure_dir(&layout::state(), 0o700)?;
    let c1 = fsutil::write_if_changed(&layout::service_env(), service_env(a).as_bytes(), 0o600)?;
    let c2 = fsutil::write_if_changed(&layout::web_unit(), unit().as_bytes(), 0o644)?;
    ui::changed_or_ok(c1, &layout::service_env().display().to_string());
    ui::changed_or_ok(c2, &layout::web_unit().display().to_string());
    if c1 || c2 {
        cmd::check(&["systemctl", "daemon-reload"], None)?;
    }
    let was_active = cmd::unit_active("adctl.service");
    // an upgraded binary only takes effect after a restart of the service
    let stale = was_active && (new_binary || service_runs_stale_binary());
    if c1 || c2 || !was_active || stale {
        cmd::check(&["systemctl", "enable", "--now", "adctl.service"], None)?;
        if was_active {
            cmd::check(&["systemctl", "restart", "adctl.service"], None)?;
            ui::changed("adctl.service restarted");
        } else {
            ui::changed("adctl.service enabled and started");
        }
    } else {
        ui::ok("adctl.service active");
    }
    wait_listening(a.web_addr()?, Duration::from_secs(60))?;
    ui::ok(&format!("https://{}/ accepts connections", a.web_bind));
    Ok(())
}

pub fn wait_listening(addr: SocketAddr, timeout: Duration) -> Result<()> {
    let start = Instant::now();
    let probe = if addr.ip().is_unspecified() {
        SocketAddr::new("127.0.0.1".parse().unwrap(), addr.port())
    } else {
        addr
    };
    loop {
        if TcpStream::connect_timeout(&probe, Duration::from_secs(2)).is_ok() {
            return Ok(());
        }
        if start.elapsed() > timeout {
            let st = cmd::run(
                &[
                    "systemctl",
                    "status",
                    "--no-pager",
                    "-n",
                    "20",
                    "adctl.service",
                ],
                None,
            )
            .map(|o| o.stdout)
            .unwrap_or_default();
            bail!("adctl.service is not listening on {addr} after {timeout:?}\n{st}");
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_and_unit_point_at_installed_layout() {
        let a = Answers::example();
        let e = service_env(&a);
        assert!(e.contains("ADCTL_BIND=192.0.2.5:8443\n"));
        assert!(e.contains("ADCTL_REPO_ROOT=/var/lib/adctl/repo\n"));
        assert!(e.contains("ADCTL_INVENTORY=ansible/inventories/prod\n"));
        assert!(e.contains("ADCTL_DCS=samba-dc\n"));
        assert!(e.contains("ADCTL_ASKPASS=/opt/adctl/bin/askpass-file\n"));
        assert!(e.contains("ADCTL_BACKUP_DIR=/srv/samba-dc/backup\n"));
        assert!(e.contains("ADCTL_BACKUP_ENV=/etc/samba-dc/backup.env\n"));
        assert!(!e.to_ascii_lowercase().contains("password"));
        let u = unit();
        assert!(u.contains("ExecStart=/usr/local/sbin/adctl serve\n"));
        assert!(u.contains("EnvironmentFile=/etc/adctl/adctl.env\n"));
        assert!(!u.contains("\nProtectSystem="));
    }
}
