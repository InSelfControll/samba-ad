//! `adctl status`: what is installed and whether it works.

use anyhow::Result;

use crate::answers::Answers;
use crate::cmd;
use crate::install;
use crate::layout;
use crate::seed;

fn line(name: &str, ok: Option<bool>, detail: &str) {
    let mark = match ok {
        Some(true) => "ok  ",
        Some(false) => "FAIL",
        None => "-   ",
    };
    println!("  {mark} {name:<22} {detail}");
}

pub fn run(answers: Option<&Answers>) -> Result<i32> {
    let mut rc = 0;
    let mut bad = |ok: bool| {
        if !ok {
            rc = 1;
        }
    };
    println!("adctl status");
    let a = match answers {
        Some(a) => Some(a.clone()),
        None => {
            let f = layout::answers_file();
            if f.exists() {
                Some(Answers::load(&f)?)
            } else {
                None
            }
        }
    };
    match &a {
        Some(a) => line(
            "answers",
            Some(true),
            &format!(
                "{} · realm {} · DC {} @ {}",
                layout::answers_file().display(),
                a.realm,
                a.dc_fqdn(),
                a.dc_ip
            ),
        ),
        None => line(
            "answers",
            None,
            &format!(
                "{} missing (not installed with adctl?)",
                layout::answers_file().display()
            ),
        ),
    }
    let data_root = a
        .as_ref()
        .map(|a| a.data_root.clone())
        .unwrap_or_else(|| crate::answers::DEFAULT_DATA_ROOT.into());
    match install::existing_domain(&data_root) {
        Ok(Some(realm)) => line(
            "AD data",
            Some(true),
            &format!("{} holds realm {realm}", data_root.display()),
        ),
        Ok(None) => line(
            "AD data",
            Some(false),
            &format!("{} is empty (not provisioned)", data_root.display()),
        ),
        Err(e) => {
            line("AD data", Some(false), &e.to_string());
            bad(false);
        }
    }
    // SYSVOL is read as the requesting user: a 0700 state dir denies Group
    // Policy to every non-root principal (`adctl install` re-run repairs it).
    let state = data_root.join("state");
    if state.is_dir() {
        let m = crate::fsutil::dir_mode(&state)?;
        let ok = m & 0o001 != 0;
        line(
            "state dir mode",
            Some(ok),
            &format!(
                "{} is {m:04o}{}",
                state.display(),
                if ok {
                    ""
                } else {
                    " (must be 0755: others need x to read SYSVOL; re-run `adctl install`)"
                }
            ),
        );
        bad(ok);
    }
    let dc_env = layout::dc_env();
    let image = std::fs::read_to_string(&dc_env).ok().and_then(|t| {
        t.lines()
            .find_map(|l| l.strip_prefix("DC_IMAGE=").map(str::to_string))
    });
    match &image {
        Some(img) => {
            let present = cmd::run(&["podman", "image", "exists", img], None)
                .map(|o| o.success())
                .unwrap_or(false);
            line("DC image", Some(present), img);
            bad(present);
        }
        None => line("DC image", None, &format!("{} missing", dc_env.display())),
    }
    for unit in [
        "samba-dc-network.service",
        "samba-dc.service",
        "samba-dc-backup.timer",
        "adctl.service",
    ] {
        let active = cmd::unit_active(unit);
        let enabled = cmd::unit_enabled(unit);
        let loaded = cmd::systemctl(&["cat", unit])
            .map(|o| o.success())
            .unwrap_or(false);
        let detail = if !loaded {
            "not installed".to_string()
        } else {
            format!(
                "{}{}",
                if active { "active" } else { "inactive" },
                if enabled { ", enabled" } else { "" }
            )
        };
        let required = unit == "samba-dc.service" || unit == "samba-dc-network.service";
        line(
            unit,
            if loaded {
                Some(active || !required)
            } else {
                None
            },
            &detail,
        );
        if required {
            bad(loaded && active);
        }
    }
    let health = cmd::podman_exec(layout::CONTAINER, &["dc-health"], None);
    match health {
        Ok(o) if o.success() => line("dc-health", Some(true), o.stdout.trim()),
        Ok(o) => {
            line("dc-health", Some(false), &o.message());
            bad(false);
        }
        Err(e) => line("dc-health", Some(false), &e.to_string()),
    }
    if let Some(a) = &a {
        match seed::domain_info(&a.dc_ip) {
            Ok(info) => {
                for l in info.lines() {
                    line("domain info", None, l.trim());
                }
            }
            Err(e) => line("domain info", Some(false), &e.to_string()),
        }
        if let Ok(o) = cmd::podman_exec(
            layout::CONTAINER,
            &["adposix", "--json", "range", "show"],
            None,
        ) {
            let msg = serde_json::from_str::<serde_json::Value>(o.stdout.trim())
                .ok()
                .and_then(|v| {
                    v.get("messages").and_then(|m| m.as_array()).map(|a| {
                        a.iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join("; ")
                    })
                })
                .unwrap_or_else(|| o.message());
            line("adposix range", Some(o.success()), &msg);
        }
        if let Ok(o) = cmd::podman_exec(
            layout::CONTAINER,
            &["samba-tool", "drs", "showrepl", "--summary"],
            None,
        ) {
            line(
                "replication",
                Some(o.success()),
                o.message().lines().next().unwrap_or("").trim(),
            );
        }
        if cmd::unit_active("adctl.service") {
            let listening = a
                .web_addr()
                .ok()
                .map(|addr| {
                    crate::webapp::wait_listening(addr, std::time::Duration::from_secs(2)).is_ok()
                })
                .unwrap_or(false);
            line(
                "web admin",
                Some(listening),
                &format!("https://{}/", a.web_bind),
            );
        }
    }
    // The Ansible control node and the web admin live on the first DC's host
    // only; on a DC-only host (`--join`, `--dc-only`) they are not expected.
    let web_installed = cmd::systemctl(&["cat", "adctl.service"])
        .map(|o| o.success())
        .unwrap_or(false);
    let venv_ok = layout::venv().join("bin/ansible-playbook").exists();
    let repo_ok = layout::repo().join(".git").exists();
    if web_installed || venv_ok || repo_ok {
        line("venv", Some(venv_ok), &layout::venv().display().to_string());
        line("repo", Some(repo_ok), &layout::repo().display().to_string());
    } else {
        line(
            "venv, repo",
            None,
            "not installed (DC-only host: the web admin and Ansible live on the first DC's host)",
        );
    }
    Ok(rc)
}
