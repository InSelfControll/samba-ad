//! Host checks before anything is installed. Each check reports ok/fail with a
//! detail; a single failure aborts the installation.

use std::path::Path;

use adctl_core::osinfo::{parse_os_release, OsFamily, OsInfo};
use anyhow::{bail, Result};

use crate::answers::{Answers, NetworkDriver};
use crate::cmd;
use crate::ui;

#[derive(Debug)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

fn check(name: &'static str, r: Result<String>) -> Check {
    match r {
        Ok(detail) => Check {
            name,
            ok: true,
            detail,
        },
        Err(e) => Check {
            name,
            ok: false,
            detail: e.to_string(),
        },
    }
}

pub fn os_info() -> Result<OsInfo> {
    let text = std::fs::read_to_string("/etc/os-release")?;
    Ok(parse_os_release(&text))
}

pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

fn os_check() -> Result<String> {
    let os = os_info()?;
    match os.family {
        OsFamily::Rhel | OsFamily::Debian => Ok(format!(
            "{} ({:?} family, {})",
            os.pretty_name, os.family, os.package_manager
        )),
        _ => bail!("{} is not a RHEL- or Debian-family system", os.pretty_name),
    }
}

/// `podman version` >= 4.6 (Quadlet with HealthOnFailure).
pub fn podman_version() -> Result<String> {
    let out = cmd::run(
        &["podman", "version", "--format", "{{.Client.Version}}"],
        None,
    )?;
    if !out.success() {
        bail!("podman not usable: {}", out.message());
    }
    let v = out.stdout.trim().to_string();
    if !version_at_least(&v, (4, 6)) {
        bail!("podman {v} is older than 4.6");
    }
    Ok(v)
}

pub fn version_at_least(v: &str, min: (u32, u32)) -> bool {
    let mut parts = v
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u32>().unwrap_or(0));
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(0);
    (major, minor) >= min
}

fn rootful_podman() -> Result<String> {
    let out = cmd::run(
        &["podman", "info", "--format", "{{.Host.Security.Rootless}}"],
        None,
    )?;
    if out.stdout.trim() == "true" {
        bail!("podman runs rootless here; the DC needs rootful Podman (docs/privileges.md)");
    }
    Ok("rootful".into())
}

fn time_sync(skip: bool) -> Result<String> {
    if skip {
        return Ok("SKIPPED (skip_time_check): the host must keep its own clock in sync".into());
    }
    if let Ok(out) = cmd::run(
        &[
            "timedatectl",
            "show",
            "--property=NTPSynchronized",
            "--value",
        ],
        None,
    ) {
        if out.success() && out.stdout.trim() == "yes" {
            return Ok("timedatectl: NTPSynchronized=yes".into());
        }
    }
    if let Ok(out) = cmd::run(&["chronyc", "-n", "tracking"], None) {
        if out.success() && out.stdout.contains("Leap status     : Normal") {
            return Ok("chronyc tracking: Leap status Normal".into());
        }
    }
    for unit in [
        "chronyd.service",
        "chrony.service",
        "systemd-timesyncd.service",
        "ntpd.service",
    ] {
        if cmd::unit_active(unit) {
            return Ok(format!("{unit} active"));
        }
    }
    bail!("no time synchronisation found (chrony/timesyncd not active, clock not NTP-synchronised). Kerberos needs it; enable chrony first, or set skip_time_check on an isolated test host")
}

/// `data_root/state` must support user.* and security.* xattrs and POSIX ACLs.
pub fn storage(data_root: &Path) -> Result<String> {
    let state = data_root.join("state");
    // Only create a missing directory here (with the SYSVOL-safe mode). Never
    // re-mode an existing one: the mode is owned by `install::data_dirs`,
    // which repairs and REPORTS it. An earlier version forced 0700 here on
    // every run, which both denied SYSVOL on a live DC and undid any fix.
    if !state.is_dir() {
        crate::fsutil::ensure_dir(&state, crate::layout::STATE_DIR_MODE)?;
    }
    let probe = state.join(".storage-probe");
    std::fs::write(&probe, b"")?;
    let res = (|| -> Result<()> {
        let p = probe.to_string_lossy();
        for (what, argv) in [
            (
                "user.* xattrs",
                vec!["setfattr", "-n", "user.probe", "-v", "1", &p],
            ),
            (
                "security.* xattrs (NTACL)",
                vec!["setfattr", "-n", "security.NTACL", "-v", "0sAA==", &p],
            ),
            ("POSIX ACLs", vec!["setfacl", "-m", "u:65534:r", &p]),
        ] {
            let out = cmd::run(&argv, None)?;
            if !out.success() {
                bail!(
                    "{} does not support {what}: {}",
                    state.display(),
                    out.message()
                );
            }
        }
        Ok(())
    })();
    let _ = std::fs::remove_file(&probe);
    res?;
    let fs = cmd::run(&["stat", "-f", "-c", "%T", &state.to_string_lossy()], None)
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_default();
    Ok(format!("{} on {fs}: xattrs + ACLs OK", state.display()))
}

fn iface_exists(iface: &str) -> Result<String> {
    let p = Path::new("/sys/class/net").join(iface);
    if !p.exists() {
        bail!("interface {iface} does not exist");
    }
    let state = std::fs::read_to_string(p.join("operstate")).unwrap_or_default();
    Ok(format!("{iface} ({})", state.trim()))
}

/// The DC IP must not answer before the DC exists (ping, plus arping on the
/// parent interface when available).
fn free_ip(a: &Answers) -> Result<String> {
    let ip = a.dc_ip.as_str();
    let out = cmd::run(&["ping", "-c", "1", "-W", "1", ip], None)?;
    if out.success() {
        bail!("{ip} answers ping: it is in use");
    }
    if a.network_driver == NetworkDriver::Macvlan && cmd::which("arping").is_some() {
        // iputils arping: -D = duplicate address detection, exit 0 when free.
        let out = cmd::run(
            &[
                "arping",
                "-D",
                "-q",
                "-c",
                "2",
                "-w",
                "3",
                "-I",
                &a.parent_iface,
                ip,
            ],
            None,
        )?;
        if !out.success() {
            bail!("{ip} answers ARP on {}: it is in use", a.parent_iface);
        }
        return Ok(format!("{ip}: no ping, no ARP reply"));
    }
    Ok(format!("{ip}: no ping reply (arping not available)"))
}

/// OpenSSH client tools the web admin needs (its own key, host key scans,
/// SSH onboarding and join probes).
const SSH_TOOLS: [&str; 3] = ["ssh", "ssh-keygen", "ssh-keyscan"];

fn binaries(web: bool) -> Result<String> {
    let mut missing = vec![];
    let mut want = vec!["systemctl", "setfattr", "setfacl", "git", "ping"];
    if web {
        want.extend(SSH_TOOLS);
    }
    for b in &want {
        if cmd::which(b).is_none() {
            missing.push(*b);
        }
    }
    if !missing.is_empty() {
        bail!("missing: {}", missing.join(", "));
    }
    Ok(want.join(" "))
}

fn ssh_tools_missing() -> bool {
    SSH_TOOLS.iter().any(|b| cmd::which(b).is_none())
}

/// Install the host packages adctl relies on (not podman: that is the
/// prerequisite). Idempotent; a no-op when everything is present. `web`: the
/// web admin is installed here too (Python >= 3.11 for Ansible, OpenSSH client).
pub fn install_packages(os: &OsInfo, python: Option<&str>, web: bool) -> Result<()> {
    let need_python = python.is_none();
    let need_ssh = web && ssh_tools_missing();
    let mut pkgs: Vec<&str> = vec![];
    if cmd::which("setfattr").is_none() {
        pkgs.push("attr");
    }
    if cmd::which("setfacl").is_none() {
        pkgs.push("acl");
    }
    if cmd::which("git").is_none() {
        pkgs.push("git");
    }
    // encrypted backups + off-host copy
    if cmd::which("rsync").is_none() {
        pkgs.push("rsync");
    }
    match os.family {
        OsFamily::Rhel => {
            if cmd::which("gpg").is_none() {
                pkgs.push("gnupg2");
            }
            if cmd::which("ping").is_none() {
                pkgs.push("iputils");
            }
            if need_python {
                pkgs.push("python3.12");
            }
            if need_ssh {
                pkgs.push("openssh-clients");
            }
            if !pkgs.is_empty() {
                let mut argv = vec!["dnf", "-y", "install"];
                argv.extend(pkgs.iter());
                cmd::stream_ok(&argv, None)?;
            }
        }
        OsFamily::Debian => {
            if cmd::which("gpg").is_none() {
                pkgs.push("gnupg");
            }
            if cmd::which("ping").is_none() {
                pkgs.push("iputils-ping");
            }
            if cmd::which("arping").is_none() {
                pkgs.push("iputils-arping");
            }
            if need_python {
                pkgs.push("python3-venv");
            }
            if need_ssh {
                pkgs.push("openssh-client");
            }
            if !pkgs.is_empty() {
                cmd::stream_ok(&["apt-get", "update"], None)?;
                let mut argv = vec!["apt-get", "install", "-y", "--no-install-recommends"];
                argv.extend(pkgs.iter());
                cmd::stream_ok(&argv, None)?;
            }
        }
        _ => bail!("unsupported OS family"),
    }
    Ok(())
}

/// A Python >= 3.11 for the Ansible control node venv (newest first).
pub fn find_python() -> Option<String> {
    for p in ["python3.14", "python3.13", "python3.12", "python3.11"] {
        if cmd::which(p).is_some() {
            return Some(p.to_string());
        }
    }
    if let Ok(out) = cmd::run(
        &["python3", "-c", "import sys; print(sys.version_info[1])"],
        None,
    ) {
        if out.success()
            && out
                .stdout
                .trim()
                .parse::<u32>()
                .map(|m| m >= 11)
                .unwrap_or(false)
        {
            return Some("python3".into());
        }
    }
    None
}

/// Run every check; print them; fail if any failed.
/// `need_python`: a Python >= 3.11 is required (Ansible venv). Host packages
/// are installed first (unless disabled) so that the tool checks can pass on a
/// minimal host.
pub fn run(a: &Answers, join: bool, need_python: bool) -> Result<(OsInfo, Option<String>)> {
    if !is_root() {
        ui::check(false, "root", "adctl install must run as root");
        bail!("preflight failed");
    }
    let os = os_info()?;
    ui::check(true, "root", "uid 0");
    match os_check() {
        Ok(d) => ui::check(true, "os", &d),
        Err(e) => {
            ui::check(false, "os", &e.to_string());
            bail!("preflight failed");
        }
    }
    let mut python = find_python();
    if a.no_package_install {
        ui::check(
            true,
            "packages",
            "not installed automatically (no_package_install)",
        );
    } else {
        install_packages(
            &os,
            if need_python {
                python.as_deref()
            } else {
                Some("unused")
            },
            need_python,
        )?;
        python = find_python();
        ui::check(
            true,
            "packages",
            if need_python {
                "attr, acl, git, iputils, openssh client present"
            } else {
                "attr, acl, git, iputils present"
            },
        );
    }
    let mut checks = vec![];
    if need_python {
        checks.push(check(
            "python >= 3.11",
            python
                .clone()
                .ok_or_else(|| anyhow::anyhow!("none found (install python3.12 / python3-venv)")),
        ));
    }
    checks.push(check("podman >= 4.6", podman_version()));
    checks.push(check("podman mode", rootful_podman()));
    checks.push(check("time sync", time_sync(a.skip_time_check)));
    checks.push(check("tools", binaries(need_python)));
    checks.push(check("storage", storage(&a.data_root)));
    if a.network_driver == NetworkDriver::Macvlan {
        checks.push(check("parent interface", iface_exists(&a.parent_iface)));
    }
    let provisioned = a.data_root.join("state/private/sam.ldb").exists();
    if provisioned || cmd::unit_active("samba-dc.service") {
        checks.push(Check {
            name: "free IP",
            ok: true,
            detail: format!("skipped: {} already holds a DC", a.data_root.display()),
        });
    } else {
        checks.push(check("free IP", free_ip(a)));
    }
    if join {
        checks.push(Check {
            name: "join server",
            ok: true,
            detail: a.join_server.clone().unwrap_or_default(),
        });
    }
    let mut failed = false;
    for c in &checks {
        ui::check(c.ok, c.name, &c.detail);
        failed |= !c.ok;
    }
    if failed {
        bail!("preflight failed");
    }
    Ok((os, python))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: the storage probe used to force the state dir to 0700 on
    /// every run (denying SYSVOL on a live DC and undoing any fix). It must
    /// create a missing dir SYSVOL-safe and leave an existing dir's mode alone
    /// (`install::data_dirs` owns and reports the mode).
    #[test]
    fn storage_probe_never_remodes_an_existing_state_dir() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let d = tempfile::tempdir().unwrap();
        let state = d.path().join("state");
        // missing: created with the SYSVOL-safe mode
        let probe = storage(d.path());
        if let Err(e) = &probe {
            // filesystems without security.* xattr/ACL support (CI tmpfs) are
            // the probe's job to reject; the mode contract still holds
            eprintln!("storage probe unavailable here: {e}");
        }
        assert_eq!(mode(&state), crate::layout::STATE_DIR_MODE);
        // existing 0700 (old layout): left untouched by preflight
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = storage(d.path());
        assert_eq!(mode(&state), 0o700);
        assert!(!state.join(".storage-probe").exists());
    }

    #[test]
    fn versions() {
        assert!(version_at_least("5.8.2", (4, 6)));
        assert!(version_at_least("4.6.0", (4, 6)));
        assert!(!version_at_least("4.4.1", (4, 6)));
        assert!(version_at_least("4.9.4-rhel", (4, 6)));
        assert!(!version_at_least("3.4.4", (4, 6)));
    }
}
