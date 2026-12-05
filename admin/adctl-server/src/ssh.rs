//! SSH access to real machines: adctl's own ed25519 key, pinned host keys
//! (trust-on-first-use with explicit confirmation), and remote probes.
//!
//! Passwords never touch argv or the environment: a one-time password is
//! written to a 0600 file on tmpfs that only `SSH_ASKPASS` (deploy/askpass-file)
//! reads, for exactly one ssh run, and the file is removed right after.

use std::path::{Path, PathBuf};
use std::time::Duration;

use adctl_core::osinfo::{self, OsInfo};
use adctl_core::validate;

use crate::cmd::{self, Output};
use crate::errors::AppError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug, Clone)]
pub struct Target {
    pub address: String,
    pub port: u16,
    pub user: String,
}

impl Target {
    pub fn new(address: &str, port: u16, user: &str) -> Result<Self, AppError> {
        validate::address(address)?;
        validate::port(port)?;
        validate::ssh_user(user)?;
        Ok(Self {
            address: address.to_string(),
            port,
            user: user.to_string(),
        })
    }
    fn login(&self) -> String {
        format!("{}@{}", self.user, self.address)
    }
}

/// A private directory on tmpfs holding one-time secret files; removed on drop.
pub struct SecretDir {
    pub path: PathBuf,
}

impl SecretDir {
    pub fn new() -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let base = if Path::new("/dev/shm").is_dir() {
            PathBuf::from("/dev/shm")
        } else {
            std::env::temp_dir()
        };
        let path = base.join(format!("adctl-{}", crate::auth::random_hex(8)));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self { path })
    }

    pub fn write(&self, name: &str, data: &[u8]) -> std::io::Result<PathBuf> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let p = self.path.join(name);
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&p)?;
        f.write_all(data)?;
        Ok(p)
    }

    /// Keep the directory alive beyond this handle (a job removes it later).
    pub fn into_path(self) -> PathBuf {
        let p = self.path.clone();
        std::mem::forget(self);
        p
    }
}

impl Drop for SecretDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub struct Ssh {
    pub key: PathBuf,
    pub public_key: String,
    pub known_hosts: PathBuf,
    pub askpass: PathBuf,
}

impl Ssh {
    /// Generate adctl's key on first start; create the known_hosts file.
    /// `askpass` is the SSH_ASKPASS helper (see `Config::askpass`).
    pub fn ensure(state_dir: &Path, askpass: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let dir = state_dir.join("ssh");
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        let key = dir.join("id_ed25519");
        if !key.exists() {
            let host = std::fs::read_to_string("/etc/hostname")
                .map(|h| h.trim().to_string())
                .unwrap_or_else(|_| "host".into());
            let status = std::process::Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-C"])
                .arg(format!("adctl@{host}"))
                .arg("-f")
                .arg(&key)
                .status()
                .map_err(|e| {
                    std::io::Error::new(
                        e.kind(),
                        format!("cannot run ssh-keygen (install the OpenSSH client): {e}"),
                    )
                })?;
            if !status.success() {
                return Err(std::io::Error::other("ssh-keygen failed"));
            }
            tracing::info!("generated adctl SSH key {}", key.display());
        }
        // Kubernetes fsGroup can open files on the volume to group (0660) on every pod
        // start, and ssh refuses such a key (hosts then look "unreachable"): repair it.
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
        let public_key = std::fs::read_to_string(key.with_extension("pub"))?
            .trim()
            .to_string();
        let known_hosts = dir.join("known_hosts");
        if !known_hosts.exists() {
            std::fs::write(&known_hosts, "")?;
        }
        std::fs::set_permissions(&known_hosts, std::fs::Permissions::from_mode(0o600))?;
        let askpass = askpass.to_path_buf();
        if !askpass.exists() {
            return Err(std::io::Error::other(format!(
                "{} missing",
                askpass.display()
            )));
        }
        Ok(Self {
            key,
            public_key,
            known_hosts,
            askpass,
        })
    }

    /// `ssh-keyscan` the target; returns (known_hosts lines, fingerprint lines).
    pub async fn scan_host_keys(&self, t: &Target) -> Result<(Vec<String>, Vec<String>), AppError> {
        let argv = vec![
            "ssh-keyscan".to_string(),
            "-T".into(),
            "10".into(),
            "-p".into(),
            t.port.to_string(),
            t.address.clone(),
        ];
        let out = cmd::run(&argv, None, CONNECT_TIMEOUT).await?;
        let lines: Vec<String> = out
            .stdout
            .lines()
            .filter(|l| !l.starts_with('#') && l.split_whitespace().count() >= 3)
            .map(str::to_string)
            .collect();
        if lines.is_empty() {
            return Err(AppError::BadRequest(format!(
                "no SSH host key from {}:{} ({})",
                t.address,
                t.port,
                out.stderr.trim()
            )));
        }
        let fp = cmd::run(
            &[
                "ssh-keygen".to_string(),
                "-l".into(),
                "-f".into(),
                "/dev/stdin".into(),
            ],
            Some(format!("{}\n", lines.join("\n")).as_bytes()),
            CONNECT_TIMEOUT,
        )
        .await?;
        let fingerprints = fp.stdout.lines().map(str::to_string).collect();
        Ok((lines, fingerprints))
    }

    /// Pin host keys (append the lines that are not present yet).
    pub fn pin(&self, lines: &[String]) -> std::io::Result<()> {
        use std::io::Write;
        let existing = std::fs::read_to_string(&self.known_hosts).unwrap_or_default();
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&self.known_hosts)?;
        for l in lines {
            if !existing.lines().any(|e| e == l) {
                writeln!(f, "{l}")?;
            }
        }
        Ok(())
    }

    /// Options shared by every connection (pinned host keys only).
    pub fn common_args(&self) -> Vec<String> {
        vec![
            "-o".into(),
            format!("UserKnownHostsFile={}", self.known_hosts.display()),
            "-o".into(),
            "StrictHostKeyChecking=yes".into(),
            "-o".into(),
            "IdentitiesOnly=yes".into(),
            "-o".into(),
            "ConnectTimeout=15".into(),
            "-o".into(),
            "LogLevel=ERROR".into(),
        ]
    }

    /// The `ansible_ssh_common_args` value for the inventory.
    pub fn ansible_common_args(&self) -> String {
        format!(
            "-o UserKnownHostsFile={} -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes",
            self.known_hosts.display()
        )
    }

    fn base(&self, t: &Target) -> Vec<String> {
        let mut v = vec!["ssh".to_string()];
        v.extend(self.common_args());
        v.extend(["-p".to_string(), t.port.to_string()]);
        v
    }

    /// Run `remote` (a fixed command string, never containing user input) with
    /// adctl's key.
    pub async fn run_key(
        &self,
        t: &Target,
        remote: &str,
        stdin: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Output, AppError> {
        let mut argv = self.base(t);
        argv.extend([
            "-o".to_string(),
            "BatchMode=yes".into(),
            "-i".into(),
            self.key.to_string_lossy().into_owned(),
            t.login(),
            remote.to_string(),
        ]);
        Ok(cmd::run(&argv, stdin, timeout).await?)
    }

    /// Run `remote` authenticating with a one-time password via SSH_ASKPASS.
    pub async fn run_password(
        &self,
        t: &Target,
        remote: &str,
        stdin: Option<&[u8]>,
        password: &[u8],
        timeout: Duration,
    ) -> Result<Output, AppError> {
        let dir = SecretDir::new()?;
        let mut pw = password.to_vec();
        pw.push(b'\n');
        let pwfile = dir.write("pw", &pw)?;
        pw.iter_mut().for_each(|b| *b = 0);
        let mut argv = self.base(t);
        argv.extend([
            "-o".to_string(),
            "PubkeyAuthentication=no".into(),
            "-o".into(),
            "PreferredAuthentications=password,keyboard-interactive".into(),
            "-o".into(),
            "NumberOfPasswordPrompts=1".into(),
            t.login(),
            remote.to_string(),
        ]);
        let env = [
            ("SSH_ASKPASS", self.askpass.to_string_lossy().into_owned()),
            ("SSH_ASKPASS_REQUIRE", "force".to_string()),
            ("DISPLAY", "none".to_string()),
            ("PWFILE", pwfile.to_string_lossy().into_owned()),
        ];
        let env_ref: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let out = cmd::run_env(&argv, stdin, timeout, &env_ref).await;
        drop(dir);
        Ok(out?)
    }

    /// Append adctl's public key to the user's authorized_keys (password auth).
    pub async fn install_key(&self, t: &Target, password: &[u8]) -> Result<(), AppError> {
        const REMOTE: &str = "umask 077 && mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys";
        let line = format!("{}\n", self.public_key);
        let out = self
            .run_password(t, REMOTE, Some(line.as_bytes()), password, CONNECT_TIMEOUT)
            .await?;
        if !out.success() {
            return Err(AppError::BadRequest(format!(
                "could not install adctl's SSH key on {} as {} ({}): {}",
                t.address,
                t.user,
                out.code.map(|c| c.to_string()).unwrap_or_default(),
                sanitize(&out.stderr)
            )));
        }
        let probe = self.run_key(t, "true", None, CONNECT_TIMEOUT).await?;
        if !probe.success() {
            return Err(AppError::BadRequest(format!(
                "key installed but key login failed: {}",
                sanitize(&probe.stderr)
            )));
        }
        Ok(())
    }
}

/// Trim ssh noise from error text.
pub fn sanitize(s: &str) -> String {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("Warning: Permanently added"))
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(400)
        .collect()
}

// ------------------------------------------------------------------ probes --

#[derive(Debug, Clone)]
pub struct Detected {
    pub os: OsInfo,
    pub uid: Option<u32>,
    pub python3: bool,
    pub sudo: bool,
    pub dig: bool,
    pub hostname: String,
}

const DETECT: &str = "cat /etc/os-release 2>/dev/null; echo \"__UID=$(id -u)\"; echo \"__PY=$(for p in python3.13 python3.12 python3.11 python3.10 python3.9 python3.8 python3; do if command -v $p >/dev/null 2>&1 && $p -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' 2>/dev/null; then command -v $p; break; fi; done)\"; echo \"__SUDO=$(command -v sudo 2>/dev/null)\"; echo \"__DIG=$(command -v dig 2>/dev/null)\"; echo \"__HOST=$(hostname 2>/dev/null)\"; echo \"__UNAME=$(uname -s 2>/dev/null)\"; echo \"__SWNAME=$(sw_vers -productName 2>/dev/null)\"; echo \"__SWVER=$(sw_vers -productVersion 2>/dev/null)\"";

pub fn parse_detect(stdout: &str) -> Detected {
    let mut os_text = String::new();
    let mut uid = None;
    let (mut py, mut sudo, mut dig, mut host) = (false, false, false, String::new());
    let (mut uname, mut sw_name, mut sw_ver) = (String::new(), String::new(), String::new());
    for line in stdout.lines() {
        if let Some(v) = line.strip_prefix("__UNAME=") {
            uname = v.trim().to_string();
            continue;
        } else if let Some(v) = line.strip_prefix("__SWNAME=") {
            sw_name = v.trim().to_string();
            continue;
        } else if let Some(v) = line.strip_prefix("__SWVER=") {
            sw_ver = v.trim().to_string();
            continue;
        }
        if let Some(v) = line.strip_prefix("__UID=") {
            uid = v.trim().parse().ok();
        } else if let Some(v) = line.strip_prefix("__PY=") {
            py = !v.trim().is_empty();
        } else if let Some(v) = line.strip_prefix("__SUDO=") {
            sudo = !v.trim().is_empty();
        } else if let Some(v) = line.strip_prefix("__DIG=") {
            dig = !v.trim().is_empty();
        } else if let Some(v) = line.strip_prefix("__HOST=") {
            host = v.trim().to_string();
        } else {
            os_text.push_str(line);
            os_text.push('\n');
        }
    }
    Detected {
        os: if uname == "Darwin" {
            osinfo::macos(&sw_name, &sw_ver)
        } else {
            osinfo::parse_os_release(&os_text)
        },
        uid,
        python3: py,
        sudo,
        dig,
        hostname: host,
    }
}

impl Ssh {
    pub async fn detect(&self, t: &Target) -> Result<Detected, AppError> {
        let out = self.run_key(t, DETECT, None, CONNECT_TIMEOUT).await?;
        if !out.success() {
            return Err(AppError::BadRequest(format!(
                "cannot run commands on {} as {}: {}",
                t.address,
                t.user,
                sanitize(&out.stderr)
            )));
        }
        Ok(parse_detect(&out.stdout))
    }

    /// Install python3 and dig (needed by Ansible and the preflight) with the
    /// distro's package manager. `sudo_password` is fed to `sudo -S` on stdin
    /// when the user is not root.
    pub async fn bootstrap(
        &self,
        t: &Target,
        os: &OsInfo,
        as_root: bool,
        sudo_password: Option<&[u8]>,
    ) -> Result<Output, AppError> {
        let install = match os.package_manager.as_str() {
            // Ansible needs Python >= 3.8 on the target. RHEL 8 and SLES/Leap 15
            // ship 3.6 as `python3`; their newer interpreter is a separate package
            // that Ansible's interpreter discovery finds by its versioned name.
            "dnf" => "dnf -y -q install python3 bind-utils; python3 -c \"import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)\" 2>/dev/null || dnf -y -q install python3.11",
            "apt" => "export DEBIAN_FRONTEND=noninteractive; apt-get -qq update && (apt-get -y -qq install python3 bind9-dnsutils || apt-get -y -qq install python3 dnsutils)",
            "zypper" => "zypper -n -q install python3 bind-utils; python3 -c \"import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)\" 2>/dev/null || zypper -n -q install python311",
            _ => return Err(AppError::BadRequest(format!("unsupported distribution {}", os.pretty_name))),
        };
        let (remote, stdin) = if as_root {
            (format!("sh -c '{install}'"), None)
        } else if let Some(pw) = sudo_password {
            let mut s = pw.to_vec();
            s.push(b'\n');
            (format!("sudo -S -p '' sh -c '{install}'"), Some(s))
        } else {
            (format!("sudo -n sh -c '{install}'"), None)
        };
        let out = self
            .run_key(t, &remote, stdin.as_deref(), BOOTSTRAP_TIMEOUT)
            .await;
        if let Some(mut s) = stdin {
            s.iter_mut().for_each(|b| *b = 0);
        }
        out
    }

    /// DNS SRV records for the domain, resolved on the target.
    pub async fn srv_lookup(
        &self,
        t: &Target,
        domain: &str,
    ) -> Result<Vec<(String, u16)>, AppError> {
        validate::hostname(domain)?;
        let remote = format!("dig +short +time=5 +tries=1 SRV _ldap._tcp.{domain}");
        let out = self.run_key(t, &remote, None, CONNECT_TIMEOUT).await?;
        let mut targets = Vec::new();
        for l in out.stdout.lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() == 4 {
                if let Ok(port) = f[2].parse::<u16>() {
                    let host = f[3].trim_end_matches('.').to_string();
                    if validate::is_hostname(&host) {
                        targets.push((host, port));
                    }
                }
            }
        }
        if targets.is_empty() && !out.success() {
            return Err(AppError::BadRequest(format!(
                "dig failed on target: {}",
                sanitize(&out.stderr)
            )));
        }
        Ok(targets)
    }

    pub async fn remote_epoch(&self, t: &Target) -> Result<i64, AppError> {
        let out = self.run_key(t, "date +%s", None, CONNECT_TIMEOUT).await?;
        out.stdout
            .trim()
            .parse()
            .map_err(|_| AppError::BadRequest(format!("date on target: {}", sanitize(&out.stderr))))
    }

    /// TCP reachability of the AD ports on every DC, tested from the target.
    pub async fn port_check(
        &self,
        t: &Target,
        dcs: &[String],
        python: bool,
    ) -> Result<Vec<(String, bool)>, AppError> {
        const SCRIPT: &str = "import socket,sys\nfor h in sys.argv[1:]:\n  for p in (88,389,445,464):\n    s=socket.socket(); s.settimeout(3)\n    try:\n      s.connect((h,p)); r='ok'\n    except Exception as e:\n      r='fail '+str(e)\n    finally:\n      s.close()\n    print(f'{h}:{p} {r}')\n";
        for d in dcs {
            validate::hostname(d)?;
        }
        let out = if python {
            let remote = format!("python3 -c \"$(cat)\" {}", dcs.join(" "));
            self.run_key(t, &remote, Some(SCRIPT.as_bytes()), CONNECT_TIMEOUT)
                .await?
        } else {
            self.run_key(t, &nc_port_check(dcs), None, CONNECT_TIMEOUT)
                .await?
        };
        if !out.success() {
            return Err(AppError::BadRequest(format!(
                "port check on target failed: {}",
                sanitize(&out.stderr)
            )));
        }
        Ok(out
            .stdout
            .lines()
            .filter_map(|l| {
                let (hp, r) = l.split_once(' ')?;
                Some((hp.to_string(), r == "ok"))
            })
            .collect())
    }
}

/// The port check for a target without Python (macOS): the BSD `nc` that
/// ships with the system, 3 s connect timeout (`-G`). Host names were
/// validated by the caller.
pub fn nc_port_check(dcs: &[String]) -> String {
    format!(
        "for h in {}; do for p in 88 389 445 464; do if nc -z -G 3 \"$h\" \"$p\" >/dev/null 2>&1; then echo \"$h:$p ok\"; else echo \"$h:$p fail\"; fi; done; done",
        dcs.join(" ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Kubernetes fsGroup reopens files on the state volume to 0660 at every pod
    /// start; ssh then refuses adctl's key and every host looks unreachable.
    /// `ensure` must repair the mode each time, not only when it creates the key.
    #[test]
    fn ensure_repairs_key_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("adctl-keytest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let askpass = base.join("askpass");
        std::fs::write(&askpass, "#!/bin/sh\n").unwrap();
        if Ssh::ensure(&base, &askpass).is_err() {
            // no ssh-keygen on this machine: nothing to check
            let _ = std::fs::remove_dir_all(&base);
            return;
        }
        let key = base.join("ssh").join("id_ed25519");
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o660)).unwrap();
        Ssh::ensure(&base, &askpass).unwrap();
        let mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(mode, 0o600, "key must be 0600 after ensure()");
    }

    #[test]
    fn detect_macos() {
        let d = parse_detect("__UID=501\n__PY=\n__SUDO=/usr/bin/sudo\n__DIG=/usr/bin/dig\n__HOST=mac01.local\n__UNAME=Darwin\n__SWNAME=macOS\n__SWVER=14.5\n");
        assert_eq!(d.os.family, osinfo::OsFamily::Macos);
        assert_eq!(d.os.pretty_name, "macOS 14.5");
        assert!(!d.python3 && d.sudo && d.dig);
        assert_eq!(d.uid, Some(501));
        // Linux output with the extra probe lines is unchanged
        let l = parse_detect("ID=debian\nVERSION_ID=13\n__UID=0\n__PY=/usr/bin/python3\n__SUDO=\n__DIG=\n__HOST=x\n__UNAME=Linux\n__SWNAME=\n__SWVER=\n");
        assert_eq!(l.os.family, osinfo::OsFamily::Debian);
        assert_eq!(l.os.version, "13");
    }

    #[test]
    fn detect_probe_looks_for_a_python_ansible_can_use() {
        // SLES/Leap 15 and RHEL 8 have python3 = 3.6: "present" must mean >= 3.8
        assert!(DETECT.contains("python3.11"));
        assert!(DETECT.contains("sys.version_info >= (3, 8)"));
    }

    #[test]
    fn nc_port_check_command() {
        let c = nc_port_check(&["dc1.ad.example.com".into(), "dc2.ad.example.com".into()]);
        assert!(c.starts_with(
            "for h in dc1.ad.example.com dc2.ad.example.com; do for p in 88 389 445 464;"
        ));
        assert!(c.contains("nc -z -G 3"));
    }

    #[test]
    fn detect_parsing() {
        let d = parse_detect("NAME=\"Rocky Linux\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"9.4\"\n__UID=1000\n__PY=/usr/bin/python3\n__SUDO=/usr/bin/sudo\n__DIG=\n__HOST=client4\n");
        assert_eq!(d.uid, Some(1000));
        assert!(d.python3 && d.sudo && !d.dig);
        assert_eq!(d.hostname, "client4");
        assert_eq!(d.os.package_manager, "dnf");
    }
}
