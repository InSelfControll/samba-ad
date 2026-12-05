//! Runtime configuration (CLI flags, all overridable by `ADCTL_*` env vars).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use clap::Parser;

use crate::backend::BackendKind;

#[derive(Debug, Clone, Parser)]
#[command(name = "adctl-server", about = "Web admin for the Samba AD lab")]
pub struct Config {
    /// Address to listen on (HTTPS).
    #[arg(long, env = "ADCTL_BIND", default_value = "10.0.11.14:8443")]
    pub bind: SocketAddr,

    /// Root of the samba-ad git repository (inventory, policy, lab scripts).
    #[arg(long, env = "ADCTL_REPO_ROOT", default_value = ".")]
    pub repo_root: PathBuf,

    /// Writable state directory (audit log, job history, TLS material).
    /// Default: <repo_root>/admin/state
    #[arg(long, env = "ADCTL_STATE_DIR")]
    pub state_dir: Option<PathBuf>,

    /// Inventory directory relative to the repo root.
    #[arg(
        long,
        env = "ADCTL_INVENTORY",
        default_value = "ansible/inventories/lab"
    )]
    pub inventory: PathBuf,

    /// Domain controller names: container names with the podman backend, pod
    /// names with the kubernetes backend. The first one must hold the PDC
    /// emulator role (adposix allocates IDs there).
    #[arg(
        long = "dc",
        env = "ADCTL_DCS",
        value_delimiter = ',',
        default_value = "dc1,dc2"
    )]
    pub dcs: Vec<String>,

    /// How commands reach the DCs: `podman` (podman exec on this host) or
    /// `kubernetes` (pods/exec through the API server; credentials from the
    /// ServiceAccount token in-cluster or $KUBECONFIG).
    #[arg(long, env = "ADCTL_BACKEND", value_enum, default_value_t = BackendKind::Podman)]
    pub backend: BackendKind,

    /// Kubernetes namespace of the DC pods.
    #[arg(long, env = "ADCTL_K8S_NAMESPACE", default_value = "samba-ad")]
    pub k8s_namespace: String,

    /// Container name inside the DC pods.
    #[arg(long, env = "ADCTL_K8S_CONTAINER", default_value = "samba")]
    pub k8s_container: String,

    /// Kubernetes backend only: the backup CronJob (same namespace) whose
    /// status, runs and bundles the Backups page shows, and from whose
    /// template "Run backup now" creates a Job. Unset = no backups.
    #[arg(long, env = "ADCTL_K8S_BACKUP_CRONJOB")]
    pub k8s_backup_cronjob: Option<String>,

    /// URL users reach this server at, when it differs from https://<bind>
    /// (behind a NAT, a Kubernetes attachment, 0.0.0.0 binds). Used for
    /// download links, the Windows join script and the TLS certificate.
    #[arg(long, env = "ADCTL_PUBLIC_URL")]
    pub public_url: Option<String>,

    #[arg(long, env = "ADCTL_REALM", default_value = "AD.EXAMPLE.COM")]
    pub realm: String,

    #[arg(long, env = "ADCTL_DOMAIN", default_value = "ad.example.com")]
    pub domain: String,

    /// AD group whose members get read-write access.
    #[arg(
        long,
        env = "ADCTL_ADMIN_GROUP",
        default_value = "linux-identity-admins"
    )]
    pub admin_group: String,

    /// AD group whose members get read-only access.
    #[arg(
        long,
        env = "ADCTL_VIEWER_GROUP",
        default_value = "linux-identity-viewers"
    )]
    pub viewer_group: String,

    /// Command (relative to repo root) that runs the Linux client playbook;
    /// extra playbook arguments are appended.
    #[arg(
        long,
        env = "ADCTL_ANSIBLE_CMD",
        value_delimiter = ' ',
        default_value = "tests/lab/lab.sh ansible"
    )]
    pub ansible_cmd: Vec<String>,

    /// Command (relative to repo root) that creates a DC backup bundle.
    #[arg(
        long,
        env = "ADCTL_BACKUP_CMD",
        value_delimiter = ' ',
        default_value = "podman/dc-backup.sh --lab"
    )]
    pub backup_cmd: Vec<String>,

    /// Directory holding the off-host backup bundles (*.tar.gpg).
    #[arg(
        long,
        env = "ADCTL_BACKUP_DIR",
        default_value = "/var/lib/adlab/offhost"
    )]
    pub backup_dir: PathBuf,

    /// Idle session timeout in minutes.
    #[arg(long, env = "ADCTL_SESSION_IDLE_MINUTES", default_value_t = 30)]
    pub session_idle_minutes: u64,

    /// Login failures per user+IP within 5 minutes before further attempts are refused.
    #[arg(long, env = "ADCTL_LOGIN_MAX_FAILURES", default_value_t = 5)]
    pub login_max_failures: u32,

    /// Seconds before an external command (podman exec …) is killed.
    #[arg(long, env = "ADCTL_CMD_TIMEOUT", default_value_t = 60)]
    pub cmd_timeout_secs: u64,

    /// Git author for policy/inventory commits.
    #[arg(long, env = "ADCTL_GIT_EMAIL", default_value = "adctl@localhost")]
    pub git_email: String,

    /// SSH_ASKPASS helper used for one-time password logins when onboarding
    /// a machine. Default: <repo_root>/admin/deploy/askpass-file
    #[arg(long, env = "ADCTL_ASKPASS")]
    pub askpass: Option<PathBuf>,

    /// The backup script's environment file (`samba-dc-backup` reads it).
    /// Default: /etc/samba-dc/backup.env when /etc/samba-dc exists (an
    /// `adctl install` host), otherwise <state>/backup.env (lab).
    #[arg(long, env = "ADCTL_BACKUP_ENV")]
    pub backup_env: Option<PathBuf>,

    /// systemd timer that runs the scheduled backup (enabled/disabled and
    /// its time of day are managed from the Backups page).
    #[arg(
        long,
        env = "ADCTL_BACKUP_TIMER",
        default_value = "samba-dc-backup.timer"
    )]
    pub backup_timer: String,

    /// OU (relative to the domain) where pre-staged Windows computer
    /// accounts are created; created with the join delegation if missing.
    #[arg(
        long,
        env = "ADCTL_WINDOWS_OU",
        default_value = "OU=Windows,OU=Computers"
    )]
    pub windows_ou: String,

    /// Account that gets the create-computer delegation on the Windows OU
    /// (same pattern as svc-linux-join on OU=Linux), if it exists.
    #[arg(
        long,
        env = "ADCTL_WINDOWS_JOIN_ACCOUNT",
        default_value = "svc-win-join"
    )]
    pub windows_join_account: String,

    /// Default container for new users (relative to the domain).
    #[arg(long, env = "ADCTL_USERS_OU", default_value = "CN=Users")]
    pub users_ou: String,

    /// Default container for new groups and distribution lists.
    #[arg(long, env = "ADCTL_GROUPS_OU", default_value = "CN=Users")]
    pub groups_ou: String,

    /// Default OU for Linux computer accounts (what the inventory's
    /// `ad_computer_ou` normally says); offered first in the OU picker.
    #[arg(long, env = "ADCTL_LINUX_OU", default_value = "OU=Linux,OU=Computers")]
    pub linux_ou: String,

    /// Account that joins Linux machines; it gets the create-computer
    /// delegation on every OU chosen or created for Linux machines.
    #[arg(
        long,
        env = "ADCTL_LINUX_JOIN_ACCOUNT",
        default_value = "svc-linux-join"
    )]
    pub linux_join_account: String,

    /// Parent OU of the team OUs created by the team wizard.
    #[arg(long, env = "ADCTL_TEAMS_OU", default_value = "OU=Teams")]
    pub teams_ou: String,

    /// Mail domain for team distribution lists (`<slug>@<mail domain>`).
    /// Default: the AD DNS domain.
    #[arg(long, env = "ADCTL_MAIL_DOMAIN")]
    pub mail_domain: Option<String>,

    /// Hours a pre-staged Windows account stays valid before adctl removes it.
    #[arg(long, env = "ADCTL_WINDOWS_EXPIRY_HOURS", default_value_t = 24)]
    pub windows_expiry_hours: u64,

    /// Python with the `pypsrp` module, for the WinRM remote join. Default:
    /// the Ansible venv next to the repository or the installed one.
    #[arg(long, env = "ADCTL_WINRM_PYTHON")]
    pub winrm_python: Option<PathBuf>,
}

impl Config {
    pub fn normalize(mut self) -> std::io::Result<Self> {
        self.repo_root = std::fs::canonicalize(&self.repo_root)?;
        if self.state_dir.is_none() {
            self.state_dir = Some(self.repo_root.join("admin/state"));
        }
        if self.askpass.is_none() {
            self.askpass = Some(self.repo_root.join("admin/deploy/askpass-file"));
        }
        if self.backup_env.is_none() {
            let etc = Path::new("/etc/samba-dc");
            self.backup_env = Some(if etc.is_dir() {
                etc.join("backup.env")
            } else {
                self.state_dir().join("backup.env")
            });
        }
        Ok(self)
    }

    /// The interpreter that runs the WinRM helper.
    pub fn winrm_python(&self) -> PathBuf {
        if let Some(p) = &self.winrm_python {
            return p.clone();
        }
        for c in [
            self.repo_root.join(".venv/bin/python3"),
            PathBuf::from("/opt/adctl/venv/bin/python3"),
        ] {
            if c.exists() {
                return c;
            }
        }
        PathBuf::from("python3")
    }

    pub fn mail_domain(&self) -> &str {
        self.mail_domain
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.domain)
    }

    pub fn backup_env(&self) -> &Path {
        self.backup_env.as_deref().expect("normalized")
    }

    /// `https://<bind>` (or `--public-url`): the URL the Windows join script
    /// and the one-time download links point at.
    pub fn base_url(&self) -> String {
        match self.public_url.as_deref().map(str::trim) {
            Some(u) if !u.is_empty() => u.trim_end_matches('/').to_string(),
            _ => format!("https://{}", self.bind),
        }
    }

    /// Host part of `--public-url` (an extra TLS certificate name).
    pub fn public_host(&self) -> Option<String> {
        let u = self.public_url.as_deref()?.trim();
        let rest = u
            .strip_prefix("https://")
            .or_else(|| u.strip_prefix("http://"))?;
        let hostport = rest.split('/').next()?;
        let host = if let Some(h) = hostport.strip_prefix('[') {
            h.split(']').next()?
        } else {
            hostport
                .rsplit_once(':')
                .map(|(h, _)| h)
                .unwrap_or(hostport)
        };
        (!host.is_empty()).then(|| host.to_string())
    }

    /// Backups come from the Kubernetes CronJob rather than a host script.
    pub fn kube_backup(&self) -> Option<&str> {
        if self.backend == BackendKind::Kubernetes {
            self.k8s_backup_cronjob.as_deref().filter(|s| !s.is_empty())
        } else {
            None
        }
    }

    pub fn state_dir(&self) -> &Path {
        self.state_dir.as_deref().expect("normalized")
    }

    pub fn askpass(&self) -> &Path {
        self.askpass.as_deref().expect("normalized")
    }

    pub fn inventory_dir(&self) -> PathBuf {
        self.repo_root.join(&self.inventory)
    }

    pub fn hosts_file(&self) -> PathBuf {
        self.inventory_dir().join("hosts.yml")
    }

    pub fn policy_file(&self) -> PathBuf {
        self.inventory_dir()
            .join("group_vars/all/access_policy.yml")
    }

    /// Terminal text for disabled/expired accounts (docs/linux-clients.md#login-messages).
    pub fn login_messages_file(&self) -> PathBuf {
        self.inventory_dir()
            .join("group_vars/all/login_messages.yml")
    }

    pub fn primary_dc(&self) -> &str {
        self.dcs.first().map(String::as_str).unwrap_or("dc1")
    }

    /// Resolve a repo-relative command (first element) to an absolute argv.
    pub fn repo_cmd(&self, cmd: &[String]) -> Vec<String> {
        let mut out = cmd.to_vec();
        if let Some(first) = out.first_mut() {
            if !first.starts_with('/') {
                *first = self.repo_root.join(&*first).to_string_lossy().into_owned();
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Config {
        let mut full = vec!["adctl-server"];
        full.extend_from_slice(args);
        Config::try_parse_from(full).unwrap()
    }

    #[test]
    fn backend_defaults_to_podman() {
        let c = parse(&[]);
        assert_eq!(c.backend, BackendKind::Podman);
        assert_eq!(c.dcs, vec!["dc1", "dc2"]);
        assert_eq!(c.k8s_namespace, "samba-ad");
        assert_eq!(c.k8s_container, "samba");
        assert!(c.kube_backup().is_none());
        assert_eq!(c.base_url(), "https://10.0.11.14:8443");
        assert_eq!(c.public_host(), None);
    }

    #[test]
    fn kubernetes_backend_options() {
        let c = parse(&[
            "--backend",
            "kubernetes",
            "--dc",
            "samba-dc-dc1-0,samba-dc-dc2-0",
            "--k8s-namespace",
            "samba-ad",
            "--k8s-container",
            "samba",
            "--k8s-backup-cronjob",
            "samba-backup",
            "--bind",
            "0.0.0.0:8443",
            "--public-url",
            "https://10.0.11.2:8443/",
        ]);
        assert_eq!(c.backend, BackendKind::Kubernetes);
        assert_eq!(c.primary_dc(), "samba-dc-dc1-0");
        assert_eq!(c.kube_backup(), Some("samba-backup"));
        assert_eq!(c.base_url(), "https://10.0.11.2:8443");
        assert_eq!(c.public_host().as_deref(), Some("10.0.11.2"));
        // the cronjob option is ignored with the podman backend
        let c = parse(&["--k8s-backup-cronjob", "samba-backup"]);
        assert!(c.kube_backup().is_none());
        assert!(Config::try_parse_from(["adctl-server", "--backend", "docker"]).is_err());
    }

    #[test]
    fn public_host_forms() {
        let mut c = parse(&[]);
        for (url, host) in [
            (
                "https://adctl.example.com:8443/x",
                Some("adctl.example.com"),
            ),
            ("https://adctl.example.com", Some("adctl.example.com")),
            ("https://[fd00::1]:8443", Some("fd00::1")),
            ("adctl.example.com", None),
            ("", None),
        ] {
            c.public_url = Some(url.to_string());
            assert_eq!(c.public_host().as_deref(), host, "{url}");
        }
    }
}
