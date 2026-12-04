//! Where `adctl install` puts things on the host.

use std::path::{Path, PathBuf};

pub const BIN: &str = "/usr/local/sbin/adctl";
pub const SBIN: &str = "/usr/local/sbin";
/// Ansible venv and helper scripts.
pub const OPT: &str = "/opt/adctl";
/// Answers, service environment, secrets (0700).
pub const ETC: &str = "/etc/adctl";
/// Managed Ansible repository (inventory, policy) and adctl-server state.
pub const VAR: &str = "/var/lib/adctl";
pub const SAMBA_ETC: &str = "/etc/samba-dc";
pub const QUADLET_DIR: &str = "/etc/containers/systemd";
pub const SYSTEMD_DIR: &str = "/etc/systemd/system";
pub const CONTAINER: &str = "samba-dc";
pub const NETWORK: &str = "samba-dc-lan";
pub const INVENTORY: &str = "ansible/inventories/prod";
/// `<data_root>/state` is /var/lib/samba in the container. Samba serves SYSVOL
/// as the requesting user's uid, so the directory must be traversable by
/// everyone (upstream 0755; `private/` stays 0700, enforced by Samba). 0700
/// here denied SYSVOL to every non-root principal and broke Group Policy.
pub const STATE_DIR_MODE: u32 = 0o755;
/// `data_root`, `etc/` (smb.conf) and `backup/` hold nothing a non-root
/// principal is ever served; they stay restricted.
pub const RESTRICTED_DIR_MODE: u32 = 0o700;

pub fn venv() -> PathBuf {
    Path::new(OPT).join("venv")
}
pub fn opt_bin() -> PathBuf {
    Path::new(OPT).join("bin")
}
pub fn ansible_wrapper() -> PathBuf {
    opt_bin().join("adctl-ansible")
}
pub fn askpass() -> PathBuf {
    opt_bin().join("askpass-file")
}
pub fn answers_file() -> PathBuf {
    Path::new(ETC).join("answers.toml")
}
pub fn service_env() -> PathBuf {
    Path::new(ETC).join("adctl.env")
}
pub fn secrets_dir() -> PathBuf {
    Path::new(ETC).join("secrets")
}
pub fn join_password_file() -> PathBuf {
    secrets_dir().join("join_password")
}
pub fn repo() -> PathBuf {
    Path::new(VAR).join("repo")
}
pub fn state() -> PathBuf {
    Path::new(VAR).join("state")
}
pub fn inventory_dir() -> PathBuf {
    repo().join(INVENTORY)
}
pub fn web_unit() -> PathBuf {
    Path::new(SYSTEMD_DIR).join("adctl.service")
}
pub fn dc_env() -> PathBuf {
    Path::new(SAMBA_ETC).join("dc.env")
}
pub fn sam_ldb(data_root: &Path) -> PathBuf {
    data_root.join("state/private/sam.ldb")
}
pub fn smb_conf(data_root: &Path) -> PathBuf {
    data_root.join("etc/smb.conf")
}
