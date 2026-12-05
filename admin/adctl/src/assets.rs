//! Everything the installer needs is compiled into the binary (rust-embed with
//! `debug-embed`, so debug builds embed too). The sources stay single-source in
//! the repository: `image/`, `podman/`, `ansible/` and `admin/deploy/`.

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use rust_embed::RustEmbed;

/// `image/`: Containerfile, versions.env, build.sh, bin/*.
#[derive(RustEmbed)]
#[folder = "../../image/"]
#[exclude = "bin/__pycache__/*"]
pub struct ImageAssets;

/// `podman/`: Quadlet templates (*.j2) and the admin scripts.
#[derive(RustEmbed)]
#[folder = "../../podman/"]
pub struct PodmanAssets;

/// `ansible/`: roles, playbooks, filter plugins, example inventory. The lab
/// inventory is left out (lab-only, and it symlinks into the example).
#[derive(RustEmbed)]
#[folder = "../../ansible/"]
#[exclude = "filter_plugins/__pycache__/*"]
#[exclude = "roles/*/files/__pycache__/*"]
#[exclude = "inventories/lab/*"]
#[exclude = ".ansible-lint"]
pub struct AnsibleAssets;

/// SSH_ASKPASS helper used by adctl-server when onboarding machines.
pub const ASKPASS: &str = include_str!("../../deploy/askpass-file");

/// Delegated join account + OU delegation (same SDDL as `lab.sh seed`).
pub const SEED_JOIN_DELEGATION_PY: &str = include_str!("../assets/seed_join_delegation.py");

pub fn image_file(name: &str) -> Result<String> {
    text::<ImageAssets>(name)
}

pub fn podman_file(name: &str) -> Result<String> {
    text::<PodmanAssets>(name)
}

pub fn ansible_file(name: &str) -> Result<String> {
    text::<AnsibleAssets>(name)
}

fn text<E: RustEmbed>(name: &str) -> Result<String> {
    let f = E::get(name).ok_or_else(|| anyhow!("embedded asset {name} missing"))?;
    String::from_utf8(f.data.into_owned()).with_context(|| format!("asset {name} is not UTF-8"))
}

/// `image/versions.env` as key/value pairs.
pub fn versions() -> Result<Vec<(String, String)>> {
    let text = image_file("versions.env")?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect())
}

pub fn version(key: &str) -> Result<String> {
    versions()?
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .ok_or_else(|| anyhow!("{key} missing from image/versions.env"))
}

/// Write an embedded tree to `dest` (minus `skip`). Files under the given
/// prefixes and `*.sh` are made executable. Returns the number of files
/// written or updated.
pub fn extract<E: RustEmbed>(
    dest: &Path,
    executable_prefixes: &[&str],
    skip: &[&str],
) -> Result<usize> {
    let mut n = 0;
    for name in E::iter() {
        if skip.contains(&name.as_ref()) {
            continue;
        }
        let f = E::get(&name).ok_or_else(|| anyhow!("embedded asset {name} vanished"))?;
        let path = dest.join(name.as_ref());
        let mode =
            if executable_prefixes.iter().any(|p| name.starts_with(p)) || name.ends_with(".sh") {
                0o755
            } else {
                0o644
            };
        if crate::fsutil::write_if_changed(&path, &f.data, mode)? {
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn essential_assets_present() {
        for n in [
            "Containerfile",
            "versions.env",
            "bin/dc-entrypoint",
            "bin/adposix",
            "bin/dc-health",
            "bin/dc-setup",
        ] {
            assert!(ImageAssets::get(n).is_some(), "{n}");
        }
        for n in [
            "quadlet/samba-dc.container.j2",
            "quadlet/samba-dc.network.j2",
            "quadlet/samba-dc-backup.service.j2",
            "quadlet/samba-dc-backup.timer.j2",
            "dc-provision.sh",
            "dc-backup.sh",
            "sysvol-sync.sh",
        ] {
            assert!(PodmanAssets::get(n).is_some(), "{n}");
        }
        for n in [
            "ansible.cfg",
            "playbooks/linux-clients.yml",
            "playbooks/revoke-now.yml",
            "roles/macos_client/tasks/main.yml",
            "roles/macos_client/templates/bind.sh.j2",
            "roles/samba_dc_podman/templates/dc.env.j2",
            "roles/samba_dc_podman/templates/backup.env.j2",
            "inventories/example/group_vars/all/access_policy.yml",
            "filter_plugins/access_policy.py",
        ] {
            assert!(AnsibleAssets::get(n).is_some(), "{n}");
        }
        assert!(AnsibleAssets::iter().all(|n| !n.starts_with("inventories/lab/")));
        assert!(ASKPASS.starts_with("#!/bin/sh"));
        assert!(SEED_JOIN_DELEGATION_PY.contains("CCDCLCSWRPWPDTLOCRSDRCWDWO"));
    }

    #[test]
    fn versions_pinned() {
        let v = versions().unwrap();
        let get = |k: &str| {
            v.iter()
                .find(|(a, _)| a == k)
                .map(|(_, b)| b.clone())
                .unwrap()
        };
        assert!(get("BASE_DIGEST").starts_with("sha256:"));
        assert!(get("SAMBA_VERSION").starts_with("2:4."));
        assert_eq!(get("IMAGE_NAME"), "localhost/samba-ad-dc");
    }
}
