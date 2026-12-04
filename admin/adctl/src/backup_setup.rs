//! Installer step "Backup encryption key": honours the `backup.*` answers.
//! Generates a key pair (private key to a 0600 file the admin must move
//! off-host; only the public key stays in /etc/samba-dc/gnupg) or imports a
//! public key file, and fills `backup_gpg_recipient` so the rendered
//! `backup.env` is complete. Without any backup answer it only reports.

use std::path::Path;

use anyhow::{bail, Context, Result};

use adctl_server::gpg;

use crate::answers::Answers;
use crate::layout;
use crate::secrets::Secrets;
use crate::ui;

fn gnupg_home() -> std::path::PathBuf {
    Path::new(layout::SAMBA_ETC).join("gnupg")
}

/// A re-run must not undo what the web admin's Backups page configured:
/// take recipient, off-host target and retention from the existing
/// backup.env when the answers do not set them.
fn adopt_existing(a: &mut Answers, home: &Path) -> Result<()> {
    let path = Path::new(layout::SAMBA_ETC).join("backup.env");
    if !path.exists() {
        return Ok(());
    }
    let env = adctl_server::backup::EnvFile::load(&path);
    if a.backup_gpg_recipient.is_empty()
        && a.backup_public_key_file.is_none()
        && !a.backup_generate_key
    {
        if let Some(r) = env.get("GPG_RECIPIENT").filter(|r| !r.is_empty()) {
            if gpg::key_info(home, &r)?.is_some_and(|k| k.can_encrypt) {
                ui::ok(&format!(
                    "keeping backup recipient {r} configured in the web admin"
                ));
                a.backup_gpg_recipient = r;
            }
        }
    }
    if a.backup_offhost_target.is_empty() {
        if let Some(t) = env.get("OFFHOST_TARGET").filter(|t| !t.is_empty()) {
            if adctl_core::validate::parse_offhost_target(&t).is_ok() {
                ui::ok(&format!(
                    "keeping off-host target {t} configured in the web admin"
                ));
                a.backup_offhost_target = t;
            }
        }
    }
    if a.backup_keep_local == 7 {
        if let Some(k) = env.get("KEEP_LOCAL").and_then(|v| v.parse::<u32>().ok()) {
            if adctl_core::validate::keep_local(k).is_ok() {
                a.backup_keep_local = k;
            }
        }
    }
    Ok(())
}

pub fn run(a: &mut Answers, secrets: &Secrets) -> Result<()> {
    let home = gnupg_home();
    adopt_existing(a, &home)?;
    if !a.backup_gpg_recipient.is_empty() {
        match gpg::key_info(&home, &a.backup_gpg_recipient)? {
            Some(k) if k.can_encrypt => {
                ui::ok(&format!(
                    "backup recipient {} ({}) present in {}",
                    k.fingerprint,
                    k.uid,
                    home.display()
                ));
                return Ok(());
            }
            Some(k) => bail!(
                "backup key {} has no usable encryption subkey",
                k.fingerprint
            ),
            None if a.backup_public_key_file.is_none() => bail!(
                "backup_gpg_recipient {} is not in {}; give backup_public_key_file or generate a key",
                a.backup_gpg_recipient,
                home.display()
            ),
            None => {}
        }
    }
    if let Some(file) = &a.backup_public_key_file {
        let text = std::fs::read_to_string(file)
            .with_context(|| format!("reading backup public key {}", file.display()))?;
        let info = gpg::import_public(&home, &text)?;
        if !a.backup_gpg_recipient.is_empty()
            && !a
                .backup_gpg_recipient
                .eq_ignore_ascii_case(&info.fingerprint)
        {
            bail!(
                "{} holds key {} but backup_gpg_recipient says {}",
                file.display(),
                info.fingerprint,
                a.backup_gpg_recipient
            );
        }
        a.backup_gpg_recipient = info.fingerprint.clone();
        ui::changed(&format!(
            "backup public key {} ({}) imported into {}",
            info.fingerprint,
            info.uid,
            home.display()
        ));
        return Ok(());
    }
    if a.backup_generate_key {
        let out = a.backup_private_key_out();
        if out.exists() {
            bail!(
                "{} exists; move it off-host (and set backup_gpg_recipient) or choose another backup_private_key_out",
                out.display()
            );
        }
        let pass = secrets.backup_passphrase()?;
        let uid = format!("adctl backup ({}) <adctl-backup@{}>", a.realm, a.domain());
        let g = gpg::generate_key(&uid, &pass)?;
        drop(pass);
        gpg::import_public(&home, &g.public_armored)?;
        crate::fsutil::write_if_changed(&out, &g.private_armored, 0o600)?;
        a.backup_gpg_recipient = g.fingerprint.clone();
        ui::changed(&format!(
            "backup key {} generated; public key in {}",
            g.fingerprint,
            home.display()
        ));
        ui::changed(&format!(
            "PRIVATE KEY written to {} (0600): move it and the passphrase OFF THIS HOST now, then delete the file here",
            out.display()
        ));
        return Ok(());
    }
    ui::skip("no backup key: backups stay unconfigured until set up in the web admin (Domain controllers -> Backups)");
    Ok(())
}
