//! OpenPGP key handling for backups with the host's `gpg` (GnuPG 2.x),
//! synchronous so the installer can use it too (the server calls it from
//! `spawn_blocking`). Passphrases travel on stdin (`--passphrase-fd 0`),
//! never in argv or the environment; a generated private key exists only in
//! a temporary home on tmpfs that is removed (agent killed first) before the
//! function returns, and in the returned armored text.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Debug, thiserror::Error)]
pub enum GpgError {
    #[error("gpg is not installed on this host (install gnupg2): {0}")]
    Missing(std::io::Error),
    #[error("{0}")]
    Failed(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

/// A generated backup key pair.
#[derive(Debug)]
pub struct Generated {
    pub fingerprint: String,
    pub uid: String,
    /// Armored, passphrase-protected secret key (primary + encryption subkey).
    pub private_armored: Vec<u8>,
    pub public_armored: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub fingerprint: String,
    pub uid: String,
    /// Has a usable (not expired/revoked) encryption-capable key.
    pub can_encrypt: bool,
    /// Long key id (16 hex) of the encryption subkey, when present.
    pub encryption_keyid: String,
}

fn run(home: &Path, args: &[&str], stdin: Option<&[u8]>) -> Result<Vec<u8>, GpgError> {
    let mut cmd = Command::new("gpg");
    cmd.arg("--homedir")
        .arg(home)
        .args(["--batch", "--no-tty", "--quiet"])
        .args(args)
        .env_remove("GNUPGHOME")
        .env("LC_ALL", "C")
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(GpgError::Missing)?;
    if let Some(data) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            let _ = pipe.write_all(data);
        }
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        // never echo stdin (passphrases/keys); gpg's stderr does not contain it
        return Err(GpgError::Failed(format!(
            "gpg {} failed: {}",
            args.first().copied().unwrap_or(""),
            err.trim().lines().last().unwrap_or("").trim()
        )));
    }
    Ok(out.stdout)
}

fn kill_agent(home: &Path) {
    let _ = Command::new("gpgconf")
        .arg("--homedir")
        .arg(home)
        .args(["--kill", "gpg-agent"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// `--with-colons --list-keys` of one key.
fn parse_colons(text: &str) -> Vec<KeyInfo> {
    let mut keys = Vec::new();
    let mut cur: Option<KeyInfo> = None;
    let mut in_sub = false;
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        match f.first().copied() {
            Some("pub") => {
                if let Some(k) = cur.take() {
                    keys.push(k);
                }
                in_sub = false;
                cur = Some(KeyInfo {
                    fingerprint: String::new(),
                    uid: String::new(),
                    can_encrypt: false,
                    encryption_keyid: String::new(),
                });
                // a primary key that can itself encrypt (RSA cert+encrypt)
                if let Some(k) = cur.as_mut() {
                    let valid = !matches!(f.get(1).copied(), Some("e" | "r" | "i" | "d" | "n"));
                    if valid && f.get(11).is_some_and(|c| c.contains('e')) {
                        k.can_encrypt = true;
                        k.encryption_keyid = f.get(4).unwrap_or(&"").to_string();
                    }
                }
            }
            Some("fpr") => {
                if let Some(k) = cur.as_mut() {
                    if !in_sub && k.fingerprint.is_empty() {
                        k.fingerprint = f.get(9).unwrap_or(&"").to_string();
                    }
                }
            }
            Some("uid") => {
                if let Some(k) = cur.as_mut() {
                    if k.uid.is_empty() {
                        k.uid = f.get(9).unwrap_or(&"").to_string();
                    }
                }
            }
            Some("sub") => {
                in_sub = true;
                if let Some(k) = cur.as_mut() {
                    let valid = !matches!(f.get(1).copied(), Some("e" | "r" | "i" | "d" | "n"));
                    if valid && f.get(11).is_some_and(|c| c.contains('e')) && !k.can_encrypt {
                        k.can_encrypt = true;
                        k.encryption_keyid = f.get(4).unwrap_or(&"").to_string();
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(k) = cur {
        keys.push(k);
    }
    keys
}

pub fn list_keys(home: &Path, selector: Option<&str>) -> Result<Vec<KeyInfo>, GpgError> {
    if !home.is_dir() {
        return Ok(Vec::new());
    }
    let mut args = vec!["--with-colons", "--list-keys"];
    if let Some(s) = selector {
        args.push(s);
    }
    match run(home, &args, None) {
        Ok(out) => Ok(parse_colons(&String::from_utf8_lossy(&out))),
        // "No public key" for an unknown selector
        Err(GpgError::Failed(_)) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// The key `fingerprint` in the keyring `home`, if present.
pub fn key_info(home: &Path, fingerprint: &str) -> Result<Option<KeyInfo>, GpgError> {
    if fingerprint.is_empty() {
        return Ok(None);
    }
    Ok(list_keys(home, Some(fingerprint))?
        .into_iter()
        .find(|k| k.fingerprint.eq_ignore_ascii_case(fingerprint)))
}

fn temp_home() -> Result<PathBuf, GpgError> {
    use std::os::unix::fs::DirBuilderExt;
    let base = if Path::new("/dev/shm").is_dir() {
        PathBuf::from("/dev/shm")
    } else {
        std::env::temp_dir()
    };
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw).expect("OS randomness");
    let p = base.join(format!("adctl-gpg-{}", hex::encode(raw)));
    std::fs::DirBuilder::new().mode(0o700).create(&p)?;
    Ok(p)
}

fn remove_home(home: &Path) {
    kill_agent(home);
    let _ = std::fs::remove_dir_all(home);
}

/// Generate an ed25519 certification key with a cv25519 encryption subkey,
/// protected by `passphrase`; return both armored exports.
pub fn generate_key(uid: &str, passphrase: &str) -> Result<Generated, GpgError> {
    let home = temp_home()?;
    let res = (|| {
        let pw = format!("{passphrase}\n");
        run(
            &home,
            &[
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                "--quick-gen-key",
                uid,
                "ed25519",
                "cert",
                "never",
            ],
            Some(pw.as_bytes()),
        )?;
        let keys = list_keys(&home, None)?;
        let fpr = keys
            .first()
            .map(|k| k.fingerprint.clone())
            .filter(|f| !f.is_empty())
            .ok_or_else(|| GpgError::Failed("generated key has no fingerprint".into()))?;
        run(
            &home,
            &[
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                "--quick-add-key",
                &fpr,
                "cv25519",
                "encr",
                "never",
            ],
            Some(pw.as_bytes()),
        )?;
        let info = key_info(&home, &fpr)?
            .ok_or_else(|| GpgError::Failed("generated key not listed".into()))?;
        if !info.can_encrypt {
            return Err(GpgError::Failed(
                "generated key has no encryption subkey".into(),
            ));
        }
        let private = run(
            &home,
            &[
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
                "--armor",
                "--export-secret-keys",
                &fpr,
            ],
            Some(pw.as_bytes()),
        )?;
        let public = run(&home, &["--armor", "--export", &fpr], None)?;
        Ok(Generated {
            fingerprint: fpr,
            uid: info.uid,
            private_armored: private,
            public_armored: String::from_utf8_lossy(&public).into_owned(),
        })
    })();
    remove_home(&home);
    res
}

/// Inspect an armored public key without importing it anywhere permanent.
pub fn inspect_public(armored: &str) -> Result<KeyInfo, GpgError> {
    if armored.contains("PRIVATE KEY BLOCK") {
        return Err(GpgError::Failed(
            "this is a PRIVATE key: only the public key belongs on the DC host".into(),
        ));
    }
    if !armored.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        return Err(GpgError::Failed(
            "not an armored OpenPGP public key (expected -----BEGIN PGP PUBLIC KEY BLOCK-----)"
                .into(),
        ));
    }
    let home = temp_home()?;
    let res = (|| {
        run(&home, &["--import"], Some(armored.as_bytes()))?;
        let keys = list_keys(&home, None)?;
        match keys.len() {
            0 => Err(GpgError::Failed("no key found in the pasted text".into())),
            1 => Ok(keys.into_iter().next().unwrap()),
            n => Err(GpgError::Failed(format!(
                "the text contains {n} keys; paste exactly one public key"
            ))),
        }
    })();
    remove_home(&home);
    res
}

/// Import a public key into the backup keyring (created 0700 if missing).
pub fn import_public(home: &Path, armored: &str) -> Result<KeyInfo, GpgError> {
    use std::os::unix::fs::PermissionsExt;
    let info = inspect_public(armored)?;
    if !info.can_encrypt {
        return Err(GpgError::Failed(format!(
            "key {} ({}) has no valid encryption subkey; backups could not be encrypted to it",
            info.fingerprint, info.uid
        )));
    }
    std::fs::create_dir_all(home)?;
    std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o700))?;
    run(home, &["--import"], Some(armored.as_bytes()))?;
    kill_agent(home);
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &str = "tru::1:1764800000:0:3:1:5\n\
pub:u:255:22:0123456789ABCDEF:1764800000:::u:::cESC:::::ed25519:::0:\n\
fpr:::::::::ABCDEF0123456789ABCDEF0123456789ABCDEF01:\n\
uid:u::::1764800000::DEADBEEF::adctl backup (AD.EXAMPLE.COM) <adctl-backup@ad.example.com>::::::::::0:\n\
sub:u:255:18:FEDCBA9876543210:1764800000::::::e:::::cv25519::\n\
fpr:::::::::1111111111111111111111111111111111111111:\n";

    #[test]
    fn parses_colon_listing() {
        let keys = parse_colons(LISTING);
        assert_eq!(keys.len(), 1);
        let k = &keys[0];
        assert_eq!(k.fingerprint, "ABCDEF0123456789ABCDEF0123456789ABCDEF01");
        assert!(k.uid.starts_with("adctl backup (AD.EXAMPLE.COM)"));
        assert!(k.can_encrypt);
        assert_eq!(k.encryption_keyid, "FEDCBA9876543210");
    }

    #[test]
    fn expired_subkey_cannot_encrypt() {
        let text = LISTING.replace("sub:u:", "sub:e:");
        let k = &parse_colons(&text)[0];
        assert!(!k.can_encrypt);
        // a sign-only key is useless for backups
        let text = LISTING.replace("::::::e:::::cv25519", "::::::s:::::ed25519");
        assert!(!parse_colons(&text)[0].can_encrypt);
    }

    #[test]
    fn rejects_private_and_garbage() {
        assert!(matches!(
            inspect_public("hello"),
            Err(GpgError::Failed(m)) if m.contains("armored")
        ));
        assert!(matches!(
            inspect_public("-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQ..\n-----END PGP PRIVATE KEY BLOCK-----"),
            Err(GpgError::Failed(m)) if m.contains("PRIVATE")
        ));
    }

    /// Needs `gpg` on the test host (it is on every supported host).
    #[test]
    fn generates_and_reimports_a_key() {
        if Command::new("gpg").arg("--version").output().is_err() {
            eprintln!("gpg missing: skipped");
            return;
        }
        let g = generate_key(
            "adctl test key <adctl-test@example.invalid>",
            "unit-test-passphrase",
        )
        .unwrap();
        assert_eq!(g.fingerprint.len(), 40);
        let private = String::from_utf8_lossy(&g.private_armored);
        assert!(private.contains("BEGIN PGP PRIVATE KEY BLOCK"));
        assert!(g.public_armored.contains("BEGIN PGP PUBLIC KEY BLOCK"));
        let info = inspect_public(&g.public_armored).unwrap();
        assert_eq!(info.fingerprint, g.fingerprint);
        assert!(info.can_encrypt);
        let home = temp_home().unwrap();
        let imported = import_public(&home, &g.public_armored).unwrap();
        assert_eq!(imported.fingerprint, g.fingerprint);
        assert_eq!(
            key_info(&home, &g.fingerprint).unwrap().unwrap().uid,
            imported.uid
        );
        // encrypting to the imported public key works without the secret
        let enc = run(
            &home,
            &[
                "--trust-model",
                "always",
                "--encrypt",
                "--recipient",
                &g.fingerprint,
            ],
            Some(b"payload"),
        )
        .unwrap();
        assert!(!enc.is_empty());
        remove_home(&home);
        // no temp homes left behind
        assert!(!home.exists());
    }
}
