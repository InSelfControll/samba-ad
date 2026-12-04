//! Passwords: no-echo terminal prompt, a 0600 file, or stdin
//! (`--password-stdin`). Never argv, never environment, never logged.

use std::io::{BufRead, IsTerminal};
use std::path::Path;

use anyhow::{bail, Context, Result};

/// Where the installer takes its passwords from.
#[derive(Debug, Default)]
pub struct Sources {
    /// `--password-stdin`: line 1 = domain Administrator password,
    /// line 2 = password of the first web administrator (if needed).
    pub stdin: bool,
    pub admin_password_file: Option<std::path::PathBuf>,
    pub user_password_file: Option<std::path::PathBuf>,
    /// Passphrase protecting a generated backup private key (line 3 on stdin).
    pub backup_passphrase_file: Option<std::path::PathBuf>,
}

pub struct Secrets {
    lines: Vec<String>,
    sources: Sources,
}

impl Secrets {
    pub fn new(sources: Sources) -> Result<Self> {
        let mut lines = Vec::new();
        if sources.stdin {
            if std::io::stdin().is_terminal() {
                bail!("--password-stdin given but stdin is a terminal; pipe the password(s) in");
            }
            for line in std::io::stdin().lock().lines() {
                let l = line.context("reading passwords from stdin")?;
                lines.push(l.trim_end_matches(['\r', '\n']).to_string());
            }
        }
        Ok(Self { lines, sources })
    }

    /// The domain Administrator password (provision: new; join: existing).
    pub fn admin_password(&self, purpose: &str) -> Result<String> {
        if let Some(f) = &self.sources.admin_password_file {
            return read_file(f);
        }
        if self.sources.stdin {
            return self
                .lines
                .first()
                .filter(|l| !l.is_empty())
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!("--password-stdin: line 1 (Administrator password) is empty")
                });
        }
        prompt_twice(
            &format!("Domain Administrator password ({purpose})"),
            purpose == "provision",
        )
    }

    /// Initial password of the first web administrator account.
    pub fn user_password(&self, user: &str) -> Result<String> {
        if let Some(f) = &self.sources.user_password_file {
            return read_file(f);
        }
        if self.sources.stdin {
            return self
                .lines
                .get(1)
                .filter(|l| !l.is_empty())
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!("--password-stdin: line 2 (password for {user}) is empty")
                });
        }
        prompt_twice(&format!("Initial password for {user}"), true)
    }

    /// Passphrase for the generated backup key (protects the exported private key).
    pub fn backup_passphrase(&self) -> Result<String> {
        if let Some(f) = &self.sources.backup_passphrase_file {
            return read_file(f);
        }
        if self.sources.stdin {
            return self
                .lines
                .get(2)
                .filter(|l| !l.is_empty())
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!("--password-stdin: line 3 (backup key passphrase) is empty")
                });
        }
        prompt_twice(
            "Passphrase for the backup private key (keep it off-host)",
            true,
        )
    }
}

fn read_file(path: &Path) -> Result<String> {
    use std::os::unix::fs::PermissionsExt;
    let meta =
        std::fs::metadata(path).with_context(|| format!("password file {}", path.display()))?;
    if meta.permissions().mode() & 0o077 != 0 {
        bail!(
            "password file {} is readable by others; chmod 600 it",
            path.display()
        );
    }
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let pw = text
        .lines()
        .next()
        .unwrap_or("")
        .trim_end_matches('\r')
        .to_string();
    check(&pw)?;
    Ok(pw)
}

fn prompt_twice(label: &str, new: bool) -> Result<String> {
    if !std::io::stdin().is_terminal() {
        bail!("{label}: no terminal; use --password-stdin or a --*-password-file");
    }
    loop {
        let a = rpassword::prompt_password(format!("{label}: ")).context("reading password")?;
        if new {
            if let Err(e) = check(&a) {
                eprintln!("  {e}");
                continue;
            }
            let b = rpassword::prompt_password("Repeat: ").context("reading password")?;
            if a != b {
                eprintln!("  passwords differ, try again");
                continue;
            }
        } else if a.is_empty() {
            eprintln!("  empty password");
            continue;
        }
        return Ok(a);
    }
}

/// Minimum rules for a new AD password that must travel as one stdin line;
/// the DC enforces its own complexity policy on top.
pub fn check(pw: &str) -> Result<()> {
    adctl_core::validate::password(pw).map_err(|e| anyhow::anyhow!("{e}"))?;
    if pw.chars().count() < 12 {
        bail!("password must have at least 12 characters");
    }
    Ok(())
}

/// Random password for service accounts (letters+digits, 24 chars + symbols).
pub fn random_password() -> String {
    const ALPHA: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut buf = [0u8; 24];
    getrandom::fill(&mut buf).expect("OS randomness");
    let body: String = buf
        .iter()
        .map(|b| ALPHA[*b as usize % ALPHA.len()] as char)
        .collect();
    format!("Svc-{body}-7q")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_rules() {
        assert!(check("short").is_err());
        assert!(check("twelve-chars-ok!").is_ok());
        assert!(check("has\nnewline-and-long").is_err());
        let p = random_password();
        assert!(check(&p).is_ok());
        assert_ne!(p, random_password());
    }

    #[test]
    fn file_permissions_enforced() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("pw");
        std::fs::write(&p, "Correct-Horse-Battery\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_file(&p).unwrap_err().to_string().contains("chmod 600"));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_file(&p).unwrap(), "Correct-Horse-Battery");
    }
}
