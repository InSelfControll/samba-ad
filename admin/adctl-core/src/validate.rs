//! Input validation. Every rule here mirrors the one enforced by `adposix`
//! (POSIX names) or by `ansible/filter_plugins/access_policy.py` (policy
//! fields), so the UI can never write something the tooling would reject.

use thiserror::Error;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{0}")]
pub struct ValidationError(pub String);

pub type Result<T> = std::result::Result<T, ValidationError>;

fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(ValidationError(msg.into()))
}

/// POSIX user/group name: `^[a-z_][a-z0-9_.-]{0,31}$` (same regex as `adposix`
/// and the Ansible filter).
pub fn is_posix_name(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_lowercase() || first == '_') {
        return false;
    }
    if s.len() > 32 {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'))
}

pub fn posix_name(s: &str, what: &str) -> Result<()> {
    if is_posix_name(s) {
        Ok(())
    } else {
        err(format!(
            "invalid {what} {s:?} (lowercase, start with letter or _, max 32 chars)"
        ))
    }
}

/// sudo `runas`: `^[A-Za-z0-9_.-]+$`
pub fn is_runas(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

/// ACL perms: `^[rwxX-]{1,3}$`
pub fn is_perms(s: &str) -> bool {
    (1..=3).contains(&s.len()) && s.chars().all(|c| matches!(c, 'r' | 'w' | 'x' | 'X' | '-'))
}

/// An absolute path without whitespace or control characters (home, shell).
pub fn is_abs_path(s: &str) -> bool {
    s.starts_with('/') && s.len() <= 255 && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub fn abs_path(s: &str, what: &str) -> Result<()> {
    if is_abs_path(s) {
        Ok(())
    } else {
        err(format!(
            "{what} must be an absolute path without spaces: {s:?}"
        ))
    }
}

/// Octal mode: 3 or 4 octal digits.
pub fn is_mode(s: &str) -> bool {
    (3..=4).contains(&s.len()) && s.chars().all(|c| ('0'..='7').contains(&c))
}

/// Inventory host name: DNS-label style, optionally dotted, lowercase.
pub fn is_hostname(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    })
}

pub fn hostname(s: &str) -> Result<()> {
    if is_hostname(s) {
        Ok(())
    } else {
        err(format!("invalid host name {s:?}"))
    }
}

/// Ansible inventory group name: `^[A-Za-z_][A-Za-z0-9_]{0,63}$`.
pub fn is_inventory_group(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && s.len() <= 64
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn inventory_group(s: &str) -> Result<()> {
    if is_inventory_group(s) {
        Ok(())
    } else {
        err(format!("invalid inventory group name {s:?}"))
    }
}

/// SSH login name: `^[a-z_][a-z0-9_.-]{0,31}$` (POSIX user names).
pub fn ssh_user(s: &str) -> Result<()> {
    if is_posix_name(s) {
        Ok(())
    } else {
        err(format!("invalid SSH user name {s:?}"))
    }
}

/// Host name or IPv4/IPv6 literal for an SSH target.
pub fn is_address(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok() || is_hostname(s)
}

pub fn address(s: &str) -> Result<()> {
    if is_address(s) {
        Ok(())
    } else {
        err(format!("invalid host address {s:?} (host name or IP)"))
    }
}

pub fn port(p: u16) -> Result<()> {
    if p == 0 {
        err("port must be 1-65535")
    } else {
        Ok(())
    }
}

/// A password that can safely travel over stdin as a single line.
pub fn password(s: &str) -> Result<()> {
    if s.is_empty() {
        return err("password must not be empty");
    }
    if s.len() > 256 {
        return err("password too long (max 256 bytes)");
    }
    if s.chars().any(|c| c == '\n' || c == '\r' || c == '\0') {
        return err("password must not contain line breaks");
    }
    Ok(())
}

/// Free text (descriptions, given/surname): printable, bounded, no newlines.
pub fn short_text(s: &str, what: &str) -> Result<()> {
    if s.len() > 128 {
        return err(format!("{what} too long (max 128)"));
    }
    if s.chars().any(|c| c.is_control()) {
        return err(format!("{what} must not contain control characters"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_names() {
        for ok in ["alice", "_svc", "linux-login-all", "a.b_c-d", "x"] {
            assert!(is_posix_name(ok), "{ok}");
        }
        for bad in [
            "",
            "Alice",
            "1abc",
            "a b",
            "a/b",
            "-a",
            "abcdefghijklmnopqrstuvwxyz0123456789",
            "a\n",
            "$(x)",
        ] {
            assert!(!is_posix_name(bad), "{bad}");
        }
        // exactly 32 chars is fine, 33 is not
        assert!(is_posix_name(&"a".repeat(32)));
        assert!(!is_posix_name(&"a".repeat(33)));
    }

    #[test]
    fn misc() {
        assert!(is_runas("ALL") && is_runas("root") && !is_runas("") && !is_runas("a b"));
        assert!(
            is_perms("rwx")
                && is_perms("rX")
                && is_perms("-")
                && !is_perms("rwxr")
                && !is_perms("q")
        );
        assert!(is_abs_path("/bin/bash") && !is_abs_path("bash") && !is_abs_path("/bin/ba sh"));
        assert!(is_mode("2770") && is_mode("755") && !is_mode("8770") && !is_mode("27700"));
        assert!(
            is_hostname("client4")
                && is_hostname("a.b-c.d")
                && !is_hostname("-a")
                && !is_hostname("A")
        );
        assert!(is_inventory_group("linux_clients") && !is_inventory_group("linux-clients"));
        assert!(password("Secr3t!").is_ok() && password("").is_err() && password("a\nb").is_err());
        assert!(
            is_address("10.0.11.2")
                && is_address("fe80::1")
                && is_address("srv.example.com")
                && !is_address("a b")
        );
        assert!(ssh_user("onboard").is_ok() && ssh_user("Root").is_err() && port(0).is_err());
    }
}
