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

/// Windows (NetBIOS) computer name: 1–15 characters, letters, digits and
/// `-`, not all digits, not starting or ending with `-`. Compared case-
/// insensitively; adctl stores it upper case.
pub fn is_netbios_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.chars().all(|c| c.is_ascii_digit())
}

pub fn netbios_name(s: &str) -> Result<()> {
    if is_netbios_name(s) {
        Ok(())
    } else {
        err(format!(
            "invalid computer name {s:?}: 1-15 letters, digits or '-', not all digits, no '-' at the ends"
        ))
    }
}

/// A relative OU path like `OU=Windows,OU=Computers` (no DC= part): one or
/// more `OU=<name>` components. Every name follows [`is_ou_name`] — the same
/// rule as on the Organization page — and may be written escaped (RFC 4514).
/// Returns the normalised, escaped form that is safe to put in front of the
/// domain DN.
pub fn ou_path(s: &str) -> Result<String> {
    let bad = || {
        err(format!(
            "invalid OU {s:?}: expected OU=Name,OU=Parent; names follow the Organization page rule (1-64 characters, no , + \" \\ < > ; = / and no leading # - or space)"
        ))
    };
    if s.trim().is_empty() || s.len() > 1024 {
        return bad();
    }
    let Ok(rdns) = crate::dn::parse_rel_dn(s) else {
        return bad();
    };
    if rdns.is_empty() || rdns.iter().any(|r| r.attr != "OU" || !is_ou_name(&r.value)) {
        return bad();
    }
    Ok(crate::dn::rel_dn_string(&rdns))
}

pub fn is_ou_path(s: &str) -> bool {
    ou_path(s).is_ok()
}

/// Name of one new organizational unit (a single RDN value, not a path):
/// 1–64 printable characters, no leading/trailing space, none of the RFC 4514
/// specials (`, + " \ < > ; =`), no `#` first, no `/` (not valid in ldb DNs
/// in our usage). The name is escaped when it becomes part of a DN anyway;
/// this keeps names that read well in every tool.
pub fn is_ou_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars().count() <= 64
        && !s.starts_with(' ')
        && !s.ends_with(' ')
        && !s.starts_with('#')
        && !s.starts_with('-')
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=' | '/' | '\u{a0}'
                )
        })
}

pub fn ou_name(s: &str) -> Result<()> {
    if is_ou_name(s) {
        Ok(())
    } else {
        err(format!(
            "invalid OU name {s:?}: 1-64 characters, no , + \" \\ < > ; = / and no leading # - or space"
        ))
    }
}

/// A container path relative to the domain: `OU=…` and/or `CN=…` components
/// (`CN=Users`, `OU=Linux,OU=Computers`); `""` is the domain root. Returns
/// the normalised (re-escaped) form.
pub fn container_path(s: &str) -> Result<String> {
    let s = s.trim();
    if s.len() > 1024 {
        return err("container path too long");
    }
    crate::dn::normalize_rel_dn(s)
}

/// `container_path` that must not be the domain root.
pub fn container_path_not_root(s: &str) -> Result<String> {
    let n = container_path(s)?;
    if n.is_empty() {
        return err("the domain root cannot be used here");
    }
    Ok(n)
}

/// Mail address for a distribution list: `local@domain`, ASCII, one `@`,
/// local part `[A-Za-z0-9._%+-]{1,64}`, domain a valid host name with a dot.
pub fn is_mail(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && local
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '%' | '+' | '-'))
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && is_hostname(&domain.to_ascii_lowercase())
        && domain.contains('.')
        && s.len() <= 254
}

pub fn mail(s: &str) -> Result<()> {
    if is_mail(s) {
        Ok(())
    } else {
        err(format!(
            "invalid mail address {s:?} (expected name@domain.tld)"
        ))
    }
}

/// Name (`cn`) of a mail contact: lower-case letters, digits and `. _ -`,
/// starting with a letter or digit, at most 63 characters. Deliberately as
/// plain as account names: it shares the member forms with them.
pub fn is_contact_name(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
        && s.chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
}

pub fn contact_name(s: &str) -> Result<()> {
    if is_contact_name(s) {
        Ok(())
    } else {
        err(format!(
            "invalid contact name {s:?} (lower-case letters, digits, . _ -; max 63 characters)"
        ))
    }
}

/// Mail domain (the part after `@`): a host name with at least one dot.
pub fn mail_domain(s: &str) -> Result<()> {
    if is_hostname(&s.to_ascii_lowercase()) && s.contains('.') {
        Ok(())
    } else {
        err(format!("invalid mail domain {s:?}"))
    }
}

/// Team slug: lower-case letters, digits and dashes, 2–24 characters, so that
/// `team-<slug>` and `dl-<slug>` are valid POSIX names.
pub fn is_slug(s: &str) -> bool {
    (2..=24).contains(&s.len())
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.chars().next().is_some_and(|c| c.is_ascii_lowercase())
}

pub fn slug(s: &str) -> Result<()> {
    if is_slug(s) {
        Ok(())
    } else {
        err(format!(
            "invalid team slug {s:?}: 2-24 lower-case letters, digits or dashes, starting with a letter"
        ))
    }
}

/// Derive a slug from a display name (`Front Office` → `front-office`).
pub fn slugify(name: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
            dash = false;
        } else if !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
    }
    let out = out.trim_end_matches('-').to_string();
    out.chars()
        .take(24)
        .collect::<String>()
        .trim_end_matches('-')
        .to_string()
}

/// OpenPGP v4 fingerprint: 40 hex digits (v5: 64).
pub fn is_gpg_fingerprint(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.chars().all(|c| c.is_ascii_hexdigit())
}

/// Off-host backup target for rsync over SSH: `[user@]host:/absolute/path`.
/// Returns (user, host, path).
pub fn parse_offhost_target(s: &str) -> Result<(String, String, String)> {
    let (login, path) = s.split_once(':').ok_or_else(|| {
        ValidationError(format!("off-host target {s:?} must be [user@]host:/path"))
    })?;
    let (user, host) = match login.rsplit_once('@') {
        Some((u, h)) => (u.to_string(), h.to_string()),
        None => ("root".to_string(), login.to_string()),
    };
    if ssh_user(&user).is_err() {
        return err(format!("off-host target {s:?}: invalid user {user:?}"));
    }
    if !is_address(&host) {
        return err(format!("off-host target {s:?}: invalid host {host:?}"));
    }
    if !path.starts_with('/')
        || path.len() > 255
        || path
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\'' || c == '"')
    {
        return err(format!(
            "off-host target {s:?}: the path must be absolute, without spaces or quotes"
        ));
    }
    Ok((user, host, path.to_string()))
}

/// Backup schedule time of day `HH:MM` (24 h).
pub fn parse_time_of_day(s: &str) -> Result<(u8, u8)> {
    let bad = || ValidationError(format!("time {s:?} must be HH:MM (24-hour clock)"));
    let (h, m) = s.split_once(':').ok_or_else(bad)?;
    if h.len() != 2 || m.len() != 2 {
        return Err(bad());
    }
    let h: u8 = h.parse().map_err(|_| bad())?;
    let m: u8 = m.parse().map_err(|_| bad())?;
    if h > 23 || m > 59 {
        return Err(bad());
    }
    Ok((h, m))
}

/// Local backup retention: 1..=365 bundles.
pub fn keep_local(n: u32) -> Result<()> {
    if (1..=365).contains(&n) {
        Ok(())
    } else {
        err("keep N local bundles: N must be between 1 and 365")
    }
}

/// Passphrase protecting the exported backup private key.
pub fn passphrase(s: &str) -> Result<()> {
    password(s)?;
    if s.chars().count() < 12 {
        return err("passphrase must have at least 12 characters");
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

    #[test]
    fn netbios_names() {
        for ok in [
            "PC01",
            "win10-lab",
            "A",
            "ADPILOT-WIN10B",
            "x1-2-3",
            "ABCDEFGHIJKLMNO",
        ] {
            assert!(is_netbios_name(ok), "{ok}");
        }
        for bad in [
            "",
            "ABCDEFGHIJKLMNOP",
            "12345",
            "-pc",
            "pc-",
            "pc 1",
            "pc.lan",
            "pc_1",
            "pc$",
            "pc\n",
        ] {
            assert!(!is_netbios_name(bad), "{bad}");
        }
    }

    #[test]
    fn contact_names() {
        for ok in ["jane.doe", "acme-support", "x", "2nd_line"] {
            assert!(is_contact_name(ok), "{ok}");
        }
        for bad in [
            "",
            "Jane",
            "jane doe",
            ".jane",
            "a,b",
            "jane@x",
            &"a".repeat(64),
        ] {
            assert!(!is_contact_name(bad), "{bad}");
        }
    }

    #[test]
    fn ou_paths() {
        assert!(is_ou_path("OU=Windows,OU=Computers"));
        assert!(is_ou_path("OU=Front Office,OU=Workstations"));
        assert!(!is_ou_path("CN=Computers"));
        assert!(!is_ou_path("OU=Windows,DC=ad,DC=example,DC=com"));
        assert!(!is_ou_path("OU=,OU=x"));
        assert!(!is_ou_path("OU=a;b"));
        assert!(!is_ou_path(""));
        // the Organization page's character set, escaped where a DN needs it
        assert_eq!(
            ou_path("OU=R&D (Lab #2),OU=Windows").unwrap(),
            "OU=R&D (Lab #2),OU=Windows"
        );
        assert_eq!(
            ou_path("ou=Büro Zürich,ou=Windows").unwrap(),
            "OU=Büro Zürich,OU=Windows"
        );
        assert_eq!(ou_path("OU=O'Brien's PCs").unwrap(), "OU=O'Brien's PCs");
        // an escaped comma is one name with a comma, which the name rule refuses
        assert!(!is_ou_path("OU=a\\,b,OU=Windows"));
        assert!(!is_ou_path("OU=#first"));
        assert!(!is_ou_path("OU=a+b"));
        assert!(!is_ou_path("OU=x,CN=Computers"));
    }

    #[test]
    fn ou_names_mail_and_slugs() {
        for ok in [
            "ProdApps",
            "Front Office",
            "R&D",
            "Team (EU)",
            "a",
            "Servers_2",
            "Ärzte",
        ] {
            assert!(is_ou_name(ok), "{ok}");
        }
        for bad in [
            "", " x", "x ", "#x", "-x", "a,b", "a=b", "a+b", "a\\b", "a;b", "<a>", "a\"b", "a/b",
            "a\nb",
        ] {
            assert!(!is_ou_name(bad), "{bad}");
        }
        assert!(!is_ou_name(&"x".repeat(65)));
        assert_eq!(
            container_path(" ou=ProdApps, ou=Servers ").unwrap(),
            "OU=ProdApps,OU=Servers"
        );
        assert_eq!(container_path("CN=Users").unwrap(), "CN=Users");
        assert_eq!(container_path("").unwrap(), "");
        assert!(container_path("DC=ad,DC=example,DC=com").is_err());
        assert!(container_path_not_root("").is_err());
        for ok in [
            "team@example.com",
            "front.office+x@mail.ad.example.com",
            "A_b%c-d@x.io",
        ] {
            assert!(is_mail(ok), "{ok}");
        }
        for bad in [
            "", "a", "a@", "@b.c", "a@b", "a b@c.d", "a@@b.c", ".a@b.c", "a.@b.c", "a..b@c.d",
            "a@b..c", "a@-b.c", "ä@b.c",
        ] {
            assert!(!is_mail(bad), "{bad}");
        }
        assert!(mail_domain("example.com").is_ok() && mail_domain("localhost").is_err());
        assert!(
            is_slug("front-office")
                && is_slug("it")
                && !is_slug("a")
                && !is_slug("-ab")
                && !is_slug("Ab")
                && !is_slug("1ab")
                && !is_slug("ab-")
        );
        assert_eq!(slugify("Front Office"), "front-office");
        assert_eq!(slugify("  R&D / Labs  "), "r-d-labs");
        assert!(is_slug(&slugify(
            "A very long team name that goes on and on"
        )));
    }

    #[test]
    fn backup_settings() {
        assert_eq!(
            parse_offhost_target("backup@10.0.11.14:/var/lib/adpilot-offhost").unwrap(),
            (
                "backup".into(),
                "10.0.11.14".into(),
                "/var/lib/adpilot-offhost".into()
            )
        );
        assert_eq!(
            parse_offhost_target("backup.example.com:/srv/x").unwrap().0,
            "root"
        );
        for bad in [
            "nohost",
            "u@h:relative",
            "u@h:/a b",
            "Bad User@h:/x",
            "u@h h:/x",
            "u@h:/x'",
        ] {
            assert!(parse_offhost_target(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_time_of_day("02:17").unwrap(), (2, 17));
        assert!(parse_time_of_day("2:17").is_err());
        assert!(parse_time_of_day("24:00").is_err());
        assert!(parse_time_of_day("02:60").is_err());
        assert!(keep_local(7).is_ok() && keep_local(0).is_err() && keep_local(400).is_err());
        assert!(is_gpg_fingerprint(&"A".repeat(40)) && !is_gpg_fingerprint("abc"));
        assert!(passphrase("correct horse battery").is_ok() && passphrase("short").is_err());
    }
}
