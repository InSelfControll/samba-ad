//! `gPLink` parsing and serialisation (Group Policy links on an OU or the
//! domain). Format: `[LDAP://<gpo dn>;<options>][...]` where options is a
//! bit set: 1 = link disabled, 2 = enforced. `gPOptions` on the container
//! itself is 1 when inheritance is blocked.

use serde::{Deserialize, Serialize};

use crate::validate::{Result, ValidationError};

pub const OPT_DISABLED: u32 = 1;
pub const OPT_ENFORCED: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpLink {
    /// Full DN of the GPO object (`CN={GUID},CN=Policies,CN=System,DC=…`).
    pub dn: String,
    pub enforced: bool,
    pub disabled: bool,
}

impl GpLink {
    pub fn options(&self) -> u32 {
        (if self.disabled { OPT_DISABLED } else { 0 })
            | (if self.enforced { OPT_ENFORCED } else { 0 })
    }
    /// `{GUID}` part of the DN, upper case, if the DN has the usual shape.
    pub fn guid(&self) -> Option<String> {
        guid_of_dn(&self.dn)
    }
}

/// `{GUID}` from `CN={GUID},CN=Policies,…` (case-insensitive prefix).
pub fn guid_of_dn(dn: &str) -> Option<String> {
    let rest = dn.get(3..)?;
    if !dn[..3].eq_ignore_ascii_case("CN=") {
        return None;
    }
    let cn = rest.split(',').next()?.trim();
    if is_gpo_guid(cn) {
        Some(cn.to_ascii_uppercase())
    } else {
        None
    }
}

/// `{8-4-4-4-12}` hex GUID with braces.
pub fn is_gpo_guid(s: &str) -> bool {
    let Some(inner) = s.strip_prefix('{').and_then(|x| x.strip_suffix('}')) else {
        return false;
    };
    let parts: Vec<&str> = inner.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(p, n)| p.len() == n && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Parse a `gPLink` attribute value. An empty or whitespace-only value is an
/// empty list; a malformed entry is an error (never silently dropped, since
/// the caller may write the list back).
pub fn parse(value: &str) -> Result<Vec<GpLink>> {
    let mut out = Vec::new();
    let mut rest = value.trim();
    while !rest.is_empty() {
        let Some(after_open) = rest.strip_prefix('[') else {
            return Err(ValidationError(format!("gPLink: expected '[' at {rest:?}")));
        };
        let Some(end) = after_open.find(']') else {
            return Err(ValidationError("gPLink: missing ']'".into()));
        };
        let entry = &after_open[..end];
        let (dn, opts) = entry.rsplit_once(';').unwrap_or((entry, "0"));
        let dn = dn
            .strip_prefix("LDAP://")
            .or_else(|| dn.strip_prefix("ldap://"))
            .ok_or_else(|| ValidationError(format!("gPLink entry without LDAP:// {entry:?}")))?;
        if dn.is_empty()
            || dn.len() > 512
            || dn.chars().any(|c| c.is_control() || c == '[' || c == ']')
        {
            return Err(ValidationError(format!("gPLink: bad DN {dn:?}")));
        }
        let opts: u32 = opts
            .trim()
            .parse()
            .map_err(|_| ValidationError(format!("gPLink: bad options {opts:?}")))?;
        if opts > 3 {
            return Err(ValidationError(format!(
                "gPLink: options {opts} out of range"
            )));
        }
        out.push(GpLink {
            dn: dn.to_string(),
            enforced: opts & OPT_ENFORCED != 0,
            disabled: opts & OPT_DISABLED != 0,
        });
        rest = after_open[end + 1..].trim_start();
    }
    Ok(out)
}

/// Serialise a link list back to the attribute value (`""` for no links,
/// which the caller stores as a deleted attribute).
pub fn serialize(links: &[GpLink]) -> String {
    links
        .iter()
        .map(|l| format!("[LDAP://{};{}]", l.dn, l.options()))
        .collect::<String>()
}

/// Add or update a link (matched by DN, case-insensitively). New links go to
/// the end (lowest precedence), as GPMC does.
pub fn upsert(links: &mut Vec<GpLink>, link: GpLink) -> bool {
    if let Some(l) = links
        .iter_mut()
        .find(|l| l.dn.eq_ignore_ascii_case(&link.dn))
    {
        let changed = *l != link;
        *l = link;
        changed
    } else {
        links.push(link);
        true
    }
}

/// Remove a link by DN; returns whether anything was removed.
pub fn remove(links: &mut Vec<GpLink>, dn: &str) -> bool {
    let n = links.len();
    links.retain(|l| !l.dn.eq_ignore_ascii_case(dn));
    links.len() != n
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str =
        "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=ad,DC=example,DC=com";
    const B: &str =
        "CN={6AC1786C-016F-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=ad,DC=example,DC=com";

    #[test]
    fn round_trip() {
        let v = format!("[LDAP://{A};0][LDAP://{B};2]");
        let links = parse(&v).unwrap();
        assert_eq!(links.len(), 2);
        assert!(!links[0].enforced && !links[0].disabled);
        assert!(links[1].enforced && !links[1].disabled);
        assert_eq!(serialize(&links), v);
        let v3 = format!("[LDAP://{A};3]");
        let l = parse(&v3).unwrap();
        assert!(l[0].enforced && l[0].disabled);
        assert_eq!(serialize(&l), v3);
        assert_eq!(parse("").unwrap(), Vec::<GpLink>::new());
        assert_eq!(parse("  ").unwrap(), Vec::<GpLink>::new());
        assert_eq!(serialize(&[]), "");
        // Samba writes lower-case ldap:// too
        let l = parse(&format!("[ldap://{A};0]")).unwrap();
        assert_eq!(l[0].dn, A);
        assert_eq!(
            l[0].guid().unwrap(),
            "{31B2F340-016D-11D2-945F-00C04FB984F9}"
        );
    }

    #[test]
    fn rejects_garbage() {
        for bad in [
            "LDAP://x;0",
            "[LDAP://x;0",
            "[x;0]",
            &format!("[LDAP://{A};9]"),
            &format!("[LDAP://{A};x]"),
            "[LDAP://;0]",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn upsert_and_remove() {
        let mut links = parse(&format!("[LDAP://{A};0]")).unwrap();
        assert!(upsert(
            &mut links,
            GpLink {
                dn: B.into(),
                enforced: true,
                disabled: false
            }
        ));
        assert_eq!(links.len(), 2);
        // same DN, different case, changed flags → update in place
        assert!(upsert(
            &mut links,
            GpLink {
                dn: A.to_ascii_lowercase(),
                enforced: false,
                disabled: true
            }
        ));
        assert_eq!(links.len(), 2);
        assert!(links[0].disabled);
        assert!(!upsert(
            &mut links,
            GpLink {
                dn: A.to_ascii_lowercase(),
                enforced: false,
                disabled: true
            }
        ));
        assert!(remove(&mut links, &B.to_ascii_lowercase()));
        assert!(!remove(&mut links, B));
        assert_eq!(links.len(), 1);
        assert!(is_gpo_guid("{31B2F340-016D-11D2-945F-00C04FB984F9}"));
        assert!(!is_gpo_guid("31B2F340-016D-11D2-945F-00C04FB984F9"));
        assert!(!is_gpo_guid("{31B2F340-016D-11D2-945F-00C04FB984F}"));
    }
}
