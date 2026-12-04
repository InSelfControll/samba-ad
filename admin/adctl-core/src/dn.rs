//! Relative distinguished names (RFC 4514): escaping, parsing and the OU tree.
//!
//! adctl addresses containers by their DN *relative to the domain*
//! (`OU=Linux,OU=Computers`, `CN=Users`). Values are escaped per RFC 4514:
//! `, + " \ < > ; =` and a leading `#` or space (and a trailing space) are
//! prefixed with a backslash. Nothing here talks to AD; the server appends
//! the base DN and lets ldb validate the final DN again.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::validate::{Result, ValidationError};

/// Characters that must be escaped anywhere inside an attribute value.
const SPECIAL: &[char] = &[',', '+', '"', '\\', '<', '>', ';', '='];

fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(ValidationError(msg.into()))
}

/// Escape one attribute value for use in a DN (RFC 4514 §2.4).
pub fn escape_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 4);
    let n = v.chars().count();
    for (i, c) in v.chars().enumerate() {
        if c.is_control() {
            // NUL and other control characters: hex-escape like ldb does
            out.push_str(&format!("\\{:02X}", c as u32 & 0xff));
            continue;
        }
        let leading = i == 0 && (c == ' ' || c == '#');
        let trailing = i + 1 == n && c == ' ';
        if SPECIAL.contains(&c) || leading || trailing {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Unescape one attribute value (`\,` → `,`, `\2C` → `,`).
pub fn unescape_value(v: &str) -> Result<String> {
    let mut out = String::with_capacity(v.len());
    let mut chars = v.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(n) = chars.next() else {
            return err("DN value ends with a backslash");
        };
        if n.is_ascii_hexdigit() {
            let Some(h2) = chars.next().filter(|h| h.is_ascii_hexdigit()) else {
                return err(format!("bad hex escape in DN value {v:?}"));
            };
            let byte = u8::from_str_radix(&format!("{n}{h2}"), 16).unwrap_or(0);
            out.push(byte as char);
        } else {
            out.push(n);
        }
    }
    Ok(out)
}

/// One `attr=value` pair of a DN (value unescaped).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Rdn {
    pub attr: String,
    pub value: String,
}

impl Rdn {
    pub fn new(attr: &str, value: &str) -> Self {
        Self {
            attr: attr.to_ascii_uppercase(),
            value: value.to_string(),
        }
    }
    /// Escaped `ATTR=value` form.
    pub fn to_dn_string(&self) -> String {
        format!("{}={}", self.attr, escape_value(&self.value))
    }
}

/// Split a DN on unescaped commas (multi-valued RDNs with `+` are rejected).
fn split_components(dn: &str) -> Result<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (i, c) in dn.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            ',' => {
                parts.push(&dn[start..i]);
                start = i + 1;
            }
            '+' => return err("multi-valued RDNs (`+`) are not supported"),
            _ => {}
        }
    }
    if escaped {
        return err("DN ends with a backslash");
    }
    parts.push(&dn[start..]);
    Ok(parts)
}

/// Parse a relative DN (no `DC=` components) into its RDNs, leftmost first.
/// An empty string is the domain root (no components).
pub fn parse_rel_dn(s: &str) -> Result<Vec<Rdn>> {
    let s = s.trim();
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if s.len() > 1024 {
        return err("DN too long");
    }
    let mut out = Vec::new();
    for part in split_components(s)? {
        let part = part.trim();
        let Some((attr, value)) = part.split_once('=') else {
            return err(format!("DN component {part:?} has no '='"));
        };
        let attr = attr.trim();
        if !matches!(attr.to_ascii_uppercase().as_str(), "OU" | "CN") {
            return err(format!(
                "DN component {part:?}: only OU= and CN= are allowed (no DC=)"
            ));
        }
        let value = unescape_value(value.trim())?;
        if value.is_empty() {
            return err(format!("DN component {part:?} has an empty value"));
        }
        if value.len() > 64 {
            return err(format!("DN component value too long (max 64): {value:?}"));
        }
        if value.chars().any(|c| c.is_control()) {
            return err("DN component contains control characters");
        }
        out.push(Rdn::new(attr, &value));
    }
    Ok(out)
}

/// Canonical escaped form of a relative DN (`OU=Linux,OU=Computers`); `""`
/// for the domain root.
pub fn rel_dn_string(rdns: &[Rdn]) -> String {
    rdns.iter()
        .map(Rdn::to_dn_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Normalise a relative DN string (parse + re-escape). Keeps the user's case
/// of values, upper-cases the attribute names.
pub fn normalize_rel_dn(s: &str) -> Result<String> {
    Ok(rel_dn_string(&parse_rel_dn(s)?))
}

/// Parent of a relative DN (`OU=Linux,OU=Computers` → `OU=Computers`;
/// `OU=Computers` → `""`).
pub fn parent_rel_dn(s: &str) -> Result<String> {
    let rdns = parse_rel_dn(s)?;
    Ok(rel_dn_string(rdns.get(1..).unwrap_or(&[])))
}

/// Leaf name of a relative DN (`Linux` for `OU=Linux,OU=Computers`).
pub fn leaf_name(s: &str) -> Result<String> {
    let rdns = parse_rel_dn(s)?;
    Ok(rdns.first().map(|r| r.value.clone()).unwrap_or_default())
}

/// Build `OU=<name>,<parent>` (parent may be the root).
pub fn child_rel_dn(attr: &str, name: &str, parent: &str) -> Result<String> {
    let mut rdns = vec![Rdn::new(attr, name)];
    rdns.extend(parse_rel_dn(parent)?);
    Ok(rel_dn_string(&rdns))
}

/// Case-insensitive DN comparison on the normalised forms.
pub fn same_rel_dn(a: &str, b: &str) -> bool {
    match (normalize_rel_dn(a), normalize_rel_dn(b)) {
        (Ok(x), Ok(y)) => x.eq_ignore_ascii_case(&y),
        _ => false,
    }
}

/// `child` is `ancestor` itself or lies below it.
pub fn is_within(child: &str, ancestor: &str) -> bool {
    let (Ok(c), Ok(a)) = (normalize_rel_dn(child), normalize_rel_dn(ancestor)) else {
        return false;
    };
    if a.is_empty() {
        return true;
    }
    let (c, a) = (c.to_ascii_lowercase(), a.to_ascii_lowercase());
    c == a || c.ends_with(&format!(",{a}"))
}

/// Strip the base DN from a full DN (case-insensitive); `None` if the DN is
/// not under the base.
pub fn strip_base(dn: &str, base: &str) -> Option<String> {
    let (dl, bl) = (dn.to_ascii_lowercase(), base.to_ascii_lowercase());
    if dl == bl {
        return Some(String::new());
    }
    let suffix = format!(",{bl}");
    if dl.ends_with(&suffix) {
        Some(dn[..dn.len() - suffix.len()].to_string())
    } else {
        None
    }
}

// ------------------------------------------------------------------- tree --

/// One node of the organisation tree, as returned by the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeNode<T> {
    pub rel: String,
    pub depth: usize,
    pub item: T,
    pub children: Vec<TreeNode<T>>,
}

/// Build a tree from a flat list of `(relative DN, item)` pairs. Items whose
/// parent is missing from the list are attached to the root. Siblings are
/// sorted by their leaf name, case-insensitively. The root (`""`) is returned
/// as a list of top-level nodes.
pub fn build_tree<T: Clone>(items: &[(String, T)]) -> Vec<TreeNode<T>> {
    let mut by_parent: BTreeMap<String, Vec<(String, T)>> = BTreeMap::new();
    let known: std::collections::HashSet<String> = items
        .iter()
        .map(|(r, _)| normalize_rel_dn(r).unwrap_or_default().to_ascii_lowercase())
        .collect();
    for (rel, item) in items {
        let norm = normalize_rel_dn(rel).unwrap_or_else(|_| rel.clone());
        if norm.is_empty() {
            continue;
        }
        let mut parent = parent_rel_dn(&norm).unwrap_or_default();
        while !parent.is_empty() && !known.contains(&parent.to_ascii_lowercase()) {
            parent = parent_rel_dn(&parent).unwrap_or_default();
        }
        by_parent
            .entry(parent.to_ascii_lowercase())
            .or_default()
            .push((norm, item.clone()));
    }
    fn walk<T: Clone>(
        parent: &str,
        depth: usize,
        by_parent: &BTreeMap<String, Vec<(String, T)>>,
    ) -> Vec<TreeNode<T>> {
        let Some(kids) = by_parent.get(&parent.to_ascii_lowercase()) else {
            return Vec::new();
        };
        let mut kids: Vec<&(String, T)> = kids.iter().collect();
        kids.sort_by_key(|(r, _)| leaf_name(r).unwrap_or_default().to_lowercase());
        kids.into_iter()
            .map(|(rel, item)| TreeNode {
                rel: rel.clone(),
                depth,
                item: item.clone(),
                children: walk(rel, depth + 1, by_parent),
            })
            .collect()
    }
    walk("", 0, &by_parent)
}

/// Depth-first flattening of a tree (for `<select>` pickers).
pub fn flatten<T: Clone>(nodes: &[TreeNode<T>]) -> Vec<TreeNode<T>> {
    let mut out = Vec::new();
    for n in nodes {
        out.push(TreeNode {
            rel: n.rel.clone(),
            depth: n.depth,
            item: n.item.clone(),
            children: Vec::new(),
        });
        out.extend(flatten(&n.children));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping_round_trips() {
        for v in [
            "Linux",
            "Front Office",
            "a,b",
            "x+y",
            "q\"uote",
            "back\\slash",
            "<tag>",
            "semi;colon",
            "eq=ual",
            "#hash first",
            " space first",
            "space last ",
            "Smith, John",
        ] {
            let e = escape_value(v);
            assert_eq!(unescape_value(&e).unwrap(), v, "{v:?} → {e:?}");
        }
        assert_eq!(escape_value("a,b"), "a\\,b");
        assert_eq!(escape_value("#x"), "\\#x");
        assert_eq!(escape_value(" x"), "\\ x");
        assert_eq!(escape_value("x "), "x\\ ");
        assert_eq!(escape_value("x#y"), "x#y");
        assert_eq!(unescape_value("a\\2Cb").unwrap(), "a,b");
        assert!(unescape_value("trailing\\").is_err());
    }

    #[test]
    fn parse_and_normalize() {
        let r = parse_rel_dn("ou=Linux, OU=Computers").unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0], Rdn::new("OU", "Linux"));
        assert_eq!(
            normalize_rel_dn("ou=Linux, OU=Computers").unwrap(),
            "OU=Linux,OU=Computers"
        );
        assert_eq!(normalize_rel_dn("").unwrap(), "");
        assert_eq!(
            normalize_rel_dn("OU=Smith\\, John,OU=Teams").unwrap(),
            "OU=Smith\\, John,OU=Teams"
        );
        assert_eq!(
            parse_rel_dn("OU=Smith\\, John,OU=Teams").unwrap()[0].value,
            "Smith, John"
        );
        assert_eq!(
            parent_rel_dn("OU=Linux,OU=Computers").unwrap(),
            "OU=Computers"
        );
        assert_eq!(parent_rel_dn("OU=Computers").unwrap(), "");
        assert_eq!(leaf_name("OU=Linux,OU=Computers").unwrap(), "Linux");
        assert_eq!(
            child_rel_dn("OU", "Front, Office", "OU=Teams").unwrap(),
            "OU=Front\\, Office,OU=Teams"
        );
        assert_eq!(child_rel_dn("OU", "Teams", "").unwrap(), "OU=Teams");
        for bad in [
            "DC=ad,DC=example,DC=com",
            "OU=",
            "Linux",
            "OU=a+CN=b",
            "OU=a,,OU=b",
            "OU=x\\",
            "O=Org",
        ] {
            assert!(parse_rel_dn(bad).is_err(), "{bad}");
        }
        assert!(same_rel_dn("ou=users", "OU=Users"));
        assert!(is_within("OU=Linux,OU=Computers", "ou=computers"));
        assert!(is_within("OU=Computers", "OU=Computers"));
        assert!(is_within("OU=Computers", ""));
        assert!(!is_within("OU=Computers", "OU=Linux,OU=Computers"));
        assert!(!is_within("OU=MyComputers", "OU=Computers"));
        assert_eq!(
            strip_base(
                "OU=Linux,OU=Computers,DC=ad,DC=example,DC=com",
                "dc=ad,dc=example,dc=com"
            ),
            Some("OU=Linux,OU=Computers".into())
        );
        assert_eq!(
            strip_base("DC=ad,DC=example,DC=com", "DC=ad,DC=example,DC=com"),
            Some(String::new())
        );
        assert_eq!(strip_base("OU=x,DC=other", "DC=ad,DC=example,DC=com"), None);
    }

    #[test]
    fn tree_from_flat_list() {
        let items: Vec<(String, u32)> = vec![
            ("OU=Linux,OU=Computers".into(), 3),
            ("CN=Users".into(), 10),
            ("OU=Computers".into(), 0),
            ("OU=Windows,OU=Computers".into(), 2),
            ("OU=Orphan,OU=Missing".into(), 1), // parent not listed → attached to root
            ("ou=teams".into(), 0),
            ("OU=Alpha,OU=Teams".into(), 4),
        ];
        let tree = build_tree(&items);
        let names: Vec<&str> = tree.iter().map(|n| n.rel.as_str()).collect();
        assert_eq!(
            names,
            [
                "OU=Computers",
                "OU=Orphan,OU=Missing",
                "OU=teams",
                "CN=Users"
            ]
        );
        let computers = &tree[0];
        assert_eq!(computers.children.len(), 2);
        assert_eq!(computers.children[0].rel, "OU=Linux,OU=Computers");
        assert_eq!(computers.children[0].depth, 1);
        assert_eq!(computers.children[0].item, 3);
        assert_eq!(computers.children[1].rel, "OU=Windows,OU=Computers");
        let flat = flatten(&tree);
        assert_eq!(flat.len(), 7);
        assert_eq!(flat[1].rel, "OU=Linux,OU=Computers");
        assert_eq!(flat[1].depth, 1);
        assert!(flat.iter().all(|n| n.children.is_empty()));
    }
}
