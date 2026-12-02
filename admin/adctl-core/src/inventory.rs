//! Ansible YAML inventory (`hosts.yml`): read host → group membership and make
//! minimal text edits (add/remove a host) that keep comments intact.

use serde::{Deserialize, Serialize};
use serde_yaml::Value;

use crate::validate::{self, ValidationError};

pub type Result<T> = std::result::Result<T, ValidationError>;

fn fail<T>(msg: impl Into<String>) -> Result<T> {
    Err(ValidationError(msg.into()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryHost {
    pub name: String,
    /// Ansible `group_names`: every group the host is in, direct or via
    /// parents, without `all`, sorted.
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub hosts: Vec<InventoryHost>,
    /// Every group name in the file (without `all`), in file order.
    pub groups: Vec<String>,
}

impl Inventory {
    pub fn parse(text: &str) -> Result<Self> {
        let root: Value =
            serde_yaml::from_str(text).map_err(|e| ValidationError(format!("hosts.yml: {e}")))?;
        let Some(all) = root.get("all") else {
            return fail("hosts.yml: missing top-level `all`");
        };
        let mut inv = Inventory::default();
        walk(all, &[], &mut inv)?;
        for h in &mut inv.hosts {
            h.groups.sort();
            h.groups.dedup();
        }
        Ok(inv)
    }

    pub fn host(&self, name: &str) -> Option<&InventoryHost> {
        self.hosts.iter().find(|h| h.name == name)
    }
}

fn walk(group: &Value, ancestors: &[String], inv: &mut Inventory) -> Result<()> {
    if let Some(hosts) = group.get("hosts") {
        if let Some(map) = hosts.as_mapping() {
            for k in map.keys() {
                let Some(name) = k.as_str() else {
                    return fail("hosts.yml: host names must be strings");
                };
                match inv.hosts.iter_mut().find(|h| h.name == name) {
                    Some(h) => h.groups.extend(ancestors.iter().cloned()),
                    None => inv.hosts.push(InventoryHost {
                        name: name.to_string(),
                        groups: ancestors.to_vec(),
                    }),
                }
            }
        } else if !hosts.is_null() {
            return fail("hosts.yml: `hosts` must be a mapping");
        }
    }
    if let Some(children) = group.get("children") {
        let Some(map) = children.as_mapping() else {
            return fail("hosts.yml: `children` must be a mapping");
        };
        for (k, v) in map {
            let Some(name) = k.as_str() else {
                return fail("hosts.yml: group names must be strings");
            };
            if !inv.groups.iter().any(|g| g == name) {
                inv.groups.push(name.to_string());
            }
            let mut next = ancestors.to_vec();
            next.push(name.to_string());
            walk(v, &next, inv)?;
        }
    }
    Ok(())
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn key_of(line: &str) -> Option<&str> {
    let t = line.trim_start();
    if t.starts_with('#') || t.is_empty() {
        return None;
    }
    let body = t.split('#').next().unwrap_or("").trim_end();
    body.strip_suffix(':')
        .or_else(|| body.strip_suffix(": {}"))
        .or_else(|| body.strip_suffix(":{}"))
}

fn is_blank_or_comment(line: &str) -> bool {
    let t = line.trim_start();
    t.is_empty() || t.starts_with('#')
}

/// Locate `group:` (as a mapping key anywhere in the tree) and its `hosts:`
/// child. Returns (group_line, group_indent, Option<(hosts_line, hosts_indent)>).
/// (group_line, group_indent, Option<(hosts_line, hosts_indent)>)
type GroupLoc = (usize, usize, Option<(usize, usize)>);

fn find_group(lines: &[&str], group: &str) -> Result<GroupLoc> {
    let Some(gi) = lines.iter().position(|l| key_of(l) == Some(group)) else {
        return fail(format!("hosts.yml: inventory group {group:?} not found"));
    };
    let gind = indent_of(lines[gi]);
    let mut hosts = None;
    for (i, l) in lines.iter().enumerate().skip(gi + 1) {
        if is_blank_or_comment(l) {
            continue;
        }
        let ind = indent_of(l);
        if ind <= gind {
            break;
        }
        if ind == gind + 2 && key_of(l) == Some("hosts") {
            hosts = Some((i, ind));
            break;
        }
    }
    Ok((gi, gind, hosts))
}

/// Add `host` to inventory group `group`, editing the text minimally so that
/// comments and layout survive. The result is re-parsed and checked.
pub fn add_host(text: &str, group: &str, host: &str) -> Result<String> {
    add_host_with_vars(text, group, host, &[])
}

fn yaml_scalar(v: &str) -> String {
    serde_yaml::to_string(v)
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| format!("{v:?}"))
}

/// Like [`add_host`], with host variables (`key: value` lines under the host).
pub fn add_host_with_vars(
    text: &str,
    group: &str,
    host: &str,
    vars: &[(String, String)],
) -> Result<String> {
    for (k, _) in vars {
        if !validate::is_inventory_group(k) {
            return fail(format!("invalid host variable name {k:?}"));
        }
    }
    validate::hostname(host)?;
    validate::inventory_group(group)?;
    let inv = Inventory::parse(text)?;
    if !inv.groups.iter().any(|g| g == group) {
        return fail(format!("inventory group {group:?} does not exist"));
    }
    if let Some(h) = inv.host(host) {
        if h.groups.iter().any(|g| g == group) {
            return fail(format!("host {host:?} is already in group {group:?}"));
        }
    }
    let lines: Vec<&str> = text.lines().collect();
    let (gi, gind, hosts) = find_group(&lines, group)?;
    let mut out: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    match hosts {
        Some((hi, hind)) => {
            // existing entries decide the indentation; otherwise hosts+2
            let mut entry_indent = hind + 2;
            let mut insert_at = hi + 1;
            let mut j = hi + 1;
            while j < lines.len() {
                let l = lines[j];
                if is_blank_or_comment(l) {
                    j += 1;
                    continue;
                }
                let ind = indent_of(l);
                if ind <= hind {
                    break;
                }
                entry_indent = ind;
                insert_at = j + 1;
                j += 1;
            }
            // `hosts: {}` on one line → rewrite as a block
            if lines[hi].split('#').next().unwrap_or("").contains('{') {
                out[hi] = format!("{}hosts:", " ".repeat(hind));
            }
            out.insert(insert_at, format!("{}{}:", " ".repeat(entry_indent), host));
            for (i, (k, v)) in vars.iter().enumerate() {
                out.insert(
                    insert_at + 1 + i,
                    format!("{}{}: {}", " ".repeat(entry_indent + 2), k, yaml_scalar(v)),
                );
            }
        }
        None => {
            for (k, v) in vars.iter().rev() {
                out.insert(
                    gi + 1,
                    format!("{}{}: {}", " ".repeat(gind + 6), k, yaml_scalar(v)),
                );
            }
            out.insert(gi + 1, format!("{}{}:", " ".repeat(gind + 4), host));
            out.insert(gi + 1, format!("{}hosts:", " ".repeat(gind + 2)));
        }
    }
    let mut result = out.join("\n");
    if text.ends_with('\n') {
        result.push('\n');
    }
    let check = Inventory::parse(&result)?;
    match check.host(host) {
        Some(h) if h.groups.iter().any(|g| g == group) => Ok(result),
        _ => fail("hosts.yml edit failed verification"),
    }
}

/// Remove `host` from inventory group `group` (text edit; verified by re-parse).
pub fn remove_host(text: &str, group: &str, host: &str) -> Result<String> {
    validate::hostname(host)?;
    validate::inventory_group(group)?;
    let lines: Vec<&str> = text.lines().collect();
    let (_, _, hosts) = find_group(&lines, group)?;
    let Some((hi, hind)) = hosts else {
        return fail(format!("group {group:?} has no hosts"));
    };
    let mut out: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    let mut removed = None;
    let mut remaining = 0usize;
    let mut j = hi + 1;
    while j < lines.len() {
        let l = lines[j];
        if is_blank_or_comment(l) {
            j += 1;
            continue;
        }
        if indent_of(l) <= hind {
            break;
        }
        if indent_of(l) == hind + 2 || removed.is_none() && key_of(l) == Some(host) {
            if key_of(l) == Some(host) && removed.is_none() {
                removed = Some(j);
            } else if key_of(l).is_some() {
                remaining += 1;
            }
        }
        j += 1;
    }
    let Some(idx) = removed else {
        return fail(format!("host {host:?} not found in group {group:?}"));
    };
    // drop the host line and any more-indented host vars under it
    let hind2 = indent_of(lines[idx]);
    let mut end = idx + 1;
    while end < lines.len() && !is_blank_or_comment(lines[end]) && indent_of(lines[end]) > hind2 {
        end += 1;
    }
    out.drain(idx..end);
    if remaining == 0 {
        out[hi] = format!("{}hosts: {{}}", " ".repeat(hind));
    }
    let mut result = out.join("\n");
    if text.ends_with('\n') {
        result.push('\n');
    }
    let check = Inventory::parse(&result)?;
    if check
        .host(host)
        .is_some_and(|h| h.groups.iter().any(|g| g == group))
    {
        return fail("hosts.yml edit failed verification");
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAB: &str = include_str!("../../../ansible/inventories/lab/hosts.yml");

    #[test]
    fn parses_lab_inventory() {
        let inv = Inventory::parse(LAB).unwrap();
        assert_eq!(inv.groups, vec!["linux_clients", "production", "staging"]);
        let c1 = inv.host("client1").unwrap();
        assert_eq!(c1.groups, vec!["linux_clients", "production"]);
        let c3 = inv.host("client3").unwrap();
        assert_eq!(c3.groups, vec!["linux_clients", "staging"]);
    }

    #[test]
    fn add_and_remove_host_keep_comments() {
        let added = add_host(LAB, "staging", "client4").unwrap();
        assert!(
            added.contains("# Disposable Podman lab"),
            "header comment kept"
        );
        assert!(
            added.contains("client1:            # Rocky Linux 9"),
            "inline comment kept"
        );
        assert!(added.contains("            client3:            # Rocky Linux 9, NOT production\n            client4:\n"));
        let inv = Inventory::parse(&added).unwrap();
        assert_eq!(
            inv.host("client4").unwrap().groups,
            vec!["linux_clients", "staging"]
        );
        assert!(
            add_host(&added, "staging", "client4").is_err(),
            "duplicate rejected"
        );
        assert!(add_host(LAB, "nope", "client4").is_err());
        assert!(add_host(LAB, "staging", "Client4").is_err());

        let removed = remove_host(&added, "staging", "client4").unwrap();
        assert_eq!(removed, LAB, "remove restores the original text");
        let empty = remove_host(&removed, "staging", "client3").unwrap();
        assert!(empty.contains("hosts: {}"));
        let inv = Inventory::parse(&empty).unwrap();
        assert!(inv.host("client3").is_none());
        let back = add_host(&empty, "staging", "client3").unwrap();
        assert!(Inventory::parse(&back).unwrap().host("client3").is_some());
    }

    #[test]
    fn add_host_with_ssh_vars_and_remove() {
        let vars = vec![
            ("ansible_host".to_string(), "10.0.11.2".to_string()),
            ("ansible_port".to_string(), "22".to_string()),
            (
                "ansible_ssh_common_args".to_string(),
                "-o UserKnownHostsFile=/x/known_hosts -o StrictHostKeyChecking=yes".to_string(),
            ),
        ];
        let added = add_host_with_vars(LAB, "staging", "client4", &vars).unwrap();
        assert!(added.contains("            client4:\n              ansible_host: 10.0.11.2\n              ansible_port: '22'\n"), "{added}");
        let root: serde_yaml::Value = serde_yaml::from_str(&added).unwrap();
        let c4 =
            &root["all"]["children"]["linux_clients"]["children"]["staging"]["hosts"]["client4"];
        assert_eq!(c4["ansible_host"].as_str(), Some("10.0.11.2"));
        assert!(c4["ansible_ssh_common_args"]
            .as_str()
            .unwrap()
            .contains("StrictHostKeyChecking=yes"));
        let removed = remove_host(&added, "staging", "client4").unwrap();
        assert_eq!(removed, LAB, "host vars removed with the host");
        assert!(
            add_host_with_vars(LAB, "staging", "c5", &[("bad-key".into(), "x".into())]).is_err()
        );
    }

    #[test]
    fn add_to_group_without_hosts_key() {
        let text = "all:\n  children:\n    linux_clients:\n      children:\n        production:\n          hosts:\n            client1:\n";
        let added = add_host(text, "linux_clients", "client9").unwrap();
        let inv = Inventory::parse(&added).unwrap();
        assert_eq!(inv.host("client9").unwrap().groups, vec!["linux_clients"]);
        assert_eq!(
            inv.host("client1").unwrap().groups,
            vec!["linux_clients", "production"]
        );
    }
}
