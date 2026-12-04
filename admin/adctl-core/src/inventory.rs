//! Ansible YAML inventory (`hosts.yml`): read host → group membership and make
//! minimal text edits (add/remove a host) that keep comments intact.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_yaml::Value;

use crate::validate::{self, ValidationError};

pub type Result<T> = std::result::Result<T, ValidationError>;

fn fail<T>(msg: impl Into<String>) -> Result<T> {
    Err(ValidationError(msg.into()))
}

/// Inventory group whose members are domain controllers (never probed as
/// clients; the DC's own health is shown instead).
pub const DC_GROUP: &str = "samba_dcs";

/// Inventory group that holds every managed Linux client (the policy key that
/// means "all hosts").
pub const CLIENTS_GROUP: &str = "linux_clients";

/// The connection variables adctl reads from the inventory (host vars override
/// group vars override `all.vars`, as in Ansible). Nothing else is exposed, so
/// a variable such as `ansible_become_password` can never reach the API.
/// Host/group variable naming the OU (relative to the domain) a Linux
/// machine's computer account is created in (`ad_client_join` role).
pub const COMPUTER_OU_VAR: &str = "ad_computer_ou";

pub const CONNECTION_VARS: &[&str] = &[
    COMPUTER_OU_VAR,
    "ansible_connection",
    "ansible_host",
    "ansible_port",
    "ansible_user",
    "ansible_become",
    "ansible_ssh_private_key_file",
    "ansible_ssh_common_args",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryHost {
    pub name: String,
    /// Ansible `group_names`: every group the host is in, direct or via
    /// parents, without `all`, sorted.
    pub groups: Vec<String>,
    /// Effective connection variables (see [`CONNECTION_VARS`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vars: BTreeMap<String, String>,
}

/// How adctl (and Ansible) reach a host, derived from its connection variables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Connection {
    /// `ansible_connection: containers.podman.podman` (the lab): the host is a
    /// container on this machine, reached with `podman exec`.
    Podman { container: String },
    /// `ansible_connection: ssh` (or Ansible's default) and/or `ansible_host`:
    /// a real machine reached over SSH.
    Ssh {
        address: String,
        port: u16,
        user: String,
        /// `ansible_become: true` (the SSH user is not root).
        sudo: bool,
    },
    /// `ansible_connection: local`: the Ansible control node itself.
    Local,
    /// Any other `ansible_connection` plugin.
    Unsupported { plugin: String },
}

impl InventoryHost {
    pub fn var(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(String::as_str)
    }

    /// Member of [`DC_GROUP`].
    pub fn is_dc(&self) -> bool {
        self.groups.iter().any(|g| g == DC_GROUP)
    }

    /// Only an *explicit* podman connection selects the container path; SSH
    /// is Ansible's default and the choice for onboarded machines.
    pub fn connection(&self) -> Connection {
        let plugin = self.var("ansible_connection").unwrap_or("ssh");
        match plugin {
            "containers.podman.podman" | "podman" => Connection::Podman {
                container: self.var("ansible_host").unwrap_or(&self.name).to_string(),
            },
            "local" => Connection::Local,
            "ssh" | "smart" | "paramiko" | "ansible.builtin.ssh" | "paramiko_ssh" => {
                Connection::Ssh {
                    address: self.var("ansible_host").unwrap_or(&self.name).to_string(),
                    port: self
                        .var("ansible_port")
                        .and_then(|p| p.parse().ok())
                        .unwrap_or(22),
                    user: self.var("ansible_user").unwrap_or("root").to_string(),
                    sudo: self
                        .var("ansible_become")
                        .map(|b| matches!(b.to_ascii_lowercase().as_str(), "true" | "yes" | "1"))
                        .unwrap_or(false),
                }
            }
            other => Connection::Unsupported {
                plugin: other.to_string(),
            },
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inventory {
    pub hosts: Vec<InventoryHost>,
    /// Every group name in the file (without `all`), in file order.
    pub groups: Vec<String>,
    /// Kept variables set directly in a group's own `vars:` (incl. `all`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub group_vars: BTreeMap<String, BTreeMap<String, String>>,
}

impl Inventory {
    pub fn parse(text: &str) -> Result<Self> {
        let root: Value =
            serde_yaml::from_str(text).map_err(|e| ValidationError(format!("hosts.yml: {e}")))?;
        let Some(all) = root.get("all") else {
            return fail("hosts.yml: missing top-level `all`");
        };
        let mut inv = Inventory::default();
        walk(all, &[], &BTreeMap::new(), &mut inv)?;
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

/// Scalar YAML value as Ansible would render it in a string context.
fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Merge the connection variables of a `vars:` mapping (group) or a host's own
/// mapping into `into`; later (more specific) definitions win.
fn merge_vars(mapping: Option<&Value>, into: &mut BTreeMap<String, String>) {
    let Some(map) = mapping.and_then(Value::as_mapping) else {
        return;
    };
    for (k, v) in map {
        if let (Some(key), Some(val)) = (k.as_str(), scalar(v)) {
            if CONNECTION_VARS.contains(&key) {
                into.insert(key.to_string(), val);
            }
        }
    }
}

fn walk(
    group: &Value,
    ancestors: &[String],
    inherited: &BTreeMap<String, String>,
    inv: &mut Inventory,
) -> Result<()> {
    let mut vars = inherited.clone();
    merge_vars(group.get("vars"), &mut vars);
    let mut own = BTreeMap::new();
    merge_vars(group.get("vars"), &mut own);
    if !own.is_empty() {
        let name = ancestors
            .last()
            .cloned()
            .unwrap_or_else(|| "all".to_string());
        inv.group_vars.insert(name, own);
    }
    if let Some(hosts) = group.get("hosts") {
        if let Some(map) = hosts.as_mapping() {
            for (k, v) in map {
                let Some(name) = k.as_str() else {
                    return fail("hosts.yml: host names must be strings");
                };
                let mut host_vars = vars.clone();
                merge_vars(Some(v), &mut host_vars);
                match inv.hosts.iter_mut().find(|h| h.name == name) {
                    Some(h) => {
                        h.groups.extend(ancestors.iter().cloned());
                        // a host listed in several groups: its own vars are
                        // the same everywhere, group vars from either path
                        for (key, val) in host_vars {
                            h.vars.entry(key).or_insert(val);
                        }
                    }
                    None => inv.hosts.push(InventoryHost {
                        name: name.to_string(),
                        groups: ancestors.to_vec(),
                        vars: host_vars,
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
            walk(v, &next, &vars, inv)?;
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
            // The first child line under `hosts:` is a host *key*; its indent
            // is the entry indent. Later, more-indented lines are that host's
            // variables — they must NOT change the entry indent, or a second
            // host would be written at the variable indent (i.e. as a variable
            // of the first host) and the re-parse would not find it.
            let mut entry_indent = hind + 2;
            let mut first_child = true;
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
                if first_child {
                    entry_indent = ind;
                    first_child = false;
                }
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

/// Set (or with `None` remove) one variable in the `vars:` mapping of an
/// inventory group, editing the text minimally. Used for the per-group
/// `ad_computer_ou`. The result is re-parsed and checked.
pub fn set_group_var(text: &str, group: &str, key: &str, value: Option<&str>) -> Result<String> {
    validate::inventory_group(group)?;
    if !validate::is_inventory_group(key) {
        return fail(format!("invalid variable name {key:?}"));
    }
    let lines: Vec<&str> = text.lines().collect();
    let (gi, gind) = if group == "all" {
        let Some(gi) = lines
            .iter()
            .position(|l| key_of(l) == Some("all") && indent_of(l) == 0)
        else {
            return fail("hosts.yml: missing top-level `all`");
        };
        (gi, 0)
    } else {
        let (gi, gind, _) = find_group(&lines, group)?;
        (gi, gind)
    };
    let mut out: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    // a group written as `name: {}` or `name:` with no body is still a mapping
    if lines[gi].split('#').next().unwrap_or("").contains('{') {
        out[gi] = format!("{}{}:", " ".repeat(gind), group);
    }
    // locate `vars:` directly under the group
    let mut vars_line = None;
    let mut child_indent = gind + 2;
    let mut first = true;
    for (i, l) in lines.iter().enumerate().skip(gi + 1) {
        if is_blank_or_comment(l) {
            continue;
        }
        let ind = indent_of(l);
        if ind <= gind {
            break;
        }
        if first {
            child_indent = ind;
            first = false;
        }
        if ind == child_indent && key_of(l) == Some("vars") {
            vars_line = Some(i);
            break;
        }
    }
    match vars_line {
        Some(vi) => {
            let vind = indent_of(lines[vi]);
            let mut entry_indent = vind + 2;
            let mut found = None;
            let mut count = 0usize;
            let mut first = true;
            for (i, l) in lines.iter().enumerate().skip(vi + 1) {
                if is_blank_or_comment(l) {
                    continue;
                }
                let ind = indent_of(l);
                if ind <= vind {
                    break;
                }
                if first {
                    entry_indent = ind;
                    first = false;
                }
                if ind == entry_indent {
                    count += 1;
                    let k = l.trim_start().split(':').next().unwrap_or("").trim();
                    if k == key {
                        found = Some(i);
                    }
                }
            }
            match (found, value) {
                (Some(i), Some(v)) => {
                    out[i] = format!("{}{}: {}", " ".repeat(entry_indent), key, yaml_scalar(v));
                }
                (Some(i), None) => {
                    out.remove(i);
                    if count == 1 {
                        out.remove(vi);
                    }
                }
                (None, Some(v)) => out.insert(
                    vi + 1,
                    format!("{}{}: {}", " ".repeat(entry_indent), key, yaml_scalar(v)),
                ),
                (None, None) => {}
            }
        }
        None => {
            if let Some(v) = value {
                out.insert(
                    gi + 1,
                    format!(
                        "{}{}: {}",
                        " ".repeat(child_indent + 2),
                        key,
                        yaml_scalar(v)
                    ),
                );
                out.insert(gi + 1, format!("{}vars:", " ".repeat(child_indent)));
            }
        }
    }
    let mut result = out.join("\n");
    if text.ends_with('\n') {
        result.push('\n');
    }
    let before = Inventory::parse(text)?;
    let after = Inventory::parse(&result)?;
    let names = |i: &Inventory| {
        i.hosts
            .iter()
            .map(|h| (h.name.clone(), h.groups.clone()))
            .collect::<Vec<_>>()
    };
    if names(&before) != names(&after) || before.groups != after.groups {
        return fail("hosts.yml edit failed verification");
    }
    let got = after
        .group_vars
        .get(group)
        .and_then(|m| m.get(key))
        .map(String::as_str);
    if got != value {
        return fail("hosts.yml edit failed verification (variable not as written)");
    }
    Ok(result)
}

/// The value `host` itself sets for `key` in hosts.yml (not inherited from a
/// group), from any of the places the host is listed.
pub fn host_own_var(text: &str, host: &str, key: &str) -> Result<Option<String>> {
    fn search(group: &Value, host: &str, key: &str) -> Option<String> {
        if let Some(v) = group
            .get("hosts")
            .and_then(Value::as_mapping)
            .and_then(|m| m.get(Value::String(host.to_string())))
            .and_then(|h| h.get(key))
            .and_then(scalar)
        {
            return Some(v);
        }
        group
            .get("children")
            .and_then(Value::as_mapping)?
            .values()
            .find_map(|g| search(g, host, key))
    }
    let doc: Value = serde_yaml::from_str(text).map_err(|e| ValidationError(e.to_string()))?;
    Ok(doc.get("all").and_then(|all| search(all, host, key)))
}

/// Set (or with `None` remove) one variable of an existing inventory host,
/// editing the text minimally. A host listed in several groups keeps the
/// variable in one place: where it already is, else at its first entry; other
/// copies are removed. The result is re-parsed and checked.
pub fn set_host_var(text: &str, host: &str, key: &str, value: Option<&str>) -> Result<String> {
    validate::hostname(host)?;
    if !validate::is_inventory_group(key) {
        return fail(format!("invalid variable name {key:?}"));
    }
    let before = Inventory::parse(text)?;
    if before.host(host).is_none() {
        return fail(format!("host {host:?} is not in the inventory"));
    }
    let lines: Vec<&str> = text.lines().collect();
    // every `host:` entry line directly under a `hosts:` mapping
    let mut entries: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if key_of(lines[i]) == Some("hosts") {
            let hind = indent_of(lines[i]);
            let mut entry_indent = None;
            let mut j = i + 1;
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
                let ei = *entry_indent.get_or_insert(ind);
                if ind == ei && key_of(l) == Some(host) {
                    entries.push((j, ei));
                }
                j += 1;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    if entries.is_empty() {
        return fail(format!("hosts.yml: no entry for host {host:?} found"));
    }
    // per entry: the line of `key:` among its variables, and the variable indent
    let var_line = |&(hl, ei): &(usize, usize)| -> (Option<usize>, usize) {
        let mut vind = ei + 2;
        let mut first = true;
        let mut found = None;
        for (j, l) in lines.iter().enumerate().skip(hl + 1) {
            if is_blank_or_comment(l) {
                continue;
            }
            let ind = indent_of(l);
            if ind <= ei {
                break;
            }
            if first {
                vind = ind;
                first = false;
            }
            if ind == vind && l.trim_start().split(':').next().map(str::trim) == Some(key) {
                found = Some(j);
            }
        }
        (found, vind)
    };
    let located: Vec<(usize, usize, Option<usize>, usize)> = entries
        .iter()
        .map(|e| {
            let (found, vind) = var_line(e);
            (e.0, e.1, found, vind)
        })
        .collect();
    let keep = located.iter().position(|l| l.2.is_some()).unwrap_or(0);
    let mut out: Vec<Option<String>> = lines.iter().map(|s| Some(s.to_string())).collect();
    let mut insert: Option<(usize, String)> = None;
    for (n, &(hl, ei, found, vind)) in located.iter().enumerate() {
        match (found, value, n == keep) {
            (Some(j), Some(v), true) => {
                out[j] = Some(format!("{}{}: {}", " ".repeat(vind), key, yaml_scalar(v)));
            }
            (Some(j), _, _) => out[j] = None,
            (None, Some(v), true) => {
                // `host: {}` on one line → a block
                if lines[hl].split('#').next().unwrap_or("").contains('{') {
                    out[hl] = Some(format!("{}{}:", " ".repeat(ei), host));
                }
                insert = Some((
                    hl + 1,
                    format!("{}{}: {}", " ".repeat(vind), key, yaml_scalar(v)),
                ));
            }
            (None, _, _) => {}
        }
    }
    let mut result_lines: Vec<String> = Vec::with_capacity(out.len() + 1);
    for (idx, l) in out.into_iter().enumerate() {
        if let Some((at, text)) = &insert {
            if *at == idx {
                result_lines.push(text.clone());
            }
        }
        if let Some(l) = l {
            result_lines.push(l);
        }
    }
    if let Some((at, text)) = insert {
        if at >= lines.len() {
            result_lines.push(text);
        }
    }
    let mut result = result_lines.join("\n");
    if text.ends_with('\n') {
        result.push('\n');
    }
    let after = Inventory::parse(&result)?;
    let names = |i: &Inventory| {
        i.hosts
            .iter()
            .map(|h| (h.name.clone(), h.groups.clone()))
            .collect::<Vec<_>>()
    };
    if names(&before) != names(&after) || before.groups != after.groups {
        return fail("hosts.yml edit failed verification");
    }
    if host_own_var(&result, host, key)?.as_deref() != value {
        return fail("hosts.yml edit failed verification (variable not as written)");
    }
    Ok(result)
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

    #[test]
    fn host_vars_set_change_and_clear() {
        let text = "all:\n  children:\n    linux_clients:\n      children:\n        production:\n          hosts:\n            client1:            # Rocky\n            web01:\n              ansible_host: 10.0.0.5\n        staging:\n          hosts:\n            web01:\n            client3: {}\n";
        // a host without variables gets a block under its first entry
        let a = set_host_var(text, "client1", COMPUTER_OU_VAR, Some("OU=Prod,OU=Linux")).unwrap();
        assert!(a.contains("            client1:            # Rocky\n              ad_computer_ou: OU=Prod,OU=Linux\n"));
        assert_eq!(
            host_own_var(&a, "client1", COMPUTER_OU_VAR)
                .unwrap()
                .as_deref(),
            Some("OU=Prod,OU=Linux")
        );
        // a host with variables keeps their indent; other variables untouched
        let b = set_host_var(
            &a,
            "web01",
            COMPUTER_OU_VAR,
            Some("OU=R&D (Lab #2),OU=Linux"),
        )
        .unwrap();
        assert!(b.contains("              ansible_host: 10.0.0.5\n"));
        assert_eq!(
            host_own_var(&b, "web01", COMPUTER_OU_VAR)
                .unwrap()
                .as_deref(),
            Some("OU=R&D (Lab #2),OU=Linux")
        );
        assert_eq!(
            b.matches("ad_computer_ou").count(),
            2,
            "one copy per host, also for a host in two groups"
        );
        // change in place
        let c = set_host_var(&b, "web01", COMPUTER_OU_VAR, Some("OU=Web")).unwrap();
        assert_eq!(
            host_own_var(&c, "web01", COMPUTER_OU_VAR)
                .unwrap()
                .as_deref(),
            Some("OU=Web")
        );
        assert_eq!(c.lines().count(), b.lines().count());
        // `host: {}` becomes a block
        let d = set_host_var(&c, "client3", COMPUTER_OU_VAR, Some("OU=Stage")).unwrap();
        assert!(d.contains("            client3:\n              ad_computer_ou: OU=Stage\n"));
        // clear: back to the original text for that host
        let e = set_host_var(&d, "client1", COMPUTER_OU_VAR, None).unwrap();
        assert_eq!(host_own_var(&e, "client1", COMPUTER_OU_VAR).unwrap(), None);
        assert!(e.contains("            client1:            # Rocky\n            web01:\n"));
        // clearing something that is not set changes nothing
        assert_eq!(
            set_host_var(text, "client1", COMPUTER_OU_VAR, None).unwrap(),
            text
        );
        assert!(set_host_var(text, "nosuch", COMPUTER_OU_VAR, Some("OU=x")).is_err());
        assert!(set_host_var(text, "client1", "bad key", Some("x")).is_err());
        // hosts and groups are the same before and after
        let (p, q) = (
            Inventory::parse(text).unwrap(),
            Inventory::parse(&d).unwrap(),
        );
        assert_eq!(
            p.hosts.iter().map(|h| &h.name).collect::<Vec<_>>(),
            q.hosts.iter().map(|h| &h.name).collect::<Vec<_>>()
        );
    }

    const LAB: &str = include_str!("../../../ansible/inventories/lab/hosts.yml");

    #[test]
    fn parses_lab_inventory() {
        let inv = Inventory::parse(LAB).unwrap();
        assert_eq!(inv.groups, vec!["linux_clients", "production", "staging"]);
        let c1 = inv.host("client1").unwrap();
        assert_eq!(c1.groups, vec!["linux_clients", "production"]);
        let c3 = inv.host("client3").unwrap();
        assert_eq!(c3.groups, vec!["linux_clients", "staging"]);
        // all.vars makes the lab containers explicit podman hosts
        assert_eq!(
            c1.connection(),
            Connection::Podman {
                container: "client1".into()
            }
        );
        assert!(!c1.is_dc());
        assert!(
            c1.var("ansible_python_interpreter").is_none(),
            "only connection vars kept"
        );
    }

    #[test]
    fn connection_from_vars() {
        // host vars override all.vars (an onboarded machine in the lab inventory)
        let vars = vec![
            ("ansible_host".to_string(), "10.0.11.2".to_string()),
            ("ansible_port".to_string(), "2222".to_string()),
            ("ansible_user".to_string(), "onboard".to_string()),
            ("ansible_connection".to_string(), "ssh".to_string()),
            ("ansible_become".to_string(), "true".to_string()),
        ];
        let text = add_host_with_vars(LAB, "staging", "client4", &vars).unwrap();
        let inv = Inventory::parse(&text).unwrap();
        let c4 = inv.host("client4").unwrap();
        assert_eq!(
            c4.connection(),
            Connection::Ssh {
                address: "10.0.11.2".into(),
                port: 2222,
                user: "onboard".into(),
                sudo: true,
            }
        );
        // a production-style inventory: DC local, clients default to ssh by name
        let prod = "all:\n  children:\n    samba_dcs:\n      hosts:\n        dc1.ad.example.com:\n          dc_host_ip: 192.0.2.10\n          ansible_connection: local\n    linux_clients:\n      vars:\n        ansible_user: deploy\n        ansible_become: yes\n      children:\n        production:\n          hosts:\n            app1.example.com:\n            app2.example.com:\n              ansible_host: 192.0.2.50\n              ansible_connection: community.docker.docker\n";
        let inv = Inventory::parse(prod).unwrap();
        let dc = inv.host("dc1.ad.example.com").unwrap();
        assert!(dc.is_dc());
        assert_eq!(dc.connection(), Connection::Local);
        assert!(dc.var("dc_host_ip").is_none());
        let app1 = inv.host("app1.example.com").unwrap();
        assert!(!app1.is_dc());
        assert_eq!(
            app1.connection(),
            Connection::Ssh {
                address: "app1.example.com".into(),
                port: 22,
                user: "deploy".into(),
                sudo: true,
            }
        );
        assert_eq!(
            inv.host("app2.example.com").unwrap().connection(),
            Connection::Unsupported {
                plugin: "community.docker.docker".into()
            }
        );
        // no connection vars at all: Ansible's default, ssh as root to the name
        let bare =
            Inventory::parse("all:\n  children:\n    g:\n      hosts:\n        h1:\n").unwrap();
        assert_eq!(
            bare.host("h1").unwrap().connection(),
            Connection::Ssh {
                address: "h1".into(),
                port: 22,
                user: "root".into(),
                sudo: false
            }
        );
    }

    #[test]
    fn group_var_set_change_remove() {
        let text = "# lab\nall:\n  vars:\n    ansible_connection: ssh\n  children:\n    linux_clients:\n      children:\n        production:\n          hosts:\n            client1:            # Rocky\n        staging:\n          hosts: {}\n";
        let t1 = set_group_var(
            text,
            "production",
            COMPUTER_OU_VAR,
            Some("OU=ProdApps,OU=Servers"),
        )
        .unwrap();
        assert!(t1.contains("        production:\n          vars:\n            ad_computer_ou: OU=ProdApps,OU=Servers\n          hosts:"), "{t1}");
        assert!(t1.starts_with("# lab\n") && t1.contains("# Rocky"));
        let inv = Inventory::parse(&t1).unwrap();
        assert_eq!(
            inv.host("client1").unwrap().vars[COMPUTER_OU_VAR],
            "OU=ProdApps,OU=Servers"
        );
        assert_eq!(
            inv.group_vars["production"][COMPUTER_OU_VAR],
            "OU=ProdApps,OU=Servers"
        );
        // change in place
        let t2 = set_group_var(
            &t1,
            "production",
            COMPUTER_OU_VAR,
            Some("OU=Linux,OU=Computers"),
        )
        .unwrap();
        assert_eq!(t2.matches("ad_computer_ou").count(), 1);
        assert_eq!(
            Inventory::parse(&t2).unwrap().group_vars["production"][COMPUTER_OU_VAR],
            "OU=Linux,OU=Computers"
        );
        // remove → the file is as before
        assert_eq!(
            set_group_var(&t2, "production", COMPUTER_OU_VAR, None).unwrap(),
            text
        );
        // a group with `hosts: {}` and the top-level group
        let t3 = set_group_var(text, "staging", COMPUTER_OU_VAR, Some("OU=Staging")).unwrap();
        assert_eq!(
            Inventory::parse(&t3).unwrap().group_vars["staging"][COMPUTER_OU_VAR],
            "OU=Staging"
        );
        let t4 =
            set_group_var(text, "all", COMPUTER_OU_VAR, Some("OU=Linux,OU=Computers")).unwrap();
        assert!(
            t4.contains(
                "  vars:\n    ad_computer_ou: OU=Linux,OU=Computers\n    ansible_connection: ssh"
            ),
            "{t4}"
        );
        assert_eq!(
            set_group_var(&t4, "all", COMPUTER_OU_VAR, None).unwrap(),
            text
        );
        // a value needing YAML quoting survives
        let t5 = set_group_var(
            text,
            "production",
            COMPUTER_OU_VAR,
            Some("OU=R&D: x,OU=Servers"),
        )
        .unwrap();
        assert_eq!(
            Inventory::parse(&t5).unwrap().group_vars["production"][COMPUTER_OU_VAR],
            "OU=R&D: x,OU=Servers"
        );
        assert!(set_group_var(text, "nosuch", COMPUTER_OU_VAR, Some("OU=x")).is_err());
        // host variable written at add time
        let t6 = add_host_with_vars(
            text,
            "staging",
            "client9",
            &[(
                COMPUTER_OU_VAR.into(),
                "OU=ProdApps,OU=Linux,OU=Computers".into(),
            )],
        )
        .unwrap();
        assert_eq!(
            Inventory::parse(&t6).unwrap().host("client9").unwrap().vars[COMPUTER_OU_VAR],
            "OU=ProdApps,OU=Linux,OU=Computers"
        );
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
    fn add_second_host_with_ssh_vars_to_group() {
        // Regression: adding a SECOND host to a group that already holds a host
        // with multi-line vars must place it as a sibling host, not as a
        // variable of the first host (the re-parse/verify would otherwise fail).
        let vars = vec![
            ("ansible_host".to_string(), "10.0.11.5".to_string()),
            ("ansible_port".to_string(), "22".to_string()),
            ("ansible_user".to_string(), "root".to_string()),
            (
                "ansible_ssh_common_args".to_string(),
                "-o UserKnownHostsFile=/x/known_hosts -o StrictHostKeyChecking=yes".to_string(),
            ),
        ];
        let one = add_host_with_vars(LAB, "production", "adpilot-rocky", &vars).unwrap();
        let two_vars = vec![
            ("ansible_host".to_string(), "10.0.11.6".to_string()),
            ("ansible_port".to_string(), "22".to_string()),
        ];
        let two = add_host_with_vars(&one, "production", "adpilot-ubuntu", &two_vars).unwrap();
        let inv = Inventory::parse(&two).unwrap();
        assert!(inv
            .host("adpilot-rocky")
            .unwrap()
            .groups
            .contains(&"production".to_string()));
        assert!(inv
            .host("adpilot-ubuntu")
            .unwrap()
            .groups
            .contains(&"production".to_string()));
        // Both must be real hosts of the group, not one nested under the other.
        let root: serde_yaml::Value = serde_yaml::from_str(&two).unwrap();
        let hosts = &root["all"]["children"]["linux_clients"]["children"]["production"]["hosts"];
        assert!(
            hosts["adpilot-rocky"].is_mapping() && hosts["adpilot-ubuntu"].is_mapping(),
            "{two}"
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
