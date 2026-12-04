//! The Linux access policy (`access_policy.yml`): data model, YAML round trip,
//! write-time validation and a faithful port of the Ansible filter
//! `effective_access_policy` (`ansible/filter_plugins/access_policy.py`).
//!
//! The port is checked against the Python original in the test suite, so the
//! preview shown in the UI is exactly what Ansible will apply.

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_yaml::Value;

use crate::validate::{self, ValidationError};

pub type Result<T> = std::result::Result<T, ValidationError>;

fn fail<T>(msg: impl Into<String>) -> Result<T> {
    Err(ValidationError(msg.into()))
}

/// The whole file: `access_policy: {inventory_group: rules}` in file order.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PolicyFile {
    pub access_policy: IndexMap<String, Option<GroupRules>>,
}

/// Rules for one inventory group. Unknown keys are rejected at parse time,
/// exactly like the filter rejects them at run time.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRules {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub login_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sudo: Vec<SudoRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directories: Vec<DirectoryRule>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SudoRule {
    pub group: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runas: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nopasswd: Option<bool>,
    #[serde(default)]
    pub commands: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DirectoryRule {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    pub group: String,
    /// Kept as a YAML scalar so `"2770"` and `2770` round-trip like Python's `str()`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acl: Vec<AclEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_acl: Option<bool>,
    /// Any other key (the filter forbids `recurse`/`recursive`; we keep the
    /// rest so a file we did not write survives a round trip).
    #[serde(flatten)]
    pub extra: IndexMap<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclEntry {
    pub group: String,
    pub perms: String,
}

/// Output of `effective_access_policy` for one host.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EffectivePolicy {
    pub login_groups: Vec<String>,
    pub sudo: Vec<EffectiveSudo>,
    pub directories: Vec<EffectiveDirectory>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffectiveSudo {
    pub group: String,
    pub runas: String,
    pub nopasswd: bool,
    pub commands: Vec<String>,
    pub source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EffectiveDirectory {
    pub path: String,
    pub owner: String,
    pub group: String,
    pub mode: String,
    pub acl: Vec<AclEntry>,
    pub default_acl: bool,
    pub source: String,
}

const SYSTEM_PATHS: [&str; 5] = ["/etc", "/usr", "/var", "/home", "/root"];
const FORBIDDEN_DIR_KEYS: [&str; 2] = ["recurse", "recursive"];

/// Python `str()` of a YAML scalar as PyYAML would have loaded it.
pub(crate) fn scalar_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => {
            if *b {
                "True".into()
            } else {
                "False".into()
            }
        }
        Value::Null => "None".into(),
        other => serde_yaml::to_string(other)
            .unwrap_or_default()
            .trim()
            .to_string(),
    }
}

fn check_group(name: &str, where_: &str) -> Result<()> {
    if validate::is_posix_name(name) {
        Ok(())
    } else {
        fail(format!(
            "access_policy: invalid group name {name:?} in {where_}"
        ))
    }
}

/// Port of `effective_access_policy(policy, group_names)`.
///
/// `group_names` is the host's Ansible `group_names` (without `all`); the
/// filter adds `all` itself.
pub fn effective(policy: &PolicyFile, group_names: &[String]) -> Result<EffectivePolicy> {
    let mut login: Vec<String> = Vec::new();
    let mut sudo: Vec<EffectiveSudo> = Vec::new();
    let mut dirs: IndexMap<String, EffectiveDirectory> = IndexMap::new();

    let active = policy
        .access_policy
        .iter()
        .filter(|(g, _)| g.as_str() == "all" || group_names.iter().any(|h| h == *g));

    for (g, rules) in active {
        let empty = GroupRules::default();
        let rules = rules.as_ref().unwrap_or(&empty);
        for lg in &rules.login_groups {
            check_group(lg, &format!("access_policy.{g}.login_groups"))?;
            if !login.contains(lg) {
                login.push(lg.clone());
            }
        }
        for (i, r) in rules.sudo.iter().enumerate() {
            let where_ = format!("access_policy.{g}.sudo[{i}]");
            check_group(&r.group, &where_)?;
            if r.commands.is_empty() {
                return fail(format!("{where_}: commands must be a non-empty list"));
            }
            for c in &r.commands {
                if c != "ALL" && !c.starts_with('/') {
                    return fail(format!(
                        "{where_}: command {c:?} must be ALL or an absolute path"
                    ));
                }
                if c.contains('\n') || c.contains('\\') {
                    return fail(format!(
                        "{where_}: command {c:?} contains forbidden characters"
                    ));
                }
            }
            let runas = r.runas.clone().unwrap_or_else(|| "root".to_string());
            if !validate::is_runas(&runas) {
                return fail(format!("{where_}: invalid runas {runas:?}"));
            }
            sudo.push(EffectiveSudo {
                group: r.group.clone(),
                runas,
                nopasswd: r.nopasswd.unwrap_or(false),
                commands: r.commands.clone(),
                source: g.clone(),
            });
        }
        for (i, d) in rules.directories.iter().enumerate() {
            let where_ = format!("access_policy.{g}.directories[{i}]");
            if d.extra
                .keys()
                .any(|k| FORBIDDEN_DIR_KEYS.contains(&k.as_str()))
            {
                return fail(format!(
                    "{where_}: recursive changes are not allowed here; use a reviewed migration map (docs/migration-runbook.md)"
                ));
            }
            let path = d.path.as_str();
            let stripped = path.trim_end_matches('/');
            if !path.starts_with('/') || stripped.is_empty() || SYSTEM_PATHS.contains(&stripped) {
                return fail(format!("{where_}: refusing to manage path {path:?}"));
            }
            check_group(&d.group, &where_)?;
            for e in &d.acl {
                check_group(&e.group, &where_)?;
                if !validate::is_perms(&e.perms) {
                    return fail(format!("{where_}: invalid perms {:?}", e.perms));
                }
            }
            let norm = EffectiveDirectory {
                path: stripped.to_string(),
                owner: d.owner.clone().unwrap_or_else(|| "root".to_string()),
                group: d.group.clone(),
                mode: d
                    .mode
                    .as_ref()
                    .map(scalar_to_string)
                    .unwrap_or_else(|| "2770".to_string()),
                acl: d.acl.clone(),
                default_acl: d.default_acl.unwrap_or(true),
                source: g.clone(),
            };
            if let Some(prev) = dirs.get(&norm.path) {
                let same = prev.path == norm.path
                    && prev.owner == norm.owner
                    && prev.group == norm.group
                    && prev.mode == norm.mode
                    && prev.acl == norm.acl
                    && prev.default_acl == norm.default_acl;
                if !same {
                    return fail(format!(
                        "{where_}: {path} already defined differently by access_policy.{}",
                        prev.source
                    ));
                }
            }
            // IndexMap::insert keeps the original position, like a Python dict.
            dirs.insert(norm.path.clone(), norm);
        }
    }
    Ok(EffectivePolicy {
        login_groups: login,
        sudo,
        directories: dirs.into_values().collect(),
    })
}

/// Validate every section of the file as if every group were active, plus the
/// stricter checks the UI applies before writing (owner must be a POSIX name,
/// mode must be octal, no stray keys on directories).
pub fn validate_file(policy: &PolicyFile) -> Result<()> {
    for g in policy.access_policy.keys() {
        validate::inventory_group(g)?;
        effective(policy, std::slice::from_ref(g))?;
    }
    for (g, rules) in &policy.access_policy {
        let Some(rules) = rules else { continue };
        for (i, d) in rules.directories.iter().enumerate() {
            let where_ = format!("access_policy.{g}.directories[{i}]");
            if let Some(owner) = &d.owner {
                if !validate::is_posix_name(owner) {
                    return fail(format!("{where_}: invalid owner {owner:?}"));
                }
            }
            if let Some(mode) = &d.mode {
                if !validate::is_mode(&scalar_to_string(mode)) {
                    return fail(format!("{where_}: mode must be 3-4 octal digits"));
                }
            }
            if !d.extra.is_empty() {
                return fail(format!(
                    "{where_}: unknown keys {:?}",
                    d.extra.keys().collect::<Vec<_>>()
                ));
            }
        }
    }
    Ok(())
}

/// Every place the policy names one of `lists` (distribution lists). A
/// distribution list has no gidNumber and no security SID in a Kerberos
/// ticket, so it can never grant login, sudo or file access.
pub fn distribution_list_uses(
    policy: &PolicyFile,
    lists: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    let mut out = Vec::new();
    for (g, rules) in &policy.access_policy {
        let Some(rules) = rules else { continue };
        for (i, name) in rules.login_groups.iter().enumerate() {
            if lists.contains(name) {
                out.push(format!("access_policy.{g}.login_groups[{i}]: {name}"));
            }
        }
        for (i, r) in rules.sudo.iter().enumerate() {
            if lists.contains(&r.group) {
                out.push(format!("access_policy.{g}.sudo[{i}]: {}", r.group));
            }
        }
        for (i, d) in rules.directories.iter().enumerate() {
            if lists.contains(&d.group) {
                out.push(format!(
                    "access_policy.{g}.directories[{i}].group: {}",
                    d.group
                ));
            }
            for (j, a) in d.acl.iter().enumerate() {
                if lists.contains(&a.group) {
                    out.push(format!(
                        "access_policy.{g}.directories[{i}].acl[{j}]: {}",
                        a.group
                    ));
                }
            }
        }
    }
    out
}

/// [`validate_file`] plus: no distribution list may be referenced.
pub fn validate_file_with_lists(
    policy: &PolicyFile,
    lists: &std::collections::BTreeSet<String>,
) -> Result<()> {
    validate_file(policy)?;
    let uses = distribution_list_uses(policy, lists);
    if let Some(first) = uses.first() {
        return fail(format!(
            "{first} is a distribution list; distribution lists carry mail only and cannot be used in the access policy (use a security group)"
        ));
    }
    Ok(())
}

/// Parsed file plus the comment header that precedes `access_policy:`.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyDocument {
    pub header: String,
    pub policy: PolicyFile,
}

impl PolicyDocument {
    /// Parse the YAML text. Comment/blank lines before the first top-level key
    /// are kept verbatim as `header`.
    pub fn parse(text: &str) -> Result<Self> {
        let policy: PolicyFile = serde_yaml::from_str(text)
            .map_err(|e| ValidationError(format!("access_policy.yml: {e}")))?;
        let mut header = String::new();
        for line in text.lines() {
            let t = line.trim_start();
            if t.is_empty() || t.starts_with('#') || t == "---" {
                header.push_str(line);
                header.push('\n');
            } else {
                break;
            }
        }
        Ok(Self { header, policy })
    }

    /// Serialize back to YAML, header first.
    pub fn render(&self) -> Result<String> {
        let body = serde_yaml::to_string(&self.policy)
            .map_err(|e| ValidationError(format!("serialize access_policy.yml: {e}")))?;
        Ok(format!("{}{}", self.header, body))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str =
        include_str!("../../../ansible/inventories/example/group_vars/all/access_policy.yml");

    fn sv(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn distribution_lists_are_rejected_in_the_policy() {
        let doc = PolicyDocument::parse(EXAMPLE).unwrap();
        let none = std::collections::BTreeSet::new();
        assert!(validate_file_with_lists(&doc.policy, &none).is_ok());
        let lists: std::collections::BTreeSet<String> =
            ["linux-app-readers".to_string(), "dl-unused".to_string()].into();
        let uses = distribution_list_uses(&doc.policy, &lists);
        assert!(!uses.is_empty());
        assert!(
            uses.iter().all(|u| u.ends_with("linux-app-readers")),
            "{uses:?}"
        );
        let e = validate_file_with_lists(&doc.policy, &lists).unwrap_err();
        assert!(e.0.contains("distribution list"), "{}", e.0);
        // every kind of reference is found
        let p: PolicyFile = serde_yaml::from_str(
            "access_policy:\n  staging:\n    login_groups: [dl-a]\n    sudo:\n      - group: dl-b\n        commands: [/bin/true]\n    directories:\n      - path: /srv/x\n        group: dl-c\n        acl:\n          - group: dl-d\n            perms: rx\n",
        )
        .unwrap();
        let lists: std::collections::BTreeSet<String> = ["dl-a", "dl-b", "dl-c", "dl-d"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(distribution_list_uses(&p, &lists).len(), 4);
    }

    #[test]
    fn parses_example_and_round_trips() {
        let doc = PolicyDocument::parse(EXAMPLE).unwrap();
        assert!(doc.header.starts_with("# THE Linux access policy."));
        assert_eq!(
            doc.policy.access_policy.keys().collect::<Vec<_>>(),
            vec!["linux_clients", "production", "staging"]
        );
        let text = doc.render().unwrap();
        let again = PolicyDocument::parse(&text).unwrap();
        assert_eq!(again, doc, "YAML round trip must be lossless");
        assert!(text.starts_with(&doc.header));
        validate_file(&doc.policy).unwrap();
    }

    #[test]
    fn effective_production_host() {
        let doc = PolicyDocument::parse(EXAMPLE).unwrap();
        let eff = effective(&doc.policy, &sv(&["linux_clients", "production"])).unwrap();
        assert_eq!(
            eff.login_groups,
            sv(&["linux-login-all", "linux-login-production"])
        );
        assert_eq!(eff.sudo.len(), 2);
        assert_eq!(eff.sudo[0].runas, "ALL");
        assert!(!eff.sudo[1].nopasswd);
        assert_eq!(eff.sudo[1].source, "production");
        assert_eq!(eff.directories.len(), 1);
        assert_eq!(eff.directories[0].mode, "2770");
        assert!(eff.directories[0].default_acl);
        let staging = effective(&doc.policy, &sv(&["linux_clients", "staging"])).unwrap();
        assert_eq!(staging.login_groups, sv(&["linux-login-all"]));
        assert!(staging.sudo.is_empty());
    }

    fn policy_from(yaml: &str) -> PolicyFile {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn rejects_bad_rules() {
        let cases = [
            ("access_policy:\n  g:\n    login_groups: [Bad-Name]\n", "invalid group name"),
            ("access_policy:\n  g:\n    sudo:\n      - group: ok\n        commands: [systemctl]\n", "must be ALL or an absolute path"),
            ("access_policy:\n  g:\n    sudo:\n      - group: ok\n        commands: []\n", "non-empty list"),
            ("access_policy:\n  g:\n    sudo:\n      - group: ok\n        runas: 'a b'\n        commands: [ALL]\n", "invalid runas"),
            ("access_policy:\n  g:\n    directories:\n      - path: /etc\n        group: ok\n", "refusing to manage path"),
            ("access_policy:\n  g:\n    directories:\n      - path: /\n        group: ok\n", "refusing to manage path"),
            ("access_policy:\n  g:\n    directories:\n      - path: /srv/x\n        group: ok\n        recurse: true\n", "recursive changes"),
            ("access_policy:\n  g:\n    directories:\n      - path: /srv/x\n        group: ok\n        acl: [{group: ok, perms: rwxt}]\n", "invalid perms"),
        ];
        for (yaml, expect) in cases {
            let p = policy_from(yaml);
            let e = effective(&p, &sv(&["g"])).unwrap_err();
            assert!(e.0.contains(expect), "{yaml} -> {e}");
        }
        // unknown rule keys are a parse error
        assert!(
            serde_yaml::from_str::<PolicyFile>("access_policy:\n  g:\n    bogus: 1\n").is_err()
        );
        // conflicting directory definitions
        let p = policy_from(
            "access_policy:\n  a:\n    directories: [{path: /srv/x, group: ok}]\n  b:\n    directories: [{path: /srv/x/, group: other}]\n",
        );
        assert!(effective(&p, &sv(&["a", "b"]))
            .unwrap_err()
            .0
            .contains("already defined differently"));
        // identical redefinition is fine and keeps one entry
        let p = policy_from(
            "access_policy:\n  a:\n    directories: [{path: /srv/x, group: ok}]\n  b:\n    directories: [{path: /srv/x/, group: ok}]\n",
        );
        let eff = effective(&p, &sv(&["a", "b"])).unwrap();
        assert_eq!(eff.directories.len(), 1);
        assert_eq!(eff.directories[0].source, "b");
    }

    #[test]
    fn null_section_and_all_group() {
        let p =
            policy_from("access_policy:\n  all:\n    login_groups: [linux-login-all]\n  empty:\n");
        let eff = effective(&p, &sv(&["empty"])).unwrap();
        assert_eq!(eff.login_groups, sv(&["linux-login-all"]));
    }

    /// Compare the Rust port with the Python filter on the example policy for
    /// every combination of inventory groups. Needs the repo's `.venv`
    /// (skipped with a message when it is missing).
    #[test]
    fn matches_python_filter() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let python = root.join(".venv/bin/python");
        if !python.exists() {
            eprintln!("skipping: {} not found", python.display());
            return;
        }
        let script = r#"
import json, sys, yaml
sys.path.insert(0, sys.argv[1])
from access_policy import effective_access_policy
from ansible.errors import AnsibleFilterError
policy = yaml.safe_load(open(sys.argv[2]))["access_policy"]
out = []
for groups in json.load(sys.stdin):
    try:
        out.append({"ok": effective_access_policy(policy, groups)})
    except AnsibleFilterError as e:
        out.append({"err": str(e)})
print(json.dumps(out))
"#;
        let combos: Vec<Vec<String>> = vec![
            vec![],
            sv(&["linux_clients"]),
            sv(&["linux_clients", "production"]),
            sv(&["linux_clients", "staging"]),
            sv(&["production"]),
            sv(&["staging", "production", "linux_clients"]),
            sv(&["nonexistent"]),
        ];
        let mut child = std::process::Command::new(&python)
            .arg("-I")
            .arg("-c")
            .arg(script)
            .arg(root.join("ansible/filter_plugins"))
            .arg(root.join("ansible/inventories/example/group_vars/all/access_policy.yml"))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .expect("spawn python");
        {
            use std::io::Write;
            let mut stdin = child.stdin.take().unwrap();
            stdin
                .write_all(serde_json::to_string(&combos).unwrap().as_bytes())
                .unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "python filter failed");
        let py: Vec<serde_json::Value> = serde_json::from_slice(&out.stdout).unwrap();
        let doc = PolicyDocument::parse(EXAMPLE).unwrap();
        for (groups, expected) in combos.iter().zip(py) {
            let got = match effective(&doc.policy, groups) {
                Ok(e) => serde_json::json!({"ok": serde_json::to_value(e).unwrap()}),
                Err(e) => serde_json::json!({"err": e.0}),
            };
            assert_eq!(got, expected, "groups {groups:?}");
        }
    }
}
