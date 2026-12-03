//! Editable, text-field friendly view of `access_policy.yml` and the
//! conversion back to the typed [`PolicyFile`] the server validates.

use adctl_core::policy::{AclEntry, DirectoryRule, GroupRules, PolicyFile, SudoRule};
use indexmap::IndexMap;
use serde_yaml::Value;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct EditSudo {
    pub group: String,
    /// Empty = not set (role default `root`).
    pub runas: String,
    pub nopasswd: bool,
    /// Explicitly written to the file (`nopasswd:` key present).
    pub nopasswd_set: bool,
    /// One command per line.
    pub commands: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct EditDir {
    pub path: String,
    pub owner: String,
    pub group: String,
    pub mode: String,
    /// `group:perms`, one per line or comma separated.
    pub acl: String,
    pub default_acl: bool,
    pub default_acl_set: bool,
    pub extra: IndexMap<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct EditSection {
    pub name: String,
    /// Comma/whitespace separated.
    pub login_groups: String,
    pub sudo: Vec<EditSudo>,
    pub directories: Vec<EditDir>,
    /// The file had `group: ~` (null) for this section.
    pub was_null: bool,
}

fn join_lines(items: &[String]) -> String {
    items.join("\n")
}

fn split_list(s: &str) -> Vec<String> {
    s.split(|c: char| c == ',' || c == '\n' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn split_lines(s: &str) -> Vec<String> {
    s.lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn from_policy(p: &PolicyFile) -> Vec<EditSection> {
    p.access_policy
        .iter()
        .map(|(name, rules)| {
            let mut sec = EditSection {
                name: name.clone(),
                was_null: rules.is_none(),
                ..Default::default()
            };
            if let Some(r) = rules {
                sec.login_groups = r.login_groups.join(", ");
                sec.sudo = r
                    .sudo
                    .iter()
                    .map(|s| EditSudo {
                        group: s.group.clone(),
                        runas: s.runas.clone().unwrap_or_default(),
                        nopasswd: s.nopasswd.unwrap_or(false),
                        nopasswd_set: s.nopasswd.is_some(),
                        commands: join_lines(&s.commands),
                    })
                    .collect();
                sec.directories = r
                    .directories
                    .iter()
                    .map(|d| EditDir {
                        path: d.path.clone(),
                        owner: d.owner.clone().unwrap_or_default(),
                        group: d.group.clone(),
                        mode: d
                            .mode
                            .as_ref()
                            .map(|m| match m {
                                Value::String(s) => s.clone(),
                                Value::Number(n) => n.to_string(),
                                other => serde_yaml::to_string(other)
                                    .unwrap_or_default()
                                    .trim()
                                    .to_string(),
                            })
                            .unwrap_or_default(),
                        acl: d
                            .acl
                            .iter()
                            .map(|a| format!("{}:{}", a.group, a.perms))
                            .collect::<Vec<_>>()
                            .join("\n"),
                        default_acl: d.default_acl.unwrap_or(false),
                        default_acl_set: d.default_acl.is_some(),
                        extra: d.extra.clone(),
                    })
                    .collect();
            }
            sec
        })
        .collect()
}

/// Builds the typed policy. Only structural problems are reported here
/// (`group:perms` syntax, empty names); the server does the full validation.
pub fn to_policy(sections: &[EditSection]) -> Result<PolicyFile, String> {
    let mut out = IndexMap::new();
    for sec in sections {
        let name = sec.name.trim();
        if name.is_empty() {
            return Err("a section has an empty inventory group name".into());
        }
        if out.contains_key(name) {
            return Err(format!("duplicate section {name:?}"));
        }
        let login_groups = split_list(&sec.login_groups);
        let mut sudo = Vec::new();
        for (i, s) in sec.sudo.iter().enumerate() {
            if s.group.trim().is_empty() {
                return Err(format!("{name}: sudo rule #{} has no group", i + 1));
            }
            sudo.push(SudoRule {
                group: s.group.trim().to_string(),
                runas: Some(s.runas.trim().to_string()).filter(|r| !r.is_empty()),
                nopasswd: if s.nopasswd_set || s.nopasswd {
                    Some(s.nopasswd)
                } else {
                    None
                },
                commands: split_lines(&s.commands),
            });
        }
        let mut directories = Vec::new();
        for (i, d) in sec.directories.iter().enumerate() {
            if d.path.trim().is_empty() {
                return Err(format!("{name}: directory #{} has no path", i + 1));
            }
            let mut acl = Vec::new();
            for entry in split_list(&d.acl) {
                let (g, p) = entry.split_once(':').ok_or_else(|| {
                    format!("{name}: ACL entry {entry:?} must be group:perms (e.g. linux-app-readers:rx)")
                })?;
                acl.push(AclEntry {
                    group: g.trim().to_string(),
                    perms: p.trim().to_string(),
                });
            }
            let mode = d.mode.trim();
            directories.push(DirectoryRule {
                path: d.path.trim().to_string(),
                owner: Some(d.owner.trim().to_string()).filter(|o| !o.is_empty()),
                group: d.group.trim().to_string(),
                mode: if mode.is_empty() {
                    None
                } else {
                    Some(Value::String(mode.to_string()))
                },
                acl,
                default_acl: if d.default_acl_set || d.default_acl {
                    Some(d.default_acl)
                } else {
                    None
                },
                extra: d.extra.clone(),
            });
        }
        let rules = GroupRules {
            login_groups,
            sudo,
            directories,
        };
        let empty = rules == GroupRules::default();
        out.insert(
            name.to_string(),
            if empty && sec.was_null {
                None
            } else {
                Some(rules)
            },
        );
    }
    Ok(PolicyFile { access_policy: out })
}

/// YAML text of the policy, for the raw editor.
pub fn to_yaml(p: &PolicyFile) -> String {
    serde_yaml::to_string(p).unwrap_or_default()
}

pub fn from_yaml(text: &str) -> Result<PolicyFile, String> {
    serde_yaml::from_str(text).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = r#"
access_policy:
  linux_clients:
    login_groups:
    - linux-login-all
  production:
    login_groups:
    - linux-login-production
    sudo:
    - group: linux-admins-production
      runas: ALL
      commands:
      - ALL
    - group: linux-app-writers
      runas: root
      nopasswd: false
      commands:
      - /usr/bin/systemctl restart app.service
      - /usr/bin/systemctl status app.service
    directories:
    - path: /srv/app
      owner: root
      group: linux-app-writers
      mode: '2770'
      acl:
      - group: linux-app-writers
        perms: rwx
      - group: linux-app-readers
        perms: rx
  staging:
    login_groups:
    - linux-login-all
  empty: ~
"#;

    #[test]
    fn round_trip_is_lossless() {
        let p = from_yaml(EXAMPLE).unwrap();
        let edit = from_policy(&p);
        assert_eq!(edit.len(), 4);
        assert_eq!(edit[1].sudo.len(), 2);
        assert_eq!(edit[1].sudo[1].commands.lines().count(), 2);
        assert!(edit[1].sudo[1].nopasswd_set && !edit[1].sudo[1].nopasswd);
        assert!(!edit[1].sudo[0].nopasswd_set);
        assert_eq!(
            edit[1].directories[0].acl,
            "linux-app-writers:rwx\nlinux-app-readers:rx"
        );
        assert!(edit[3].was_null);
        let back = to_policy(&edit).unwrap();
        assert_eq!(back, p);
        assert_eq!(from_yaml(&to_yaml(&back)).unwrap(), p);
    }

    #[test]
    fn edits_apply() {
        let p = from_yaml(EXAMPLE).unwrap();
        let mut edit = from_policy(&p);
        edit[2].login_groups = "linux-login-all, linux-login-staging".into();
        edit[2].sudo.push(EditSudo {
            group: "linux-admins-staging".into(),
            runas: String::new(),
            nopasswd: true,
            nopasswd_set: false,
            commands: "ALL\n".into(),
        });
        let back = to_policy(&edit).unwrap();
        let staging = back.access_policy["staging"].as_ref().unwrap();
        assert_eq!(
            staging.login_groups,
            vec!["linux-login-all", "linux-login-staging"]
        );
        assert_eq!(staging.sudo[0].runas, None);
        assert_eq!(staging.sudo[0].nopasswd, Some(true));
        assert_eq!(staging.sudo[0].commands, vec!["ALL"]);
    }

    #[test]
    fn structural_errors() {
        let mut edit = vec![EditSection {
            name: "x".into(),
            ..Default::default()
        }];
        edit[0].directories.push(EditDir {
            path: "/srv/x".into(),
            group: "g".into(),
            acl: "nocolon".into(),
            ..Default::default()
        });
        assert!(to_policy(&edit).unwrap_err().contains("group:perms"));
        edit[0].directories.clear();
        edit.push(EditSection {
            name: "x".into(),
            ..Default::default()
        });
        assert!(to_policy(&edit).unwrap_err().contains("duplicate"));
        edit[1].name = " ".into();
        assert!(to_policy(&edit).unwrap_err().contains("empty"));
    }
}
