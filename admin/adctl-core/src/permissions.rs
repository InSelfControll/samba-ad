//! "Permissions by group": everything one AD group grants on Linux hosts, in
//! one place. The access policy is written per *inventory group* (what a host
//! group allows); this module inverts it per *AD group* (what a group of
//! people gets, and where), resolving inventory groups to concrete hosts.
//!
//! Pure: policy + inventory + AD directory → report. The server and the GUI
//! render it; the test suite checks it against [`crate::policy::effective`]
//! so the two views can never disagree about who may log in where.

use std::collections::{BTreeMap, BTreeSet};

use crate::inventory::Inventory;
use crate::policy::{scalar_to_string, GroupRules, PolicyFile};
use crate::types::*;

/// The two AD groups that carry adctl roles (server configuration).
#[derive(Debug, Clone, Copy)]
pub struct RoleGroups<'a> {
    pub admin: &'a str,
    pub viewer: &'a str,
}

/// AD groups shown even when the policy does not name them.
pub const LINUX_PREFIX: &str = "linux-";

/// Inventory groups that stand for "every managed host".
fn is_all_clients(inventory_group: &str) -> bool {
    inventory_group == "all" || inventory_group == crate::inventory::CLIENTS_GROUP
}

/// Hosts of an inventory group, in inventory order (`all` = every host).
fn hosts_for(inv: &Inventory, inventory_group: &str) -> Vec<String> {
    inv.hosts
        .iter()
        .filter(|h| inventory_group == "all" || h.groups.iter().any(|g| g == inventory_group))
        .map(|h| h.name.clone())
        .collect()
}

/// Union of host lists, kept in inventory order.
fn union_hosts(inv: &Inventory, lists: &[&[String]]) -> Vec<String> {
    let set: BTreeSet<&String> = lists.iter().flat_map(|l| l.iter()).collect();
    inv.hosts
        .iter()
        .map(|h| &h.name)
        .filter(|n| set.contains(n))
        .cloned()
        .collect()
}

/// `rw` / `ro` / `none` for the group bits of an octal mode (`2770` → `rw`).
fn access_from_mode(mode: &str) -> &'static str {
    let digits: Vec<u32> = mode.chars().filter_map(|c| c.to_digit(8)).collect();
    if digits.len() < 3 {
        return "none";
    }
    let group = digits[digits.len() - 2];
    if group & 2 != 0 {
        "rw"
    } else if group & 4 != 0 {
        "ro"
    } else {
        "none"
    }
}

fn access_from_perms(perms: &str) -> &'static str {
    if perms.contains('w') {
        "rw"
    } else if perms.contains('r') {
        "ro"
    } else {
        "none"
    }
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}

/// Security groups created by the team wizard (`team-<slug>`).
pub const TEAM_PREFIX: &str = "team-";

/// Every AD group name the policy mentions.
pub fn referenced_groups(policy: &PolicyFile) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for rules in policy.access_policy.values().flatten() {
        out.extend(rules.login_groups.iter().cloned());
        out.extend(rules.sudo.iter().map(|r| r.group.clone()));
        for d in &rules.directories {
            out.insert(d.group.clone());
            out.extend(d.acl.iter().map(|a| a.group.clone()));
        }
    }
    out
}

/// Hosts whose effective policy lists `group` as a login group (inventory
/// order). These are the hosts whose `ad_access_filter` names the group's DN
/// and must be re-applied when the group is moved or renamed.
pub fn login_group_hosts(policy: &PolicyFile, inv: &Inventory, group: &str) -> Vec<String> {
    inv.hosts
        .iter()
        .filter(|h| {
            crate::policy::effective(policy, &h.groups)
                .map(|e| e.login_groups.iter().any(|g| g == group))
                .unwrap_or(false)
        })
        .map(|h| h.name.clone())
        .collect()
}

/// Every login group of the policy; each once, in policy order.
pub fn login_groups(policy: &PolicyFile) -> Vec<String> {
    let mut out = Vec::new();
    for rules in policy.access_policy.values().flatten() {
        for g in &rules.login_groups {
            push_unique(&mut out, g.clone());
        }
    }
    out
}

/// The policy's login groups that live in `ou_rel` or below it (the objects
/// listing of the Organization page). Renaming or moving that OU changes
/// their DNs.
pub fn login_groups_in_ou(policy: &PolicyFile, objects: &[OrgObject], ou_rel: &str) -> Vec<String> {
    let rel = ou_rel.to_ascii_lowercase();
    let suffix = format!(",{rel}");
    let wanted = login_groups(policy);
    let mut out = Vec::new();
    for o in objects {
        if o.kind != ObjectKind::Group {
            continue;
        }
        let ou = o.ou.to_ascii_lowercase();
        if (ou == rel || ou.ends_with(&suffix))
            && wanted.iter().any(|g| g.eq_ignore_ascii_case(&o.name))
        {
            push_unique(&mut out, o.name.clone());
        }
    }
    out
}

/// Build the report for every group that matters: referenced by the policy,
/// named `linux-*` in AD, or carrying an adctl role.
pub fn compute(
    policy: &PolicyFile,
    inv: &Inventory,
    dir: &Directory,
    roles: RoleGroups<'_>,
    policy_path: &str,
) -> PermissionsReport {
    let mut names = referenced_groups(policy);
    names.extend(
        dir.groups
            .iter()
            .filter(|g| {
                !g.kind.is_distribution()
                    && (g.name.starts_with(LINUX_PREFIX) || g.name.starts_with(TEAM_PREFIX))
            })
            .map(|g| g.name.clone()),
    );
    names.insert(roles.admin.to_string());
    names.insert(roles.viewer.to_string());

    let hosts_by_group: BTreeMap<&str, Vec<String>> = policy
        .access_policy
        .keys()
        .map(|g| (g.as_str(), hosts_for(inv, g)))
        .collect();

    let groups = names
        .iter()
        .map(|name| group_view(name, policy, inv, dir, roles, &hosts_by_group))
        .collect();

    PermissionsReport {
        policy_path: policy_path.to_string(),
        admin_group: roles.admin.to_string(),
        viewer_group: roles.viewer.to_string(),
        groups,
        notes: vec![
            "AD stores who is in a group; access_policy.yml stores what a group may do and on which inventory group of hosts. A host receives the union of the rules of every inventory group it belongs to.".into(),
            format!("{} (and all) stand for every managed host; the other keys are host groups from the inventory.", crate::inventory::CLIENTS_GROUP),
            "Domain Admins have no Linux rights unless listed here: nothing is granted implicitly, sudo rules come only from this policy.".into(),
            "Membership changes (Groups page) take effect on the hosts within the SSSD cache window without an Ansible run; policy changes need Apply + commit on the Policy page.".into(),
        ],
    }
}

fn group_view(
    name: &str,
    policy: &PolicyFile,
    inv: &Inventory,
    dir: &Directory,
    roles: RoleGroups<'_>,
    hosts_by_group: &BTreeMap<&str, Vec<String>>,
) -> GroupPermissions {
    let ad = dir.groups.iter().find(|g| g.name == name);
    let is_group = |n: &str| dir.groups.iter().any(|g| g.name == n);
    let is_user = |n: &str| dir.users.iter().any(|u| u.name == n);

    let mut members: Vec<MemberRef> = Vec::new();
    if let Some(g) = ad {
        for m in &g.members {
            let kind = if is_user(m) {
                MemberKind::User
            } else if is_group(m) {
                MemberKind::Group
            } else {
                MemberKind::Other
            };
            members.push(MemberRef {
                name: m.clone(),
                kind,
            });
        }
        // users whose primary group this is are members too (not in `member`)
        for u in dir.users.iter().filter(|u| u.gid == g.gid) {
            if !members.iter().any(|m| m.name == u.name) {
                members.push(MemberRef {
                    name: u.name.clone(),
                    kind: MemberKind::User,
                });
            }
        }
        members.sort_by(|a, b| a.name.cmp(&b.name));
    }
    let nested_groups: Vec<String> = members
        .iter()
        .filter(|m| m.kind == MemberKind::Group)
        .map(|m| m.name.clone())
        .collect();
    let member_of: Vec<String> = dir
        .groups
        .iter()
        .filter(|g| g.members.iter().any(|m| m == name))
        .map(|g| g.name.clone())
        .collect();

    let mut login = Vec::new();
    let mut sudo = Vec::new();
    let mut directories = Vec::new();
    let mut sources = Vec::new();
    let empty = GroupRules::default();
    for (ig, rules) in &policy.access_policy {
        let rules = rules.as_ref().unwrap_or(&empty);
        let hosts = hosts_by_group.get(ig.as_str()).cloned().unwrap_or_default();
        if rules.login_groups.iter().any(|g| g == name) {
            let source = format!("access_policy.{ig}.login_groups");
            push_unique(&mut sources, source.clone());
            login.push(LoginGrant {
                inventory_group: ig.clone(),
                all_clients: is_all_clients(ig),
                hosts: hosts.clone(),
                source,
            });
        }
        for (i, r) in rules.sudo.iter().enumerate() {
            if r.group != name {
                continue;
            }
            let source = format!("access_policy.{ig}.sudo[{i}]");
            push_unique(&mut sources, source.clone());
            sudo.push(SudoGrant {
                inventory_group: ig.clone(),
                runas: r.runas.clone().unwrap_or_else(|| "root".into()),
                nopasswd: r.nopasswd.unwrap_or(false),
                full: r.commands.iter().any(|c| c == "ALL"),
                commands: r.commands.clone(),
                hosts: hosts.clone(),
                source,
            });
        }
        for (i, d) in rules.directories.iter().enumerate() {
            let owning = d.group == name;
            let acl = d.acl.iter().enumerate().find(|(_, a)| a.group == name);
            if !owning && acl.is_none() {
                continue;
            }
            let dir_source = format!("access_policy.{ig}.directories[{i}]");
            let mode = d
                .mode
                .as_ref()
                .map(scalar_to_string)
                .unwrap_or_else(|| "2770".to_string());
            let source = match acl {
                Some((j, _)) => {
                    if owning {
                        push_unique(&mut sources, dir_source.clone());
                    }
                    let s = format!("{dir_source}.acl[{j}]");
                    push_unique(&mut sources, s.clone());
                    s
                }
                None => {
                    push_unique(&mut sources, dir_source.clone());
                    dir_source
                }
            };
            let acl_perms = acl.map(|(_, a)| a.perms.clone());
            let access = match &acl_perms {
                Some(p) => access_from_perms(p),
                None => access_from_mode(&mode),
            };
            directories.push(DirectoryGrant {
                inventory_group: ig.clone(),
                path: d.path.trim_end_matches('/').to_string(),
                owner: d.owner.clone().unwrap_or_else(|| "root".into()),
                group: d.group.clone(),
                mode,
                owning_group: owning,
                acl_perms,
                default_acl: d.default_acl.unwrap_or(true),
                access: access.to_string(),
                hosts: hosts.clone(),
                source,
            });
        }
    }

    let role = if name == roles.admin {
        Some(Role::Admin)
    } else if name == roles.viewer {
        Some(Role::Viewer)
    } else {
        None
    };
    let referenced_in_policy = !login.is_empty() || !sudo.is_empty() || !directories.is_empty();
    let login_lists: Vec<&[String]> = login.iter().map(|l| l.hosts.as_slice()).collect();
    let login_hosts = union_hosts(inv, &login_lists);
    let sudo_level = if sudo.iter().any(|s| s.full) {
        SudoLevel::Full
    } else if sudo.is_empty() {
        SudoLevel::None
    } else {
        SudoLevel::Limited
    };

    let mut notes = Vec::new();
    if ad.is_none() {
        notes.push(format!(
            "Referenced by the policy but there is no POSIX group named {name} in AD. The rule has no effect until the group exists (Groups page, or adposix group ensure {name})."
        ));
    }
    match role {
        Some(Role::Admin) => notes.push(
            "adctl role: members may log in to adctl with read-write access. This is an adctl permission only; it grants nothing on Linux hosts unless the group is also listed in the policy.".into(),
        ),
        Some(Role::Viewer) => notes.push(
            "adctl role: members may log in to adctl read-only. This is an adctl permission only; it grants nothing on Linux hosts unless the group is also listed in the policy.".into(),
        ),
        None => {}
    }
    if ad.is_some() && !referenced_in_policy && role.is_none() {
        notes.push(
            "Grants nothing on Linux hosts: not referenced in access_policy.yml. Members can only log in to a host if another group they belong to is a login group there.".into(),
        );
    }
    if !login.is_empty() && sudo_level == SudoLevel::None && directories.is_empty() {
        notes.push("Login only: no sudo and no directory rule names this group.".into());
    }
    if login.is_empty() && (!sudo.is_empty() || !directories.is_empty()) {
        notes.push(
            "Not a login group: members still need a login group for the same hosts before they can use these sudo or directory rights.".into(),
        );
    }
    let distribution_list = ad.is_some_and(|g| g.kind.is_distribution());
    if distribution_list {
        notes.push(if referenced_in_policy {
            "Distribution list referenced by the policy: this is an error. A distribution list has no gidNumber and is not part of a login token, so the rules naming it have no effect. Use a security group, or convert this list on the Groups page.".to_string()
        } else {
            "Distribution list: delivers mail only (when a mail system reads the directory). It grants nothing on Linux hosts and cannot be used in the access policy.".to_string()
        });
    }
    if !nested_groups.is_empty() {
        notes.push(
            "Contains nested groups. SSSD resolves nesting, but every level must be POSIX-enabled (adposix audit flags the rest).".into(),
        );
    }

    GroupPermissions {
        name: name.to_string(),
        gid: ad.map(|g| g.gid),
        in_ad: ad.is_some(),
        description: ad.map(|g| g.description.clone()).unwrap_or_default(),
        members,
        nested_groups,
        member_of,
        referenced_in_policy,
        login,
        sudo,
        directories,
        role,
        login_hosts,
        sudo_level,
        sources,
        notes,
        distribution_list,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{effective, PolicyDocument};

    const EXAMPLE: &str =
        include_str!("../../../ansible/inventories/example/group_vars/all/access_policy.yml");
    const LAB: &str = include_str!("../../../ansible/inventories/lab/hosts.yml");

    const ROLES: RoleGroups<'static> = RoleGroups {
        admin: "linux-identity-admins",
        viewer: "linux-identity-viewers",
    };

    fn group(name: &str, gid: u64, members: &[&str]) -> Group {
        Group {
            name: name.into(),
            gid,
            members: members.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn user(name: &str, uid: u64, gid: u64) -> User {
        User {
            name: name.into(),
            uid,
            gid,
            home: format!("/home/{name}"),
            shell: "/bin/bash".into(),
            enabled: true,
            groups: vec![],
            ..Default::default()
        }
    }

    /// The lab directory as `adlist.py` reports it (POSIX groups only).
    fn lab_directory() -> Directory {
        Directory {
            users: vec![
                user("alice", 200000, 200000),
                user("bob", 200001, 200000),
                user("carol", 200002, 200000),
                user("dave", 200003, 200000),
                user("erin", 200004, 200000),
            ],
            groups: vec![
                group("linux-users", 200000, &[]),
                group("linux-login-all", 200001, &["dave"]),
                group(
                    "linux-login-production",
                    200002,
                    &["alice", "bob", "carol", "linux-admins-production"],
                ),
                group("linux-admins-production", 200003, &["alice"]),
                group("linux-app-readers", 200004, &["carol"]),
                group("linux-app-writers", 200005, &["bob"]),
                group("linux-identity-admins", 200006, &["alice"]),
                group("linux-identity-viewers", 200007, &["carol"]),
                group("sales", 200008, &["erin"]),
            ],
            contacts: vec![],
        }
    }

    fn report() -> PermissionsReport {
        let policy = PolicyDocument::parse(EXAMPLE).unwrap().policy;
        let inv = Inventory::parse(LAB).unwrap();
        compute(&policy, &inv, &lab_directory(), ROLES, "access_policy.yml")
    }

    fn get<'a>(r: &'a PermissionsReport, name: &str) -> &'a GroupPermissions {
        r.groups
            .iter()
            .find(|g| g.name == name)
            .unwrap_or_else(|| panic!("{name} missing from report"))
    }

    #[test]
    fn selects_the_groups_that_matter() {
        let r = report();
        let names: Vec<&str> = r.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "linux-admins-production",
                "linux-app-readers",
                "linux-app-writers",
                "linux-identity-admins",
                "linux-identity-viewers",
                "linux-login-all",
                "linux-login-production",
                "linux-users",
            ],
            "policy groups + linux-* + role groups, sorted; `sales` left out"
        );
        assert!(r.notes.iter().any(|n| n.contains("Domain Admins")));
    }

    #[test]
    fn admins_production_has_full_sudo_on_production_only() {
        let r = report();
        let g = get(&r, "linux-admins-production");
        assert_eq!(g.gid, Some(200003));
        assert!(g.in_ad);
        assert_eq!(g.sudo_level, SudoLevel::Full);
        assert_eq!(g.sudo.len(), 1);
        let s = &g.sudo[0];
        assert_eq!(s.inventory_group, "production");
        assert_eq!(s.runas, "ALL");
        assert!(!s.nopasswd);
        assert!(s.full);
        assert_eq!(s.commands, vec!["ALL"]);
        assert_eq!(s.hosts, vec!["client1", "client2"]);
        assert_eq!(s.source, "access_policy.production.sudo[0]");
        assert!(g.login.is_empty(), "not a login group by itself");
        assert!(g.login_hosts.is_empty());
        assert!(g.directories.is_empty());
        assert_eq!(g.sources, vec!["access_policy.production.sudo[0]"]);
        assert_eq!(g.member_of, vec!["linux-login-production"]);
        assert!(g.notes.iter().any(|n| n.contains("Not a login group")));
        assert_eq!(g.role, None);
    }

    #[test]
    fn login_all_is_granted_via_linux_clients_and_directly() {
        let r = report();
        let g = get(&r, "linux-login-all");
        assert_eq!(g.login.len(), 2);
        assert_eq!(g.login[0].inventory_group, "linux_clients");
        assert!(g.login[0].all_clients);
        assert_eq!(g.login[0].hosts, vec!["client1", "client2", "client3"]);
        assert_eq!(g.login[1].inventory_group, "staging");
        assert!(!g.login[1].all_clients);
        assert_eq!(g.login[1].hosts, vec!["client3"]);
        assert_eq!(g.login_hosts, vec!["client1", "client2", "client3"]);
        assert_eq!(g.sudo_level, SudoLevel::None);
        assert!(g.notes.iter().any(|n| n.starts_with("Login only")));
        assert_eq!(
            g.members,
            vec![MemberRef {
                name: "dave".into(),
                kind: MemberKind::User
            }]
        );

        let p = get(&r, "linux-login-production");
        assert_eq!(p.login_hosts, vec!["client1", "client2"]);
        assert_eq!(p.nested_groups, vec!["linux-admins-production"]);
        assert!(p.notes.iter().any(|n| n.contains("nested")));
        assert_eq!(p.members.len(), 4);
        assert!(p
            .members
            .iter()
            .any(|m| m.name == "linux-admins-production" && m.kind == MemberKind::Group));
    }

    #[test]
    fn directory_rights_from_acl_and_owning_group() {
        let r = report();
        let readers = get(&r, "linux-app-readers");
        assert_eq!(readers.directories.len(), 1);
        let d = &readers.directories[0];
        assert_eq!(d.path, "/srv/app");
        assert_eq!(
            (d.owner.as_str(), d.group.as_str(), d.mode.as_str()),
            ("root", "linux-app-writers", "2770")
        );
        assert!(!d.owning_group);
        assert_eq!(d.acl_perms.as_deref(), Some("rx"));
        assert!(d.default_acl);
        assert_eq!(d.access, "ro");
        assert_eq!(d.hosts, vec!["client1", "client2"]);
        assert_eq!(d.source, "access_policy.production.directories[0].acl[1]");
        assert_eq!(
            readers.sources,
            vec!["access_policy.production.directories[0].acl[1]"]
        );

        let writers = get(&r, "linux-app-writers");
        assert_eq!(writers.sudo_level, SudoLevel::Limited);
        assert_eq!(writers.sudo[0].commands.len(), 2);
        assert!(!writers.sudo[0].full);
        let d = &writers.directories[0];
        assert!(d.owning_group);
        assert_eq!(d.acl_perms.as_deref(), Some("rwx"));
        assert_eq!(d.access, "rw");
        assert_eq!(
            writers.sources,
            vec![
                "access_policy.production.sudo[1]",
                "access_policy.production.directories[0]",
                "access_policy.production.directories[0].acl[0]",
            ]
        );
    }

    #[test]
    fn roles_primary_group_and_unreferenced_groups() {
        let r = report();
        let admins = get(&r, "linux-identity-admins");
        assert_eq!(admins.role, Some(Role::Admin));
        assert!(!admins.referenced_in_policy);
        assert!(admins.notes.iter().any(|n| n.contains("read-write")));
        assert_eq!(get(&r, "linux-identity-viewers").role, Some(Role::Viewer));

        // linux-users has no `member` values; its members are the users whose
        // primary gid it is
        let users = get(&r, "linux-users");
        assert_eq!(users.members.len(), 5);
        assert!(users.members.iter().all(|m| m.kind == MemberKind::User));
        assert!(users.notes.iter().any(|n| n.starts_with("Grants nothing")));
        assert_eq!(users.sudo_level, SudoLevel::None);
    }

    #[test]
    fn group_missing_in_ad_is_flagged() {
        let mut policy = PolicyDocument::parse(EXAMPLE).unwrap().policy;
        policy
            .access_policy
            .get_mut("staging")
            .unwrap()
            .as_mut()
            .unwrap()
            .login_groups
            .push("linux-ghost".into());
        let inv = Inventory::parse(LAB).unwrap();
        let r = compute(&policy, &inv, &lab_directory(), ROLES, "p.yml");
        let g = get(&r, "linux-ghost");
        assert!(!g.in_ad);
        assert_eq!(g.gid, None);
        assert_eq!(g.login_hosts, vec!["client3"]);
        assert!(g.notes.iter().any(|n| n.contains("no POSIX group")));
        assert!(g.members.is_empty());
    }

    #[test]
    fn hosts_and_ous_of_login_groups() {
        use crate::inventory::InventoryHost;
        let policy: PolicyFile = serde_yaml::from_str(
            "access_policy:\n  linux_clients:\n    login_groups: [linux-login-all]\n  production:\n    login_groups: [linux-login-production]\n    sudo:\n      - group: linux-admins-production\n        commands: [ALL]\n",
        )
        .unwrap();
        let inv = Inventory {
            hosts: vec![
                InventoryHost {
                    name: "app1".into(),
                    groups: vec!["linux_clients".into(), "production".into()],
                    vars: Default::default(),
                },
                InventoryHost {
                    name: "stg1".into(),
                    groups: vec!["linux_clients".into(), "staging".into()],
                    vars: Default::default(),
                },
            ],
            groups: vec![
                "linux_clients".into(),
                "production".into(),
                "staging".into(),
            ],
            group_vars: Default::default(),
        };
        assert_eq!(
            login_group_hosts(&policy, &inv, "linux-login-all"),
            vec!["app1", "stg1"]
        );
        assert_eq!(
            login_group_hosts(&policy, &inv, "linux-login-production"),
            vec!["app1"]
        );
        assert!(
            login_group_hosts(&policy, &inv, "linux-admins-production").is_empty(),
            "sudo groups are not login groups"
        );
        assert_eq!(
            login_groups(&policy),
            vec!["linux-login-all", "linux-login-production"]
        );
        let obj = |name: &str, kind: ObjectKind, ou: &str| OrgObject {
            name: name.into(),
            kind,
            ou: ou.into(),
            description: String::new(),
            system: false,
        };
        let objects = vec![
            obj("linux-login-all", ObjectKind::Group, "OU=Groups,OU=Linux"),
            obj(
                "linux-login-production",
                ObjectKind::Group,
                "OU=Prod,OU=Groups,OU=Linux",
            ),
            obj(
                "linux-admins-production",
                ObjectKind::Group,
                "OU=Groups,OU=Linux",
            ),
            obj("alice", ObjectKind::User, "OU=Groups,OU=Linux"),
            obj("linux-login-staging", ObjectKind::Group, "OU=Other"),
        ];
        assert_eq!(
            login_groups_in_ou(&policy, &objects, "OU=Groups,OU=Linux"),
            vec!["linux-login-all", "linux-login-production"]
        );
        assert_eq!(
            login_groups_in_ou(&policy, &objects, "ou=prod,ou=groups,ou=linux"),
            vec!["linux-login-production"]
        );
        assert!(login_groups_in_ou(&policy, &objects, "OU=Linux").len() == 2);
        assert!(
            login_groups_in_ou(&policy, &objects, "OU=Other").is_empty(),
            "not a login group"
        );
    }

    #[test]
    fn mode_and_perms_to_access() {
        assert_eq!(access_from_mode("2770"), "rw");
        assert_eq!(access_from_mode("0750"), "ro");
        assert_eq!(access_from_mode("750"), "ro");
        assert_eq!(access_from_mode("700"), "none");
        assert_eq!(access_from_mode("junk"), "none");
        assert_eq!(access_from_perms("rx"), "ro");
        assert_eq!(access_from_perms("rwx"), "rw");
        assert_eq!(access_from_perms("x"), "none");
    }

    /// The per-group view must agree with the per-host effective policy for
    /// every (host, group) pair: login, sudo rules and directory ACLs.
    #[test]
    fn consistent_with_effective_policy() {
        let docs = [
            EXAMPLE.to_string(),
            // a second policy with `all`, a null section and an extra host group
            "access_policy:\n  all:\n    login_groups: [linux-login-all]\n    directories:\n      - path: /srv/shared\n        group: linux-users\n        mode: '0750'\n        acl: [{group: linux-app-readers, perms: rx}]\n        default_acl: false\n  production:\n    sudo:\n      - group: linux-app-writers\n        runas: app\n        nopasswd: true\n        commands: [/usr/bin/systemctl restart app.service]\n  staging:\n".to_string(),
        ];
        let inventories = [
            LAB.to_string(),
            "all:\n  children:\n    samba_dcs:\n      hosts:\n        dc1:\n    linux_clients:\n      children:\n        production:\n          hosts:\n            web1:\n            web2:\n        staging:\n          hosts:\n            stage1:\n        batch:\n          hosts:\n            b1:\n".to_string(),
        ];
        for yaml in &docs {
            let policy: PolicyFile = serde_yaml::from_str(yaml).unwrap();
            for inv_text in &inventories {
                let inv = Inventory::parse(inv_text).unwrap();
                let dir = lab_directory();
                let r = compute(&policy, &inv, &dir, ROLES, "p.yml");
                let mut checked = 0;
                for host in &inv.hosts {
                    let eff = effective(&policy, &host.groups).expect("valid test policy");
                    for g in &r.groups {
                        // login
                        let per_host = eff.login_groups.contains(&g.name);
                        let per_group = g.login_hosts.contains(&host.name);
                        assert_eq!(
                            per_host, per_group,
                            "login of {} on {} differs: effective={per_host} per-group={per_group}",
                            g.name, host.name
                        );
                        // sudo: same multiset of rules for this host
                        let mut from_host: Vec<(String, String, bool, Vec<String>)> = eff
                            .sudo
                            .iter()
                            .filter(|s| s.group == g.name)
                            .map(|s| {
                                (
                                    s.source.clone(),
                                    s.runas.clone(),
                                    s.nopasswd,
                                    s.commands.clone(),
                                )
                            })
                            .collect();
                        let mut from_group: Vec<(String, String, bool, Vec<String>)> = g
                            .sudo
                            .iter()
                            .filter(|s| s.hosts.contains(&host.name))
                            .map(|s| {
                                (
                                    s.inventory_group.clone(),
                                    s.runas.clone(),
                                    s.nopasswd,
                                    s.commands.clone(),
                                )
                            })
                            .collect();
                        from_host.sort();
                        from_group.sort();
                        assert_eq!(from_host, from_group, "sudo of {} on {}", g.name, host.name);
                        // directories: (path, acl perms or owning) for this host
                        let mut from_host: Vec<(String, Option<String>, bool)> = eff
                            .directories
                            .iter()
                            .filter(|d| {
                                d.group == g.name || d.acl.iter().any(|a| a.group == g.name)
                            })
                            .map(|d| {
                                (
                                    d.path.clone(),
                                    d.acl
                                        .iter()
                                        .find(|a| a.group == g.name)
                                        .map(|a| a.perms.clone()),
                                    d.group == g.name,
                                )
                            })
                            .collect();
                        let mut from_group: Vec<(String, Option<String>, bool)> = g
                            .directories
                            .iter()
                            .filter(|d| d.hosts.contains(&host.name))
                            .map(|d| (d.path.clone(), d.acl_perms.clone(), d.owning_group))
                            .collect();
                        from_host.sort();
                        from_group.sort();
                        assert_eq!(
                            from_host, from_group,
                            "directories of {} on {}",
                            g.name, host.name
                        );
                        checked += 1;
                    }
                }
                assert!(checked >= 8, "pairs checked: {checked}");
            }
        }
    }
}
