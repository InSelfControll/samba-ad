//! Teams: an OU, a security group `team-<slug>` (POSIX gid), an optional
//! distribution list `dl-<slug>` and a manager, created together by the
//! wizard. AD is the only store: a team is an OU carrying the marker
//! `adminDescription: adctl-team:<slug>`; its groups are found by name.

use adctl_core::dn;
use adctl_core::validate;
use adctl_core::{
    CreateGroupRequest, CreateTeamRequest, Directory, GroupKind, GroupScope, MoveObjectsRequest,
    ObjectKind, Ok as OkOut, Organization, RemoveTeamRequest, Team, TeamsView,
};

use crate::auth::CurrentUser;
use crate::errors::AppError;
use crate::state::SharedState;
use crate::{ad, org};

pub fn group_name(slug: &str) -> String {
    format!("team-{slug}")
}

pub fn list_name(slug: &str) -> String {
    format!("dl-{slug}")
}

/// Assemble the teams from the organisation and the directory listing.
pub fn assemble(org: &Organization, dir: &Directory) -> Vec<Team> {
    let mut teams: Vec<Team> = org
        .ous
        .iter()
        .filter_map(|ou| {
            let slug = ou.team.clone()?;
            Some(Team {
                name: ou.name.clone(),
                ou: ou.rel.clone(),
                description: ou.description.clone(),
                group: dir
                    .groups
                    .iter()
                    .find(|g| g.name == group_name(&slug))
                    .cloned(),
                list: dir
                    .groups
                    .iter()
                    .find(|g| g.name == list_name(&slug) && g.kind.is_distribution())
                    .cloned(),
                manager: ou.managed_by.clone(),
                contents: org
                    .objects
                    .iter()
                    .filter(|o| dn::same_rel_dn(&o.ou, &ou.rel))
                    .cloned()
                    .collect(),
                slug,
            })
        })
        .collect();
    teams.sort_by_key(|a| a.name.to_lowercase());
    teams
}

pub async fn view(state: &SharedState) -> Result<TeamsView, AppError> {
    let (org, dir) = futures::join!(org::load(state), ad::list(state));
    Ok(TeamsView {
        teams: assemble(&org?, &dir?),
        default_parent: state.config.teams_ou.clone(),
        mail_domain: state.config.mail_domain().to_string(),
    })
}

pub async fn get(state: &SharedState, slug: &str) -> Result<Team, AppError> {
    if !validate::is_slug(slug) {
        return Err(AppError::NotFound(format!("no such team {slug:?}")));
    }
    view(state)
        .await?
        .teams
        .into_iter()
        .find(|t| t.slug == slug)
        .ok_or_else(|| AppError::NotFound(format!("no team {slug}")))
}

fn audit<T>(
    state: &SharedState,
    user: &CurrentUser,
    action: &str,
    target: &str,
    res: &Result<T, AppError>,
    detail: &str,
) {
    let (result, detail) = match res {
        Ok(_) => ("ok", detail.to_string()),
        Err(e) => ("error", format!("{e}; done so far: {detail}")),
    };
    state
        .audit
        .record(&user.username, &user.ip, action, target, result, &detail);
}

/// The wizard. Steps are idempotent where AD allows; when a later step
/// fails the error says what already exists so the admin can finish or
/// remove the team.
pub async fn create(
    state: &SharedState,
    user: &CurrentUser,
    req: &CreateTeamRequest,
) -> Result<(Team, Vec<String>), AppError> {
    let mut done: Vec<String> = Vec::new();
    let name = req.name.trim().to_string();
    let slug = req
        .slug
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| validate::slugify(&name));
    let res = create_inner(state, user, req, &name, &slug, &mut done).await;
    audit(state, user, "team.create", &slug, &res, &done.join("; "));
    match res {
        Ok(()) => Ok((get(state, &slug).await?, done)),
        Err(e) => Err(match e {
            AppError::Internal(m) if !done.is_empty() => {
                AppError::Internal(format!("{m} (already done: {})", done.join("; ")))
            }
            AppError::BadRequest(m) if !done.is_empty() => {
                AppError::BadRequest(format!("{m} (already done: {})", done.join("; ")))
            }
            other => other,
        }),
    }
}

async fn create_inner(
    state: &SharedState,
    user: &CurrentUser,
    req: &CreateTeamRequest,
    name: &str,
    slug: &str,
    done: &mut Vec<String>,
) -> Result<(), AppError> {
    validate::ou_name(name)?;
    validate::slug(slug)?;
    validate::short_text(&req.description, "description")?;
    let manager = req.manager.as_deref().map(str::trim).unwrap_or_default();
    if !manager.is_empty() {
        validate::posix_name(manager, "manager")?;
    }
    let mut members: Vec<&str> = Vec::new();
    for m in &req.members {
        let m = m.trim();
        if m.is_empty() {
            continue;
        }
        validate::posix_name(m, "member")?;
        if !members.contains(&m) {
            members.push(m);
        }
    }
    let mail = format!("{slug}@{}", state.config.mail_domain());
    if req.create_list {
        validate::mail(&mail)?;
    }
    let parent = match req
        .parent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(p) => validate::container_path(p)?,
        None => validate::container_path(&state.config.teams_ou)?,
    };
    let rel = dn::child_rel_dn("OU", name, &parent)?;
    let group = group_name(slug);
    let list = list_name(slug);

    // nothing may exist yet: check before the first write
    let (organization, dir) = futures::join!(org::load(state), ad::list(state));
    let (organization, dir) = (organization?, dir?);
    if organization
        .ous
        .iter()
        .any(|o| o.team.as_deref() == Some(slug))
    {
        return Err(AppError::Conflict(format!(
            "a team with the slug {slug} already exists"
        )));
    }
    if organization.ou(&rel).is_some() {
        return Err(AppError::Conflict(format!("{rel} already exists")));
    }
    for n in [&group, &list] {
        if organization
            .objects
            .iter()
            .any(|o| o.name.eq_ignore_ascii_case(n))
            && (n == &group || req.create_list)
        {
            return Err(AppError::Conflict(format!(
                "an object named {n} already exists"
            )));
        }
    }
    for m in members
        .iter()
        .chain((!manager.is_empty()).then_some(&manager))
    {
        if !dir.users.iter().any(|u| u.name == *m) && !dir.groups.iter().any(|g| g.name == *m) {
            return Err(AppError::BadRequest(format!("no such user or group: {m}")));
        }
    }
    if same_default(&parent, &state.config.teams_ou) && organization.ou(&parent).is_none() {
        let o = org::ensure_plain_ou(state, &parent).await?;
        done.extend(o.messages);
    } else if !parent.is_empty()
        && organization
            .ou(&parent)
            .is_none_or(|o| !o.usable || !o.rel.to_ascii_uppercase().starts_with("OU="))
    {
        return Err(AppError::BadRequest(format!(
            "parent {parent} is not an existing organizational unit"
        )));
    }

    let o = org::create_team_ou(state, &rel, req.description.trim(), slug, manager).await?;
    done.extend(o.messages);
    let greq = CreateGroupRequest {
        name: group.clone(),
        description: format!("Team {name}"),
        kind: GroupKind::Security,
        scope: GroupScope::Global,
        mail: None,
        managed_by: None,
        ou: None,
        new_ou: None,
    };
    let o = ad::create_group(state, &greq, &rel).await?;
    done.extend(o.messages);
    if req.create_list {
        let lreq = CreateGroupRequest {
            name: list.clone(),
            description: format!("Mail for team {name}"),
            kind: GroupKind::Distribution,
            scope: GroupScope::Universal,
            mail: Some(mail),
            managed_by: (!manager.is_empty()).then(|| manager.to_string()),
            ou: None,
            new_ou: None,
        };
        let o = org::create_list(state, &lreq, &rel).await?;
        done.extend(o.messages);
        // the list delivers to the team group, so membership is kept once
        let o = ad::member(state, &list, &group, true).await?;
        done.extend(o.messages);
    }
    for m in members {
        let o = ad::member(state, &group, m, true).await?;
        done.extend(o.messages);
    }
    let _ = user;
    Ok(())
}

fn same_default(a: &str, b: &str) -> bool {
    dn::same_rel_dn(a, b)
}

/// Remove a team. Only empty structures are deleted: members must be gone
/// (or `remove_members`), other objects in the OU must be moved out first
/// (or `move_contents_to`), and the group must not be used in the policy.
pub async fn remove(
    state: &SharedState,
    user: &CurrentUser,
    slug: &str,
    req: &RemoveTeamRequest,
) -> Result<OkOut, AppError> {
    let mut done: Vec<String> = Vec::new();
    let res = remove_inner(state, user, slug, req, &mut done).await;
    audit(state, user, "team.remove", slug, &res, &done.join("; "));
    res.map(|()| OkOut {
        ok: true,
        messages: done,
        changed: true,
    })
}

async fn remove_inner(
    state: &SharedState,
    user: &CurrentUser,
    slug: &str,
    req: &RemoveTeamRequest,
    done: &mut Vec<String>,
) -> Result<(), AppError> {
    let team = get(state, slug).await?;
    let group = group_name(slug);
    let list = list_name(slug);
    let doc = crate::files::load_policy(state)?;
    if adctl_core::permissions::referenced_groups(&doc.policy).contains(&group) {
        return Err(AppError::Conflict(format!(
            "{group} is referenced in the access policy; remove it from the policy (and apply) before removing the team"
        )));
    }
    let members: Vec<String> = team
        .group
        .as_ref()
        .map(|g| g.members.clone())
        .unwrap_or_default();
    if !members.is_empty() && !req.remove_members {
        return Err(AppError::Conflict(format!(
            "team {} still has {} member(s) ({}); remove them first or confirm removing the memberships",
            team.name,
            members.len(),
            members.join(", ")
        )));
    }
    let others: Vec<_> = team
        .contents
        .iter()
        .filter(|o| !(o.kind == ObjectKind::Group && (o.name == group || o.name == list)))
        .collect();
    let organization = org::load(state).await?;
    let sub_ous = organization
        .ou(&team.ou)
        .map(|o| o.counts.ous + o.counts.other)
        .unwrap_or(0);
    if sub_ous > 0 {
        return Err(AppError::Conflict(format!(
            "{} contains {sub_ous} sub-OU(s) or other objects; move or delete them on the Organization page first",
            team.ou
        )));
    }
    if !others.is_empty() {
        let Some(target) = req
            .move_contents_to
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(AppError::Conflict(format!(
                "{} still contains {} other object(s) ({}); choose an OU to move them to first",
                team.ou,
                others.len(),
                others
                    .iter()
                    .map(|o| o.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        };
        if dn::is_within(target, &team.ou) {
            return Err(AppError::BadRequest(
                "the accounts must move to an OU outside the team".into(),
            ));
        }
        for kind in [ObjectKind::User, ObjectKind::Group, ObjectKind::Computer] {
            let names: Vec<String> = others
                .iter()
                .filter(|o| o.kind == kind)
                .map(|o| o.name.clone())
                .collect();
            if names.is_empty() {
                continue;
            }
            let o = org::move_objects(
                state,
                user,
                &MoveObjectsRequest {
                    kind,
                    names,
                    target: target.to_string(),
                    new_ou: None,
                },
            )
            .await?;
            done.extend(o.messages);
        }
    }
    if team.list.is_some() {
        done.extend(org::delete_group(state, &list, true).await?.messages);
    }
    if team.group.is_some() {
        done.extend(
            org::delete_group(state, &group, req.remove_members)
                .await?
                .messages,
        );
    }
    done.extend(org::delete_ou(state, user, &team.ou).await?.messages);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use adctl_core::{ContainerKind, Group, ObjectCounts, OrgObject, OrgUnit, OuDefaults};

    fn ou(rel: &str, team: Option<&str>) -> OrgUnit {
        OrgUnit {
            rel: rel.into(),
            name: dn::leaf_name(rel).unwrap(),
            kind: ContainerKind::Ou,
            description: String::new(),
            system: false,
            protected: false,
            counts: ObjectCounts::default(),
            gp_links: vec![],
            block_inheritance: false,
            join_delegations: vec![],
            team: team.map(str::to_string),
            managed_by: "alice".into(),
            usable: true,
        }
    }

    #[test]
    fn teams_are_assembled_from_marked_ous() {
        let org = Organization {
            base_dn: "DC=x".into(),
            domain: "x".into(),
            ous: vec![
                ou("OU=Teams", None),
                ou("OU=Front Office,OU=Teams", Some("front-office")),
                ou("OU=Alpha,OU=Teams", Some("alpha")),
            ],
            objects: vec![
                OrgObject {
                    name: "team-alpha".into(),
                    kind: ObjectKind::Group,
                    ou: "OU=Alpha,OU=Teams".into(),
                    description: String::new(),
                    system: false,
                },
                OrgObject {
                    name: "zed".into(),
                    kind: ObjectKind::User,
                    ou: "ou=alpha,ou=teams".into(),
                    description: String::new(),
                    system: false,
                },
            ],
            gpos: vec![],
            domain_links: vec![],
            defaults: OuDefaults::default(),
        };
        let dir = Directory {
            users: vec![],
            groups: vec![
                Group {
                    name: "team-alpha".into(),
                    gid: 200100,
                    members: vec!["zed".into()],
                    ..Default::default()
                },
                Group {
                    name: "dl-alpha".into(),
                    kind: GroupKind::Distribution,
                    mail: "alpha@x".into(),
                    ..Default::default()
                },
                // a security group that merely has the list's name is not the list
                Group {
                    name: "dl-front-office".into(),
                    gid: 5,
                    ..Default::default()
                },
            ],
            contacts: vec![],
        };
        let teams = assemble(&org, &dir);
        assert_eq!(teams.len(), 2);
        assert_eq!(teams[0].slug, "alpha");
        assert_eq!(teams[0].group.as_ref().unwrap().gid, 200100);
        assert_eq!(teams[0].list.as_ref().unwrap().mail, "alpha@x");
        assert_eq!(teams[0].contents.len(), 2);
        assert_eq!(teams[0].manager, "alice");
        assert_eq!(teams[1].name, "Front Office");
        assert!(teams[1].group.is_none() && teams[1].list.is_none());
        assert_eq!(group_name("it"), "team-it");
        assert_eq!(list_name("it"), "dl-it");
    }
}
