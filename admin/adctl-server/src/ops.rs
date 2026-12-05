//! Mutations shared by the HTML forms and the JSON API. Every operation here
//! requires an admin, writes an audit record and never logs secrets.

use adctl_core::policy::{AclEntry, DirectoryRule, GroupRules, SudoRule};
use adctl_core::validate;
use adctl_core::{
    AddHostRequest, CreateGroupRequest, CreateUserRequest, JobKind, JobSummary, Ok as OkOut,
    PolicyFile, UpdateUserRequest,
};

use crate::ad;
use crate::auth::CurrentUser;
use crate::errors::AppError;
use crate::files;
use crate::state::SharedState;

fn audited<T>(
    state: &SharedState,
    user: &CurrentUser,
    action: &str,
    target: &str,
    res: Result<T, AppError>,
    detail: impl Fn(&T) -> String,
) -> Result<T, AppError> {
    match &res {
        Ok(v) => state
            .audit
            .record(&user.username, &user.ip, action, target, "ok", &detail(v)),
        Err(e) => state.audit.record(
            &user.username,
            &user.ip,
            action,
            target,
            "error",
            &e.to_string(),
        ),
    }
    res
}

fn msgs(o: &OkOut) -> String {
    o.messages.join("; ")
}

// ----------------------------------------------------------------- identity --

pub async fn create_user(
    state: &SharedState,
    user: &CurrentUser,
    req: &CreateUserRequest,
) -> Result<OkOut, AppError> {
    let res = async {
        adctl_core::validate::posix_name(&req.name, "user name")?;
        adctl_core::validate::password(&req.password)?;
        let (ou, mut notes) = crate::org::resolve_target(
            state,
            user,
            req.ou.as_deref(),
            req.new_ou.as_deref(),
            &state.config.users_ou,
            "",
        )
        .await?;
        if ou.is_empty() {
            return Err(AppError::BadRequest(
                "choose an OU for the user (not the domain root)".into(),
            ));
        }
        let mut out = ad::create_user(state, req, &ou).await?;
        notes.append(&mut out.messages);
        notes.push(format!("in {ou}"));
        out.messages = notes;
        Ok(out)
    }
    .await;
    audited(state, user, "user.create", &req.name, res, msgs)
}

pub async fn set_enabled(
    state: &SharedState,
    user: &CurrentUser,
    name: &str,
    enabled: bool,
) -> Result<OkOut, AppError> {
    let mut res = ad::set_enabled(state, name, enabled).await;
    if let Ok(o) = res.as_mut() {
        if o.changed {
            o.messages.extend(ad::replicate_now(state).await);
        }
    }
    audited(
        state,
        user,
        if enabled {
            "user.enable"
        } else {
            "user.disable"
        },
        name,
        res,
        msgs,
    )
}

pub async fn set_password(
    state: &SharedState,
    user: &CurrentUser,
    name: &str,
    password: &str,
    must_change: bool,
) -> Result<OkOut, AppError> {
    let res = ad::set_password(state, name, password, must_change).await;
    audited(state, user, "user.set_password", name, res, |_| {
        format!("must_change={must_change}")
    })
}

pub async fn update_user(
    state: &SharedState,
    user: &CurrentUser,
    name: &str,
    req: &UpdateUserRequest,
) -> Result<OkOut, AppError> {
    let res = ad::update_user(state, name, req).await;
    audited(state, user, "user.update", name, res, msgs)
}

pub async fn create_group(
    state: &SharedState,
    user: &CurrentUser,
    req: &CreateGroupRequest,
) -> Result<OkOut, AppError> {
    let res = async {
        adctl_core::validate::posix_name(&req.name, "group name")?;
        let (ou, mut notes) = crate::org::resolve_target(
            state,
            user,
            req.ou.as_deref(),
            req.new_ou.as_deref(),
            &state.config.groups_ou,
            "",
        )
        .await?;
        if ou.is_empty() {
            return Err(AppError::BadRequest(
                "choose an OU for the group (not the domain root)".into(),
            ));
        }
        let mut out = match req.kind {
            adctl_core::GroupKind::Security => ad::create_group(state, req, &ou).await?,
            adctl_core::GroupKind::Distribution => crate::org::create_list(state, req, &ou).await?,
        };
        notes.append(&mut out.messages);
        if req.kind == adctl_core::GroupKind::Security {
            notes.push(format!("in {ou}"));
        }
        out.messages = notes;
        Ok(out)
    }
    .await;
    audited(
        state,
        user,
        if req.kind.is_distribution() {
            "list.create"
        } else {
            "group.create"
        },
        &req.name,
        res,
        msgs,
    )
}

pub async fn member(
    state: &SharedState,
    user: &CurrentUser,
    group: &str,
    member: &str,
    add: bool,
) -> Result<OkOut, AppError> {
    // A member name that is a mail contact (and not an account: the name
    // spaces are kept disjoint at creation) takes the contact path.
    let is_contact = adctl_core::validate::is_contact_name(member)
        && ad::list(state)
            .await
            .map(|d| {
                d.contacts.iter().any(|c| c.name == member)
                    && !d.users.iter().any(|u| u.name == member)
                    && !d.groups.iter().any(|g| g.name == member)
            })
            .unwrap_or(false);
    let mut res = if is_contact {
        crate::org::contact_member(state, group, member, add).await
    } else {
        ad::member(state, group, member, add).await
    };
    if let Ok(o) = res.as_mut() {
        if o.changed {
            o.messages.extend(ad::replicate_now(state).await);
        }
    }
    audited(
        state,
        user,
        if add {
            "group.member_add"
        } else {
            "group.member_remove"
        },
        &format!("{group}/{member}"),
        res,
        msgs,
    )
}

// ------------------------------------------------------------------- policy --

/// Names of the distribution lists in AD (they may not appear in the
/// policy). If the directory cannot be read the check is skipped rather than
/// blocking every policy edit while a DC is down.
pub async fn distribution_lists(state: &SharedState) -> std::collections::BTreeSet<String> {
    match ad::list(state).await {
        Ok(dir) => dir
            .groups
            .into_iter()
            .filter(|g| g.kind.is_distribution())
            .map(|g| g.name)
            .collect(),
        Err(e) => {
            tracing::warn!("distribution-list check skipped: {e}");
            Default::default()
        }
    }
}

/// Replace the whole policy (API). Validated; header comments preserved.
pub async fn put_policy(
    state: &SharedState,
    user: &CurrentUser,
    policy: PolicyFile,
) -> Result<(), AppError> {
    let lists = distribution_lists(state).await;
    let _g = state.files_lock.lock().await;
    let res = (|| {
        let mut doc = files::load_policy(state)?;
        doc.policy = policy;
        files::save_policy(state, &doc, &lists)
    })();
    audited(
        state,
        user,
        "policy.replace",
        "access_policy.yml",
        res,
        |_| String::new(),
    )
}

/// Apply `edit` to the parsed policy, validate, write.
pub async fn edit_policy(
    state: &SharedState,
    user: &CurrentUser,
    action: &str,
    target: &str,
    edit: impl FnOnce(&mut PolicyFile) -> Result<(), AppError>,
) -> Result<(), AppError> {
    let lists = distribution_lists(state).await;
    let _g = state.files_lock.lock().await;
    let res = (|| {
        let mut doc = files::load_policy(state)?;
        edit(&mut doc.policy)?;
        files::save_policy(state, &doc, &lists)
    })();
    audited(state, user, action, target, res, |_| String::new())
}

fn section<'a>(p: &'a mut PolicyFile, group: &str) -> Result<&'a mut GroupRules, AppError> {
    match p.access_policy.get_mut(group) {
        Some(slot) => Ok(slot.get_or_insert_with(GroupRules::default)),
        None => Err(AppError::NotFound(format!(
            "no policy section for inventory group {group:?}"
        ))),
    }
}

pub fn parse_list(s: &str) -> Vec<String> {
    s.split(|c: char| c.is_whitespace() || c == ',')
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn parse_lines(s: &str) -> Vec<String> {
    s.lines()
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

/// "group:perms" or "group perms", one per line.
pub fn parse_acl(s: &str) -> Result<Vec<AclEntry>, AppError> {
    parse_lines(s)
        .into_iter()
        .map(|l| {
            let (g, p) = l
                .split_once(':')
                .or_else(|| l.split_once(char::is_whitespace))
                .ok_or_else(|| {
                    AppError::BadRequest(format!("ACL entry {l:?}: expected group:perms"))
                })?;
            Ok(AclEntry {
                group: g.trim().to_string(),
                perms: p.trim().to_string(),
            })
        })
        .collect()
}

pub async fn add_section(
    state: &SharedState,
    user: &CurrentUser,
    group: &str,
    inventory_groups: &[String],
) -> Result<(), AppError> {
    validate::inventory_group(group)?;
    if !inventory_groups.iter().any(|g| g == group) {
        return Err(AppError::BadRequest(format!(
            "{group:?} is not an inventory group"
        )));
    }
    let g = group.to_string();
    edit_policy(state, user, "policy.section_add", group, move |p| {
        if p.access_policy.contains_key(&g) {
            return Err(AppError::Conflict(format!("section {g} already exists")));
        }
        p.access_policy.insert(g, Some(GroupRules::default()));
        Ok(())
    })
    .await
}

pub async fn remove_section(
    state: &SharedState,
    user: &CurrentUser,
    group: &str,
) -> Result<(), AppError> {
    let g = group.to_string();
    edit_policy(state, user, "policy.section_remove", group, move |p| {
        p.access_policy
            .shift_remove(&g)
            .map(|_| ())
            .ok_or_else(|| AppError::NotFound(format!("no section {g}")))
    })
    .await
}

pub async fn set_login_groups(
    state: &SharedState,
    user: &CurrentUser,
    group: &str,
    login_groups: Vec<String>,
) -> Result<(), AppError> {
    let g = group.to_string();
    edit_policy(state, user, "policy.login_groups", group, move |p| {
        section(p, &g)?.login_groups = login_groups;
        Ok(())
    })
    .await
}

pub async fn add_sudo(
    state: &SharedState,
    user: &CurrentUser,
    group: &str,
    rule: SudoRule,
) -> Result<(), AppError> {
    let g = group.to_string();
    edit_policy(state, user, "policy.sudo_add", group, move |p| {
        section(p, &g)?.sudo.push(rule);
        Ok(())
    })
    .await
}

pub async fn remove_sudo(
    state: &SharedState,
    user: &CurrentUser,
    group: &str,
    index: usize,
) -> Result<(), AppError> {
    let g = group.to_string();
    edit_policy(
        state,
        user,
        "policy.sudo_remove",
        &format!("{group}[{index}]"),
        move |p| {
            let s = section(p, &g)?;
            if index >= s.sudo.len() {
                return Err(AppError::NotFound("no such sudo rule".into()));
            }
            s.sudo.remove(index);
            Ok(())
        },
    )
    .await
}

pub async fn add_directory(
    state: &SharedState,
    user: &CurrentUser,
    group: &str,
    rule: DirectoryRule,
) -> Result<(), AppError> {
    let g = group.to_string();
    edit_policy(state, user, "policy.directory_add", group, move |p| {
        section(p, &g)?.directories.push(rule);
        Ok(())
    })
    .await
}

pub async fn remove_directory(
    state: &SharedState,
    user: &CurrentUser,
    group: &str,
    index: usize,
) -> Result<(), AppError> {
    let g = group.to_string();
    edit_policy(
        state,
        user,
        "policy.directory_remove",
        &format!("{group}[{index}]"),
        move |p| {
            let s = section(p, &g)?;
            if index >= s.directories.len() {
                return Err(AppError::NotFound("no such directory rule".into()));
            }
            s.directories.remove(index);
            Ok(())
        },
    )
    .await
}

// --------------------------------------------------------------------- jobs --

pub fn start_job(
    state: &SharedState,
    user: &CurrentUser,
    kind: JobKind,
    target: &str,
) -> Result<JobSummary, AppError> {
    let steps = match kind {
        JobKind::PolicyPreview => files::policy_preview_steps(state),
        JobKind::PolicyApply => files::policy_apply_steps(state, &user.username),
        JobKind::HostJoin => files::host_join_steps(state, target, &user.username),
        JobKind::DcBackup => files::backup_steps(state, &user.username),
        JobKind::BackupVerify => crate::backup::verify_steps(state)?,
        JobKind::RevokeNow | JobKind::WindowsJoin => {
            return Err(AppError::BadRequest(format!(
                "{} jobs take parameters and are started by their own request",
                kind.as_str()
            )))
        }
    };
    let res = state.jobs.start(
        kind,
        files::kind_title(kind, target),
        &user.username,
        target,
        steps,
        None,
    );
    audited(
        state,
        user,
        &format!("job.{}", kind.as_str()),
        target,
        res,
        |j| j.id.clone(),
    )
}

/// Policy apply limited to `hosts`, started by adctl itself after a change
/// that invalidated their `ad_access_filter` (a login group moved or renamed).
pub fn start_policy_apply_for_hosts(
    state: &SharedState,
    user: &CurrentUser,
    hosts: &[String],
    reason: &str,
) -> Result<JobSummary, AppError> {
    if hosts.is_empty() {
        return Err(AppError::BadRequest("no hosts to apply to".into()));
    }
    let target = hosts.join(",");
    let steps = files::policy_apply_steps_for_hosts(state, &user.username, hosts, reason);
    let res = state.jobs.start(
        JobKind::PolicyApply,
        format!("Policy re-apply on {target} ({reason})"),
        &user.username,
        &target,
        steps,
        None,
    );
    audited(state, user, "job.policy_apply", &target, res, |j| {
        format!("{} ({reason})", j.id)
    })
}

/// "Revoke now" for one AD user: replicate to every DC, then invalidate the
/// SSSD caches on every Linux host (and, when asked and confirmed, end the
/// user's sessions). The directory change itself (disable, group removal) is
/// a separate, earlier operation.
pub async fn revoke_now(
    state: &SharedState,
    user: &CurrentUser,
    name: &str,
    req: &adctl_core::RevokeNowRequest,
) -> Result<JobSummary, AppError> {
    let res = async {
        validate::posix_name(name, "user name")?;
        for g in &req.groups {
            validate::posix_name(g, "group name")?;
        }
        if req.kill_sessions && req.confirm != name {
            return Err(AppError::BadRequest(format!(
                "ending sessions must be confirmed: repeat the user name {name:?} in \"confirm\""
            )));
        }
        let dir = ad::list(state).await?;
        if !dir.users.iter().any(|u| u.name == name) {
            return Err(AppError::NotFound(format!("user {name} not found")));
        }
        for g in &req.groups {
            if !dir.groups.iter().any(|x| &x.name == g) {
                return Err(AppError::NotFound(format!("group {g} not found")));
            }
        }
        let mut notes = vec![format!(
            "revoke now for {name}{}{}",
            if req.groups.is_empty() {
                String::new()
            } else {
                format!(" (groups: {})", req.groups.join(", "))
            },
            if req.kill_sessions {
                "; running sessions will be ended"
            } else {
                "; running sessions are left alone"
            }
        )];
        notes.extend(ad::replicate_now(state).await);
        state.jobs.start(
            JobKind::RevokeNow,
            files::kind_title(JobKind::RevokeNow, name),
            &user.username,
            name,
            files::revoke_steps(state, notes, name, &req.groups, req.kill_sessions),
            None,
        )
    }
    .await;
    audited(state, user, "user.revoke_now", name, res, |j| {
        format!(
            "job={} groups=[{}] kill_sessions={}",
            j.id,
            req.groups.join(","),
            req.kill_sessions
        )
    })
}

// ------------------------------------------------------------------ servers --

pub async fn add_host(
    state: &SharedState,
    user: &CurrentUser,
    req: &AddHostRequest,
) -> Result<Option<JobSummary>, AppError> {
    validate::hostname(&req.name)?;
    validate::inventory_group(&req.group)?;
    let ou = crate::org::linux_computer_ou(state, user, req.ou.as_deref(), req.new_ou.as_deref())
        .await?
        .map(|(rel, _)| rel);
    {
        let _g = state.files_lock.lock().await;
        let res = files::add_host(state, &req.group, &req.name, ou.as_deref());
        audited(state, user, "host.add", &req.name, res, |_| {
            format!(
                "group={}{}",
                req.group,
                ou.as_deref()
                    .map(|o| format!(" ad_computer_ou={o}"))
                    .unwrap_or_default()
            )
        })?;
        // record the add now: the join job commits again after it succeeds, but an
        // onboarding whose join fails must not leave an uncommitted inventory change
        files::commit_hosts(
            state,
            &format!(
                "inventory: {} added to {} via adctl by {}",
                req.name, req.group, user.username
            ),
        )
        .await;
    }
    if req.join {
        start_job(state, user, JobKind::HostJoin, &req.name).map(Some)
    } else {
        Ok(None)
    }
}

pub async fn remove_host(
    state: &SharedState,
    user: &CurrentUser,
    group: &str,
    host: &str,
) -> Result<(), AppError> {
    let _g = state.files_lock.lock().await;
    let res = files::remove_host(state, group, host);
    let removed = res.is_ok();
    let out = audited(state, user, "host.remove", host, res, |_| {
        format!("group={group}")
    });
    if removed {
        // like every other inventory change: recorded in the repo's history right away
        files::commit_hosts(
            state,
            &format!(
                "inventory: {host} removed from {group} via adctl by {}",
                user.username
            ),
        )
        .await;
    }
    out
}
