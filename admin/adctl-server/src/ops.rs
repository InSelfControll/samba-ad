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
    let res = ad::create_user(state, req).await;
    audited(state, user, "user.create", &req.name, res, msgs)
}

pub async fn set_enabled(
    state: &SharedState,
    user: &CurrentUser,
    name: &str,
    enabled: bool,
) -> Result<OkOut, AppError> {
    let res = ad::set_enabled(state, name, enabled).await;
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
    let res = ad::create_group(state, req).await;
    audited(state, user, "group.create", &req.name, res, msgs)
}

pub async fn member(
    state: &SharedState,
    user: &CurrentUser,
    group: &str,
    member: &str,
    add: bool,
) -> Result<OkOut, AppError> {
    let res = ad::member(state, group, member, add).await;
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

/// Replace the whole policy (API). Validated; header comments preserved.
pub async fn put_policy(
    state: &SharedState,
    user: &CurrentUser,
    policy: PolicyFile,
) -> Result<(), AppError> {
    let _g = state.files_lock.lock().await;
    let res = (|| {
        let mut doc = files::load_policy(state)?;
        doc.policy = policy;
        files::save_policy(state, &doc)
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
    let _g = state.files_lock.lock().await;
    let res = (|| {
        let mut doc = files::load_policy(state)?;
        edit(&mut doc.policy)?;
        files::save_policy(state, &doc)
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
        JobKind::DcBackup => files::backup_steps(state),
        JobKind::BackupVerify => crate::backup::verify_steps(state)?,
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

// ------------------------------------------------------------------ servers --

pub async fn add_host(
    state: &SharedState,
    user: &CurrentUser,
    req: &AddHostRequest,
) -> Result<Option<JobSummary>, AppError> {
    validate::hostname(&req.name)?;
    validate::inventory_group(&req.group)?;
    {
        let _g = state.files_lock.lock().await;
        let res = files::add_host(state, &req.group, &req.name);
        audited(state, user, "host.add", &req.name, res, |_| {
            format!("group={}", req.group)
        })?;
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
    audited(state, user, "host.remove", host, res, |_| {
        format!("group={group}")
    })
}
