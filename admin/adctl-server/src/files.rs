//! Policy and inventory files on disk, plus the job recipes that apply them
//! (Ansible run, then a git commit of exactly that file).

use std::path::{Path, PathBuf};

use adctl_core::inventory::{self, Inventory};
use adctl_core::login_messages::LoginMessages;
use adctl_core::permissions::{self, RoleGroups};
use adctl_core::policy::{self, PolicyDocument, PolicyFile};
use adctl_core::{Directory, HostPolicy, JobKind, PermissionsReport, PolicyView};

use crate::errors::AppError;
use crate::jobs::Step;
use crate::state::SharedState;

/// Write through symlinks (the lab inventory links to the example policy),
/// atomically, keeping the file's permissions.
fn write_atomic(path: &Path, text: &str) -> Result<(), AppError> {
    let real = std::fs::canonicalize(path)?;
    let tmp = real.with_extension("yml.adctl-tmp");
    std::fs::write(&tmp, text)?;
    if let Ok(meta) = std::fs::metadata(&real) {
        std::fs::set_permissions(&tmp, meta.permissions())?;
    }
    std::fs::rename(&tmp, &real)?;
    Ok(())
}

/// The real path of a (possibly symlinked) repo file, for `git commit -- path`.
fn real_path(path: PathBuf) -> PathBuf {
    std::fs::canonicalize(&path).unwrap_or(path)
}

pub fn load_policy(state: &SharedState) -> Result<PolicyDocument, AppError> {
    let text = std::fs::read_to_string(state.config.policy_file())?;
    Ok(PolicyDocument::parse(&text)?)
}

/// Validate and write the policy file (header comments kept).
pub fn save_policy(state: &SharedState, doc: &PolicyDocument) -> Result<(), AppError> {
    policy::validate_file(&doc.policy)?;
    write_atomic(&state.config.policy_file(), &doc.render()?)
}

pub fn load_inventory(state: &SharedState) -> Result<(String, Inventory), AppError> {
    let text = std::fs::read_to_string(state.config.hosts_file())?;
    let inv = Inventory::parse(&text)?;
    Ok((text, inv))
}

pub fn add_host(state: &SharedState, group: &str, host: &str) -> Result<(), AppError> {
    let (text, _) = load_inventory(state)?;
    let new = inventory::add_host(&text, group, host)?;
    write_atomic(&state.config.hosts_file(), &new)
}

pub fn add_host_with_vars(
    state: &SharedState,
    group: &str,
    host: &str,
    vars: &[(String, String)],
) -> Result<(), AppError> {
    let (text, _) = load_inventory(state)?;
    let new = inventory::add_host_with_vars(&text, group, host, vars)?;
    write_atomic(&state.config.hosts_file(), &new)
}

pub fn remove_host(state: &SharedState, group: &str, host: &str) -> Result<(), AppError> {
    let (text, _) = load_inventory(state)?;
    let new = inventory::remove_host(&text, group, host)?;
    write_atomic(&state.config.hosts_file(), &new)
}

pub fn policy_view(state: &SharedState) -> Result<PolicyView, AppError> {
    let doc = load_policy(state)?;
    let (_, inv) = load_inventory(state)?;
    let problems = policy::validate_file(&doc.policy)
        .err()
        .map(|e| vec![e.0])
        .unwrap_or_default();
    let lm_path = state.config.login_messages_file();
    let (login_messages, login_messages_problem) = match std::fs::read_to_string(&lm_path) {
        Ok(text) => match LoginMessages::parse(&text) {
            Ok(m) => (Some(m), None),
            Err(e) => (None, Some(e.0)),
        },
        Err(e) => (None, Some(format!("{}: {e}", lm_path.display()))),
    };
    Ok(PolicyView {
        path: state.config.policy_file().to_string_lossy().into_owned(),
        hosts: host_policies(&doc.policy, &inv),
        inventory_groups: inv.groups,
        policy: doc.policy,
        problems,
        login_messages,
        login_messages_path: lm_path.to_string_lossy().into_owned(),
        login_messages_problem,
    })
}

/// Permissions by AD group (`adctl_core::permissions::compute`) for the current
/// policy, inventory and directory listing.
pub fn permissions_report(
    state: &SharedState,
    dir: &Directory,
) -> Result<PermissionsReport, AppError> {
    let doc = load_policy(state)?;
    let (_, inv) = load_inventory(state)?;
    Ok(permissions::compute(
        &doc.policy,
        &inv,
        dir,
        RoleGroups {
            admin: &state.config.admin_group,
            viewer: &state.config.viewer_group,
        },
        &state.config.policy_file().to_string_lossy(),
    ))
}

pub fn host_policies(policy: &PolicyFile, inv: &Inventory) -> Vec<HostPolicy> {
    inv.hosts
        .iter()
        .map(|h| HostPolicy {
            host: h.name.clone(),
            groups: h.groups.clone(),
            effective: policy::effective(policy, &h.groups).map_err(|e| e.0),
        })
        .collect()
}

fn ansible_step(state: &SharedState, label: &str, extra: &[&str]) -> Step {
    let mut argv = state.config.repo_cmd(&state.config.ansible_cmd);
    argv.extend(extra.iter().map(|s| s.to_string()));
    Step::Command {
        label: format!("{label}: {}", argv.join(" ")),
        argv,
        cwd: Some(state.config.repo_root.clone()),
        env: vec![],
    }
}

fn commit_step(state: &SharedState, path: PathBuf, message: String) -> Step {
    Step::GitCommitIfChanged {
        repo: state.config.repo_root.clone(),
        path,
        message,
        author_name: "adctl".into(),
        author_email: state.config.git_email.clone(),
    }
}

pub fn policy_preview_steps(state: &SharedState) -> Vec<Step> {
    vec![ansible_step(
        state,
        "preview (check mode)",
        &["--check", "--diff"],
    )]
}

pub fn policy_apply_steps(state: &SharedState, user: &str) -> Vec<Step> {
    vec![
        ansible_step(state, "apply", &["--diff"]),
        commit_step(
            state,
            real_path(state.config.policy_file()),
            format!(
                "access_policy: applied via adctl by {user}\n\nCo-Authored-By: adctl <{}>",
                state.config.git_email
            ),
        ),
    ]
}

pub fn host_join_steps(state: &SharedState, host: &str, user: &str) -> Vec<Step> {
    vec![
        ansible_step(
            state,
            &format!("join/configure {host}"),
            &["--diff", "--limit", host],
        ),
        commit_step(
            state,
            real_path(state.config.hosts_file()),
            format!(
                "inventory: {host} added via adctl by {user}\n\nCo-Authored-By: adctl <{}>",
                state.config.git_email
            ),
        ),
    ]
}

pub fn backup_steps(state: &SharedState) -> Vec<Step> {
    let argv = state.config.repo_cmd(&state.config.backup_cmd);
    vec![Step::Command {
        label: format!("backup: {}", argv.join(" ")),
        argv,
        cwd: Some(state.config.repo_root.clone()),
        env: vec![],
    }]
}

pub fn kind_title(kind: JobKind, target: &str) -> String {
    match kind {
        JobKind::PolicyPreview => "Policy preview (ansible --check --diff)".into(),
        JobKind::PolicyApply => "Policy apply (ansible) + git commit".into(),
        JobKind::HostJoin => format!("Join/configure host {target}"),
        JobKind::DcBackup => "DC backup bundle".into(),
        JobKind::BackupVerify => "Verify newest backup bundle (checksum + encryption)".into(),
    }
}
