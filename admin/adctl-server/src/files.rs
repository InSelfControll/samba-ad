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

/// Validate and write the policy file (header comments kept). `lists` are
/// the distribution lists in AD: none of them may be referenced.
pub fn save_policy(
    state: &SharedState,
    doc: &PolicyDocument,
    lists: &std::collections::BTreeSet<String>,
) -> Result<(), AppError> {
    policy::validate_file_with_lists(&doc.policy, lists)?;
    write_atomic(&state.config.policy_file(), &doc.render()?)
}

pub fn write_hosts(state: &SharedState, text: &str) -> Result<(), AppError> {
    Inventory::parse(text)?;
    write_atomic(&state.config.hosts_file(), text)
}

/// Commit hosts.yml right away (settings that no job applies). Best effort:
/// an inventory that is not a git checkout is simply not committed.
pub async fn commit_hosts(state: &SharedState, message: &str) {
    let repo = state.config.repo_root.to_string_lossy().into_owned();
    let path = real_path(state.config.hosts_file());
    let rel = path
        .strip_prefix(&state.config.repo_root)
        .unwrap_or(&path)
        .to_string_lossy()
        .into_owned();
    let argv: Vec<String> = [
        "git",
        "-C",
        &repo,
        "-c",
        "user.name=adctl",
        "-c",
        &format!("user.email={}", state.config.git_email),
        "commit",
        "-q",
        "-m",
        message,
        "--",
        &rel,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    match crate::cmd::run(&argv, None, state.cmd_timeout()).await {
        Ok(o) if o.success() => {}
        Ok(o) => tracing::info!("hosts.yml not committed: {}", o.message()),
        Err(e) => tracing::info!("hosts.yml not committed: {e}"),
    }
}

/// `ad_computer_ou` from `group_vars/all/*.yml` (the inventory-wide default);
/// empty when no file sets it (the role then uses the default container).
pub fn default_computer_ou(state: &SharedState) -> String {
    group_var_string(state, inventory::COMPUTER_OU_VAR).unwrap_or_default()
}

/// SSSD `access_provider` the Linux hosts get: `sssd_access_provider` from
/// `group_vars/all/*.yml`, else the role default `ad`
/// (docs/linux-clients.md#access-provider).
pub fn access_provider(state: &SharedState) -> String {
    match group_var_string(state, "sssd_access_provider") {
        Some(p) if p == "simple" || p == "ad" => p,
        _ => "ad".to_string(),
    }
}

/// A string variable from the inventory's `group_vars/all/*.yml` files (the
/// last file in name order wins, as in Ansible); `None` when no file sets it.
pub fn group_var_string(state: &SharedState, name: &str) -> Option<String> {
    let dir = state.config.inventory_dir().join("group_vars/all");
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return None;
    };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yml" | "yaml")))
        .collect();
    files.sort();
    let mut out = None;
    for f in files {
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        let Ok(v) = serde_yaml::from_str::<serde_yaml::Value>(&text) else {
            continue;
        };
        if let Some(s) = v.get(name).and_then(|x| x.as_str()) {
            out = Some(s.trim().to_string());
        }
    }
    out
}

/// Replace `old` by `new` in every `ad_computer_ou:` value of hosts.yml that
/// names `old` or an OU below it. Returns how many values changed.
pub fn rewrite_computer_ou(state: &SharedState, old: &str, new: &str) -> Result<usize, AppError> {
    let (text, _) = load_inventory(state)?;
    let (out, n) = rewrite_computer_ou_text(&text, old, new);
    if n > 0 {
        write_hosts(state, &out)?;
    }
    Ok(n)
}

pub fn rewrite_computer_ou_text(text: &str, old: &str, new: &str) -> (String, usize) {
    let key = format!("{}:", inventory::COMPUTER_OU_VAR);
    let mut n = 0;
    let mut lines = Vec::new();
    for line in text.lines() {
        let t = line.trim_start();
        let mut replaced = None;
        if let Some(rest) = t.strip_prefix(&key) {
            if let Ok(serde_yaml::Value::String(v)) =
                serde_yaml::from_str::<serde_yaml::Value>(rest)
            {
                if let (Ok(vn), Ok(on)) = (
                    adctl_core::dn::normalize_rel_dn(&v),
                    adctl_core::dn::normalize_rel_dn(old),
                ) {
                    if !on.is_empty() && adctl_core::dn::is_within(&vn, &on) {
                        let head = &vn[..vn.len() - on.len()];
                        let value = format!("{head}{new}");
                        let indent = &line[..line.len() - t.len()];
                        let scalar = serde_yaml::to_string(&value).unwrap_or_default();
                        replaced = Some(format!("{indent}{key} {}", scalar.trim()));
                    }
                }
            }
        }
        match replaced {
            Some(l) => {
                n += 1;
                lines.push(l);
            }
            None => lines.push(line.to_string()),
        }
    }
    let mut out = lines.join("\n");
    if text.ends_with('\n') {
        out.push('\n');
    }
    (out, n)
}

pub fn load_inventory(state: &SharedState) -> Result<(String, Inventory), AppError> {
    let text = std::fs::read_to_string(state.config.hosts_file())?;
    let inv = Inventory::parse(&text)?;
    Ok((text, inv))
}

pub fn add_host(
    state: &SharedState,
    group: &str,
    host: &str,
    computer_ou: Option<&str>,
) -> Result<(), AppError> {
    let (text, _) = load_inventory(state)?;
    let vars: Vec<(String, String)> = computer_ou
        .map(|o| (inventory::COMPUTER_OU_VAR.to_string(), o.to_string()))
        .into_iter()
        .collect();
    let new = inventory::add_host_with_vars(&text, group, host, &vars)?;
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
    // A missing file is normal on an installer-made inventory: the role
    // then uses its defaults, and so does this page.
    let (login_messages, login_messages_problem, login_messages_defaults) =
        match std::fs::read_to_string(&lm_path) {
            Ok(text) => match LoginMessages::parse(&text) {
                Ok(m) => (Some(m), None, false),
                Err(e) => (None, Some(e.0), false),
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                (Some(LoginMessages::default()), None, true)
            }
            Err(e) => (None, Some(format!("{}: {e}", lm_path.display())), false),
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
        login_messages_defaults,
        access_provider: access_provider(state),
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

/// Apply the policy to the given hosts only (`--limit`), e.g. after a login
/// group was moved to another OU and its DN in `ad_access_filter` changed.
pub fn policy_apply_steps_for_hosts(
    state: &SharedState,
    user: &str,
    hosts: &[String],
    reason: &str,
) -> Vec<Step> {
    let limit = hosts.join(",");
    vec![
        ansible_step(state, "apply", &["--diff", "--limit", &limit]),
        commit_step(
            state,
            real_path(state.config.policy_file()),
            format!(
                "access_policy: re-applied to {limit} via adctl by {user} ({reason})\n\nCo-Authored-By: adctl <{}>",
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

/// "Revoke now": `notes` (replication results) first, then the revoke-now
/// playbook on every Linux client with the same Ansible command and inventory
/// as a policy apply. The arguments are one JSON `--extra-vars` value; the
/// names in it were validated by the caller.
pub fn revoke_steps(
    state: &SharedState,
    notes: Vec<String>,
    user: &str,
    groups: &[String],
    kill_sessions: bool,
) -> Vec<Step> {
    let vars = serde_json::json!({
        "revoke_user": user,
        "revoke_groups": groups,
        "revoke_kill_sessions": kill_sessions,
    })
    .to_string();
    let mut argv = state.config.repo_cmd(&state.config.ansible_cmd);
    argv.extend(["--extra-vars".to_string(), vars]);
    vec![
        Step::Note(notes),
        Step::Command {
            label: format!("revoke now ({REVOKE_PLAYBOOK}): {}", argv.join(" ")),
            argv,
            cwd: Some(state.config.repo_root.clone()),
            env: vec![(PLAYBOOK_ENV.to_string(), REVOKE_PLAYBOOK.to_string())],
        },
    ]
}

/// The Ansible wrapper (`ADCTL_ANSIBLE_CMD`) runs this playbook instead of
/// `linux-clients.yml` when the variable is set.
pub const PLAYBOOK_ENV: &str = "ADCTL_PLAYBOOK";
pub const REVOKE_PLAYBOOK: &str = "revoke-now.yml";

pub fn backup_steps(state: &SharedState, user: &str) -> Vec<Step> {
    if state.config.kube_backup().is_some() {
        return vec![crate::kube_backup::run_step(state, user)];
    }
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
        JobKind::RevokeNow => format!("Revoke now: {target} on all Linux servers"),
        JobKind::WindowsJoin => format!("Join Windows machine {target} over WinRM"),
    }
}
