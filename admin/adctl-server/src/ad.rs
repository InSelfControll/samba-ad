//! Users and groups through `adposix` / `samba-tool` inside the primary DC.
//! All inputs are validated before they become argv elements; passwords are
//! written to stdin only.

use serde::Deserialize;

use adctl_core::validate;
use adctl_core::{
    CreateGroupRequest, CreateUserRequest, Directory, Ok as OkOut, UpdateUserRequest,
};

use crate::errors::AppError;
use crate::state::SharedState;

const LIST_SCRIPT: &str = include_str!("adlist.py");
const REPL_SCRIPT: &str = include_str!("adrepl.py");

#[derive(Deserialize)]
struct AdposixOut {
    #[serde(default)]
    changed: bool,
    #[serde(default)]
    messages: Vec<String>,
    #[serde(default)]
    failed: bool,
    #[serde(default)]
    msg: String,
}

async fn adposix(
    state: &SharedState,
    args: &[&str],
    stdin: Option<&[u8]>,
) -> Result<OkOut, AppError> {
    let mut full = vec!["adposix", "--json"];
    full.extend_from_slice(args);
    let out = state
        .backend
        .run(
            state.config.primary_dc(),
            &full,
            &[],
            stdin,
            state.cmd_timeout(),
        )
        .await?;
    let parsed: Result<AdposixOut, _> = serde_json::from_str(out.stdout.trim());
    match parsed {
        Ok(p) if p.failed => Err(AppError::BadRequest(format!("adposix: {}", p.msg))),
        Ok(p) if out.success() => Ok(OkOut {
            ok: true,
            messages: p.messages,
            changed: p.changed,
        }),
        Ok(p) => Err(AppError::Internal(format!(
            "adposix exit {:?}: {}",
            out.code,
            p.messages.join("; ")
        ))),
        Err(_) => Err(AppError::Internal(format!(
            "adposix {}: {}",
            args.first().unwrap_or(&""),
            out.message()
        ))),
    }
}

pub async fn list(state: &SharedState) -> Result<Directory, AppError> {
    let out = state
        .backend
        .run(
            state.config.primary_dc(),
            &["python3", "-"],
            &[],
            Some(LIST_SCRIPT.as_bytes()),
            state.cmd_timeout(),
        )
        .await?;
    if !out.success() {
        return Err(AppError::Internal(format!(
            "directory listing failed: {}",
            out.message()
        )));
    }
    serde_json::from_str(&out.stdout)
        .map_err(|e| AppError::Internal(format!("directory listing: {e}")))
}

/// `--ou` value for adposix: nothing for the built-in default container.
fn adposix_ou(ou: &str) -> Option<&str> {
    if ou.is_empty() || ou.eq_ignore_ascii_case("CN=Users") {
        None
    } else {
        Some(ou)
    }
}

/// Create a POSIX user in the container `ou` (relative DN, already resolved
/// and existing).
pub async fn create_user(
    state: &SharedState,
    req: &CreateUserRequest,
    ou: &str,
) -> Result<OkOut, AppError> {
    validate::posix_name(&req.name, "user name")?;
    validate::password(&req.password)?;
    validate::short_text(&req.given, "given name")?;
    validate::short_text(&req.surname, "surname")?;
    let mut args: Vec<&str> = vec!["user", "ensure", &req.name, "--password-stdin"];
    if !req.given.is_empty() {
        args.extend(["--given", req.given.as_str()]);
    }
    if !req.surname.is_empty() {
        args.extend(["--surname", req.surname.as_str()]);
    }
    if let Some(pg) = req.primary_group.as_deref().filter(|s| !s.is_empty()) {
        validate::posix_name(pg, "primary group")?;
        args.extend(["--primary-group", pg]);
    }
    if let Some(home) = req.home.as_deref().filter(|s| !s.is_empty()) {
        validate::abs_path(home, "home")?;
        args.extend(["--home", home]);
    }
    if let Some(shell) = req.shell.as_deref().filter(|s| !s.is_empty()) {
        validate::abs_path(shell, "shell")?;
        args.extend(["--shell", shell]);
    }
    // adposix only uses --ou for a new object; refuse an existing name first
    // so a duplicate is reported as such whatever OU was chosen
    if let Some(ou) = adposix_ou(ou) {
        args.extend(["--ou", ou]);
    }
    let mut secret = req.password.as_bytes().to_vec();
    secret.push(b'\n');
    let res = adposix(state, &args, Some(&secret)).await;
    secret.iter_mut().for_each(|b| *b = 0);
    let res = res?;
    if res
        .messages
        .iter()
        .any(|m| m.contains("--password-stdin ignored"))
    {
        return Err(AppError::Conflict(format!(
            "user {} already exists",
            req.name
        )));
    }
    Ok(res)
}

pub async fn set_enabled(
    state: &SharedState,
    name: &str,
    enabled: bool,
) -> Result<OkOut, AppError> {
    validate::posix_name(name, "user name")?;
    adposix(
        state,
        &["user", if enabled { "enable" } else { "disable" }, name],
        None,
    )
    .await
}

/// Update home directory and/or login shell of an existing POSIX user.
pub async fn update_user(
    state: &SharedState,
    name: &str,
    req: &UpdateUserRequest,
) -> Result<OkOut, AppError> {
    validate::posix_name(name, "user name")?;
    let mut args: Vec<&str> = vec!["user", "ensure", name];
    if let Some(home) = req.home.as_deref().filter(|s| !s.is_empty()) {
        validate::abs_path(home, "home")?;
        args.extend(["--home", home]);
    }
    if let Some(shell) = req.shell.as_deref().filter(|s| !s.is_empty()) {
        validate::abs_path(shell, "shell")?;
        args.extend(["--shell", shell]);
    }
    if args.len() == 3 {
        return Err(AppError::BadRequest(
            "nothing to change: give home and/or shell".into(),
        ));
    }
    // `user ensure` would create a missing user; only ever modify here.
    if !list(state).await?.users.iter().any(|u| u.name == name) {
        return Err(AppError::NotFound(format!("user {name} not found")));
    }
    adposix(state, &args, None).await
}

/// `samba-tool user setpassword <name>` reads the new password twice from
/// stdin when no terminal is attached.
pub async fn set_password(
    state: &SharedState,
    name: &str,
    password: &str,
    must_change: bool,
) -> Result<OkOut, AppError> {
    validate::posix_name(name, "user name")?;
    validate::password(password)?;
    let mut args = vec!["samba-tool", "user", "setpassword", name];
    if must_change {
        args.push("--must-change-at-next-login");
    }
    let mut secret = format!("{password}\n{password}\n").into_bytes();
    let out = state
        .backend
        .run(
            state.config.primary_dc(),
            &args,
            &[],
            Some(&secret),
            state.cmd_timeout(),
        )
        .await;
    secret.iter_mut().for_each(|b| *b = 0);
    let out = out?;
    if out.success() && out.stdout.contains("Changed password OK") {
        Ok(OkOut {
            ok: true,
            messages: vec![format!("password of {name} changed")],
            changed: true,
        })
    } else {
        // samba-tool prints the policy violation (length, complexity, history);
        // it never echoes the password itself.
        let msg = out
            .stderr
            .lines()
            .chain(out.stdout.lines())
            .filter(|l| {
                !l.contains("Password input may be echoed")
                    && !l.contains("GetPassWarning")
                    && !l.contains("fallback_getpass")
            })
            .map(str::trim)
            .filter(|l| {
                !l.is_empty() && !l.starts_with("New Password") && !l.starts_with("Retype Password")
            })
            .collect::<Vec<_>>()
            .join(" ");
        Err(AppError::BadRequest(format!(
            "password change failed: {msg}"
        )))
    }
}

/// Create a security group with a POSIX gid in the container `ou`.
pub async fn create_group(
    state: &SharedState,
    req: &CreateGroupRequest,
    ou: &str,
) -> Result<OkOut, AppError> {
    validate::posix_name(&req.name, "group name")?;
    validate::short_text(&req.description, "description")?;
    if req.mail.as_deref().is_some_and(|m| !m.trim().is_empty()) {
        return Err(AppError::BadRequest(
            "a mail address is only stored for distribution lists".into(),
        ));
    }
    let mut args = vec!["group", "ensure", req.name.as_str()];
    if !req.description.is_empty() {
        args.extend(["--description", req.description.as_str()]);
    }
    if let Some(ou) = adposix_ou(ou) {
        args.extend(["--ou", ou]);
    }
    adposix(state, &args, None).await
}

/// Give an existing group a gidNumber (after converting a list back to a
/// security group).
pub async fn ensure_posix_group(state: &SharedState, name: &str) -> Result<OkOut, AppError> {
    validate::posix_name(name, "group name")?;
    adposix(state, &["group", "ensure", name], None).await
}

pub async fn member(
    state: &SharedState,
    group: &str,
    member: &str,
    add: bool,
) -> Result<OkOut, AppError> {
    validate::posix_name(group, "group name")?;
    validate::posix_name(member, "member name")?;
    adposix(
        state,
        &["member", if add { "add" } else { "remove" }, group, member],
        None,
    )
    .await
}

#[derive(Deserialize)]
struct ReplPeer {
    dc: String,
    ok: bool,
    #[serde(default)]
    detail: String,
}

#[derive(Deserialize)]
struct ReplOut {
    #[serde(default)]
    peers: Vec<ReplPeer>,
}

/// One message per other DC, from the JSON `adrepl.py` prints.
fn replication_messages(json: &str) -> Result<Vec<String>, String> {
    let out: ReplOut = serde_json::from_str(json.trim()).map_err(|e| e.to_string())?;
    Ok(out
        .peers
        .iter()
        .map(|p| {
            if p.ok {
                format!("replicated to {}", p.dc)
            } else {
                format!(
                    "NOT replicated to {} ({}): hosts bound to that DC see the change only after it replicates",
                    p.dc,
                    if p.detail.is_empty() { "no detail" } else { &p.detail }
                )
            }
        })
        .collect())
}

/// Ask every other DC to pull the domain partition from the primary DC now.
/// A change adctl just wrote is otherwise on the other DCs only after
/// Samba's change notification (seconds, in the pilot up to minutes), and an
/// SSSD bound to such a DC keeps answering with the old state. Best effort:
/// never an error, the messages say what happened.
pub async fn replicate_now(state: &SharedState) -> Vec<String> {
    match state
        .backend
        .run(
            state.config.primary_dc(),
            &["python3", "-"],
            &[],
            Some(REPL_SCRIPT.as_bytes()),
            state.cmd_timeout(),
        )
        .await
    {
        Ok(out) if out.success() => replication_messages(&out.stdout)
            .unwrap_or_else(|e| vec![format!("replication to the other DCs not confirmed: {e}")]),
        Ok(out) => vec![format!(
            "replication to the other DCs not confirmed: {}",
            out.message().lines().last().unwrap_or("")
        )],
        Err(e) => vec![format!("replication to the other DCs not confirmed: {e}")],
    }
}

#[cfg(test)]
mod repl_tests {
    use super::replication_messages;

    #[test]
    fn replication_messages_report_each_peer() {
        let m = replication_messages(
            r#"{"self":"dc1.ad.example.com","peers":[{"dc":"dc2.ad.example.com","ok":true,"detail":""},{"dc":"dc3.ad.example.com","ok":false,"detail":"no answer within 25 s"}]}"#,
        )
        .unwrap();
        assert_eq!(m[0], "replicated to dc2.ad.example.com");
        assert!(m[1].starts_with("NOT replicated to dc3.ad.example.com (no answer within 25 s)"));
        assert!(replication_messages(r#"{"self":"dc1","peers":[]}"#)
            .unwrap()
            .is_empty());
        assert!(replication_messages("Traceback").is_err());
    }
}
