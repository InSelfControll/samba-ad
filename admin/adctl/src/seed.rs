//! Seed the identity model on a freshly provisioned domain: ID range, base
//! groups, the delegated join account with its OU delegation, and the first
//! web administrator. Everything goes through `podman exec samba-dc adposix`
//! (idempotent) and is safe to re-run.

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;

use crate::answers::Answers;
use crate::assets;
use crate::cmd;
use crate::layout;
use crate::secrets::Secrets;
use crate::ui;

pub const GROUP_USERS: &str = "linux-users";
pub const GROUP_ADMINS: &str = "linux-identity-admins";
pub const GROUP_VIEWERS: &str = "linux-identity-viewers";
/// Login groups referenced by the example access policy, so that the installed
/// policy file applies cleanly.
pub const POLICY_GROUPS: &[&str] = &[
    "linux-login-all",
    "linux-login-production",
    "linux-admins-production",
    "linux-app-readers",
    "linux-app-writers",
];

#[derive(Deserialize, Default)]
struct AdposixOut {
    #[serde(default)]
    changed: bool,
    #[serde(default)]
    messages: Vec<String>,
    #[serde(default)]
    failed: bool,
    #[serde(default)]
    msg: String,
    #[serde(default)]
    uid_range: Option<[u32; 2]>,
    #[serde(default)]
    gid_range: Option<[u32; 2]>,
    #[serde(default)]
    object: Option<serde_json::Value>,
}

fn adposix(args: &[&str], stdin: Option<&[u8]>) -> Result<AdposixOut> {
    let mut full = vec!["adposix", "--json"];
    full.extend_from_slice(args);
    let out = cmd::podman_exec(layout::CONTAINER, &full, stdin)?;
    let parsed: AdposixOut = serde_json::from_str(out.stdout.trim())
        .with_context(|| format!("adposix {}: {}", args.join(" "), out.message()))?;
    if parsed.failed || !out.success() {
        bail!(
            "adposix {}: {}",
            args.join(" "),
            if parsed.msg.is_empty() {
                out.message()
            } else {
                parsed.msg.clone()
            }
        );
    }
    Ok(parsed)
}

fn report(label: &str, o: &AdposixOut) {
    let detail = o.messages.join("; ");
    ui::changed_or_ok(
        o.changed,
        &format!(
            "{label}{}",
            if detail.is_empty() {
                String::new()
            } else {
                format!(": {detail}")
            }
        ),
    );
}

pub fn id_range(a: &Answers) -> Result<()> {
    let (u0, u1) = crate::answers::parse_range(&a.uid_range)?;
    let (g0, g1) = crate::answers::parse_range(a.gid_range())?;
    // adposix refuses to change a different existing range without --force:
    // show first so the message is clear.
    if let Ok(cur) = adposix(&["range", "show"], None) {
        if let (Some(u), Some(g)) = (cur.uid_range, cur.gid_range) {
            if u == [u0, u1] && g == [g0, g1] {
                ui::ok(&format!(
                    "ID range uid {u0}-{u1} gid {g0}-{g1} already reserved"
                ));
                return Ok(());
            }
            bail!(
                "a different ID range is already reserved in AD (uid {}-{} gid {}-{}); adctl will not change it. Use the existing range in the answers",
                u[0], u[1], g[0], g[1]
            );
        }
    }
    let o = adposix(
        &[
            "range",
            "set",
            "--uid",
            &a.uid_range,
            "--gid",
            a.gid_range(),
        ],
        None,
    )?;
    report("ID range", &o);
    Ok(())
}

pub fn groups() -> Result<()> {
    let o = adposix(
        &[
            "group",
            "ensure",
            GROUP_USERS,
            "--description",
            "Default POSIX primary group",
        ],
        None,
    )?;
    report(GROUP_USERS, &o);
    for (g, d) in [
        (GROUP_ADMINS, "adctl web admin: read-write"),
        (GROUP_VIEWERS, "adctl web admin: read-only"),
    ] {
        let o = adposix(&["group", "ensure", g, "--description", d], None)?;
        report(g, &o);
    }
    for g in POLICY_GROUPS {
        let o = adposix(&["group", "ensure", g], None)?;
        report(g, &o);
    }
    Ok(())
}

/// Delegated join account (password generated once, kept in
/// /etc/adctl/secrets/join_password) + OU=Linux,OU=Computers delegation.
pub fn join_account(a: &Answers) -> Result<()> {
    let file = layout::join_password_file();
    crate::fsutil::ensure_dir(&layout::secrets_dir(), 0o700)?;
    let mut pw = match std::fs::read_to_string(&file) {
        Ok(s) if !s.trim().is_empty() => s.trim().to_string(),
        _ => {
            let p = crate::secrets::random_password();
            crate::fsutil::write_if_changed(&file, format!("{p}\n").as_bytes(), 0o600)?;
            ui::changed(&format!(
                "generated join account password in {}",
                file.display()
            ));
            p
        }
    };
    pw.push('\n');
    join_account_run(a, &pw)
}

fn join_account_run(a: &Answers, pw_line: &str) -> Result<()> {
    // `python3 -` consumes stdin as the program, so the password cannot follow
    // on the same stream. Pass the program via -c and keep stdin for the
    // password line only.
    let env = format!("JOIN_ACCOUNT={}", a.join_account);
    let argv = [
        "podman",
        "exec",
        "-i",
        "-e",
        &env,
        layout::CONTAINER,
        "python3",
        "-c",
        assets::SEED_JOIN_DELEGATION_PY,
    ];
    let out = cmd::run(&argv, Some(pw_line.as_bytes()))?;
    if !out.success() {
        bail!("join delegation failed: {}", out.message());
    }
    let msg = out.stdout.trim();
    ui::changed_or_ok(
        msg.contains("set on"),
        &format!(
            "{}: {}",
            a.join_account,
            if msg.is_empty() { "ok" } else { msg }
        ),
    );
    Ok(())
}

/// First web administrator: created with the given password if missing (then
/// the password is never asked again), always a member of linux-identity-admins.
pub fn admin_user(a: &Answers, secrets: &Secrets) -> Result<()> {
    let user = a.admin_user.as_str();
    let exists = adposix(&["show", user], None)
        .map(|o| o.object.is_some())
        .unwrap_or(false);
    if exists {
        ui::ok(&format!("user {user} exists (password unchanged)"));
    } else {
        let mut pw = secrets.user_password(user)?;
        pw.push('\n');
        let o = adposix(
            &["user", "ensure", user, "--password-stdin"],
            Some(pw.as_bytes()),
        )?;
        report(&format!("user {user}"), &o);
    }
    let o = adposix(&["member", "add", GROUP_ADMINS, user], None)?;
    report(&format!("{GROUP_ADMINS} += {user}"), &o);
    Ok(())
}

/// `samba-tool domain info` + `adposix range show` for the summary/status.
pub fn domain_info(dc_ip: &str) -> Result<String> {
    let out = cmd::podman_exec(
        layout::CONTAINER,
        &["samba-tool", "domain", "info", dc_ip],
        None,
    )?;
    if !out.success() {
        return Err(anyhow!("samba-tool domain info: {}", out.message()));
    }
    Ok(out.stdout.trim().to_string())
}
