//! Windows machines: pre-staged computer accounts with a one-time machine
//! password, joined by a PowerShell script the admin downloads once.
//!
//! AD is the source of truth for the accounts (`adwin.py` inside the primary
//! DC). adctl keeps a small bookkeeping file (`<state>/windows.json`) for the
//! accounts it pre-staged: who created them, when they expire, the
//! `pwdLastSet` value right after pre-staging (a change means the machine
//! joined), and how often the script was downloaded. The one-time password
//! and the download token live in memory only; the password is zeroed as soon
//! as the script has been downloaded (or regenerated), and never written to
//! disk, the audit log or the job logs.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use chrono::{DateTime, Duration, TimeZone, Utc};
use serde::{Deserialize, Serialize};

use adctl_core::validate;
use adctl_core::windows_script::{self, ScriptParams};
use adctl_core::{
    AddWindowsRequest, DcAddress, WindowsCreated, WindowsMachine, WindowsOverview, WindowsPending,
    WindowsStatus,
};

use crate::auth::CurrentUser;
use crate::cmd;
use crate::errors::AppError;
use crate::state::SharedState;

const SCRIPT: &str = include_str!("adwin.py");

/// Persisted part of a pre-staged account.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingRecord {
    pub name: String,
    pub ou: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub created_by: String,
    pub dns_dcs: Vec<String>,
    /// `pwdLastSet` (NT time) right after the one-time password was set.
    pub pwd_last_set_raw: i64,
    pub downloads: u32,
}

struct Secret {
    password: Vec<u8>,
    token: String,
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.password.iter_mut().for_each(|b| *b = 0);
    }
}

pub struct WindowsStore {
    file: PathBuf,
    records: Mutex<Vec<PendingRecord>>,
    secrets: Mutex<HashMap<String, Secret>>,
}

impl WindowsStore {
    pub fn load(file: PathBuf) -> Self {
        let records = std::fs::read_to_string(&file)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Self {
            file,
            records: Mutex::new(records),
            secrets: Mutex::new(HashMap::new()),
        }
    }

    fn save(&self, records: &[PendingRecord]) {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let tmp = self.file.with_extension("json.tmp");
        let res = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut f| {
                f.write_all(
                    serde_json::to_string_pretty(records)
                        .unwrap_or_default()
                        .as_bytes(),
                )
            })
            .and_then(|_| std::fs::rename(&tmp, &self.file));
        if let Err(e) = res {
            tracing::error!("windows.json write: {e}");
        }
    }

    pub fn records(&self) -> Vec<PendingRecord> {
        self.records
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn record(&self, name: &str) -> Option<PendingRecord> {
        self.records().into_iter().find(|r| r.name == name)
    }

    fn upsert(&self, rec: PendingRecord) {
        let mut v = self.records.lock().unwrap_or_else(|p| p.into_inner());
        v.retain(|r| r.name != rec.name);
        v.push(rec);
        self.save(&v);
    }

    fn update(&self, name: &str, f: impl FnOnce(&mut PendingRecord)) {
        let mut v = self.records.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(r) = v.iter_mut().find(|r| r.name == name) {
            f(r);
            self.save(&v);
        }
    }

    fn remove(&self, name: &str) {
        let mut v = self.records.lock().unwrap_or_else(|p| p.into_inner());
        v.retain(|r| r.name != name);
        self.save(&v);
        self.secrets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(name);
    }

    fn set_secret(&self, name: &str, password: Vec<u8>) -> String {
        let token = crate::auth::random_hex(16);
        self.secrets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(
                name.to_string(),
                Secret {
                    password,
                    token: token.clone(),
                },
            );
        token
    }

    fn script_available(&self, name: &str) -> bool {
        self.secrets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains_key(name)
    }

    /// Take the password for the server's own use (WinRM remote join); the
    /// download link stops working, exactly as after a download.
    fn take_secret_any(&self, name: &str) -> Option<Vec<u8>> {
        self.secrets
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(name)
            .map(|mut s| std::mem::take(&mut s.password))
    }

    /// Take the password for a one-time download; the token must match.
    fn take_secret(&self, name: &str, token: &str) -> Option<Vec<u8>> {
        use subtle::ConstantTimeEq;
        let mut m = self.secrets.lock().unwrap_or_else(|p| p.into_inner());
        let ok = m
            .get(name)
            .map(|s| {
                s.token.len() == token.len()
                    && bool::from(s.token.as_bytes().ct_eq(token.as_bytes()))
            })
            .unwrap_or(false);
        if !ok {
            return None;
        }
        m.remove(name).map(|mut s| std::mem::take(&mut s.password))
    }
}

// ------------------------------------------------------------- DC helpers --

#[derive(Deserialize)]
struct ListOut {
    domain: String,
    netbios: String,
    base_dn: String,
    dcs: Vec<DcAddress>,
    computers: Vec<ComputerOut>,
}

#[derive(Deserialize)]
struct ComputerOut {
    name: String,
    dn: String,
    ou: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    dns_host_name: String,
    #[serde(default)]
    operating_system: String,
    #[serde(default)]
    operating_system_version: String,
    pwd_last_set: Option<i64>,
    #[serde(default)]
    pwd_last_set_raw: i64,
    last_logon: Option<i64>,
    when_created: Option<i64>,
    #[serde(default)]
    dns_a: Vec<String>,
    enabled: bool,
}

#[derive(Deserialize, Default)]
struct MutationOut {
    #[serde(default)]
    dn: String,
    #[serde(default)]
    pwd_last_set_raw: i64,
    #[serde(default)]
    messages: Vec<String>,
}

async fn adwin(
    state: &SharedState,
    env: &[(&str, &str)],
    stdin: Option<&[u8]>,
) -> Result<String, AppError> {
    let mut argv = vec!["podman".to_string(), "exec".to_string(), "-i".to_string()];
    for (k, v) in env {
        argv.push("-e".into());
        argv.push(format!("{k}={v}"));
    }
    argv.push(state.config.primary_dc().to_string());
    argv.extend(["python3".to_string(), "-c".to_string(), SCRIPT.to_string()]);
    // the program itself needs no stdin; create/setpw read one password line
    let out = cmd::run(&argv, Some(stdin.unwrap_or(b"")), state.cmd_timeout()).await?;
    if !out.success() {
        let msg = out.message();
        return Err(if msg.contains("already exists") {
            AppError::Conflict(msg)
        } else if msg.contains("not found") {
            AppError::NotFound(msg)
        } else {
            AppError::Internal(format!("windows account operation failed: {msg}"))
        });
    }
    Ok(out.stdout)
}

fn ts(secs: Option<i64>) -> Option<DateTime<Utc>> {
    secs.and_then(|s| Utc.timestamp_opt(s, 0).single())
}

/// Machine password alphabet: no quotes or shell/PowerShell metacharacters,
/// so the value is safe inside a single-quoted PowerShell literal.
fn machine_password() -> Vec<u8> {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut buf = [0u8; 40];
    getrandom::fill(&mut buf).expect("OS randomness");
    buf.iter()
        .map(|b| ALPHA[*b as usize % ALPHA.len()])
        .collect()
}

// -------------------------------------------------------------- overview --

fn status_of(c: &ComputerOut, rec: Option<&PendingRecord>, now: DateTime<Utc>) -> WindowsStatus {
    match rec {
        Some(r) => {
            let joined = c.pwd_last_set_raw != r.pwd_last_set_raw
                || !c.dns_host_name.is_empty()
                || !c.operating_system.is_empty();
            if joined {
                WindowsStatus::Joined
            } else if now > r.expires_at {
                WindowsStatus::Expired
            } else {
                WindowsStatus::Pending
            }
        }
        None => {
            if !c.operating_system.is_empty() || !c.dns_host_name.is_empty() {
                WindowsStatus::Joined
            } else {
                WindowsStatus::Unknown
            }
        }
    }
}

fn is_windows(c: &ComputerOut, windows_ou: &str, rec: Option<&PendingRecord>) -> bool {
    rec.is_some()
        || c.ou.eq_ignore_ascii_case(windows_ou)
        || c.ou
            .to_ascii_lowercase()
            .ends_with(&format!(",{}", windows_ou.to_ascii_lowercase()))
        || c.operating_system.to_ascii_lowercase().contains("windows")
}

fn machine_view(
    state: &SharedState,
    c: ComputerOut,
    rec: Option<&PendingRecord>,
    now: DateTime<Utc>,
) -> WindowsMachine {
    let status = status_of(&c, rec, now);
    let pending = rec
        .filter(|_| status != WindowsStatus::Joined)
        .map(|r| WindowsPending {
            created_at: r.created_at,
            expires_at: r.expires_at,
            created_by: r.created_by.clone(),
            dns_dcs: r.dns_dcs.clone(),
            script_available: state.windows.script_available(&r.name),
            script_token: None,
            downloads: r.downloads,
        });
    WindowsMachine {
        name: c.name,
        dn: c.dn,
        ou: c.ou,
        status,
        description: c.description,
        dns_host_name: c.dns_host_name,
        operating_system: c.operating_system,
        operating_system_version: c.operating_system_version,
        pwd_last_set: ts(c.pwd_last_set),
        last_logon: ts(c.last_logon),
        when_created: ts(c.when_created),
        dns_a: c.dns_a,
        enabled: c.enabled,
        pending,
    }
}

/// Everything about the Windows estate; also the housekeeping pass: a
/// pre-staged account that expired without joining is deleted (audited as
/// `windows.expire`), and a record whose account vanished is dropped.
pub async fn overview(state: &SharedState) -> Result<WindowsOverview, AppError> {
    let raw = adwin(state, &[("ADWIN_CMD", "list")], None).await?;
    let list: ListOut = serde_json::from_str(raw.trim())
        .map_err(|e| AppError::Internal(format!("windows listing: {e}")))?;
    let now = Utc::now();
    let records = state.windows.records();
    let mut notes = Vec::new();
    let mut machines = Vec::new();
    let mut expired = Vec::new();
    for c in list.computers {
        let rec = records.iter().find(|r| r.name == c.name);
        if !is_windows(&c, &state.config.windows_ou, rec) {
            continue;
        }
        let m = machine_view(state, c, rec, now);
        if m.status == WindowsStatus::Expired {
            expired.push(m.name.clone());
        }
        machines.push(m);
    }
    for r in &records {
        if !machines.iter().any(|m| m.name == r.name) {
            notes.push(format!(
                "{}: the pre-staged account no longer exists in AD; bookkeeping dropped",
                r.name
            ));
            state.windows.remove(&r.name);
        }
    }
    for name in expired {
        match adwin(
            state,
            &[("ADWIN_CMD", "delete"), ("ADWIN_NAME", &name)],
            None,
        )
        .await
        {
            Ok(_) => {
                state.windows.remove(&name);
                state.audit.record(
                    "adctl",
                    "-",
                    "windows.expire",
                    &name,
                    "ok",
                    "pre-staged account expired without joining; deleted",
                );
                notes.push(format!(
                    "{name}: pre-staged account expired without a join and was removed"
                ));
                machines.retain(|m| m.name != name);
            }
            Err(e) => notes.push(format!("{name}: expired but could not be removed: {e}")),
        }
    }
    Ok(WindowsOverview {
        machines,
        dcs: list.dcs,
        domain: list.domain,
        netbios: list.netbios,
        default_ou: state.config.windows_ou.clone(),
        notes,
    })
}

pub async fn get(
    state: &SharedState,
    name: &str,
) -> Result<(WindowsMachine, WindowsOverview), AppError> {
    let name = normalize_name(name)?;
    let ov = overview(state).await?;
    let m = ov
        .machines
        .iter()
        .find(|m| m.name == name)
        .cloned()
        .ok_or_else(|| AppError::NotFound(format!("no Windows computer account {name}")))?;
    Ok((m, ov))
}

pub fn normalize_name(name: &str) -> Result<String, AppError> {
    let n = name.trim().trim_end_matches('$').to_ascii_uppercase();
    validate::netbios_name(&n)?;
    Ok(n)
}

// -------------------------------------------------------------- mutations --

fn script_params(
    state: &SharedState,
    list: &ListOut,
    rec: &PendingRecord,
    password: &str,
) -> (String, Vec<String>, String) {
    let name = rec.name.as_str();
    let ou_dn = format!("{},{}", rec.ou, list.base_dn);
    let dcs = &list.dcs;
    let chosen: Vec<&DcAddress> = dcs
        .iter()
        .filter(|d| {
            rec.dns_dcs.is_empty() || rec.dns_dcs.iter().any(|n| n.eq_ignore_ascii_case(&d.name))
        })
        .filter(|d| !d.ip.is_empty())
        .collect();
    let chosen: Vec<&DcAddress> = if chosen.is_empty() {
        dcs.iter().filter(|d| !d.ip.is_empty()).collect()
    } else {
        chosen
    };
    let dns: Vec<String> = chosen.iter().map(|d| d.ip.clone()).collect();
    let dc_list: Vec<DcAddress> = chosen.into_iter().cloned().collect();
    let url = state.config.base_url();
    let text = windows_script::render(&ScriptParams {
        name,
        domain: &list.domain,
        netbios: &list.netbios,
        ou_dn: &ou_dn,
        dcs: &dc_list,
        dns_servers: &dns,
        password,
        generated_by: &rec.created_by,
        generated_at: rec.created_at,
        expires_at: rec.expires_at,
        adctl_url: &url,
    });
    (text, dns, ou_dn)
}

fn created_answer(state: &SharedState, m: WindowsMachine, token: String) -> WindowsCreated {
    let name = m.name.clone();
    let mut m = m;
    if let Some(p) = m.pending.as_mut() {
        p.script_token = Some(token.clone());
        p.script_available = true;
    }
    WindowsCreated {
        script_url: format!(
            "{}/api/v1/windows/{name}/script/{token}",
            state.config.base_url()
        ),
        one_liner: windows_script::one_liner(&name),
        machine: m,
    }
}

/// Pre-stage the account: create it in the OU (creating the OU with the join
/// delegation if missing), set the one-time password, remember the record.
pub async fn create(
    state: &SharedState,
    user: &CurrentUser,
    req: &AddWindowsRequest,
) -> Result<WindowsCreated, AppError> {
    let name = normalize_name(&req.name)?;
    let ou = req
        .ou
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&state.config.windows_ou)
        .to_string();
    let ou = validate::ou_path(&ou)?;
    validate::short_text(&req.description, "description")?;
    // "create a new OU inside it": made first, with the Windows join delegation
    let ou = match req
        .new_ou
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(new_name) => {
            crate::org::ensure_plain_ou(state, &ou).await?;
            crate::org::resolve_target(
                state,
                user,
                Some(&ou),
                Some(new_name),
                &ou,
                &state.config.windows_join_account,
            )
            .await?
            .0
        }
        None => ou,
    };
    let ou = validate::ou_path(&ou)?;
    let ov = overview(state).await?;
    for d in &req.dns_dcs {
        if !ov.dcs.iter().any(|x| x.name.eq_ignore_ascii_case(d)) {
            return Err(AppError::BadRequest(format!("unknown DC {d:?}")));
        }
    }
    if ov.machines.iter().any(|m| m.name == name) {
        return Err(AppError::Conflict(format!(
            "a computer account {name} already exists"
        )));
    }
    let mut pw = machine_password();
    pw.push(b'\n');
    let env = [
        ("ADWIN_CMD", "create"),
        ("ADWIN_NAME", name.as_str()),
        ("ADWIN_OU", ou.as_str()),
        ("ADWIN_DESCRIPTION", req.description.as_str()),
        (
            "ADWIN_JOIN_ACCOUNT",
            state.config.windows_join_account.as_str(),
        ),
    ];
    let res = adwin(state, &env, Some(&pw)).await;
    pw.pop();
    let raw = match res {
        Ok(r) => r,
        Err(e) => {
            pw.iter_mut().for_each(|b| *b = 0);
            state.audit.record(
                &user.username,
                &user.ip,
                "windows.create",
                &name,
                "error",
                &e.to_string(),
            );
            return Err(e);
        }
    };
    let out: MutationOut = serde_json::from_str(raw.trim()).unwrap_or_default();
    let now = Utc::now();
    let rec = PendingRecord {
        name: name.clone(),
        ou: ou.clone(),
        created_at: now,
        expires_at: now + Duration::hours(state.config.windows_expiry_hours as i64),
        created_by: user.username.clone(),
        dns_dcs: req.dns_dcs.clone(),
        pwd_last_set_raw: out.pwd_last_set_raw,
        downloads: 0,
    };
    state.windows.upsert(rec);
    let token = state.windows.set_secret(&name, pw);
    state.audit.record(
        &user.username,
        &user.ip,
        "windows.create",
        &name,
        "ok",
        &format!(
            "pre-staged in {ou} ({}); expires {}; dns via {}",
            out.dn,
            (now + Duration::hours(state.config.windows_expiry_hours as i64))
                .format("%Y-%m-%d %H:%M UTC"),
            if req.dns_dcs.is_empty() {
                "all DCs".to_string()
            } else {
                req.dns_dcs.join(",")
            }
        ),
    );
    for m in out.messages {
        state
            .audit
            .record(&user.username, &user.ip, "windows.ou", &ou, "ok", &m);
    }
    let (m, _) = get(state, &name).await?;
    Ok(created_answer(state, m, token))
}

/// New one-time password for a pending account (lost download, restart).
pub async fn regenerate(
    state: &SharedState,
    user: &CurrentUser,
    name: &str,
) -> Result<WindowsCreated, AppError> {
    let (m, _) = get(state, name).await?;
    if m.status == WindowsStatus::Joined {
        return Err(AppError::Conflict(format!(
            "{} has already joined; a new password would break its membership",
            m.name
        )));
    }
    let rec = state
        .windows
        .record(&m.name)
        .ok_or_else(|| AppError::Conflict(format!("{} was not pre-staged by adctl", m.name)))?;
    let mut pw = machine_password();
    pw.push(b'\n');
    let res = adwin(
        state,
        &[("ADWIN_CMD", "setpw"), ("ADWIN_NAME", m.name.as_str())],
        Some(&pw),
    )
    .await;
    pw.pop();
    let raw = match res {
        Ok(r) => r,
        Err(e) => {
            pw.iter_mut().for_each(|b| *b = 0);
            state.audit.record(
                &user.username,
                &user.ip,
                "windows.regenerate",
                &m.name,
                "error",
                &e.to_string(),
            );
            return Err(e);
        }
    };
    let out: MutationOut = serde_json::from_str(raw.trim()).unwrap_or_default();
    let now = Utc::now();
    state.windows.upsert(PendingRecord {
        created_at: now,
        expires_at: now + Duration::hours(state.config.windows_expiry_hours as i64),
        created_by: user.username.clone(),
        pwd_last_set_raw: out.pwd_last_set_raw,
        downloads: 0,
        ..rec
    });
    let token = state.windows.set_secret(&m.name, pw);
    state.audit.record(
        &user.username,
        &user.ip,
        "windows.regenerate",
        &m.name,
        "ok",
        "new one-time password set; previous script invalid",
    );
    let (m, _) = get(state, &m.name).await?;
    Ok(created_answer(state, m, token))
}

/// The one-time script download. Returns (file name, script text).
pub async fn script(
    state: &SharedState,
    user: &CurrentUser,
    name: &str,
    token: &str,
) -> Result<(String, String), AppError> {
    let name = normalize_name(name)?;
    if token.len() != 32 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::NotFound("no such download".into()));
    }
    let rec = state
        .windows
        .record(&name)
        .ok_or_else(|| AppError::NotFound(format!("{name} is not pending")))?;
    let raw = adwin(state, &[("ADWIN_CMD", "list")], None).await?;
    let list: ListOut = serde_json::from_str(raw.trim())
        .map_err(|e| AppError::Internal(format!("windows listing: {e}")))?;
    let Some(pw) = state.windows.take_secret(&name, token) else {
        state.audit.record(
            &user.username,
            &user.ip,
            "windows.script_download",
            &name,
            "denied",
            "no script available for this token (already downloaded, regenerated or expired)",
        );
        return Err(AppError::NotFound(
            "this download link was already used or is no longer valid; regenerate the script"
                .into(),
        ));
    };
    let password = String::from_utf8_lossy(&pw).into_owned();
    let (text, dns, ou_dn) = script_params(state, &list, &rec, &password);
    drop(pw);
    state.windows.update(&name, |r| r.downloads += 1);
    state.audit.record(
        &user.username,
        &user.ip,
        "windows.script_download",
        &name,
        "ok",
        &format!(
            "one-time join script downloaded ({} bytes); account {ou_dn}; dns servers {}",
            text.len(),
            dns.join(",")
        ),
    );
    Ok((windows_script::file_name(&name), text))
}

/// The join script for the WinRM remote mode: rendered in memory for one job,
/// never offered as a download. A pending account whose one-time password is
/// no longer held (already downloaded, server restarted) gets a new one first.
/// Returns (computer name, DNS domain, script text).
pub async fn remote_script(
    state: &SharedState,
    user: &CurrentUser,
    name: &str,
) -> Result<(String, String, String), AppError> {
    let (m, _) = get(state, name).await?;
    if m.status == WindowsStatus::Joined {
        return Err(AppError::Conflict(format!(
            "{} has already joined the domain",
            m.name
        )));
    }
    if state.windows.record(&m.name).is_none() {
        return Err(AppError::Conflict(format!(
            "{} was not pre-staged by adctl; add it as a Windows machine first",
            m.name
        )));
    }
    if !state.windows.script_available(&m.name) {
        regenerate(state, user, &m.name).await?;
    }
    let rec = state
        .windows
        .record(&m.name)
        .ok_or_else(|| AppError::Conflict(format!("{} is no longer pending", m.name)))?;
    let raw = adwin(state, &[("ADWIN_CMD", "list")], None).await?;
    let list: ListOut = serde_json::from_str(raw.trim())
        .map_err(|e| AppError::Internal(format!("windows listing: {e}")))?;
    let pw = state
        .windows
        .take_secret_any(&m.name)
        .ok_or_else(|| AppError::Internal("one-time password not available".into()))?;
    let password = String::from_utf8_lossy(&pw).into_owned();
    let (text, _, _) = script_params(state, &list, &rec, &password);
    drop(pw);
    state.windows.update(&m.name, |r| r.downloads += 1);
    Ok((m.name, list.domain, text))
}

/// Delete the computer account and its DNS A records (joined or pending).
pub async fn remove(
    state: &SharedState,
    user: &CurrentUser,
    name: &str,
    action: &str,
) -> Result<Vec<String>, AppError> {
    let (m, _) = get(state, name).await?;
    if action == "windows.cancel" && m.status == WindowsStatus::Joined {
        return Err(AppError::Conflict(format!(
            "{} has joined; use Remove from domain",
            m.name
        )));
    }
    let res = adwin(
        state,
        &[("ADWIN_CMD", "delete"), ("ADWIN_NAME", m.name.as_str())],
        None,
    )
    .await;
    match res {
        Ok(raw) => {
            let out: MutationOut = serde_json::from_str(raw.trim()).unwrap_or_default();
            state.windows.remove(&m.name);
            state.audit.record(
                &user.username,
                &user.ip,
                action,
                &m.name,
                "ok",
                &out.messages.join("; "),
            );
            Ok(out.messages)
        }
        Err(e) => {
            state.audit.record(
                &user.username,
                &user.ip,
                action,
                &m.name,
                "error",
                &e.to_string(),
            );
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn computer(pwd: i64, os: &str, dns: &str) -> ComputerOut {
        ComputerOut {
            name: "PC1".into(),
            dn: "CN=PC1,OU=Windows,OU=Computers,DC=x".into(),
            ou: "OU=Windows,OU=Computers".into(),
            description: String::new(),
            dns_host_name: dns.into(),
            operating_system: os.into(),
            operating_system_version: String::new(),
            pwd_last_set: None,
            pwd_last_set_raw: pwd,
            last_logon: None,
            when_created: None,
            dns_a: vec![],
            enabled: true,
        }
    }

    fn rec(pwd: i64, expires_in_h: i64) -> PendingRecord {
        PendingRecord {
            name: "PC1".into(),
            ou: "OU=Windows,OU=Computers".into(),
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::hours(expires_in_h),
            created_by: "alice".into(),
            dns_dcs: vec![],
            pwd_last_set_raw: pwd,
            downloads: 0,
        }
    }

    #[test]
    fn status_rules() {
        let now = Utc::now();
        assert_eq!(
            status_of(&computer(100, "", ""), Some(&rec(100, 1)), now),
            WindowsStatus::Pending
        );
        assert_eq!(
            status_of(&computer(100, "", ""), Some(&rec(100, -1)), now),
            WindowsStatus::Expired
        );
        // Windows rotated the machine password at join
        assert_eq!(
            status_of(&computer(200, "", ""), Some(&rec(100, 1)), now),
            WindowsStatus::Joined
        );
        // joined and expired-by-time still counts as joined
        assert_eq!(
            status_of(
                &computer(100, "Windows 10 Pro", ""),
                Some(&rec(100, -1)),
                now
            ),
            WindowsStatus::Joined
        );
        assert_eq!(
            status_of(&computer(100, "", "pc1.ad.example.com"), None, now),
            WindowsStatus::Joined
        );
        assert_eq!(
            status_of(&computer(100, "", ""), None, now),
            WindowsStatus::Unknown
        );
    }

    #[test]
    fn windows_filter() {
        let ou = "OU=Windows,OU=Computers";
        assert!(is_windows(&computer(1, "", ""), ou, None));
        let mut linux = computer(1, "Rocky Linux", "");
        linux.ou = "OU=Linux,OU=Computers".into();
        assert!(!is_windows(&linux, ou, None));
        let mut other = computer(1, "Windows 11 Enterprise", "");
        other.ou = "CN=Computers".into();
        assert!(is_windows(&other, ou, None));
        let mut sub = computer(1, "", "");
        sub.ou = "OU=Kiosks,OU=Windows,OU=Computers".into();
        assert!(is_windows(&sub, ou, None));
        assert!(is_windows(&linux, ou, Some(&rec(1, 1))));
    }

    #[test]
    fn names_and_passwords() {
        assert_eq!(normalize_name(" ws-01$ ").unwrap(), "WS-01");
        assert!(normalize_name("bad name").is_err());
        let pw = machine_password();
        assert_eq!(pw.len(), 40);
        assert!(pw.iter().all(|b| b.is_ascii_alphanumeric()));
        assert_ne!(pw, machine_password());
    }

    #[test]
    fn secrets_are_one_shot() {
        let dir = std::env::temp_dir().join(format!("adctl-win-{}", crate::auth::random_hex(4)));
        let store = WindowsStore::load(dir.join("windows.json"));
        let token = store.set_secret("PC1", b"secret".to_vec());
        assert!(store.script_available("PC1"));
        assert!(store.take_secret("PC1", "0000").is_none());
        assert_eq!(
            store.take_secret("PC1", &token).unwrap(),
            b"secret".to_vec()
        );
        assert!(store.take_secret("PC1", &token).is_none());
        assert!(!store.script_available("PC1"));
    }
}
