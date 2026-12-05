//! Backup settings: the backup script's env file (`backup.env`), the backup
//! public key in its keyring, the off-host rsync target (adctl's SSH key,
//! pinned host keys), local retention and the systemd timer; plus the status
//! of the last run and the bundle list.
//!
//! A generated private key is offered for download exactly once: it is kept
//! in memory (15 minutes at most) under a random token and zeroed after the
//! download. Only the public key is imported into the keyring on the host.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::Utc;

use adctl_core::validate;
use adctl_core::{
    BackupInfo, BackupRun, BackupSettings, BackupTimer, GenerateKeyRequest, ImportKeyRequest,
    JobKind, KeyGenerated, KeyImported, TestConnectionResult, UpdateBackupSettingsRequest,
};

use crate::auth::CurrentUser;
use crate::cmd;
use crate::errors::AppError;
use crate::gpg;
use crate::jobs::Step;
use crate::ssh::{SecretDir, Target};
use crate::state::SharedState;

const KEY_DOWNLOAD_TTL: Duration = Duration::from_secs(15 * 60);
const SYSTEMD_DIR: &str = "/etc/systemd/system";

// ------------------------------------------------------------- env file --

/// `KEY=VALUE` file as the shell reads it (one assignment per line, optional
/// double quotes); comments and unknown lines are preserved on rewrite.
#[derive(Debug, Clone, Default)]
pub struct EnvFile {
    lines: Vec<String>,
}

impl EnvFile {
    pub fn parse(text: &str) -> Self {
        Self {
            lines: text.lines().map(str::to_string).collect(),
        }
    }

    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .map(|t| Self::parse(&t))
            .unwrap_or_default()
    }

    fn split(line: &str) -> Option<(&str, &str)> {
        let l = line.trim_start();
        if l.starts_with('#') {
            return None;
        }
        let (k, v) = l.split_once('=')?;
        let k = k.trim();
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return None;
        }
        Some((k, v.trim()))
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.lines.iter().rev().find_map(|l| {
            let (k, v) = Self::split(l)?;
            (k == key).then(|| v.trim_matches('"').to_string())
        })
    }

    /// Set (or append) a key; values are double-quoted when they contain
    /// spaces. Values must not contain quotes or newlines (validated by the
    /// callers).
    pub fn set(&mut self, key: &str, value: &str) {
        let rendered = if value.contains(' ') {
            format!("{key}=\"{value}\"")
        } else {
            format!("{key}={value}")
        };
        if let Some(l) = self
            .lines
            .iter_mut()
            .find(|l| Self::split(l).is_some_and(|(k, _)| k == key))
        {
            *l = rendered;
        } else {
            self.lines.push(rendered);
        }
    }

    pub fn render(&self) -> String {
        let mut s = self.lines.join("\n");
        s.push('\n');
        s
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("env.adctl-tmp");
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(self.render().as_bytes())?;
        std::fs::rename(&tmp, path)
    }
}

/// The settings adctl manages, as read from the env file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    pub recipient: String,
    pub gnupg_home: PathBuf,
    pub offhost_target: String,
    pub keep_local: u32,
}

pub fn stored(state: &SharedState) -> Stored {
    let path = state.config.backup_env();
    let env = EnvFile::load(path);
    let gnupg_home = env
        .get("GNUPGHOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| path.parent().unwrap_or(Path::new("/")).join("gnupg"));
    Stored {
        recipient: env.get("GPG_RECIPIENT").unwrap_or_default(),
        gnupg_home,
        offhost_target: env.get("OFFHOST_TARGET").unwrap_or_default(),
        keep_local: env
            .get("KEEP_LOCAL")
            .and_then(|v| v.parse().ok())
            .unwrap_or(7),
    }
}

// ---------------------------------------------------------- key downloads --

struct PendingKey {
    data: Vec<u8>,
    fingerprint: String,
    created: Instant,
}

impl Drop for PendingKey {
    fn drop(&mut self) {
        self.data.iter_mut().for_each(|b| *b = 0);
    }
}

#[derive(Default)]
pub struct BackupStore {
    keys: Mutex<HashMap<String, PendingKey>>,
}

impl BackupStore {
    fn put(&self, data: Vec<u8>, fingerprint: String) -> String {
        let token = crate::auth::random_hex(16);
        let mut m = self.keys.lock().unwrap_or_else(|p| p.into_inner());
        m.retain(|_, k| k.created.elapsed() < KEY_DOWNLOAD_TTL);
        m.insert(
            token.clone(),
            PendingKey {
                data,
                fingerprint,
                created: Instant::now(),
            },
        );
        token
    }

    /// Is a download for `token` still waiting? (for the page)
    pub fn peek(&self, token: &str) -> Option<String> {
        let mut m = self.keys.lock().unwrap_or_else(|p| p.into_inner());
        m.retain(|_, k| k.created.elapsed() < KEY_DOWNLOAD_TTL);
        m.get(token).map(|k| k.fingerprint.clone())
    }

    fn take(&self, token: &str) -> Option<(Vec<u8>, String)> {
        let mut m = self.keys.lock().unwrap_or_else(|p| p.into_inner());
        m.retain(|_, k| k.created.elapsed() < KEY_DOWNLOAD_TTL);
        m.remove(token)
            .map(|mut k| (std::mem::take(&mut k.data), k.fingerprint.clone()))
    }
}

fn token_ok(t: &str) -> bool {
    t.len() == 32 && t.chars().all(|c| c.is_ascii_hexdigit())
}

// ------------------------------------------------------------------ timer --

async fn timer_status(unit: &str) -> BackupTimer {
    let out = cmd::run(
        &[
            "systemctl".into(),
            "show".into(),
            "--property=LoadState,ActiveState,UnitFileState,NextElapseUSecRealtime,TimersCalendar"
                .into(),
            unit.into(),
        ],
        None,
        Duration::from_secs(15),
    )
    .await;
    let Ok(o) = out else {
        return BackupTimer::default();
    };
    let get = |k: &str| {
        o.stdout
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{k}=")))
            .unwrap_or("")
            .to_string()
    };
    let load = get("LoadState");
    let calendar = get("TimersCalendar");
    let on_calendar = calendar
        .split("OnCalendar=")
        .nth(1)
        .map(|s| s.split(';').next().unwrap_or("").trim().to_string())
        .unwrap_or_default();
    BackupTimer {
        installed: load == "loaded",
        enabled: get("UnitFileState") == "enabled",
        active: get("ActiveState") == "active",
        next_run: get("NextElapseUSecRealtime"),
        on_calendar,
    }
}

/// `*-*-* 02:17:00` → `02:17`
pub fn calendar_time(on_calendar: &str) -> String {
    on_calendar
        .split_whitespace()
        .last()
        .and_then(|t| t.rsplit_once(':'))
        .map(|(hm, _)| hm.to_string())
        .filter(|hm| validate::parse_time_of_day(hm).is_ok())
        .unwrap_or_default()
}

fn dropin_path(unit: &str) -> PathBuf {
    Path::new(SYSTEMD_DIR).join(format!("{unit}.d/adctl.conf"))
}

pub fn dropin_text(time: &str) -> String {
    format!(
        "# Managed by adctl (Domain controllers -> Backups). Overrides the installed OnCalendar.\n[Timer]\nOnCalendar=\nOnCalendar=*-*-* {time}:00\n"
    )
}

// ---------------------------------------------------------------- status --

pub fn last_run(backup_dir: &Path) -> Option<BackupRun> {
    let text = std::fs::read_to_string(backup_dir.join("last-run.json")).ok()?;
    serde_json::from_str(&text).ok()
}

pub async fn settings(state: &SharedState) -> BackupSettings {
    if let Some(s) = crate::kube_backup::settings(state).await {
        return s;
    }
    let st = stored(state);
    let env_path = state.config.backup_env();
    let (key, timer) = futures::join!(
        {
            let home = st.gnupg_home.clone();
            let fpr = st.recipient.clone();
            tokio::task::spawn_blocking(move || gpg::key_info(&home, &fpr))
        },
        timer_status(&state.config.backup_timer)
    );
    let key = key.ok().and_then(|r| r.ok()).flatten();
    let configured = key.as_ref().is_some_and(|k| k.can_encrypt);
    let backups: Vec<BackupInfo> = crate::dcs::list_backups(&state.config.backup_dir);
    let last = last_run(&state.config.backup_dir);
    let mut warnings = Vec::new();
    if !configured {
        warnings.push(if st.recipient.is_empty() {
            "Backups are not configured: no encryption key. Generate one or paste your public key."
                .to_string()
        } else {
            format!(
                "Backups are not configured: recipient {} is not in the keyring {}",
                st.recipient,
                st.gnupg_home.display()
            )
        });
    }
    if configured && st.offhost_target.is_empty() {
        warnings.push("Backups are not copied off-host (local only).".into());
    }
    if configured && timer.installed && !timer.enabled {
        warnings.push("Scheduled backups are off (timer disabled).".into());
    }
    if let Some(r) = &last {
        if r.status != "ok" {
            warnings.push(format!("The last backup run failed: {}", r.error));
        }
    }
    let schedule_time = calendar_time(&timer.on_calendar);
    BackupSettings {
        configured,
        env_file: env_path.display().to_string(),
        gnupg_home: st.gnupg_home.display().to_string(),
        recipient: st.recipient.clone(),
        recipient_uid: key.map(|k| k.uid).unwrap_or_default(),
        offhost_target: st.offhost_target.clone(),
        keep_local: st.keep_local,
        schedule_time: if schedule_time.is_empty() {
            "02:17".into()
        } else {
            schedule_time
        },
        schedule_enabled: timer.enabled,
        timer,
        last_run: last,
        backup_dir: state.config.backup_dir.display().to_string(),
        latest_backup: backups.first().cloned(),
        backups,
        ssh_public_key: state.ssh.public_key.clone(),
        managed_by: String::new(),
        warnings,
        supported: !state.config.backup_cmd.is_empty(),
    }
}

/// Refuse to start a backup job while no recipient key is configured (the
/// script would only fail).
pub async fn ensure_configured(state: &SharedState) -> Result<(), AppError> {
    if state.config.kube_backup().is_some() {
        return crate::kube_backup::ensure_available(state).await;
    }
    let st = stored(state);
    let home = st.gnupg_home.clone();
    let fpr = st.recipient.clone();
    let key = tokio::task::spawn_blocking(move || gpg::key_info(&home, &fpr))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
        .map_err(|e| AppError::Internal(e.to_string()))?;
    if key.is_some_and(|k| k.can_encrypt) {
        Ok(())
    } else {
        Err(AppError::BadRequest(
            "Backups are not configured: no encryption key. Open Domain controllers → Backups → Set up backups (or /dcs/backups) first.".into(),
        ))
    }
}

// --------------------------------------------------------------- mutations --

fn write_env(state: &SharedState, f: impl FnOnce(&mut EnvFile)) -> Result<(), AppError> {
    let path = state.config.backup_env();
    let mut env = EnvFile::load(path);
    f(&mut env);
    env.save(path)?;
    Ok(())
}

pub async fn generate_key(
    state: &SharedState,
    user: &CurrentUser,
    req: &GenerateKeyRequest,
) -> Result<KeyGenerated, AppError> {
    crate::kube_backup::refuse_if_managed(state)?;
    validate::passphrase(&req.passphrase)?;
    if req.passphrase != req.passphrase_confirm {
        return Err(AppError::BadRequest("the two passphrases differ".into()));
    }
    let st = stored(state);
    let uid = format!(
        "adctl backup ({}) <adctl-backup@{}>",
        state.config.realm, state.config.domain
    );
    let pass = req.passphrase.clone();
    let home = st.gnupg_home.clone();
    let res = tokio::task::spawn_blocking(move || {
        let g = gpg::generate_key(&uid, &pass)?;
        gpg::import_public(&home, &g.public_armored)?;
        Ok::<_, gpg::GpgError>(g)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;
    let g = match res {
        Ok(g) => g,
        Err(e) => {
            state.audit.record(
                &user.username,
                &user.ip,
                "backup.key_generate",
                "",
                "error",
                &e.to_string(),
            );
            return Err(AppError::Internal(e.to_string()));
        }
    };
    write_env(state, |env| {
        env.set("GPG_RECIPIENT", &g.fingerprint);
        env.set("GNUPGHOME", &st.gnupg_home.display().to_string());
    })?;
    let token = state.backup.put(g.private_armored, g.fingerprint.clone());
    state.audit.record(
        &user.username,
        &user.ip,
        "backup.key_generate",
        &g.fingerprint,
        "ok",
        &format!(
            "{}; public key imported into {}; private key offered for one-time download",
            g.uid,
            st.gnupg_home.display()
        ),
    );
    Ok(KeyGenerated {
        fingerprint: g.fingerprint,
        uid: g.uid,
        download_url: format!("{}/api/v1/backups/key/{token}", state.config.base_url()),
        download_token: token,
        expires_at: Utc::now() + chrono::Duration::from_std(KEY_DOWNLOAD_TTL).unwrap_or_default(),
    })
}

/// The one-time private key download. Returns (file name, armored key).
pub fn download_key(
    state: &SharedState,
    user: &CurrentUser,
    token: &str,
) -> Result<(String, Vec<u8>), AppError> {
    if !token_ok(token) {
        return Err(AppError::NotFound("no such download".into()));
    }
    match state.backup.take(token) {
        Some((data, fpr)) => {
            state.audit.record(
                &user.username,
                &user.ip,
                "backup.key_download",
                &fpr,
                "ok",
                "private key downloaded once; removed from server memory",
            );
            Ok((
                format!(
                    "adctl-backup-key-{}-{}.asc",
                    state.config.realm.to_ascii_lowercase(),
                    &fpr[fpr.len().saturating_sub(8)..]
                ),
                data,
            ))
        }
        None => {
            state.audit.record(
                &user.username,
                &user.ip,
                "backup.key_download",
                "",
                "denied",
                "token unknown, used or expired",
            );
            Err(AppError::NotFound(
                "this download was already used or has expired (15 minutes). Generate a new key if you did not save it.".into(),
            ))
        }
    }
}

pub async fn import_key(
    state: &SharedState,
    user: &CurrentUser,
    req: &ImportKeyRequest,
) -> Result<KeyImported, AppError> {
    crate::kube_backup::refuse_if_managed(state)?;
    if req.public_key.len() > 64 * 1024 {
        return Err(AppError::BadRequest("key text too large".into()));
    }
    let st = stored(state);
    let armored = req.public_key.clone();
    let home = st.gnupg_home.clone();
    let res = tokio::task::spawn_blocking(move || gpg::import_public(&home, &armored))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let info = match res {
        Ok(i) => i,
        Err(e) => {
            state.audit.record(
                &user.username,
                &user.ip,
                "backup.key_import",
                "",
                "error",
                &e.to_string(),
            );
            return Err(AppError::BadRequest(e.to_string()));
        }
    };
    write_env(state, |env| {
        env.set("GPG_RECIPIENT", &info.fingerprint);
        env.set("GNUPGHOME", &st.gnupg_home.display().to_string());
    })?;
    state.audit.record(
        &user.username,
        &user.ip,
        "backup.key_import",
        &info.fingerprint,
        "ok",
        &info.uid,
    );
    Ok(KeyImported {
        fingerprint: info.fingerprint,
        uid: info.uid,
    })
}

/// The ssh options the backup script and the connection test share.
pub fn ssh_opts(state: &SharedState) -> String {
    format!(
        "-o UserKnownHostsFile={} -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o ConnectTimeout=15",
        state.ssh.known_hosts.display()
    )
}

pub async fn update_settings(
    state: &SharedState,
    user: &CurrentUser,
    req: &UpdateBackupSettingsRequest,
) -> Result<BackupSettings, AppError> {
    crate::kube_backup::refuse_if_managed(state)?;
    let target = req.offhost_target.trim().to_string();
    if !target.is_empty() {
        validate::parse_offhost_target(&target)?;
    }
    validate::keep_local(req.keep_local)?;
    let time = req.schedule_time.trim().to_string();
    if !time.is_empty() {
        validate::parse_time_of_day(&time)?;
    }
    let res: Result<String, AppError> = async {
        let key = state.ssh.key.display().to_string();
        let opts = ssh_opts(state);
        write_env(state, |env| {
            env.set("OFFHOST_TARGET", &target);
            env.set("KEEP_LOCAL", &req.keep_local.to_string());
            if !target.is_empty() {
                env.set("OFFHOST_SSH_KEY", &key);
                env.set("OFFHOST_SSH_OPTS", &opts);
            }
            if !time.is_empty() {
                env.set("BACKUP_TIME", &time);
            }
        })?;
        let unit = state.config.backup_timer.clone();
        let timer = timer_status(&unit).await;
        let mut detail = format!(
            "offhost_target={} keep_local={}",
            if target.is_empty() {
                "(local only)"
            } else {
                &target
            },
            req.keep_local
        );
        if timer.installed {
            if !time.is_empty() {
                let path = dropin_path(&unit);
                let text = dropin_text(&time);
                let current = std::fs::read_to_string(&path).unwrap_or_default();
                if current != text {
                    if let Some(d) = path.parent() {
                        std::fs::create_dir_all(d)?;
                    }
                    std::fs::write(&path, text)?;
                    cmd::run(
                        &["systemctl".into(), "daemon-reload".into()],
                        None,
                        Duration::from_secs(60),
                    )
                    .await?;
                }
            }
            let action = if req.schedule_enabled {
                vec!["systemctl", "enable", "--now", unit.as_str()]
            } else {
                vec!["systemctl", "disable", "--now", unit.as_str()]
            };
            let out = cmd::run(
                &action.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                None,
                Duration::from_secs(60),
            )
            .await?;
            if !out.success() {
                return Err(AppError::Internal(format!(
                    "systemctl {} {unit}: {}",
                    action[1],
                    out.message()
                )));
            }
            detail.push_str(&format!(
                " schedule={} at {}",
                if req.schedule_enabled { "on" } else { "off" },
                if time.is_empty() { "unchanged" } else { &time }
            ));
        } else if req.schedule_enabled {
            detail.push_str(&format!(
                " (schedule not applied: {unit} is not installed on this host)"
            ));
        }
        Ok(detail)
    }
    .await;
    match res {
        Ok(detail) => {
            state.audit.record(
                &user.username,
                &user.ip,
                "backup.settings",
                "backup.env",
                "ok",
                &detail,
            );
            Ok(settings(state).await)
        }
        Err(e) => {
            state.audit.record(
                &user.username,
                &user.ip,
                "backup.settings",
                "backup.env",
                "error",
                &e.to_string(),
            );
            Err(e)
        }
    }
}

/// Pin the target's host key on first use and copy an empty marker file with
/// rsync over SSH, exactly as the backup script would.
pub async fn test_connection(
    state: &SharedState,
    user: &CurrentUser,
    target: &str,
) -> Result<TestConnectionResult, AppError> {
    crate::kube_backup::refuse_if_managed(state)?;
    let target = target.trim();
    let (ssh_user, host, path) = validate::parse_offhost_target(target)?;
    let t = Target::new(&host, 22, &ssh_user)?;
    let known_before = std::fs::read_to_string(&state.ssh.known_hosts).unwrap_or_default();
    let mut pinned = Vec::new();
    let already = known_before.lines().any(|l| {
        let first = l.split_whitespace().next().unwrap_or("");
        first == host || first.split(',').any(|h| h == host)
    });
    if !already {
        let (lines, fps) = state.ssh.scan_host_keys(&t).await?;
        state.ssh.pin(&lines)?;
        pinned = fps;
    }
    let dir = SecretDir::new()?;
    let marker = dir.write(".adctl-connection-test", b"")?;
    let ssh_cmd = format!(
        "ssh -i {} -o BatchMode=yes {}",
        state.ssh.key.display(),
        ssh_opts(state)
    );
    let dest = format!("{ssh_user}@{host}:{}/", path.trim_end_matches('/'));
    let argv = vec![
        "rsync".to_string(),
        "-a".into(),
        "-e".into(),
        ssh_cmd,
        marker.display().to_string(),
        dest,
    ];
    let out = cmd::run(&argv, None, Duration::from_secs(60)).await?;
    drop(dir);
    let ok = out.success();
    let detail = if ok {
        format!("rsync over SSH as {ssh_user}@{host} into {path} works (marker file .adctl-connection-test written)")
    } else {
        crate::ssh::sanitize(&format!("rsync exit {:?}: {}", out.code, out.message()))
    };
    state.audit.record(
        &user.username,
        &user.ip,
        "backup.test_connection",
        target,
        if ok { "ok" } else { "error" },
        &format!(
            "{detail}{}",
            if pinned.is_empty() {
                String::new()
            } else {
                format!("; host key pinned on first use: {}", pinned.join(" | "))
            }
        ),
    );
    Ok(TestConnectionResult {
        ok,
        target: target.to_string(),
        detail,
        pinned_fingerprints: pinned,
    })
}

/// Job: checksum + "encrypted to the configured key" check of the newest
/// bundle. Fixed shell text; the variable parts are positional parameters.
pub fn verify_steps(state: &SharedState) -> Result<Vec<Step>, AppError> {
    crate::kube_backup::refuse_if_managed(state)?;
    const SH: &str = r#"set -e
dir=$1 file=$2 home=$3 fpr=$4
cd "$dir"
echo "bundle: $file ($(stat -c %s "$file") bytes, $(date -u -r "$file" +%FT%TZ))"
sha256sum -c "$file.sha256"
pk=$(GNUPGHOME=$home gpg --batch --list-only --list-packets "$file" 2>/dev/null | sed -n 's/.*keyid \([0-9A-Fa-f]*\).*/\1/p' | head -1)
[ -n "$pk" ] || { echo "ERROR: not an OpenPGP public-key encrypted file"; exit 1; }
subs=$(GNUPGHOME=$home gpg --batch --with-colons --list-keys "$fpr" | awk -F: '($1=="sub"||$1=="pub") && $12 ~ /e/ {print $5}')
echo "encrypted to key id $pk; configured recipient $fpr has encryption key id(s): $subs"
case " $subs " in *" $pk "*) echo "OK: bundle is intact and encrypted to the configured backup key";; *) echo "ERROR: bundle is encrypted to a different key"; exit 1;; esac
"#;
    let st = stored(state);
    let latest = crate::dcs::list_backups(&state.config.backup_dir)
        .into_iter()
        .next()
        .ok_or_else(|| AppError::BadRequest("no backup bundle to verify yet".into()))?;
    Ok(vec![Step::Command {
        label: format!("verify {}", latest.file),
        argv: vec![
            "sh".into(),
            "-c".into(),
            SH.into(),
            "adctl-verify".into(),
            state.config.backup_dir.display().to_string(),
            latest.file,
            st.gnupg_home.display().to_string(),
            st.recipient,
        ],
        cwd: None,
        env: vec![],
    }])
}

pub fn verify_kind() -> JobKind {
    JobKind::BackupVerify
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_file_round_trip() {
        let text =
            "# comment\nCONTAINER=samba-dc\nGPG_RECIPIENT=\nKEEP_LOCAL=7\nCONFIG_PATHS=\"/a /b\"\n";
        let mut e = EnvFile::parse(text);
        assert_eq!(e.get("CONTAINER").as_deref(), Some("samba-dc"));
        assert_eq!(e.get("GPG_RECIPIENT").as_deref(), Some(""));
        assert_eq!(e.get("CONFIG_PATHS").as_deref(), Some("/a /b"));
        assert_eq!(e.get("MISSING"), None);
        e.set("GPG_RECIPIENT", "ABCDEF");
        e.set("OFFHOST_TARGET", "backup@h:/x");
        e.set("OFFHOST_SSH_OPTS", "-o A=b -o C=d");
        let out = e.render();
        assert!(
            out.starts_with("# comment\nCONTAINER=samba-dc\nGPG_RECIPIENT=ABCDEF\nKEEP_LOCAL=7\n")
        );
        assert!(out.contains("\nOFFHOST_TARGET=backup@h:/x\n"));
        assert!(out.contains("\nOFFHOST_SSH_OPTS=\"-o A=b -o C=d\"\n"));
        // the shell reads it back the same way
        let again = EnvFile::parse(&out);
        assert_eq!(
            again.get("OFFHOST_SSH_OPTS").as_deref(),
            Some("-o A=b -o C=d")
        );
        assert_eq!(again.get("CONFIG_PATHS").as_deref(), Some("/a /b"));
    }

    #[test]
    fn calendar_and_dropin() {
        assert_eq!(calendar_time("*-*-* 02:17:00"), "02:17");
        assert_eq!(calendar_time("daily"), "");
        assert_eq!(calendar_time(""), "");
        let d = dropin_text("23:45");
        assert!(d.contains("[Timer]\nOnCalendar=\nOnCalendar=*-*-* 23:45:00\n"));
        assert!(token_ok(&"a".repeat(32)) && !token_ok("abc"));
    }

    #[test]
    fn key_store_is_one_shot() {
        let s = BackupStore::default();
        let t = s.put(b"KEY".to_vec(), "FPR".into());
        assert_eq!(s.peek(&t).as_deref(), Some("FPR"));
        assert_eq!(s.take(&t).unwrap().0, b"KEY".to_vec());
        assert!(s.take(&t).is_none());
        assert!(s.peek(&t).is_none());
    }
}
