//! Backups with the Kubernetes backend. The nightly backup is the CronJob in
//! `k8s/ops/backup.yaml` (`samba-tool domain backup offline` inside the DC
//! pod, encrypted there to the public key from a Secret, written to the
//! `samba-backup` PVC). adctl does not run a backup script of its own here:
//!
//! * the Backups page shows the CronJob (schedule, suspended or not, last
//!   schedule) and its retained Jobs, each with the bundle name, size and
//!   recipient fingerprint parsed from the Job's pod log;
//! * "Run backup now" creates a Job from the CronJob's template (what
//!   `kubectl create job --from=cronjob/…` does) and follows its log;
//! * key, retention, schedule and off-host copy are **not** editable: they
//!   live in the manifest, and the page says so (`BackupSettings::managed_by`).
//!
//! The bundle list is therefore "bundles of the retained runs" (the CronJob
//! keeps `successfulJobsHistoryLimit` Jobs; manual Jobs are kept for
//! [`MANUAL_JOB_TTL_SECS`]), not a directory listing of the PVC, which no
//! pod of this namespace mounts. `kubectl -n samba-ad get jobs` and the
//! reader pod in `tests/k8s-pilot/70-backup-restore.sh` show the rest.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Datelike, TimeZone, Utc};
use k8s_openapi::api::batch::v1::{CronJob, Job};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

use adctl_core::{BackupInfo, BackupRun, BackupSettings, BackupTimer};

use crate::errors::AppError;
use crate::jobs::{DynRun, Step};
use crate::kube::Kube;
use crate::state::SharedState;

/// Jobs created by "Run backup now" are deleted by the Job controller after
/// this (30 days); the CronJob's own history limits do not cover them.
pub const MANUAL_JOB_TTL_SECS: i32 = 30 * 24 * 3600;
/// Runs shown on the page (newest first).
const SHOW_RUNS: usize = 10;
/// How long "Run backup now" waits for the Job (the template's
/// `activeDeadlineSeconds` is 3600).
const RUN_DEADLINE: Duration = Duration::from_secs(3700);

/// What a backup Job's log says.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogSummary {
    /// `encrypted bundle <file> (<size>)`
    pub bundle: Option<String>,
    pub size_bytes: u64,
    /// `recipient <fingerprint>`
    pub recipient: String,
    /// `ERROR: …` lines
    pub errors: Vec<String>,
    /// the final `done` line was printed
    pub done: bool,
}

/// Parse the log of `k8s/ops/backup.yaml`'s script.
pub fn parse_log(text: &str) -> LogSummary {
    let mut s = LogSummary::default();
    for raw in text.lines() {
        let line = raw.trim();
        // "2026-12-04T17:30:01Z samba-dc-backup: encrypted bundle X (1.6M)"
        let msg = line
            .split_once("samba-dc-backup: ")
            .map(|(_, m)| m)
            .unwrap_or(line);
        if let Some(rest) = msg.strip_prefix("encrypted bundle ") {
            let (file, size) = rest
                .rsplit_once(" (")
                .map(|(f, sz)| (f, sz.trim_end_matches(')')))
                .unwrap_or((rest, ""));
            s.bundle = Some(file.trim().to_string());
            s.size_bytes = human_size(size);
        } else if let Some(fpr) = msg.strip_prefix("recipient ") {
            s.recipient = fpr.trim().to_string();
        } else if let Some(e) = msg.strip_prefix("ERROR: ") {
            s.errors.push(e.trim().to_string());
        } else if msg == "done" {
            s.done = true;
        }
    }
    s
}

/// `du -h` style size → bytes (`1.6M`, `512K`, `2.0G`, `900`).
pub fn human_size(s: &str) -> u64 {
    let s = s.trim();
    if s.is_empty() {
        return 0;
    }
    let (num, unit) = match s
        .char_indices()
        .find(|(_, c)| !c.is_ascii_digit() && *c != '.')
    {
        Some((i, _)) => (&s[..i], &s[i..]),
        None => (s, ""),
    };
    let n: f64 = num.parse().unwrap_or(0.0);
    let mult: f64 = match unit.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1.0,
        "K" | "KB" | "KIB" => 1024.0,
        "M" | "MB" | "MIB" => 1024.0 * 1024.0,
        "G" | "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "T" | "TB" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    (n * mult).round() as u64
}

/// `17 2 * * *` → `02:17` (a daily schedule; anything else → None).
pub fn cron_time(schedule: &str) -> Option<String> {
    let f: Vec<&str> = schedule.split_whitespace().collect();
    if f.len() != 5 || f[2] != "*" || f[3] != "*" || f[4] != "*" {
        return None;
    }
    let m: u32 = f[0].parse().ok()?;
    let h: u32 = f[1].parse().ok()?;
    (m < 60 && h < 24).then(|| format!("{h:02}:{m:02}"))
}

/// Next firing of a daily `M H * * *` schedule after `now` (UTC, as the
/// CronJob has no `timeZone`).
pub fn next_daily(schedule: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let t = cron_time(schedule)?;
    let (h, m) = t.split_once(':')?;
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    let today = Utc
        .with_ymd_and_hms(now.year(), now.month(), now.day(), h, m, 0)
        .single()?;
    Some(if today > now {
        today
    } else {
        today + chrono::Duration::days(1)
    })
}

fn labels_of(meta: Option<&ObjectMeta>) -> Vec<(String, String)> {
    meta.and_then(|m| m.labels.as_ref())
        .map(|l| l.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

/// A Job belongs to the backup CronJob when the CronJob owns it, or when its
/// pod template carries every label of the CronJob's pod template (manual
/// Jobs created from the template, by adctl or `kubectl create job --from`).
pub fn is_backup_job(job: &Job, cj: &CronJob) -> bool {
    if let (Some(uid), Some(owners)) = (
        cj.metadata.uid.as_deref(),
        job.metadata.owner_references.as_ref(),
    ) {
        if owners.iter().any(|o| o.uid == uid) {
            return true;
        }
    }
    let want = labels_of(
        cj.spec
            .job_template
            .spec
            .as_ref()
            .and_then(|s| s.template.metadata.as_ref()),
    );
    if want.is_empty() {
        return false;
    }
    let have = labels_of(job.spec.as_ref().and_then(|s| s.template.metadata.as_ref()));
    want.iter().all(|kv| have.contains(kv))
}

/// `KEEP` of the backup container in the CronJob template (default 7).
pub fn keep_of(cj: &CronJob) -> u32 {
    cj.spec
        .job_template
        .spec
        .as_ref()
        .and_then(|s| s.template.spec.as_ref())
        .map(|p| p.containers.iter())
        .into_iter()
        .flatten()
        .flat_map(|c| c.env.iter().flatten())
        .find(|e| e.name == "KEEP")
        .and_then(|e| e.value.as_deref())
        .and_then(|v| v.parse().ok())
        .unwrap_or(7)
}

/// One Job of the backup CronJob, with what its log said.
#[derive(Debug, Clone)]
pub struct Run {
    pub name: String,
    pub started: Option<DateTime<Utc>>,
    pub finished: Option<DateTime<Utc>>,
    pub succeeded: bool,
    pub failed: bool,
    pub active: bool,
    pub log: LogSummary,
}

/// k8s-openapi `Time` (jiff) → chrono.
fn to_chrono(t: &k8s_openapi::apimachinery::pkg::apis::meta::v1::Time) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(t.0.as_second(), t.0.subsec_nanosecond().max(0) as u32)
}

fn job_times(
    job: &Job,
) -> (
    Option<DateTime<Utc>>,
    Option<DateTime<Utc>>,
    bool,
    bool,
    bool,
) {
    let st = job.status.as_ref();
    let started = st.and_then(|s| s.start_time.as_ref()).and_then(to_chrono);
    let finished = st
        .and_then(|s| s.completion_time.as_ref())
        .and_then(to_chrono);
    let succeeded = st.and_then(|s| s.succeeded).unwrap_or(0) > 0;
    let failed_count = st.and_then(|s| s.failed).unwrap_or(0) > 0;
    let failed_cond = st
        .and_then(|s| s.conditions.as_ref())
        .map(|c| c.iter().any(|c| c.type_ == "Failed" && c.status == "True"))
        .unwrap_or(false);
    let active = st.and_then(|s| s.active).unwrap_or(0) > 0;
    (
        started,
        finished,
        succeeded,
        failed_count || failed_cond,
        active,
    )
}

async fn run_of(kube: &Kube, job: &Job) -> Run {
    let name = job.metadata.name.clone().unwrap_or_default();
    let (started, finished, succeeded, failed, active) = job_times(job);
    let mut log = LogSummary::default();
    if let Ok(pods) = kube.job_pods(&name).await {
        // the newest pod of the Job (backoffLimit 0: normally exactly one)
        let mut pods = pods;
        pods.sort_by_key(|p| p.metadata.creation_timestamp.as_ref().and_then(to_chrono));
        if let Some(p) = pods.last().and_then(|p| p.metadata.name.clone()) {
            if let Ok(text) = kube.pod_log(&p).await {
                log = parse_log(&text);
            }
        }
    }
    Run {
        name,
        started,
        finished,
        succeeded,
        failed,
        active,
        log,
    }
}

/// The CronJob and its runs, newest first.
pub async fn runs(kube: &Kube, cronjob: &str) -> Result<(CronJob, Vec<Run>), String> {
    let cj = kube.get_cronjob(cronjob).await?;
    let mut jobs: Vec<Job> = kube
        .list_jobs()
        .await?
        .into_iter()
        .filter(|j| is_backup_job(j, &cj))
        .collect();
    jobs.sort_by_key(|j| {
        std::cmp::Reverse(
            j.status
                .as_ref()
                .and_then(|s| s.start_time.as_ref())
                .and_then(to_chrono)
                .or_else(|| j.metadata.creation_timestamp.as_ref().and_then(to_chrono)),
        )
    });
    jobs.truncate(SHOW_RUNS);
    let runs = futures::future::join_all(jobs.iter().map(|j| run_of(kube, j))).await;
    Ok((cj, runs))
}

fn bundle_infos(runs: &[Run], now: DateTime<Utc>) -> Vec<BackupInfo> {
    runs.iter()
        .filter(|r| r.succeeded)
        .filter_map(|r| {
            let file = r.log.bundle.clone()?;
            let modified = r.finished.or(r.started)?;
            Some(BackupInfo {
                file,
                size_bytes: r.log.size_bytes,
                modified,
                age_seconds: (now - modified).num_seconds(),
                // the script writes bundle and .sha256 together, or neither
                checksum_present: true,
            })
        })
        .collect()
}

fn location(kube: &Kube) -> String {
    format!(
        "PVC samba-backup in namespace {} (in-cluster; not an off-site copy)",
        kube.namespace
    )
}

/// The CronJob (and the Kube client) when backups come from Kubernetes.
fn target(state: &SharedState) -> Option<(&Kube, &str)> {
    let cronjob = state.config.kube_backup()?;
    let kube = state.backend.kube()?;
    Some((kube, cronjob))
}

/// Bundles of the retained runs plus where they are. `None` unless the
/// Kubernetes backup is configured.
pub async fn bundles(state: &SharedState) -> Option<(Vec<BackupInfo>, String)> {
    let (kube, cronjob) = target(state)?;
    match runs(kube, cronjob).await {
        Ok((_, runs)) => Some((bundle_infos(&runs, Utc::now()), location(kube))),
        Err(e) => {
            tracing::warn!("backup CronJob {cronjob}: {e}");
            Some((Vec::new(), format!("{} — {e}", location(kube))))
        }
    }
}

/// The Backups page for the Kubernetes backend. `None` unless configured.
pub async fn settings(state: &SharedState) -> Option<BackupSettings> {
    let (kube, cronjob) = target(state)?;
    let now = Utc::now();
    let managed_by = format!(
        "Kubernetes CronJob {}/{cronjob} (k8s/ops/backup.yaml)",
        kube.namespace
    );
    let mut s = BackupSettings {
        env_file: managed_by.clone(),
        gnupg_home: "Secret samba-backup-pubkey, imported into a throw-away keyring in the DC pod for each run".into(),
        backup_dir: location(kube),
        ssh_public_key: state.ssh.public_key.clone(),
        managed_by,
        supported: true,
        keep_local: 7,
        ..BackupSettings::default()
    };
    let (cj, runs) = match runs(kube, cronjob).await {
        Ok(v) => v,
        Err(e) => {
            s.warnings.push(format!(
                "Backups are not available: {e}. Apply k8s/ops (kubectl apply -k k8s/ops) and check the adctl ServiceAccount's RBAC."
            ));
            s.schedule_time = "02:17".into();
            return Some(s);
        }
    };
    s.configured = true;
    let schedule = cj.spec.schedule.clone();
    let suspended = cj.spec.suspend.unwrap_or(false);
    s.keep_local = keep_of(&cj);
    s.schedule_time = cron_time(&schedule).unwrap_or_else(|| schedule.clone());
    s.schedule_enabled = !suspended;
    s.timer = BackupTimer {
        installed: true,
        enabled: !suspended,
        active: runs.iter().any(|r| r.active),
        next_run: if suspended {
            String::new()
        } else {
            next_daily(&schedule, now)
                .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
                .unwrap_or_else(|| format!("cron {schedule}"))
        },
        on_calendar: schedule.clone(),
    };
    if let Some(r) = runs.iter().find(|r| !r.log.recipient.is_empty()) {
        s.recipient = r.log.recipient.clone();
    }
    if let Some(r) = runs.iter().find(|r| !r.active) {
        s.last_run = Some(BackupRun {
            started: r
                .started
                .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                .unwrap_or_default(),
            finished: r
                .finished
                .or(r.started)
                .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                .unwrap_or_default(),
            status: if r.succeeded { "ok" } else { "failed" }.into(),
            bundle: r.log.bundle.clone().unwrap_or_default(),
            size_bytes: r.log.size_bytes,
            offhost: format!("Job {} · bundle kept on the in-cluster PVC", r.name),
            error: r.log.errors.join("; "),
        });
        if !r.succeeded {
            s.warnings.push(format!(
                "The last backup run (Job {}) failed: {}",
                r.name,
                if r.log.errors.is_empty() {
                    "see the Job's pod log".to_string()
                } else {
                    r.log.errors.join("; ")
                }
            ));
        }
    }
    if suspended {
        s.warnings
            .push("Scheduled backups are suspended (CronJob .spec.suspend = true).".into());
    }
    s.warnings.push(
        "Bundles stay on the in-cluster PVC samba-backup: not an off-site copy. Pull them out regularly (docs/kubernetes.md, Backups).".into(),
    );
    s.backups = bundle_infos(&runs, now);
    s.latest_backup = s.backups.first().cloned();
    Some(s)
}

/// Refuse a settings mutation when the manifest owns the settings.
pub fn refuse_if_managed(state: &SharedState) -> Result<(), AppError> {
    match target(state) {
        Some((kube, cronjob)) => Err(AppError::BadRequest(format!(
            "backup settings are managed by the Kubernetes CronJob {}/{cronjob} (k8s/ops/backup.yaml); edit the manifest and kubectl apply -k k8s/ops",
            kube.namespace
        ))),
        None => Ok(()),
    }
}

/// Is a backup possible right now (the CronJob exists and is readable)?
pub async fn ensure_available(state: &SharedState) -> Result<(), AppError> {
    let Some((kube, cronjob)) = target(state) else {
        return Ok(());
    };
    kube.get_cronjob(cronjob).await.map(|_| ()).map_err(|e| {
        AppError::BadRequest(format!(
            "Backups are not available: {e}. Apply k8s/ops first."
        ))
    })
}

/// Build the manual Job from the CronJob's template.
pub fn job_from_cronjob(cj: &CronJob, name: &str, started_by: &str) -> Result<Job, String> {
    let tpl = cj.spec.job_template.clone();
    let mut spec = tpl.spec.ok_or("CronJob has no jobTemplate.spec")?;
    if spec.ttl_seconds_after_finished.is_none() {
        spec.ttl_seconds_after_finished = Some(MANUAL_JOB_TTL_SECS);
    }
    let mut labels = tpl
        .metadata
        .as_ref()
        .and_then(|m| m.labels.clone())
        .unwrap_or_default();
    labels.insert("app.kubernetes.io/managed-by".into(), "adctl".into());
    let mut annotations = std::collections::BTreeMap::new();
    annotations.insert(
        "cronjob.kubernetes.io/instantiate".to_string(),
        "manual".to_string(),
    );
    annotations.insert(
        "samba-ad/started-by".to_string(),
        started_by
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
            .collect(),
    );
    Ok(Job {
        metadata: ObjectMeta {
            name: Some(name.to_string()),
            namespace: cj.metadata.namespace.clone(),
            labels: Some(labels),
            annotations: Some(annotations),
            ..ObjectMeta::default()
        },
        spec: Some(spec),
        status: None,
    })
}

async fn run_backup(
    state: SharedState,
    started_by: String,
    tx: tokio::sync::mpsc::Sender<String>,
) -> (Option<i32>, bool) {
    let say = |l: String| {
        let tx = tx.clone();
        async move {
            let _ = tx.send(l).await;
        }
    };
    let Some((kube, cronjob)) = target(&state) else {
        say("no Kubernetes backup CronJob configured".into()).await;
        return (None, false);
    };
    let cj = match kube.get_cronjob(cronjob).await {
        Ok(c) => c,
        Err(e) => {
            say(format!("cannot read the CronJob: {e}")).await;
            return (None, false);
        }
    };
    let name = format!("adctl-backup-{}", Utc::now().format("%Y%m%dt%H%M%Sz"));
    let job = match job_from_cronjob(&cj, &name, &started_by) {
        Ok(j) => j,
        Err(e) => {
            say(format!("cannot build the Job: {e}")).await;
            return (None, false);
        }
    };
    if let Err(e) = kube.create_job(&job).await {
        say(format!("cannot create the Job: {e}")).await;
        return (None, false);
    }
    say(format!(
        "created Job {}/{name} from CronJob {cronjob} (as kubectl create job --from=cronjob/{cronjob})",
        kube.namespace
    ))
    .await;
    let deadline = tokio::time::Instant::now() + RUN_DEADLINE;
    let mut followed = false;
    let mut last_phase = String::new();
    loop {
        if tokio::time::Instant::now() > deadline {
            say(format!(
                "gave up waiting for Job {name} after {RUN_DEADLINE:?}"
            ))
            .await;
            return (None, false);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        if !followed {
            if let Ok(pods) = kube.job_pods(&name).await {
                if let Some(p) = pods.first() {
                    let phase = p
                        .status
                        .as_ref()
                        .and_then(|s| s.phase.clone())
                        .unwrap_or_default();
                    let pod = p.metadata.name.clone().unwrap_or_default();
                    if phase != last_phase {
                        say(format!("pod {pod}: {phase}")).await;
                        last_phase = phase.clone();
                    }
                    if phase != "Pending" && phase != "Unknown" && !phase.is_empty() {
                        match kube.follow_log(&pod, &tx).await {
                            Ok(()) => followed = true,
                            Err(e) => say(format!("log not available yet: {e}")).await,
                        }
                    }
                }
            }
        }
        match kube.get_job(&name).await {
            Ok(j) => {
                let (_, _, succeeded, failed, _) = job_times(&j);
                if succeeded {
                    say(format!("Job {name} succeeded")).await;
                    return (Some(0), true);
                }
                if failed {
                    say(format!(
                        "Job {name} failed (kubectl -n {} describe job {name})",
                        kube.namespace
                    ))
                    .await;
                    return (Some(1), false);
                }
            }
            Err(e) => {
                say(format!("cannot read Job {name}: {e}")).await;
                return (None, false);
            }
        }
    }
}

/// The step "Run backup now" executes with the Kubernetes backend.
pub fn run_step(state: &SharedState, started_by: &str) -> Step {
    let st = Arc::clone(state);
    let who = started_by.to_string();
    let cronjob = state.config.kube_backup().unwrap_or("").to_string();
    Step::Dynamic {
        label: format!("backup: Job from CronJob {cronjob} (Kubernetes API)"),
        run: DynRun(Arc::new(move |tx| {
            Box::pin(run_backup(Arc::clone(&st), who.clone(), tx))
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "2026-12-04T17:30:01Z samba-dc-backup: import the public key into a throw-away keyring in samba-dc-dc1-0
2026-12-04T17:30:01Z samba-dc-backup: samba-tool domain backup offline on samba-dc-dc1-0 (dc1), encrypting in the DC pod
recipient 366806EC0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F
2026-12-04T17:30:06Z samba-dc-backup: encrypted bundle samba-dc-dc1-20261204T173001Z.tar.gpg (1.6M)
2026-12-04T17:30:06Z samba-dc-backup: pruned samba-dc-dc1-20261127T021700Z.tar.gpg
2026-12-04T17:30:06Z samba-dc-backup: done
";

    #[test]
    fn parses_the_backup_script_log() {
        let s = parse_log(LOG);
        assert_eq!(
            s.bundle.as_deref(),
            Some("samba-dc-dc1-20261204T173001Z.tar.gpg")
        );
        assert_eq!(s.size_bytes, human_size("1.6M"));
        assert_eq!(s.recipient, "366806EC0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F");
        assert!(s.done && s.errors.is_empty());
        let f = parse_log("x samba-dc-backup: ERROR: empty bundle\n");
        assert_eq!(f.errors, vec!["empty bundle"]);
        assert!(f.bundle.is_none() && !f.done);
    }

    #[test]
    fn human_sizes() {
        assert_eq!(human_size("1.6M"), 1_677_722);
        assert_eq!(human_size("512K"), 524_288);
        assert_eq!(human_size("2.0G"), 2_147_483_648);
        assert_eq!(human_size("900"), 900);
        assert_eq!(human_size(""), 0);
        assert_eq!(human_size("junk"), 0);
    }

    #[test]
    fn cron_schedule_to_time_and_next_run() {
        assert_eq!(cron_time("17 2 * * *").as_deref(), Some("02:17"));
        assert_eq!(cron_time("0 23 * * *").as_deref(), Some("23:00"));
        assert_eq!(cron_time("*/15 * * * *"), None);
        assert_eq!(cron_time("17 2 * * 1"), None);
        assert_eq!(cron_time("60 2 * * *"), None);
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 1, 0, 0).unwrap();
        assert_eq!(
            next_daily("17 2 * * *", now),
            Some(Utc.with_ymd_and_hms(2026, 12, 4, 2, 17, 0).unwrap())
        );
        let now = Utc.with_ymd_and_hms(2026, 12, 4, 3, 0, 0).unwrap();
        assert_eq!(
            next_daily("17 2 * * *", now),
            Some(Utc.with_ymd_and_hms(2026, 12, 5, 2, 17, 0).unwrap())
        );
        assert_eq!(next_daily("*/15 * * * *", now), None);
    }

    fn cronjob() -> CronJob {
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": "samba-backup", "namespace": "samba-ad", "uid": "cj-uid"},
            "spec": {
                "schedule": "17 2 * * *",
                "jobTemplate": {"spec": {
                    "backoffLimit": 0,
                    "activeDeadlineSeconds": 3600,
                    "template": {
                        "metadata": {"labels": {"app.kubernetes.io/name": "samba-dc-ops", "samba-ad/op": "backup"}},
                        "spec": {"restartPolicy": "Never", "containers": [{"name": "backup", "image": "x",
                            "env": [{"name": "NAMESPACE", "value": "samba-ad"}, {"name": "KEEP", "value": "9"}]}]}
                    }
                }}
            }
        }))
        .unwrap()
    }

    #[test]
    fn manual_job_copies_the_template() {
        let cj = cronjob();
        let job = job_from_cronjob(&cj, "adctl-backup-1", "alice").unwrap();
        assert_eq!(job.metadata.name.as_deref(), Some("adctl-backup-1"));
        assert_eq!(job.metadata.namespace.as_deref(), Some("samba-ad"));
        let labels = job.metadata.labels.unwrap();
        assert_eq!(labels["app.kubernetes.io/managed-by"], "adctl");
        // the pod template (and its labels, which is_backup_job matches on) is copied as is
        let pod_labels = job
            .spec
            .as_ref()
            .unwrap()
            .template
            .metadata
            .as_ref()
            .unwrap()
            .labels
            .clone()
            .unwrap();
        assert_eq!(pod_labels["samba-ad/op"], "backup");
        let ann = job.metadata.annotations.unwrap();
        assert_eq!(ann["cronjob.kubernetes.io/instantiate"], "manual");
        assert_eq!(ann["samba-ad/started-by"], "alice");
        let spec = job.spec.unwrap();
        assert_eq!(spec.backoff_limit, Some(0));
        assert_eq!(spec.ttl_seconds_after_finished, Some(MANUAL_JOB_TTL_SECS));
        assert_eq!(keep_of(&cj), 9);
    }

    #[test]
    fn backup_jobs_are_recognised_by_owner_or_template_labels() {
        let cj = cronjob();
        let owned: Job = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "samba-backup-29940000", "ownerReferences": [{"apiVersion": "batch/v1", "kind": "CronJob", "name": "samba-backup", "uid": "cj-uid"}]},
            "spec": {"template": {"spec": {"containers": []}}}
        }))
        .unwrap();
        assert!(is_backup_job(&owned, &cj));
        let manual = job_from_cronjob(&cj, "adctl-backup-2", "bob").unwrap();
        assert!(is_backup_job(&manual, &cj));
        let sync: Job = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "samba-sysvol-sync-1"},
            "spec": {"template": {"metadata": {"labels": {"app.kubernetes.io/name": "samba-dc-ops", "samba-ad/op": "sysvol-sync"}}, "spec": {"containers": []}}}
        }))
        .unwrap();
        assert!(!is_backup_job(&sync, &cj));
    }

    #[test]
    fn bundles_come_from_successful_runs_only() {
        let now = Utc.with_ymd_and_hms(2026, 12, 5, 0, 0, 0).unwrap();
        let t = Utc.with_ymd_and_hms(2026, 12, 4, 17, 30, 6).unwrap();
        let ok = Run {
            name: "a".into(),
            started: Some(t),
            finished: Some(t),
            succeeded: true,
            failed: false,
            active: false,
            log: parse_log(LOG),
        };
        let bad = Run {
            succeeded: false,
            failed: true,
            log: parse_log("x samba-dc-backup: ERROR: empty bundle"),
            ..ok.clone()
        };
        let b = bundle_infos(&[bad, ok], now);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].file, "samba-dc-dc1-20261204T173001Z.tar.gpg");
        assert_eq!(b[0].age_seconds, (now - t).num_seconds());
        assert!(b[0].checksum_present);
    }
}
