//! Domain controller health, replication, FSMO roles, backups, POSIX audit,
//! and per-host join state. Read-only probes; the backup itself is a job.

use std::time::Duration;

use chrono::{DateTime, Utc};
use futures::future::join_all;
use serde::Deserialize;

use adctl_core::inventory::InventoryHost;
use adctl_core::{BackupInfo, DcOverview, DcStatus, HostStatus, JoinState, PosixAudit};

use crate::cmd;
use crate::errors::AppError;
use crate::state::SharedState;

const PROBE_TIMEOUT: Duration = Duration::from_secs(45);

async fn dc_status(name: &str) -> DcStatus {
    let health = cmd::run(
        &cmd::podman_exec(name, &["dc-health"], false, &[]),
        None,
        PROBE_TIMEOUT,
    )
    .await;
    let (healthy, health_output) = match health {
        Ok(o) => (o.success(), o.message()),
        Err(e) => (false, e.to_string()),
    };
    let repl = cmd::run(
        &cmd::podman_exec(
            name,
            &["samba-tool", "drs", "showrepl", "--summary"],
            false,
            &[],
        ),
        None,
        PROBE_TIMEOUT,
    )
    .await;
    let (replication_ok, replication_summary) = match repl {
        Ok(o) if o.success() => (Some(o.stdout.contains("[ALL GOOD]")), o.message()),
        Ok(o) => (Some(false), o.message()),
        Err(e) => (None, e.to_string()),
    };
    DcStatus {
        name: name.to_string(),
        healthy,
        health_output,
        replication_ok,
        replication_summary,
    }
}

/// `samba-tool fsmo show` → [(role, dc)]
async fn fsmo(dcs: &[String]) -> Vec<(String, String)> {
    for dc in dcs {
        let out = cmd::run(
            &cmd::podman_exec(dc, &["samba-tool", "fsmo", "show"], false, &[]),
            None,
            PROBE_TIMEOUT,
        )
        .await;
        if let Ok(o) = out {
            if o.success() {
                return o
                    .stdout
                    .lines()
                    .filter_map(|l| {
                        let (role, owner) = l.split_once(" owner: ")?;
                        // CN=NTDS Settings,CN=DC1,CN=Servers,... → DC1
                        let dc = owner
                            .split(',')
                            .nth(1)
                            .and_then(|p| p.strip_prefix("CN="))
                            .unwrap_or(owner);
                        Some((
                            role.trim().trim_end_matches("Role").to_string(),
                            dc.to_string(),
                        ))
                    })
                    .collect();
            }
        }
    }
    Vec::new()
}

pub fn list_backups(dir: &std::path::Path) -> Vec<BackupInfo> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let now = Utc::now();
    let mut out: Vec<BackupInfo> = rd
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tar.gpg"))
        .filter_map(|e| {
            let meta = e.metadata().ok()?;
            let modified: DateTime<Utc> = meta.modified().ok()?.into();
            let file = e.file_name().to_string_lossy().into_owned();
            let checksum_present = dir.join(format!("{file}.sha256")).exists();
            Some(BackupInfo {
                size_bytes: meta.len(),
                age_seconds: (now - modified).num_seconds(),
                modified,
                checksum_present,
                file,
            })
        })
        .collect();
    out.sort_by_key(|b| std::cmp::Reverse(b.modified));
    out
}

pub async fn overview(state: &SharedState) -> DcOverview {
    let dcs = &state.config.dcs;
    let (statuses, fsmo) = futures::join!(join_all(dcs.iter().map(|d| dc_status(d))), fsmo(dcs));
    let backups = list_backups(&state.config.backup_dir);
    DcOverview {
        dcs: statuses,
        fsmo,
        latest_backup: backups.first().cloned(),
        backups,
        backup_dir: state.config.backup_dir.to_string_lossy().into_owned(),
    }
}

#[derive(Deserialize)]
struct AuditOut {
    #[serde(default)]
    problems: Vec<String>,
    #[serde(default)]
    outside_range: Vec<String>,
    #[serde(default)]
    failed: bool,
    #[serde(default)]
    msg: String,
}

pub async fn posix_audit(state: &SharedState) -> Result<PosixAudit, AppError> {
    let argv = cmd::podman_exec(
        state.config.primary_dc(),
        &["adposix", "--json", "audit"],
        false,
        &[],
    );
    let out = cmd::run(&argv, None, state.cmd_timeout()).await?;
    let parsed: AuditOut = serde_json::from_str(out.stdout.trim())
        .map_err(|e| AppError::Internal(format!("adposix audit: {e}: {}", out.message())))?;
    if parsed.failed {
        return Err(AppError::Internal(format!("adposix audit: {}", parsed.msg)));
    }
    Ok(PosixAudit {
        ok: out.code == Some(0) && parsed.problems.is_empty(),
        problems: parsed.problems,
        outside_range: parsed.outside_range,
        raw: out.stdout.trim().to_string(),
    })
}

/// `adcli testjoin` inside the client container (lab: hosts are containers).
pub async fn join_state(host: &str, domain: &str) -> (JoinState, String) {
    let domain_arg = format!("--domain={domain}");
    let argv = cmd::podman_exec(host, &["adcli", "testjoin", &domain_arg], false, &[]);
    match cmd::run(&argv, None, PROBE_TIMEOUT).await {
        Ok(o) if o.success() => (JoinState::Joined, o.message()),
        Ok(o) => {
            let msg = o.message();
            if msg.contains("no such container")
                || msg.contains("is not running")
                || msg.contains("not found") && msg.contains("container")
            {
                (JoinState::Unreachable, msg)
            } else {
                (JoinState::NotJoined, msg)
            }
        }
        Err(e) => (JoinState::Unknown, e.to_string()),
    }
}

pub async fn host_statuses(
    state: &SharedState,
    hosts: &[InventoryHost],
    policies: &[adctl_core::HostPolicy],
) -> Vec<HostStatus> {
    let domain = state.config.domain.clone();
    let probes = join_all(hosts.iter().map(|h| join_state(&h.name, &domain))).await;
    hosts
        .iter()
        .zip(probes)
        .map(|(h, (join, join_detail))| HostStatus {
            host: h.clone(),
            join,
            join_detail,
            effective: policies
                .iter()
                .find(|p| p.host == h.name)
                .map(|p| p.effective.clone())
                .unwrap_or_else(|| Err("no policy".into())),
            last_job: state
                .jobs
                .last_for_target(&[adctl_core::JobKind::HostJoin], &h.name),
        })
        .collect()
}
