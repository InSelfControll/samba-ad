//! Domain controller health, replication, FSMO roles, backups, POSIX audit,
//! and per-host join state. Read-only probes; the backup itself is a job.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use futures::future::join_all;
use serde::Deserialize;

use adctl_core::inventory::{Connection, InventoryHost};
use adctl_core::validate;
use adctl_core::{BackupInfo, DcOverview, DcStatus, HostStatus, JoinState, PosixAudit};

use crate::backend::Backend;
use crate::cmd;
use crate::errors::AppError;
use crate::ssh::{Ssh, Target};
use crate::state::SharedState;

const PROBE_TIMEOUT: Duration = Duration::from_secs(45);

async fn dc_status(backend: &Backend, name: &str) -> DcStatus {
    let health = backend
        .run(name, &["dc-health"], &[], None, PROBE_TIMEOUT)
        .await;
    let (healthy, health_output) = match health {
        Ok(o) => (o.success(), o.message()),
        Err(e) => (false, e.to_string()),
    };
    let repl = backend
        .run(
            name,
            &["samba-tool", "drs", "showrepl", "--summary"],
            &[],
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
async fn fsmo(backend: &Backend, dcs: &[String]) -> Vec<(String, String)> {
    for dc in dcs {
        let out = backend
            .run(
                dc,
                &["samba-tool", "fsmo", "show"],
                &[],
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

async fn overview_live(state: &SharedState) -> DcOverview {
    let dcs = &state.config.dcs;
    let backend = &state.backend;
    let (statuses, fsmo, kube_backups) = futures::join!(
        join_all(dcs.iter().map(|d| dc_status(backend, d))),
        fsmo(backend, dcs),
        crate::kube_backup::bundles(state)
    );
    // bundles: from the backup CronJob's runs (Kubernetes) or the local directory
    let (backups, backup_dir) = match kube_backups {
        Some((list, location)) => (list, location),
        None => (
            list_backups(&state.config.backup_dir),
            state.config.backup_dir.to_string_lossy().into_owned(),
        ),
    };
    DcOverview {
        dcs: statuses,
        fsmo,
        latest_backup: backups.first().cloned(),
        backups,
        backup_dir,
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
    let out = state
        .backend
        .run(
            state.config.primary_dc(),
            &["adposix", "--json", "audit"],
            &[],
            None,
            state.cmd_timeout(),
        )
        .await?;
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

/// Join state of one inventory host, by its connection:
///
/// * `samba_dcs` members are domain controllers, never clients: `dc-health`
///   of the matching DC container is shown instead;
/// * an explicit podman connection (the lab) runs `adcli testjoin` with
///   `podman exec`;
/// * SSH hosts (onboarded machines, Ansible's default) run it over SSH with
///   adctl's key, the pinned `known_hosts` and `StrictHostKeyChecking=yes`
///   (`sudo -n` when the inventory says `ansible_become: true`);
/// * anything else is not probed.
///
/// `dc_hosts` is the number of `samba_dcs` hosts in the inventory (lets a
/// single DC host map onto a single configured DC container).
/// Returns (state, detail, probe description).
pub async fn join_state(
    state: &SharedState,
    host: &InventoryHost,
    dc_hosts: usize,
) -> (JoinState, String, String) {
    let domain = state.config.domain.as_str();
    if host.is_dc() {
        return dc_probe(state, host, dc_hosts).await;
    }
    match host.connection() {
        Connection::Podman { container } => {
            let probe = format!("podman exec {container}");
            if validate::hostname(&container).is_err() {
                return (
                    JoinState::Unknown,
                    format!("invalid container name {container:?}"),
                    probe,
                );
            }
            let (st, detail) = testjoin_podman(&container, domain).await;
            (st, detail, probe)
        }
        Connection::Ssh {
            address,
            port,
            user,
            sudo,
        } => {
            let probe = format!("ssh {user}@{address}:{port}");
            let target = match Target::new(&address, port, &user) {
                Ok(t) => t,
                Err(e) => return (JoinState::Unknown, e.to_string(), probe),
            };
            let (st, detail) = testjoin_ssh(&state.ssh, &target, domain, sudo).await;
            (st, detail, probe)
        }
        Connection::Local => (
            JoinState::Unknown,
            "ansible_connection: local — the control node is not a managed client".into(),
            "none".into(),
        ),
        Connection::Unsupported { plugin } => (
            JoinState::Unknown,
            format!("ansible_connection {plugin} is not probed by adctl"),
            "none".into(),
        ),
    }
}

/// `adcli testjoin` inside the client container (lab: hosts are containers).
async fn testjoin_podman(container: &str, domain: &str) -> (JoinState, String) {
    let domain_arg = format!("--domain={domain}");
    let argv = cmd::podman_exec(container, &["adcli", "testjoin", &domain_arg], false, &[]);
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

/// The remote command for an SSH probe. `adcli testjoin` reads the machine
/// keytab, so a non-root user needs the narrow sudo rule the `ad_client_join`
/// role installs (`/etc/sudoers.d/adctl-join-probe`). Fixed strings only; the
/// domain is validated before it is interpolated.
pub fn ssh_testjoin_command(domain: &str, sudo: bool, user: &str) -> Result<String, AppError> {
    validate::hostname(domain)?;
    let base = format!("/usr/sbin/adcli testjoin --domain={domain}");
    Ok(if sudo && user != "root" {
        format!("sudo -n {base}")
    } else {
        base
    })
}

async fn testjoin_ssh(ssh: &Ssh, t: &Target, domain: &str, sudo: bool) -> (JoinState, String) {
    let remote = match ssh_testjoin_command(domain, sudo, &t.user) {
        Ok(r) => r,
        Err(e) => return (JoinState::Unknown, e.to_string()),
    };
    match ssh.run_key(t, &remote, None, PROBE_TIMEOUT).await {
        Ok(o) if o.success() => (JoinState::Joined, crate::ssh::sanitize(&o.message())),
        // 255 is ssh itself: connection, host key or authentication failure
        Ok(o) if o.code == Some(255) => (JoinState::Unreachable, crate::ssh::sanitize(&o.stderr)),
        Ok(o) => {
            let msg = crate::ssh::sanitize(&o.message());
            if msg.starts_with("sudo:") || msg.contains("a password is required") {
                (
                    JoinState::Unknown,
                    format!("{msg} — run the client playbook to install /etc/sudoers.d/adctl-join-probe for {}", t.user),
                )
            } else {
                (JoinState::NotJoined, msg)
            }
        }
        Err(e) => (JoinState::Unknown, e.to_string()),
    }
}

/// DC container for an inventory DC host: its short name must be one of the
/// configured DC containers, or there is exactly one of each.
pub fn dc_container<'a>(dcs: &'a [String], host: &str, dc_hosts: usize) -> Option<&'a str> {
    let short = host.split('.').next().unwrap_or(host);
    dcs.iter()
        .find(|d| d.eq_ignore_ascii_case(short) || d.eq_ignore_ascii_case(host))
        .map(String::as_str)
        .or_else(|| {
            if dcs.len() == 1 && dc_hosts == 1 {
                dcs.first().map(String::as_str)
            } else {
                None
            }
        })
}

async fn dc_probe(
    state: &SharedState,
    host: &InventoryHost,
    dc_hosts: usize,
) -> (JoinState, String, String) {
    let Some(container) = dc_container(&state.config.dcs, &host.name, dc_hosts) else {
        return (
            JoinState::Unknown,
            format!(
                "domain controller: no DC container named like {} among {} (see --dc)",
                host.name,
                state.config.dcs.join(",")
            ),
            "none".into(),
        );
    };
    let probe = format!("dc-health via {}", state.backend.describe(container));
    match state
        .backend
        .run(container, &["dc-health"], &[], None, PROBE_TIMEOUT)
        .await
    {
        Ok(o) if o.success() => (JoinState::DcHealthy, o.message(), probe),
        Ok(o) => (JoinState::DcUnhealthy, o.message(), probe),
        Err(e) => (JoinState::DcUnhealthy, e.to_string(), probe),
    }
}

// ------------------------------------------------------------ status cache
//
// Pages used to run every check (an SSH probe per machine, DC health,
// replication, FSMO, the backup job logs) while the browser waited, so one
// machine that was down or still booting delayed every page, including the
// dashboard the login lands on, by its whole SSH timeout. The last result is
// now kept and refreshed in the background every REFRESH_EVERY; pages read it
// instantly. A machine that is new to the inventory is probed once, inline.

/// Longest a single machine's check may take before it counts as unreachable.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(8);
/// How often the background task refreshes the cached checks.
pub const REFRESH_EVERY: Duration = Duration::from_secs(15);

type Probe = (JoinState, String, String);

#[derive(Default)]
pub struct StatusCache {
    probes: Mutex<HashMap<String, (Instant, Probe)>>,
    overview: Mutex<Option<(Instant, DcOverview)>>,
}

impl StatusCache {
    /// Forget everything: the next page load re-checks inline.
    pub fn clear(&self) {
        self.probes.lock().unwrap().clear();
        *self.overview.lock().unwrap() = None;
    }
}

async fn probe_bounded(state: &SharedState, host: &InventoryHost, dc_hosts: usize) -> Probe {
    match tokio::time::timeout(CHECK_TIMEOUT, join_state(state, host, dc_hosts)).await {
        Ok(p) => p,
        Err(_) => (
            JoinState::Unreachable,
            format!("no answer within {} s", CHECK_TIMEOUT.as_secs()),
            "probe timed out".into(),
        ),
    }
}

async fn refresh_probes(state: &SharedState) {
    let Ok((_, inv)) = crate::files::load_inventory(state) else {
        return;
    };
    let dc_hosts = inv.hosts.iter().filter(|h| h.is_dc()).count();
    let results = join_all(
        inv.hosts
            .iter()
            .map(|h| async move { (h.name.clone(), probe_bounded(state, h, dc_hosts).await) }),
    )
    .await;
    let now = Instant::now();
    let mut map = state.status_cache.probes.lock().unwrap();
    map.clear();
    for (name, probe) in results {
        map.insert(name, (now, probe));
    }
}

async fn refresh_overview(state: &SharedState) {
    let fresh = overview_live(state).await;
    *state.status_cache.overview.lock().unwrap() = Some((Instant::now(), fresh));
}

/// Keep the cached checks warm for the life of the server.
pub fn spawn_refresher(state: SharedState) {
    tokio::spawn(async move {
        loop {
            futures::join!(refresh_probes(&state), refresh_overview(&state));
            tokio::time::sleep(REFRESH_EVERY).await;
        }
    });
}

/// DC health, replication, FSMO and backups: the cached copy, or a live check
/// the very first time.
pub async fn overview(state: &SharedState) -> DcOverview {
    let cached = state.status_cache.overview.lock().unwrap().clone();
    if let Some((_, o)) = cached {
        return o;
    }
    let fresh = overview_live(state).await;
    *state.status_cache.overview.lock().unwrap() = Some((Instant::now(), fresh.clone()));
    fresh
}

pub async fn host_statuses(
    state: &SharedState,
    hosts: &[InventoryHost],
    policies: &[adctl_core::HostPolicy],
) -> Vec<HostStatus> {
    let dc_hosts = hosts.iter().filter(|h| h.is_dc()).count();
    // machines the cache has not seen yet (just added): probe them now, bounded
    let missing: Vec<&InventoryHost> = {
        let map = state.status_cache.probes.lock().unwrap();
        hosts
            .iter()
            .filter(|h| !map.contains_key(&h.name))
            .collect()
    };
    if !missing.is_empty() {
        let fresh = join_all(
            missing
                .iter()
                .map(|h| async move { (h.name.clone(), probe_bounded(state, h, dc_hosts).await) }),
        )
        .await;
        let now = Instant::now();
        let mut map = state.status_cache.probes.lock().unwrap();
        for (name, probe) in fresh {
            map.insert(name, (now, probe));
        }
    }
    let probes: Vec<Probe> = {
        let map = state.status_cache.probes.lock().unwrap();
        hosts
            .iter()
            .map(|h| {
                map.get(&h.name).map(|(_, p)| p.clone()).unwrap_or((
                    JoinState::Unknown,
                    "checking…".into(),
                    "none".into(),
                ))
            })
            .collect()
    };
    hosts
        .iter()
        .zip(probes)
        .map(|(h, (join, join_detail, probe))| HostStatus {
            host: h.clone(),
            join,
            join_detail,
            probe,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_probe_command() {
        assert_eq!(
            ssh_testjoin_command("ad.example.com", false, "root").unwrap(),
            "/usr/sbin/adcli testjoin --domain=ad.example.com"
        );
        assert_eq!(
            ssh_testjoin_command("ad.example.com", true, "onboard").unwrap(),
            "sudo -n /usr/sbin/adcli testjoin --domain=ad.example.com"
        );
        // root never needs sudo even with ansible_become
        assert_eq!(
            ssh_testjoin_command("ad.example.com", true, "root").unwrap(),
            "/usr/sbin/adcli testjoin --domain=ad.example.com"
        );
        assert!(ssh_testjoin_command("ad.example.com; rm -rf /", false, "root").is_err());
    }

    #[test]
    fn dc_container_mapping() {
        let dcs = vec!["dc1".to_string(), "dc2".to_string()];
        assert_eq!(dc_container(&dcs, "dc2.ad.example.com", 2), Some("dc2"));
        assert_eq!(dc_container(&dcs, "DC1", 1), Some("dc1"));
        assert_eq!(dc_container(&dcs, "dc3.ad.example.com", 1), None);
        let one = vec!["samba-dc".to_string()];
        assert_eq!(
            dc_container(&one, "dc1.test.adctl.example", 1),
            Some("samba-dc")
        );
        assert_eq!(dc_container(&one, "dc1.test.adctl.example", 2), None);
    }
}
