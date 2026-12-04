//! Onboarding a real machine over SSH:
//!
//! 1. `start`   – scan the host key, show fingerprints (trust on first use).
//! 2. `confirm` – pin the host key, install adctl's key (one-time password),
//!    detect the OS, bootstrap python3/dig, run preflight checks.
//! 3. `join`    – add the host to the inventory with its SSH vars and run the
//!    client playbook `--limit host` as a job (sudo password via a tmpfs
//!    file passed with `--become-password-file`, removed when the job ends).
//!
//! The one-time password lives only in this process's memory while the flow
//! is open (30 minutes at most) and is zeroed as soon as it is no longer
//! needed.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::Utc;

use adctl_core::osinfo::OsFamily;
use adctl_core::validate;
use adctl_core::{Check, JobKind, OnboardRequest, OnboardState, Onboarding, SshAuth};

use crate::auth::CurrentUser;
use crate::errors::AppError;
use crate::files;
use crate::jobs::Step;
use crate::ssh::{SecretDir, Target};
use crate::state::SharedState;

const EXPIRY: Duration = Duration::from_secs(30 * 60);

struct Record {
    view: Onboarding,
    host_keys: Vec<String>,
    password: Option<Vec<u8>>,
    uid: Option<u32>,
    touched: Instant,
}

impl Record {
    fn zero_password(&mut self) {
        if let Some(mut p) = self.password.take() {
            p.iter_mut().for_each(|b| *b = 0);
        }
    }
}

#[derive(Default)]
pub struct OnboardStore {
    inner: Mutex<HashMap<String, Record>>,
}

impl OnboardStore {
    fn with<R>(&self, id: &str, f: impl FnOnce(&mut Record) -> R) -> Result<R, AppError> {
        let mut map = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        map.retain(|_, r| r.touched.elapsed() < EXPIRY);
        let r = map
            .get_mut(id)
            .ok_or_else(|| AppError::NotFound(format!("onboarding {id} not found or expired")))?;
        r.touched = Instant::now();
        Ok(f(r))
    }

    pub fn get(&self, id: &str) -> Result<Onboarding, AppError> {
        self.with(id, |r| r.view.clone())
    }

    pub fn list(&self) -> Vec<Onboarding> {
        let mut map = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        map.retain(|_, r| r.touched.elapsed() < EXPIRY);
        let mut v: Vec<Onboarding> = map.values().map(|r| r.view.clone()).collect();
        v.sort_by_key(|o| std::cmp::Reverse(o.created_at));
        v
    }

    fn log(&self, id: &str, line: impl Into<String>) {
        let line = line.into();
        tracing::info!(target: "onboard", "{id}: {line}");
        let _ = self.with(id, |r| r.view.log.push(line));
    }

    fn set_state(&self, id: &str, state: OnboardState, error: Option<String>) {
        let _ = self.with(id, |r| {
            r.view.state = state;
            r.view.error = error;
        });
    }
}

fn target_of(o: &Onboarding) -> Result<Target, AppError> {
    Target::new(&o.address, o.port, &o.user)
}

/// Step 1: validate, scan the host key.
pub async fn start(
    state: &SharedState,
    user: &CurrentUser,
    req: &OnboardRequest,
) -> Result<Onboarding, AppError> {
    validate::hostname(&req.name)?;
    let t = Target::new(&req.address, req.port, &req.user)?;
    if req.groups.is_empty() {
        return Err(AppError::BadRequest(
            "choose at least one inventory group".into(),
        ));
    }
    let (_, inv) = files::load_inventory(state)?;
    for g in &req.groups {
        validate::inventory_group(g)?;
        if !inv.groups.iter().any(|x| x == g) {
            return Err(AppError::BadRequest(format!(
                "{g:?} is not an inventory group"
            )));
        }
    }
    if inv.host(&req.name).is_some() {
        return Err(AppError::Conflict(format!(
            "{} is already in the inventory",
            req.name
        )));
    }
    let password = match req.auth {
        SshAuth::Password => {
            let p = req.password.as_deref().unwrap_or("");
            validate::password(p)?;
            Some(p.as_bytes().to_vec())
        }
        SshAuth::Key => None,
    };
    let (host_keys, fingerprints) = state.ssh.scan_host_keys(&t).await?;
    // the OU for the computer account: created (with the join delegation)
    // now, so a typo shows up before anything happens on the machine
    let (ou, ou_notes) =
        crate::org::linux_computer_ou(state, user, req.ou.as_deref(), req.new_ou.as_deref())
            .await?
            .unwrap_or_default();
    let id = crate::auth::random_hex(8);
    let view = Onboarding {
        id: id.clone(),
        state: OnboardState::AwaitingConfirm,
        created_at: Utc::now(),
        started_by: user.username.clone(),
        name: req.name.clone(),
        address: req.address.clone(),
        port: req.port,
        user: req.user.clone(),
        auth: req.auth,
        groups: req.groups.clone(),
        ou: ou.clone(),
        fingerprints,
        host_key_pinned: false,
        os: None,
        remote_hostname: String::new(),
        python3: None,
        uses_sudo: false,
        preflight: Vec::new(),
        log: std::iter::once(format!(
            "scanned SSH host key of {}:{}",
            req.address, req.port
        ))
        .chain(ou_notes)
        .chain((!ou.is_empty()).then(|| format!("computer account will be created in {ou}")))
        .collect(),
        error: None,
        job: None,
    };
    state
        .onboard
        .inner
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(
            id.clone(),
            Record {
                view: view.clone(),
                host_keys,
                password,
                uid: None,
                touched: Instant::now(),
            },
        );
    state.audit.record(
        &user.username,
        &user.ip,
        "onboard.start",
        &req.name,
        "ok",
        &format!(
            "{}@{}:{} auth={:?} groups={}",
            req.user,
            req.address,
            req.port,
            req.auth,
            req.groups.join(",")
        ),
    );
    Ok(view)
}

/// Step 2: pin the host key and prepare the machine.
pub async fn confirm(
    state: &SharedState,
    user: &CurrentUser,
    id: &str,
) -> Result<Onboarding, AppError> {
    let (view, host_keys) = state
        .onboard
        .with(id, |r| (r.view.clone(), r.host_keys.clone()))?;
    if view.state != OnboardState::AwaitingConfirm {
        return Err(AppError::Conflict(format!(
            "onboarding is {:?}",
            view.state
        )));
    }
    state.onboard.set_state(id, OnboardState::Preparing, None);
    let res = prepare(state, id, &view, &host_keys).await;
    match &res {
        Ok(()) => state.onboard.set_state(id, OnboardState::Ready, None),
        Err(e) => {
            state
                .onboard
                .set_state(id, OnboardState::Failed, Some(e.to_string()));
            let _ = state.onboard.with(id, |r| r.zero_password());
        }
    }
    state.audit.record(
        &user.username,
        &user.ip,
        "onboard.confirm",
        &view.name,
        if res.is_ok() { "ok" } else { "error" },
        &res.as_ref()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default(),
    );
    state.onboard.get(id)
}

async fn prepare(
    state: &SharedState,
    id: &str,
    view: &Onboarding,
    host_keys: &[String],
) -> Result<(), AppError> {
    let ssh = &state.ssh;
    let ob = &state.onboard;
    let t = target_of(view)?;
    ssh.pin(host_keys)?;
    let _ = ob.with(id, |r| r.view.host_key_pinned = true);
    ob.log(
        id,
        format!("host key pinned in {}", ssh.known_hosts.display()),
    );

    if view.auth == SshAuth::Password {
        let pw = ob
            .with(id, |r| r.password.clone())?
            .ok_or_else(|| AppError::BadRequest("password missing".into()))?;
        ssh.install_key(&t, &pw).await?;
        ob.log(
            id,
            format!(
                "adctl's public key installed for {}@{}; key login works",
                t.user, t.address
            ),
        );
    }

    let det = ssh.detect(&t).await?;
    let as_root = det.uid == Some(0);
    let _ = ob.with(id, |r| {
        r.view.os = Some(det.os.clone());
        r.view.remote_hostname = det.hostname.clone();
        r.view.python3 = Some(det.python3);
        r.view.uses_sudo = !as_root;
        r.uid = det.uid;
    });
    ob.log(
        id,
        format!(
            "detected {} (family {:?}, {}), uid {}, python3 {}, dig {}",
            det.os.pretty_name,
            det.os.family,
            if det.os.package_manager.is_empty() {
                "no supported package manager"
            } else {
                &det.os.package_manager
            },
            det.uid.map(|u| u.to_string()).unwrap_or_else(|| "?".into()),
            if det.python3 { "present" } else { "missing" },
            if det.dig { "present" } else { "missing" },
        ),
    );
    if det.os.family == OsFamily::Unsupported {
        return Err(AppError::BadRequest(format!(
            "unsupported distribution: {} (ID={}); supported: RHEL family (dnf), Debian/Ubuntu (apt), openSUSE/SLES (zypper), macOS (unverified). Nothing was changed.",
            det.os.pretty_name, det.os.id
        )));
    }
    let macos = det.os.is_macos();
    if macos {
        ob.log(
            id,
            "UNVERIFIED PLATFORM: macOS is handled by the macos_client role (dsconfigad bind, SSH/login-window access groups, sudoers, directory ACLs). The role is built and unit-tested but has never run against a real Mac. Read the macOS help page and keep a local administrator session open while it runs.",
        );
    }
    if !as_root && !det.sudo {
        return Err(AppError::BadRequest(format!(
            "{} is not root and sudo is not installed",
            t.user
        )));
    }
    // root without a password can't become anything else; sudo needs the password
    let sudo_pw = ob.with(id, |r| r.password.clone())?;
    if !as_root && sudo_pw.is_none() {
        ob.log(
            id,
            "non-root user without a password: sudo must work without a password (sudo -n)",
        );
    }
    if macos {
        // the macOS role needs no Python (raw + script modules) and dig ships
        // with the system
        if !det.dig {
            return Err(AppError::BadRequest(
                "dig is missing on this Mac (it ships with macOS); cannot run the preflight".into(),
            ));
        }
    } else if !det.python3 || !det.dig {
        ob.log(
            id,
            format!("installing python3 and dig with {}", det.os.package_manager),
        );
        let out = ssh
            .bootstrap(&t, &det.os, as_root, sudo_pw.as_deref())
            .await?;
        if !out.success() {
            return Err(AppError::BadRequest(format!(
                "package bootstrap failed (exit {:?}): {}",
                out.code,
                crate::ssh::sanitize(&format!("{}\n{}", out.stdout, out.stderr))
            )));
        }
        let again = ssh.detect(&t).await?;
        if !again.python3 || !again.dig {
            return Err(AppError::BadRequest(
                "python3/dig still missing after bootstrap".into(),
            ));
        }
        let _ = ob.with(id, |r| r.view.python3 = Some(true));
        ob.log(id, "python3 and dig installed");
    }
    if as_root {
        // the one-time password is no longer needed
        let _ = ob.with(id, |r| r.zero_password());
    }

    // preflight
    let domain = state.config.domain.clone();
    let mut checks = Vec::new();
    let srv = ssh.srv_lookup(&t, &domain).await;
    let dcs: Vec<String> = match &srv {
        Ok(v) if !v.is_empty() => {
            checks.push(Check {
                name: format!("DNS SRV _ldap._tcp.{domain}"),
                ok: true,
                detail: v
                    .iter()
                    .map(|(h, p)| format!("{h}:{p}"))
                    .collect::<Vec<_>>()
                    .join(", "),
            });
            v.iter().map(|(h, _)| h.clone()).collect()
        }
        Ok(_) => {
            checks.push(Check {
                name: format!("DNS SRV _ldap._tcp.{domain}"),
                ok: false,
                detail: "no SRV records: the target's DNS does not resolve the AD domain".into(),
            });
            Vec::new()
        }
        Err(e) => {
            checks.push(Check {
                name: format!("DNS SRV _ldap._tcp.{domain}"),
                ok: false,
                detail: e.to_string(),
            });
            Vec::new()
        }
    };
    match ssh.remote_epoch(&t).await {
        Ok(remote) => {
            // the DC containers use the host clock, so the host is the reference
            let local = Utc::now().timestamp();
            let diff = (remote - local).abs();
            checks.push(Check {
                name: "Time offset vs DC".into(),
                ok: diff < 300,
                detail: format!("{diff} s (limit 300 s)"),
            });
        }
        Err(e) => checks.push(Check {
            name: "Time offset vs DC".into(),
            ok: false,
            detail: e.to_string(),
        }),
    }
    if !dcs.is_empty() {
        match ssh.port_check(&t, &dcs, !macos).await {
            Ok(results) => {
                let failed: Vec<String> = results
                    .iter()
                    .filter(|(_, ok)| !ok)
                    .map(|(hp, _)| hp.clone())
                    .collect();
                checks.push(Check {
                    name: "DC ports 88/389/445/464".into(),
                    ok: failed.is_empty() && !results.is_empty(),
                    detail: if failed.is_empty() {
                        format!("{} connections ok", results.len())
                    } else {
                        format!("unreachable: {}", failed.join(", "))
                    },
                });
            }
            Err(e) => checks.push(Check {
                name: "DC ports 88/389/445/464".into(),
                ok: false,
                detail: e.to_string(),
            }),
        }
    } else {
        checks.push(Check {
            name: "DC ports 88/389/445/464".into(),
            ok: false,
            detail: "skipped (no DCs found via SRV)".into(),
        });
    }
    let all_ok = checks.iter().all(|c| c.ok);
    let _ = ob.with(id, |r| r.view.preflight = checks.clone());
    for c in &checks {
        ob.log(
            id,
            format!(
                "preflight {}: {} ({})",
                c.name,
                if c.ok { "ok" } else { "FAILED" },
                c.detail
            ),
        );
    }
    if !all_ok {
        return Err(AppError::BadRequest(
            "preflight checks failed; fix them on the target and start again".into(),
        ));
    }
    Ok(())
}

/// Step 3: inventory entry + playbook job.
pub async fn join(
    state: &SharedState,
    user: &CurrentUser,
    id: &str,
) -> Result<Onboarding, AppError> {
    let (view, uid, password) = state
        .onboard
        .with(id, |r| (r.view.clone(), r.uid, r.password.clone()))?;
    if view.state != OnboardState::Ready {
        return Err(AppError::Conflict(format!(
            "onboarding is {:?}, not ready",
            view.state
        )));
    }
    let ssh = &state.ssh;
    let mut vars: Vec<(String, String)> = vec![
        ("ansible_host".into(), view.address.clone()),
        ("ansible_port".into(), view.port.to_string()),
        ("ansible_user".into(), view.user.clone()),
        ("ansible_connection".into(), "ssh".into()),
        (
            "ansible_ssh_private_key_file".into(),
            ssh.key.to_string_lossy().into_owned(),
        ),
        ("ansible_ssh_common_args".into(), ssh.ansible_common_args()),
    ];
    let uses_sudo = uid != Some(0);
    if uses_sudo {
        vars.push(("ansible_become".into(), "true".into()));
    }
    if !view.ou.is_empty() {
        vars.push((
            adctl_core::inventory::COMPUTER_OU_VAR.into(),
            view.ou.clone(),
        ));
    }
    if view.os.as_ref().is_some_and(|o| o.is_macos()) {
        // routes the host to the macos_client role (playbook group_by)
        vars.push((
            adctl_core::osinfo::PLATFORM_VAR.into(),
            adctl_core::osinfo::PLATFORM_MACOS.into(),
        ));
    }
    {
        let _g = state.files_lock.lock().await;
        let mut first = true;
        for g in &view.groups {
            let res = if first {
                files::add_host_with_vars(state, g, &view.name, &vars)
            } else {
                files::add_host(state, g, &view.name, None)
            };
            first = false;
            match res {
                Ok(()) => state.audit.record(
                    &user.username,
                    &user.ip,
                    "host.add",
                    &view.name,
                    "ok",
                    &format!("group={g} via ssh onboarding"),
                ),
                Err(e) => {
                    state.audit.record(
                        &user.username,
                        &user.ip,
                        "host.add",
                        &view.name,
                        "error",
                        &e.to_string(),
                    );
                    return Err(e);
                }
            }
        }
    }
    let mut steps = files::host_join_steps(state, &view.name, &user.username);
    let mut cleanup = None;
    if uses_sudo {
        if let Some(pw) = password {
            let dir = SecretDir::new()?;
            let mut data = pw.clone();
            data.push(b'\n');
            let file = dir.write("become", &data)?;
            data.iter_mut().for_each(|b| *b = 0);
            if let Some(Step::Command { argv, label, .. }) = steps.first_mut() {
                argv.push("--become-password-file".into());
                argv.push(file.to_string_lossy().into_owned());
                label.push_str(" --become-password-file <tmpfs>");
            }
            cleanup = Some(dir.into_path());
        }
    }
    let job = state.jobs.start(
        JobKind::HostJoin,
        files::kind_title(JobKind::HostJoin, &view.name),
        &user.username,
        &view.name,
        steps,
        cleanup,
    );
    let job = match job {
        Ok(j) => j,
        Err(e) => {
            state.audit.record(
                &user.username,
                &user.ip,
                "job.host_join",
                &view.name,
                "error",
                &e.to_string(),
            );
            return Err(e);
        }
    };
    state.audit.record(
        &user.username,
        &user.ip,
        "job.host_join",
        &view.name,
        "ok",
        &job.id,
    );
    let _ = state.onboard.with(id, |r| {
        r.zero_password();
        r.view.job = Some(job.clone());
        r.view.state = OnboardState::Joining;
        r.view.log.push(format!(
            "added to inventory group(s) {}; job {} started",
            r.view.groups.join(", "),
            job.id
        ));
    });
    state.onboard.get(id)
}
