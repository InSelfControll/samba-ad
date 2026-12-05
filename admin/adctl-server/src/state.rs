//! Shared application state.

use std::sync::Arc;
use std::time::Duration;

use crate::audit::AuditLog;
use crate::auth::{LoginCsrf, RateLimiter, SessionStore};
use crate::backend::Backend;
use crate::backup::BackupStore;
use crate::config::Config;
use crate::jobs::JobRunner;
use crate::onboard::OnboardStore;
use crate::ssh::Ssh;
use crate::windows::WindowsStore;
use crate::winrm::WinrmPins;

pub struct AppState {
    pub config: Config,
    /// Where DC commands run (podman exec or Kubernetes pods/exec).
    pub backend: Backend,
    pub sessions: SessionStore,
    pub login_csrf: LoginCsrf,
    pub rate: RateLimiter,
    pub audit: AuditLog,
    pub jobs: Arc<JobRunner>,
    pub ssh: Ssh,
    pub onboard: OnboardStore,
    pub windows: WindowsStore,
    pub winrm: WinrmPins,
    pub backup: BackupStore,
    /// Last results of the per-machine and DC checks (refreshed in the background).
    pub status_cache: crate::dcs::StatusCache,
    /// Serializes read-modify-write cycles on the policy and inventory files.
    pub files_lock: tokio::sync::Mutex<()>,
}

pub type SharedState = Arc<AppState>;

impl AppState {
    /// State with the Podman backend (the lab, the installer, the tests).
    pub fn new(config: Config) -> std::io::Result<Self> {
        Self::with_backend(config, Backend::Podman)
    }

    pub fn with_backend(config: Config, backend: Backend) -> std::io::Result<Self> {
        let state_dir = config.state_dir().to_path_buf();
        std::fs::create_dir_all(&state_dir)?;
        Ok(Self {
            sessions: SessionStore::persistent(
                Duration::from_secs(config.session_idle_minutes * 60),
                state_dir.join("sessions.json"),
            ),
            login_csrf: LoginCsrf::default(),
            rate: RateLimiter::new(config.login_max_failures, Duration::from_secs(300)),
            audit: AuditLog::new(state_dir.join("audit.jsonl")),
            jobs: Arc::new(JobRunner::new(state_dir.join("jobs"))?),
            ssh: Ssh::ensure(&state_dir, config.askpass())?,
            onboard: OnboardStore::default(),
            windows: WindowsStore::load(state_dir.join("windows.json")),
            winrm: WinrmPins::load(state_dir.join("winrm_pins.json")),
            backup: BackupStore::default(),
            status_cache: crate::dcs::StatusCache::default(),
            files_lock: tokio::sync::Mutex::new(()),
            backend,
            config,
        })
    }

    pub fn cmd_timeout(&self) -> Duration {
        Duration::from_secs(self.config.cmd_timeout_secs)
    }
}
