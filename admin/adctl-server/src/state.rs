//! Shared application state.

use std::sync::Arc;
use std::time::Duration;

use crate::audit::AuditLog;
use crate::auth::{LoginCsrf, RateLimiter, SessionStore};
use crate::config::Config;
use crate::jobs::JobRunner;
use crate::onboard::OnboardStore;
use crate::ssh::Ssh;

pub struct AppState {
    pub config: Config,
    pub sessions: SessionStore,
    pub login_csrf: LoginCsrf,
    pub rate: RateLimiter,
    pub audit: AuditLog,
    pub jobs: Arc<JobRunner>,
    pub ssh: Ssh,
    pub onboard: OnboardStore,
    /// Serializes read-modify-write cycles on the policy and inventory files.
    pub files_lock: tokio::sync::Mutex<()>,
}

pub type SharedState = Arc<AppState>;

impl AppState {
    pub fn new(config: Config) -> std::io::Result<Self> {
        let state_dir = config.state_dir().to_path_buf();
        std::fs::create_dir_all(&state_dir)?;
        Ok(Self {
            sessions: SessionStore::new(Duration::from_secs(config.session_idle_minutes * 60)),
            login_csrf: LoginCsrf::default(),
            rate: RateLimiter::new(config.login_max_failures, Duration::from_secs(300)),
            audit: AuditLog::new(state_dir.join("audit.jsonl")),
            jobs: Arc::new(JobRunner::new(state_dir.join("jobs"))?),
            ssh: Ssh::ensure(&state_dir, config.askpass())?,
            onboard: OnboardStore::default(),
            files_lock: tokio::sync::Mutex::new(()),
            config,
        })
    }

    pub fn cmd_timeout(&self) -> Duration {
        Duration::from_secs(self.config.cmd_timeout_secs)
    }
}
