//! Unattended walk through every screen for the visual test (`--autopilot`):
//! logs in with a password read from a file, waits for each screen's data,
//! saves a PNG per screen through egui's own screenshot command, then exits.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::{App, Tab};

#[derive(Debug, Clone)]
pub struct Config {
    pub url: String,
    pub user: String,
    pub password_file: PathBuf,
    pub dir: PathBuf,
    pub trust_first: bool,
}

#[derive(Debug, Clone, Copy)]
enum Step {
    Shot(&'static str),
    Connect,
    WaitLoggedIn,
    Tab(Tab),
    WaitTab(Tab),
    Quit,
}

const STEPS: &[Step] = &[
    Step::Shot("01-login"),
    Step::Connect,
    Step::WaitLoggedIn,
    Step::WaitTab(Tab::Users),
    Step::Shot("02-users"),
    Step::Tab(Tab::Groups),
    Step::WaitTab(Tab::Groups),
    Step::Shot("03-groups"),
    Step::Tab(Tab::Policy),
    Step::WaitTab(Tab::Policy),
    Step::Shot("04-policy"),
    Step::Tab(Tab::Servers),
    Step::WaitTab(Tab::Servers),
    Step::Shot("05-servers"),
    Step::Tab(Tab::Dcs),
    Step::WaitTab(Tab::Dcs),
    Step::Shot("06-dcs"),
    Step::Tab(Tab::Jobs),
    Step::WaitTab(Tab::Jobs),
    Step::Shot("07-jobs"),
    Step::Tab(Tab::Audit),
    Step::WaitTab(Tab::Audit),
    Step::Shot("08-audit"),
    Step::Tab(Tab::Permissions),
    Step::WaitTab(Tab::Permissions),
    Step::Shot("09-permissions"),
    Step::Tab(Tab::Organization),
    Step::WaitTab(Tab::Organization),
    Step::Shot("10-organization"),
    Step::Tab(Tab::Teams),
    Step::WaitTab(Tab::Teams),
    Step::Shot("11-teams"),
    Step::Quit,
];

/// Frames to wait after a screen is ready before taking the picture
/// (lets tables settle their column widths).
const SETTLE_FRAMES: u32 = 12;
const TIMEOUT: Duration = Duration::from_secs(180);

pub struct Autopilot {
    pub config: Config,
    step: usize,
    frames: u32,
    started: Instant,
    pending_shots: usize,
    saved: Vec<PathBuf>,
    quitting: bool,
}

impl Autopilot {
    pub fn new(config: Config) -> Self {
        Autopilot {
            config,
            step: 0,
            frames: 0,
            started: Instant::now(),
            pending_shots: 0,
            saved: Vec::new(),
            quitting: false,
        }
    }

    fn fail(&self, msg: &str) -> ! {
        eprintln!(
            "autopilot: FAILED at step {} ({:?}): {msg}",
            self.step,
            STEPS.get(self.step)
        );
        std::process::exit(1)
    }
}

impl App {
    fn tab_ready(&self, tab: Tab) -> bool {
        let loaded = match tab {
            Tab::Users => self.users.list.is_some() || self.users.error.is_some(),
            Tab::Organization => self.org.org.is_some() || self.org.error.is_some(),
            Tab::Teams => {
                (self.teams.view.is_some() || self.teams.error.is_some())
                    && (self.org.org.is_some() || self.org.error.is_some())
            }
            Tab::Groups => {
                (self.groups.list.is_some() || self.groups.error.is_some())
                    && (self.users.list.is_some() || self.users.error.is_some())
            }
            Tab::Permissions => {
                self.permissions.report.is_some() || self.permissions.error.is_some()
            }
            Tab::Policy => self.policy.view.is_some() || self.policy.error.is_some(),
            Tab::Servers => {
                (self.servers.hosts.is_some() || self.servers.error.is_some())
                    && (self.policy.view.is_some() || self.policy.error.is_some())
            }
            Tab::Dcs => self.dcs.overview.is_some() || self.dcs.error.is_some(),
            Tab::Jobs => {
                (self.jobs.list.is_some() || self.jobs.error.is_some())
                    && self
                        .jobs
                        .selected
                        .as_ref()
                        .and_then(|id| self.jobs.outputs.get(id))
                        .is_none_or(|o| !o.streaming)
            }
            Tab::Audit => self.audit.list.is_some() || self.audit.error.is_some(),
        };
        loaded && self.pending == 0
    }

    fn save_screenshots(&mut self, ctx: &egui::Context) {
        let shots: Vec<(String, std::sync::Arc<egui::ColorImage>)> = ctx.input(|i| {
            i.events
                .iter()
                .filter_map(|e| match e {
                    egui::Event::Screenshot {
                        image, user_data, ..
                    } => {
                        let name = user_data
                            .data
                            .as_ref()
                            .and_then(|d| d.downcast_ref::<String>())
                            .cloned()
                            .unwrap_or_else(|| "screenshot".into());
                        Some((name, image.clone()))
                    }
                    _ => None,
                })
                .collect()
        });
        let Some(ap) = self.autopilot.as_mut() else {
            return;
        };
        for (name, image) in shots {
            let [w, h] = image.size;
            let path = ap.config.dir.join(format!("{name}.png"));
            let res = std::fs::create_dir_all(&ap.config.dir).and_then(|_| {
                image::RgbaImage::from_raw(w as u32, h as u32, image.as_raw().to_vec())
                    .ok_or_else(|| std::io::Error::other("pixel buffer size mismatch"))
                    .and_then(|img| {
                        img.save(&path)
                            .map_err(|e| std::io::Error::other(e.to_string()))
                    })
            });
            match res {
                Ok(()) => {
                    eprintln!("autopilot: saved {} ({w}x{h})", path.display());
                    ap.saved.push(path);
                }
                Err(e) => ap.fail(&format!("saving {}: {e}", path.display())),
            }
            ap.pending_shots = ap.pending_shots.saturating_sub(1);
        }
    }

    /// One tick of the autopilot state machine (no-op without `--autopilot`).
    pub fn autopilot_step(&mut self, ctx: &egui::Context) {
        if self.autopilot.is_none() {
            return;
        }
        self.save_screenshots(ctx);
        // keep frames flowing even when nothing else requests repaints
        ctx.request_repaint_after(Duration::from_millis(40));

        let (step, frames, quitting, pending_shots, config) = {
            let ap = self.autopilot.as_mut().expect("autopilot");
            if ap.started.elapsed() > TIMEOUT {
                ap.fail("timed out");
            }
            ap.frames += 1;
            (
                STEPS.get(ap.step).copied(),
                ap.frames,
                ap.quitting,
                ap.pending_shots,
                ap.config.clone(),
            )
        };
        if quitting {
            if pending_shots == 0 {
                let n = self.autopilot.as_ref().map(|a| a.saved.len()).unwrap_or(0);
                eprintln!("autopilot: done, {n} screenshots");
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            return;
        }
        let Some(step) = step else {
            self.autopilot.as_mut().expect("autopilot").quitting = true;
            return;
        };
        let mut advance = false;
        let mut failure: Option<String> = None;
        match step {
            Step::Shot(name) => {
                if frames >= SETTLE_FRAMES {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::new(
                        name.to_string(),
                    )));
                    self.autopilot.as_mut().expect("autopilot").pending_shots += 1;
                    advance = true;
                }
            }
            Step::Connect => match std::fs::read_to_string(&config.password_file) {
                Ok(p) => {
                    self.connect.url = config.url.clone();
                    self.connect.username = config.user.clone();
                    self.connect.password = p.trim_end_matches(['\r', '\n']).to_string();
                    self.start_connect();
                    advance = true;
                }
                Err(e) => failure = Some(format!("reading password file: {e}")),
            },
            Step::WaitLoggedIn => {
                if self.client.is_some() && self.me.is_some() {
                    advance = true;
                } else if let Some(e) = &self.connect.error {
                    failure = Some(format!("login failed: {e}"));
                } else if self.connect.pending_fp.is_some() && !config.trust_first {
                    failure = Some("server not pinned and ADCTL_GUI_TRUST_FIRST is not set".into());
                }
            }
            Step::Tab(tab) => {
                self.select_tab(tab);
                advance = true;
            }
            Step::WaitTab(tab) => {
                if self.tab_ready(tab) && frames >= SETTLE_FRAMES {
                    advance = true;
                }
            }
            Step::Quit => {
                self.autopilot.as_mut().expect("autopilot").quitting = true;
            }
        }
        let ap = self.autopilot.as_mut().expect("autopilot");
        if let Some(msg) = failure {
            ap.fail(&msg);
        }
        if advance {
            ap.step += 1;
            ap.frames = 0;
        }
    }
}
