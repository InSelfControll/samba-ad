//! The egui application: connection/login, tab navigation, message pump.
//!
//! Every screen lives in its own module as an `impl App` block plus a state
//! struct. Network work is spawned on [`Worker`] and comes back as [`Msg`]
//! values handled in [`App::handle`]; the UI thread never blocks.

pub mod audit;
pub mod autopilot;
pub mod backups;
pub mod dcs;
pub mod groups;
pub mod jobs;
pub mod org;
pub mod permissions;
pub mod policy;
pub mod servers;
pub mod teams;
pub mod users;
pub mod widgets;
pub mod windows;

use std::sync::Arc;

use adctl_core::*;
use adctl_gui::client::SshPublicKey;
use adctl_gui::pin::pin_key;
use adctl_gui::worker::Worker;
use adctl_gui::{Client, Error, Fingerprint, PinStore};

use crate::Options;

/// Which list a successful mutation should refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refresh {
    None,
    Users,
    Groups,
    Hosts,
    Windows,
    Org,
    Teams,
}

/// Which screen started a job (to show its output in place).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Policy,
    Servers,
    Dcs,
    Users,
}

pub enum Msg {
    Probed(Result<Fingerprint, Error>),
    LoggedIn(Arc<Client>, Result<Me, Error>),
    LoggedOut,
    Users(Result<Vec<User>, Error>),
    Groups(Result<Vec<Group>, Error>),
    Contacts(Result<Vec<Contact>, Error>),
    Org(Box<Result<Organization, Error>>),
    Teams(Box<Result<TeamsView, Error>>),
    Policy(Result<PolicyView, Error>),
    Permissions(Result<PermissionsReport, Error>),
    PolicySaved(Result<PolicyView, Error>),
    Hosts(Result<Vec<HostStatus>, Error>),
    Onboardings(Result<Vec<Onboarding>, Error>),
    Onboarding(Box<Result<Onboarding, Error>>),
    SshKey(Result<SshPublicKey, Error>),
    Dcs(Result<DcOverview, Error>),
    PosixAudit(Result<PosixAudit, Error>),
    Jobs(Result<Vec<JobSummary>, Error>),
    JobLine {
        id: String,
        line: String,
    },
    JobDone {
        id: String,
        status: String,
    },
    JobStreamEnded {
        id: String,
        error: Option<String>,
    },
    JobStarted {
        origin: Origin,
        result: Result<JobSummary, Error>,
    },
    Audit(Result<Vec<AuditEntry>, Error>),
    Windows(Result<WindowsOverview, Error>),
    WindowsCreated(Box<Result<WindowsCreated, Error>>),
    /// (file name, script text) of a one-time download.
    WindowsScript(Result<(String, String), Error>),
    WinrmProbed(Box<Result<WinrmProbe, Error>>),
    Backups(Box<Result<BackupSettings, Error>>),
    KeyGenerated(Box<Result<KeyGenerated, Error>>),
    /// (suggested file name, armored private key)
    KeyDownloaded(Result<(String, Vec<u8>), Error>),
    KeyImported(Result<KeyImported, Error>),
    ConnectionTest(Result<TestConnectionResult, Error>),
    Mutated {
        what: String,
        result: Result<Ok, Error>,
        refresh: Refresh,
    },
}

impl Msg {
    /// Streaming messages are not counted as pending requests.
    fn is_stream(&self) -> bool {
        matches!(
            self,
            Msg::JobLine { .. } | Msg::JobDone { .. } | Msg::JobStreamEnded { .. }
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Users,
    Groups,
    Teams,
    Organization,
    Permissions,
    Policy,
    Servers,
    Dcs,
    Jobs,
    Audit,
}

impl Tab {
    pub const ALL: [Tab; 10] = [
        Tab::Users,
        Tab::Groups,
        Tab::Teams,
        Tab::Organization,
        Tab::Permissions,
        Tab::Policy,
        Tab::Servers,
        Tab::Dcs,
        Tab::Jobs,
        Tab::Audit,
    ];
    pub fn title(self) -> &'static str {
        match self {
            Tab::Users => "Users",
            Tab::Groups => "Groups",
            Tab::Teams => "Teams",
            Tab::Organization => "Organization",
            Tab::Permissions => "Permissions",
            Tab::Policy => "Policy",
            Tab::Servers => "Servers",
            Tab::Dcs => "DCs",
            Tab::Jobs => "Jobs",
            Tab::Audit => "Audit",
        }
    }
}

#[derive(Default)]
pub struct ConnectState {
    pub url: String,
    pub username: String,
    pub password: String,
    pub busy: bool,
    /// Fingerprint waiting for the user's confirmation (first contact).
    pub pending_fp: Option<Fingerprint>,
    pub error: Option<String>,
    /// Set after a pin mismatch so the user can deliberately forget the pin.
    pub mismatch: Option<(Fingerprint, Fingerprint)>,
}

#[derive(Default)]
pub struct Status {
    pub error: Option<String>,
    pub info: Option<String>,
}

pub struct App {
    pub worker: Worker<Msg>,
    pub pins: Option<PinStore>,
    pub pins_error: Option<String>,
    pub connect: ConnectState,
    pub client: Option<Arc<Client>>,
    pub me: Option<Me>,
    pub tab: Tab,
    pub pending: u32,
    pub status: Status,
    pub users: users::UsersState,
    pub groups: groups::GroupsState,
    pub org: org::OrgState,
    pub teams: teams::TeamsState,
    pub permissions: permissions::PermissionsState,
    pub policy: policy::PolicyState,
    pub servers: servers::ServersState,
    pub dcs: dcs::DcsState,
    pub windows: windows::WindowsState,
    pub backups: backups::BackupsState,
    pub jobs: jobs::JobsState,
    pub audit: audit::AuditState,
    pub autopilot: Option<autopilot::Autopilot>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, opts: Options) -> Self {
        let ctx = cc.egui_ctx.clone();
        let worker = Worker::new(move || ctx.request_repaint()).expect("tokio runtime");
        let (pins, pins_error) = match PinStore::default_path() {
            Some(p) => match PinStore::open(&p) {
                Ok(s) => (Some(s), None),
                Err(e) => (None, Some(format!("cannot read {}: {e}", p.display()))),
            },
            None => (None, Some("no config directory for pins.json".to_string())),
        };
        cc.egui_ctx.set_visuals(egui::Visuals::dark());
        let autopilot = opts.autopilot.clone().map(autopilot::Autopilot::new);
        App {
            worker,
            pins,
            pins_error,
            connect: ConnectState {
                url: opts
                    .url
                    .clone()
                    .unwrap_or_else(|| "https://10.0.11.14:8443".to_string()),
                username: opts.user.clone().unwrap_or_default(),
                ..Default::default()
            },
            client: None,
            me: None,
            tab: Tab::Users,
            pending: 0,
            status: Status::default(),
            users: Default::default(),
            groups: Default::default(),
            org: Default::default(),
            teams: Default::default(),
            permissions: Default::default(),
            policy: Default::default(),
            servers: Default::default(),
            dcs: Default::default(),
            windows: Default::default(),
            backups: Default::default(),
            jobs: Default::default(),
            audit: Default::default(),
            autopilot,
        }
    }

    // ------------------------------------------------------------- plumbing --

    pub fn can_write(&self) -> bool {
        self.me
            .as_ref()
            .map(|m| m.role.can_write())
            .unwrap_or(false)
    }

    /// The connected client, or `None` when logged out.
    pub fn client(&self) -> Option<Arc<Client>> {
        self.client.clone()
    }

    /// Spawns a request whose result arrives as one message.
    pub fn spawn<F>(&mut self, fut: F)
    where
        F: std::future::Future<Output = Msg> + Send + 'static,
    {
        self.pending += 1;
        self.worker.spawn(fut);
    }

    pub fn set_error(&mut self, e: impl ToString) {
        self.status.error = Some(e.to_string());
        self.status.info = None;
    }

    pub fn set_info(&mut self, s: impl ToString) {
        self.status.info = Some(s.to_string());
        self.status.error = None;
    }

    fn handle(&mut self, msg: Msg) {
        if !msg.is_stream() {
            self.pending = self.pending.saturating_sub(1);
        }
        match msg {
            Msg::Probed(res) => {
                self.connect.busy = false;
                match res {
                    Ok(fp) => {
                        if self
                            .autopilot
                            .as_ref()
                            .is_some_and(|a| a.config.trust_first)
                        {
                            self.trust_and_login(fp);
                        } else {
                            self.connect.pending_fp = Some(fp);
                        }
                    }
                    Err(e) => self.connect.error = Some(e.to_string()),
                }
            }
            Msg::LoggedIn(client, res) => {
                self.connect.busy = false;
                match res {
                    Ok(me) => {
                        self.client = Some(client);
                        self.me = Some(me);
                        self.connect.error = None;
                        self.connect.mismatch = None;
                        self.status = Status::default();
                        self.reset_screens();
                        self.select_tab(Tab::Users);
                    }
                    Err(Error::PinMismatch { expected, actual }) => {
                        self.connect.mismatch = Some((expected, actual));
                        self.connect.error = Some(format!(
                            "The server's certificate does not match the pinned fingerprint.\n\
                             pinned:    {expected}\npresented: {actual}\n\
                             If the server certificate was legitimately replaced, forget the pin \
                             below and confirm the new fingerprint; otherwise do not connect."
                        ));
                    }
                    Err(e) => self.connect.error = Some(e.to_string()),
                }
            }
            Msg::LoggedOut => {
                self.client = None;
                self.me = None;
                self.reset_screens();
                self.set_info("logged out");
            }
            Msg::Users(res) => self.on_users(res),
            Msg::Groups(res) => self.on_groups(res),
            Msg::Contacts(res) => self.on_contacts(res),
            Msg::Org(r) => self.on_org(*r),
            Msg::Teams(r) => self.on_teams(*r),
            Msg::Policy(res) => self.on_policy(res),
            Msg::Permissions(res) => self.on_permissions(res),
            Msg::PolicySaved(res) => self.on_policy_saved(res),
            Msg::Hosts(res) => self.on_hosts(res),
            Msg::Onboardings(res) => self.on_onboardings(res),
            Msg::Onboarding(res) => self.on_onboarding(*res),
            Msg::SshKey(res) => self.on_ssh_key(res),
            Msg::Dcs(res) => self.on_dcs(res),
            Msg::PosixAudit(res) => self.on_posix_audit(res),
            Msg::Jobs(res) => self.on_jobs(res),
            Msg::JobLine { id, line } => self.on_job_line(&id, line),
            Msg::JobDone { id, status } => self.on_job_done(&id, status),
            Msg::JobStreamEnded { id, error } => self.on_job_stream_ended(&id, error),
            Msg::JobStarted { origin, result } => self.on_job_started(origin, result),
            Msg::Audit(res) => self.on_audit(res),
            Msg::Windows(res) => self.on_windows(res),
            Msg::WindowsCreated(res) => self.on_windows_created(*res),
            Msg::WindowsScript(res) => self.on_windows_script(res),
            Msg::WinrmProbed(res) => self.on_winrm_probed(*res),
            Msg::Backups(res) => self.on_backups(*res),
            Msg::KeyGenerated(res) => self.on_key_generated(*res),
            Msg::KeyDownloaded(res) => self.on_key_downloaded(res),
            Msg::KeyImported(res) => self.on_key_imported(res),
            Msg::ConnectionTest(res) => self.on_connection_test(res),
            Msg::Mutated {
                what,
                result,
                refresh,
            } => {
                match result {
                    Ok(ok) => {
                        let detail = if ok.messages.is_empty() {
                            if ok.changed {
                                "done".to_string()
                            } else {
                                "no change".to_string()
                            }
                        } else {
                            ok.messages.join("; ")
                        };
                        self.set_info(format!("{what}: {detail}"));
                    }
                    Err(e) => {
                        self.set_error(format!("{what} failed: {e}"));
                        if e.is_unauthorized() {
                            self.session_expired();
                        }
                    }
                }
                match refresh {
                    Refresh::None => {}
                    Refresh::Users => self.load_users(),
                    Refresh::Groups => self.load_groups(),
                    Refresh::Hosts => self.load_hosts(),
                    Refresh::Windows => self.load_windows(),
                    Refresh::Org => self.load_org(),
                    Refresh::Teams => {
                        self.load_teams();
                        self.load_org();
                    }
                }
            }
        }
    }

    /// Shared handling of a failed read: show it, drop to the login screen
    /// when the session is gone.
    pub fn report(&mut self, context: &str, e: &Error) {
        self.set_error(format!("{context}: {e}"));
        if e.is_unauthorized() {
            self.session_expired();
        }
    }

    fn session_expired(&mut self) {
        self.client = None;
        self.me = None;
        self.reset_screens();
        self.connect.error = Some("session expired; log in again".into());
    }

    fn reset_screens(&mut self) {
        self.users = Default::default();
        self.groups = Default::default();
        self.permissions = Default::default();
        self.policy = Default::default();
        self.servers = Default::default();
        self.dcs = Default::default();
        self.windows = Default::default();
        self.org = Default::default();
        self.teams = Default::default();
        self.backups = Default::default();
        self.jobs = Default::default();
        self.audit = Default::default();
    }

    pub fn select_tab(&mut self, tab: Tab) {
        self.tab = tab;
        if self.client.is_none() {
            return;
        }
        match tab {
            Tab::Users => {
                if self.users.list.is_none() && !self.users.loading {
                    self.load_users();
                }
                if self.org.org.is_none() && !self.org.loading {
                    self.load_org();
                }
            }
            Tab::Groups => {
                if self.groups.list.is_none() && !self.groups.loading {
                    self.load_groups();
                }
                if self.users.list.is_none() && !self.users.loading {
                    self.load_users();
                }
                if self.org.org.is_none() && !self.org.loading {
                    self.load_org();
                }
            }
            Tab::Teams => {
                if self.teams.view.is_none() && !self.teams.loading {
                    self.load_teams();
                }
                if self.org.org.is_none() && !self.org.loading {
                    self.load_org();
                }
            }
            Tab::Organization => {
                if self.org.org.is_none() && !self.org.loading {
                    self.load_org();
                }
            }
            Tab::Permissions => {
                if self.permissions.report.is_none() && !self.permissions.loading {
                    self.load_permissions();
                }
            }
            Tab::Policy => {
                if self.policy.view.is_none() && !self.policy.loading {
                    self.load_policy();
                }
            }
            Tab::Servers => {
                if self.servers.hosts.is_none() && !self.servers.loading {
                    self.load_hosts();
                }
                if self.policy.view.is_none() && !self.policy.loading {
                    self.load_policy();
                }
                if self.servers.onboardings.is_none() {
                    self.load_onboardings();
                }
                if self.windows.overview.is_none() && !self.windows.loading {
                    self.load_windows();
                }
                if self.org.org.is_none() && !self.org.loading {
                    self.load_org();
                }
            }
            Tab::Dcs => {
                if self.dcs.overview.is_none() && !self.dcs.loading {
                    self.load_dcs();
                }
                if self.backups.settings.is_none() && !self.backups.loading {
                    self.load_backups();
                }
            }
            Tab::Jobs => {
                if self.jobs.list.is_none() && !self.jobs.loading {
                    self.load_jobs();
                }
            }
            Tab::Audit => {
                if self.audit.list.is_none() && !self.audit.loading {
                    self.load_audit();
                }
            }
        }
    }

    // -------------------------------------------------------------- connect --

    /// "Connect" pressed: pinned server → log in, otherwise probe first.
    fn start_connect(&mut self) {
        self.connect.error = None;
        self.connect.mismatch = None;
        let url = self.connect.url.trim().to_string();
        if url.is_empty() || self.connect.username.trim().is_empty() {
            self.connect.error = Some("server URL and user name are required".into());
            return;
        }
        let key = match pin_key_for(&url) {
            Ok(k) => k,
            Err(e) => {
                self.connect.error = Some(e);
                return;
            }
        };
        let pinned = self.pins.as_ref().and_then(|p| p.get(&key));
        match pinned {
            Some(fp) => self.login_with(fp),
            None => {
                self.connect.busy = true;
                self.spawn(async move { Msg::Probed(Client::probe(&url).await) });
            }
        }
    }

    fn trust_and_login(&mut self, fp: Fingerprint) {
        self.connect.pending_fp = None;
        let url = self.connect.url.trim().to_string();
        match (pin_key_for(&url), self.pins.as_mut()) {
            (Ok(key), Some(pins)) => {
                if let Err(e) = pins.set(&key, fp) {
                    self.connect.error = Some(format!("cannot save pin: {e}"));
                    return;
                }
            }
            (Err(e), _) => {
                self.connect.error = Some(e);
                return;
            }
            (_, None) => {
                self.connect.error = Some(format!(
                    "pins cannot be saved ({}); refusing to connect unpinned",
                    self.pins_error.clone().unwrap_or_default()
                ));
                return;
            }
        }
        self.login_with(fp);
    }

    fn login_with(&mut self, fp: Fingerprint) {
        let url = self.connect.url.trim().to_string();
        let username = self.connect.username.trim().to_string();
        // The password leaves the text field right away; it lives only in the
        // request body of this one login call.
        let password = std::mem::take(&mut self.connect.password);
        let client = match Client::new(&url, fp) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                self.connect.error = Some(e.to_string());
                return;
            }
        };
        self.connect.busy = true;
        self.spawn(async move {
            let res = client.login(&username, &password).await;
            drop(password);
            Msg::LoggedIn(client, res)
        });
    }

    fn forget_pin(&mut self) {
        let url = self.connect.url.trim().to_string();
        if let (Ok(key), Some(pins)) = (pin_key_for(&url), self.pins.as_mut()) {
            match pins.remove(&key) {
                Ok(_) => {
                    self.connect.mismatch = None;
                    self.connect.error = Some(format!(
                        "pin for {key} forgotten; connect again to confirm the new fingerprint"
                    ));
                }
                Err(e) => self.connect.error = Some(format!("cannot update pins: {e}")),
            }
        }
    }

    fn logout(&mut self) {
        if let Some(c) = self.client.take() {
            self.me = None;
            self.spawn(async move {
                let _ = c.logout().await;
                Msg::LoggedOut
            });
        }
    }

    fn ui_connect(&mut self, ctx: &egui::Context) {
        let mut connect_clicked = false;
        let mut trust: Option<bool> = None;
        let mut forget = false;
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(40.0);
                ui.heading("adctl");
                ui.label("Samba AD lab administration");
                ui.add_space(20.0);
                let enabled = !self.connect.busy && self.connect.pending_fp.is_none();
                ui.add_enabled_ui(enabled, |ui| {
                    let form_width = 440.0;
                    let pad = ((ui.available_width() - form_width) / 2.0).max(0.0);
                    ui.horizontal(|ui| {
                        ui.add_space(pad);
                        ui.vertical(|ui| {
                    egui::Grid::new("connect")
                        .num_columns(2)
                        .spacing([12.0, 8.0])
                        .show(ui, |ui| {
                            ui.label("Server URL");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.connect.url)
                                    .desired_width(320.0)
                                    .hint_text("https://10.0.11.14:8443"),
                            );
                            ui.end_row();
                            ui.label("User name");
                            ui.add(
                                egui::TextEdit::singleline(&mut self.connect.username)
                                    .desired_width(320.0)
                                    .hint_text("AD account"),
                            );
                            ui.end_row();
                            ui.label("Password");
                            let r = ui.add(
                                egui::TextEdit::singleline(&mut self.connect.password)
                                    .password(true)
                                    .desired_width(320.0),
                            );
                            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                connect_clicked = true;
                            }
                            ui.end_row();
                        });
                        });
                    });
                    ui.add_space(8.0);
                    if ui
                        .add_sized([160.0, 28.0], egui::Button::new("Connect"))
                        .clicked()
                    {
                        connect_clicked = true;
                    }
                });
                if self.connect.busy {
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("connecting…");
                    });
                }
                if let Some(err) = &self.connect.error {
                    ui.add_space(12.0);
                    ui.scope(|ui| {
                        ui.set_max_width(640.0);
                        ui.colored_label(widgets::ERROR, err);
                    });
                    if self.connect.mismatch.is_some() && ui.button("Forget pinned fingerprint").clicked() {
                        forget = true;
                    }
                }
                ui.add_space(24.0);
                ui.small(match (&self.pins, &self.pins_error) {
                    (Some(p), _) => format!(
                        "Pinned servers: {} ({})",
                        p.keys().count(),
                        p.path().display()
                    ),
                    (None, Some(e)) => format!("Pin store unavailable: {e}"),
                    (None, None) => String::new(),
                });
                ui.small("The server certificate is pinned by SHA-256 fingerprint; the password is never stored.");
            });
        });

        if let Some(fp) = self.connect.pending_fp {
            egui::Window::new("Trust this server?")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.set_min_width(560.0);
                    ui.label(format!(
                        "{} presents a certificate that is not pinned yet.",
                        self.connect.url.trim()
                    ));
                    ui.add_space(6.0);
                    ui.label("SHA-256 fingerprint:");
                    ui.add(
                        egui::TextEdit::multiline(&mut fp.to_colon_hex())
                            .font(egui::TextStyle::Monospace)
                            .desired_rows(2)
                            .desired_width(f32::INFINITY)
                            .interactive(false),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        "Compare it with the server: openssl x509 -in admin/state/tls/cert.pem \
                         -noout -fingerprint -sha256. If it matches, trust it; it is then \
                         stored in pins.json and every later connection must present the \
                         same certificate.",
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Trust and connect").clicked() {
                            trust = Some(true);
                        }
                        if ui.button("Cancel").clicked() {
                            trust = Some(false);
                        }
                    });
                });
        }

        if connect_clicked {
            self.start_connect();
        }
        if forget {
            self.forget_pin();
        }
        match trust {
            Some(true) => {
                if let Some(fp) = self.connect.pending_fp {
                    self.trust_and_login(fp);
                }
            }
            Some(false) => {
                self.connect.pending_fp = None;
                self.connect.password.clear();
            }
            None => {}
        }
    }

    // ---------------------------------------------------------------- main --

    fn ui_main(&mut self, ctx: &egui::Context) {
        let mut new_tab = None;
        let mut logout = false;
        egui::TopBottomPanel::top("tabs").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.strong("adctl");
                ui.separator();
                for t in Tab::ALL {
                    if ui.selectable_label(self.tab == t, t.title()).clicked() {
                        new_tab = Some(t);
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Log out").clicked() {
                        logout = true;
                    }
                    if let Some(me) = &self.me {
                        let role =
                            egui::RichText::new(me.role.as_str()).color(if me.role.can_write() {
                                widgets::OK
                            } else {
                                widgets::WARN
                            });
                        ui.label(role);
                        ui.label(&me.username);
                    }
                    if let Some(c) = &self.client {
                        ui.small(c.base_url().as_str().trim_end_matches('/'));
                    }
                    if self.pending > 0 {
                        ui.spinner();
                    }
                });
            });
        });
        egui::TopBottomPanel::bottom("status").show(ctx, |ui| {
            ui.horizontal(|ui| {
                if let Some(e) = &self.status.error {
                    ui.colored_label(widgets::ERROR, "Error:");
                    ui.label(egui::RichText::new(e).color(widgets::ERROR));
                    if ui.small_button("dismiss").clicked() {
                        self.status.error = None;
                    }
                } else if let Some(i) = &self.status.info {
                    ui.label(i);
                    if ui.small_button("dismiss").clicked() {
                        self.status.info = None;
                    }
                } else if !self.can_write() {
                    ui.label(
                        egui::RichText::new("Read-only: the viewer role cannot change anything.")
                            .color(widgets::WARN),
                    );
                } else {
                    ui.label("Ready");
                }
            });
        });
        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            Tab::Users => self.ui_users(ui),
            Tab::Groups => self.ui_groups(ui),
            Tab::Teams => self.ui_teams(ui),
            Tab::Organization => self.ui_org(ui),
            Tab::Permissions => self.ui_permissions(ui),
            Tab::Policy => self.ui_policy(ui),
            Tab::Servers => self.ui_servers(ui),
            Tab::Dcs => self.ui_dcs(ui),
            Tab::Jobs => self.ui_jobs(ui),
            Tab::Audit => self.ui_audit(ui),
        });
        if let Some(t) = new_tab {
            self.select_tab(t);
        }
        if logout {
            self.logout();
        }
    }
}

fn pin_key_for(url: &str) -> Result<String, String> {
    let mut s = url.trim().to_string();
    if !s.contains("://") {
        s = format!("https://{s}");
    }
    let u = url::Url::parse(&s).map_err(|e| format!("invalid server URL: {e}"))?;
    pin_key(&u)
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        for msg in self.worker.drain() {
            self.handle(msg);
        }
        self.poll_timers(ctx);
        if self.client.is_some() {
            self.ui_main(ctx);
        } else {
            self.ui_connect(ctx);
        }
        self.autopilot_step(ctx);
    }
}
