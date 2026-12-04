//! Servers: inventory hosts with join state, lab container add/join, and the
//! SSH onboarding flow for real machines (host key confirmation, OS
//! detection, preflight checks, join job).

use std::time::{Duration, Instant};

use adctl_core::*;
use adctl_gui::client::SshPublicKey;
use egui_extras::{Column, TableBuilder};

use super::widgets::{self, badge, opt_badge, ERROR, MUTED, OK, WARN};
use super::{App, Msg, Origin, Refresh};

pub struct AddHostForm {
    pub name: String,
    pub group: String,
    pub join: bool,
}

impl Default for AddHostForm {
    fn default() -> Self {
        AddHostForm {
            name: String::new(),
            group: String::new(),
            join: true,
        }
    }
}

pub struct OnboardForm {
    pub name: String,
    pub address: String,
    pub port: String,
    pub user: String,
    pub use_password: bool,
    pub password: String,
    /// (inventory group, selected)
    pub groups: Vec<(String, bool)>,
    /// OU for the computer account (empty = inventory default).
    pub ou: String,
    pub new_ou: String,
}

impl Default for OnboardForm {
    fn default() -> Self {
        OnboardForm {
            name: String::new(),
            address: String::new(),
            port: "22".into(),
            user: String::new(),
            use_password: true,
            password: String::new(),
            groups: Vec::new(),
            ou: String::new(),
            new_ou: String::new(),
        }
    }
}

#[derive(Default)]
pub struct ServersState {
    pub hosts: Option<Vec<HostStatus>>,
    pub loading: bool,
    pub error: Option<String>,
    pub add: AddHostForm,
    pub onboard: OnboardForm,
    pub onboardings: Option<Vec<Onboarding>>,
    pub current: Option<Onboarding>,
    pub onboard_busy: bool,
    pub ssh_key: Option<SshPublicKey>,
    /// Join job started from this screen.
    pub job: Option<String>,
    pub next_poll: Option<Instant>,
    pub confirm_remove: Option<(String, String)>,
    /// "Computer OU…" dialog: (host, chosen OU, move the object now).
    pub host_ou: Option<(String, String, bool)>,
}

enum Action {
    Join(String),
    AskRemove(String, String),
    Remove(String, String),
    AddHost(AddHostRequest),
    OnboardStart(OnboardRequest),
    OnboardConfirm(String),
    OnboardJoin(String),
    Select(String),
    AskHostOu(String),
    HostOu(String, HostComputerOuRequest),
}

const POLL: Duration = Duration::from_secs(2);

impl App {
    pub fn load_hosts(&mut self) {
        let Some(c) = self.client() else { return };
        self.servers.loading = true;
        self.spawn(async move { Msg::Hosts(c.hosts().await) });
    }

    pub fn load_onboardings(&mut self) {
        let Some(c) = self.client() else { return };
        self.servers.onboardings = Some(Vec::new());
        let c2 = c.clone();
        self.spawn(async move { Msg::Onboardings(c.onboardings().await) });
        if self.servers.ssh_key.is_none() {
            self.spawn(async move { Msg::SshKey(c2.ssh_public_key().await) });
        }
    }

    pub fn on_hosts(&mut self, res: Result<Vec<HostStatus>, adctl_gui::Error>) {
        self.servers.loading = false;
        match res {
            Ok(mut list) => {
                list.sort_by(|a, b| a.host.name.cmp(&b.host.name));
                self.servers.hosts = Some(list);
                self.servers.error = None;
            }
            Err(e) => {
                self.servers.error = Some(e.to_string());
                self.report("loading hosts", &e);
            }
        }
    }

    pub fn on_onboardings(&mut self, res: Result<Vec<Onboarding>, adctl_gui::Error>) {
        match res {
            Ok(mut list) => {
                list.sort_by_key(|a| std::cmp::Reverse(a.created_at));
                if self.servers.current.is_none() {
                    self.servers.current = list
                        .iter()
                        .find(|o| !matches!(o.state, OnboardState::Failed))
                        .cloned();
                }
                self.servers.onboardings = Some(list);
            }
            Err(e) => self.report("loading onboardings", &e),
        }
    }

    pub fn on_onboarding(&mut self, res: Result<Onboarding, adctl_gui::Error>) {
        self.servers.onboard_busy = false;
        match res {
            Ok(o) => {
                if let Some(j) = &o.job {
                    if self.servers.job.as_ref() != Some(&j.id) {
                        self.servers.job = Some(j.id.clone());
                        self.watch_job(&j.id.clone());
                    }
                }
                if let Some(list) = self.servers.onboardings.as_mut() {
                    match list.iter_mut().find(|x| x.id == o.id) {
                        Some(x) => *x = o.clone(),
                        None => list.insert(0, o.clone()),
                    }
                }
                self.servers.current = Some(o);
            }
            Err(e) => self.report("onboarding", &e),
        }
    }

    pub fn on_ssh_key(&mut self, res: Result<SshPublicKey, adctl_gui::Error>) {
        match res {
            Ok(k) => self.servers.ssh_key = Some(k),
            Err(e) => self.report("SSH public key", &e),
        }
    }

    /// Periodic work: poll an onboarding while the server prepares it.
    pub fn poll_timers(&mut self, ctx: &egui::Context) {
        let Some(o) = &self.servers.current else {
            return;
        };
        let polling = matches!(o.state, OnboardState::Preparing)
            || (matches!(o.state, OnboardState::Joining) && o.job.is_none());
        if !polling || self.client.is_none() {
            return;
        }
        let now = Instant::now();
        let due = self.servers.next_poll.is_none_or(|t| now >= t);
        if due && !self.servers.onboard_busy {
            self.servers.next_poll = Some(now + POLL);
            let id = o.id.clone();
            if let Some(c) = self.client() {
                self.servers.onboard_busy = true;
                self.spawn(async move { Msg::Onboarding(Box::new(c.onboarding(&id).await)) });
            }
        }
        ctx.request_repaint_after(POLL);
    }

    fn inventory_groups(&self) -> Vec<String> {
        if let Some(v) = &self.policy.view {
            return v.inventory_groups.clone();
        }
        let mut g: Vec<String> = self
            .servers
            .hosts
            .iter()
            .flatten()
            .flat_map(|h| h.host.groups.iter().cloned())
            .collect();
        g.sort();
        g.dedup();
        g
    }

    pub fn ui_servers(&mut self, ui: &mut egui::Ui) {
        if widgets::header(ui, "Servers", self.servers.loading) {
            self.load_hosts();
            self.load_onboardings();
        }
        widgets::error_line(ui, &self.servers.error);
        let can_write = self.can_write();
        let groups = self.inventory_groups();
        let mut actions: Vec<Action> = Vec::new();

        if let Some(id) = self.servers.job.clone() {
            egui::TopBottomPanel::bottom("servers_job")
                .resizable(true)
                .default_height(220.0)
                .show_inside(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.strong("Join job");
                        if ui.small_button("hide").clicked() {
                            self.servers.job = None;
                        }
                    });
                    let h = ui.available_height() - 30.0;
                    self.ui_job_output(ui, &id, h.max(80.0));
                });
        }

        egui::ScrollArea::vertical()
            .id_salt("servers_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.ui_host_table(ui, can_write, &mut actions);
                ui.add_space(8.0);
                self.ui_windows(ui, can_write);
                ui.add_space(8.0);
                ui.add_enabled_ui(can_write, |ui| {
                    egui::CollapsingHeader::new("Add a lab container")
                        .default_open(false)
                        .show(ui, |ui| self.ui_add_host(ui, &groups, &mut actions));
                    egui::CollapsingHeader::new("Add a real machine over SSH")
                        .default_open(self.servers.current.is_some())
                        .show(ui, |ui| {
                            self.ui_onboard(ui, &groups, can_write, &mut actions)
                        });
                });
            });

        self.ui_confirm_remove(ui.ctx(), &mut actions);
        self.ui_host_ou(ui.ctx(), &mut actions);

        for a in actions {
            let Some(c) = self.client() else { break };
            match a {
                Action::Join(name) => self.spawn(async move {
                    Msg::JobStarted {
                        origin: Origin::Servers,
                        result: c.join_host(&name).await,
                    }
                }),
                Action::AskRemove(name, group) => {
                    self.servers.confirm_remove = Some((name, group));
                }
                Action::Remove(name, group) => self.spawn(async move {
                    let result = c.remove_host(&name, &group).await;
                    Msg::Mutated {
                        what: format!("remove {name} from {group}"),
                        result,
                        refresh: Refresh::Hosts,
                    }
                }),
                Action::AddHost(req) => {
                    self.servers.add = AddHostForm {
                        group: req.group.clone(),
                        ..Default::default()
                    };
                    self.spawn(async move {
                        let what = format!("add {} to {}", req.name, req.group);
                        match c.add_host(&req).await {
                            Ok(r) => match r.job {
                                Some(job) => Msg::JobStarted {
                                    origin: Origin::Servers,
                                    result: Ok(job),
                                },
                                None => Msg::Mutated {
                                    what,
                                    result: Ok(Ok {
                                        ok: true,
                                        messages: vec!["added to the inventory".into()],
                                        changed: true,
                                    }),
                                    refresh: Refresh::Hosts,
                                },
                            },
                            Err(e) => Msg::Mutated {
                                what,
                                result: Err(e),
                                refresh: Refresh::None,
                            },
                        }
                    })
                }
                Action::OnboardStart(req) => {
                    self.servers.onboard_busy = true;
                    self.spawn(
                        async move { Msg::Onboarding(Box::new(c.onboard_start(&req).await)) },
                    );
                }
                Action::OnboardConfirm(id) => {
                    self.servers.onboard_busy = true;
                    self.servers.next_poll = Some(Instant::now() + POLL);
                    self.spawn(
                        async move { Msg::Onboarding(Box::new(c.onboard_confirm(&id).await)) },
                    );
                }
                Action::OnboardJoin(id) => {
                    self.servers.onboard_busy = true;
                    self.spawn(async move { Msg::Onboarding(Box::new(c.onboard_join(&id).await)) });
                }
                Action::AskHostOu(host) => {
                    self.servers.host_ou = Some((host, String::new(), false));
                }
                Action::HostOu(host, req) => self.spawn(async move {
                    let result = c.set_host_computer_ou(&host, &req).await;
                    Msg::Mutated {
                        what: format!("computer OU of {host}"),
                        result,
                        refresh: Refresh::Hosts,
                    }
                }),
                Action::Select(id) => {
                    self.servers.current = self
                        .servers
                        .onboardings
                        .iter()
                        .flatten()
                        .find(|o| o.id == id)
                        .cloned();
                    self.servers.next_poll = None;
                }
            }
        }
    }

    fn ui_host_table(&mut self, ui: &mut egui::Ui, can_write: bool, actions: &mut Vec<Action>) {
        let Some(hosts) = &self.servers.hosts else {
            if !self.servers.loading {
                ui.label("No data yet.");
            }
            return;
        };
        if hosts.is_empty() {
            ui.label("The inventory has no hosts.");
            return;
        }
        TableBuilder::new(ui)
            .id_salt("hosts")
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::auto().at_least(80.0))
            .column(Column::initial(150.0).at_least(100.0).clip(true))
            .column(Column::auto().at_least(80.0))
            .column(Column::initial(180.0).at_least(100.0).clip(true))
            .column(Column::initial(170.0).at_least(100.0).clip(true))
            .column(Column::initial(130.0).at_least(80.0).clip(true))
            .column(Column::remainder().at_least(300.0))
            .header(22.0, |mut h| {
                for t in [
                    "Host",
                    "Groups",
                    "Join",
                    "Detail",
                    "Login groups",
                    "Last job",
                    "Actions",
                ] {
                    h.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|body| {
                body.rows(24.0, hosts.len(), |mut row| {
                    let h = &hosts[row.index()];
                    row.col(|ui| {
                        ui.label(&h.host.name);
                    });
                    row.col(|ui| {
                        ui.label(h.host.groups.join(", "));
                    });
                    row.col(|ui| {
                        let c = match h.join {
                            JoinState::Joined | JoinState::DcHealthy => OK,
                            JoinState::NotJoined | JoinState::DcUnhealthy => ERROR,
                            JoinState::Unreachable => WARN,
                            JoinState::Unknown => MUTED,
                        };
                        ui.colored_label(c, h.join.label())
                            .on_hover_text(format!("probe: {}", h.probe));
                    });
                    row.col(|ui| {
                        ui.label(&h.join_detail).on_hover_text(&h.join_detail);
                    });
                    row.col(|ui| match &h.effective {
                        Ok(e) => {
                            ui.label(e.login_groups.join(", "));
                        }
                        Err(e) => {
                            ui.colored_label(ERROR, e);
                        }
                    });
                    row.col(|ui| match &h.last_job {
                        Some(j) => {
                            ui.colored_label(
                                widgets::status_color(j.status),
                                format!(
                                    "{} {}",
                                    j.kind.as_str(),
                                    format!("{:?}", j.status).to_lowercase()
                                ),
                            )
                            .on_hover_text(format!(
                                "{} by {}",
                                widgets::when(&j.started_at),
                                j.started_by
                            ));
                        }
                        None => {
                            ui.colored_label(MUTED, "–");
                        }
                    });
                    row.col(|ui| {
                        ui.add_enabled_ui(can_write, |ui| {
                            if ui
                                .small_button("Join")
                                .on_hover_text(
                                    "Run the client playbook --limit host (join + configure)",
                                )
                                .clicked()
                            {
                                actions.push(Action::Join(h.host.name.clone()));
                            }
                            if ui
                                .small_button("Computer OU…")
                                .on_hover_text("Change ad_computer_ou of this host, optionally moving its computer object now")
                                .clicked()
                            {
                                actions.push(Action::AskHostOu(h.host.name.clone()));
                            }
                            for g in &h.host.groups {
                                if ui
                                    .small_button(format!("Remove from {g}"))
                                    .on_hover_text("Remove the host from this inventory group")
                                    .clicked()
                                {
                                    actions.push(Action::AskRemove(h.host.name.clone(), g.clone()));
                                }
                            }
                        });
                    });
                });
            });
    }

    fn ui_add_host(&mut self, ui: &mut egui::Ui, groups: &[String], actions: &mut Vec<Action>) {
        let f = &mut self.servers.add;
        ui.horizontal(|ui| {
            ui.label("Container name");
            ui.add(
                egui::TextEdit::singleline(&mut f.name)
                    .hint_text("client5")
                    .desired_width(120.0),
            );
            ui.label("Inventory group");
            egui::ComboBox::from_id_salt("add_group")
                .selected_text(if f.group.is_empty() {
                    "choose…"
                } else {
                    f.group.as_str()
                })
                .show_ui(ui, |ui| {
                    for g in groups {
                        ui.selectable_value(&mut f.group, g.clone(), g);
                    }
                });
            ui.checkbox(&mut f.join, "run the join playbook now");
            let ready = !f.name.trim().is_empty() && !f.group.is_empty();
            if ui.add_enabled(ready, egui::Button::new("Add")).clicked() {
                actions.push(Action::AddHost(AddHostRequest {
                    name: f.name.trim().to_string(),
                    group: f.group.clone(),
                    join: f.join,
                    ou: None,
                    new_ou: None,
                }));
            }
        });
        ui.small("For containers on the lab network (podman): the host is added to hosts.yml and the client playbook runs --limit host.");
    }

    fn ui_onboard(
        &mut self,
        ui: &mut egui::Ui,
        groups: &[String],
        can_write: bool,
        actions: &mut Vec<Action>,
    ) {
        let org = self.org.org.clone();
        // keep the group checklist in sync with the inventory groups
        {
            let f = &mut self.servers.onboard;
            if f.groups.iter().map(|(g, _)| g).ne(groups.iter()) {
                let selected: Vec<String> = f
                    .groups
                    .iter()
                    .filter(|(_, s)| *s)
                    .map(|(g, _)| g.clone())
                    .collect();
                f.groups = groups
                    .iter()
                    .map(|g| (g.clone(), selected.contains(g)))
                    .collect();
            }
        }
        ui.columns(2, |cols| {
            // ---- left: new onboarding -------------------------------------------------
            let ui = &mut cols[0];
            ui.strong("1. Scan the machine");
            let f = &mut self.servers.onboard;
            egui::Grid::new("onboard").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
                ui.label("Inventory / computer name");
                ui.add(egui::TextEdit::singleline(&mut f.name).hint_text("web1").desired_width(220.0));
                ui.end_row();
                ui.label("SSH host or IP");
                ui.add(egui::TextEdit::singleline(&mut f.address).hint_text("10.0.11.50").desired_width(220.0));
                ui.end_row();
                ui.label("SSH port");
                ui.add(egui::TextEdit::singleline(&mut f.port).desired_width(60.0));
                ui.end_row();
                ui.label("SSH user");
                ui.add(egui::TextEdit::singleline(&mut f.user).hint_text("root or a sudo user").desired_width(220.0));
                ui.end_row();
                ui.label("Computer OU");
                ui.horizontal(|ui| {
                    super::org::ou_combo(ui, "onboard_ou", org.as_ref(), true, &mut f.ou, "inventory default");
                    ui.add(egui::TextEdit::singleline(&mut f.new_ou).hint_text("…or new OU inside it, e.g. ProdApps").desired_width(220.0));
                });
                ui.end_row();
                ui.label("Authentication");
                ui.vertical(|ui| {
                    ui.radio_value(&mut f.use_password, true, "one-time password (used once to install adctl's key)");
                    ui.radio_value(&mut f.use_password, false, "adctl's SSH key is already authorized");
                });
                ui.end_row();
                if f.use_password {
                    ui.label("Password");
                    ui.add(egui::TextEdit::singleline(&mut f.password).password(true).desired_width(220.0));
                    ui.end_row();
                }
                ui.label("Inventory groups");
                ui.vertical(|ui| {
                    for (g, sel) in f.groups.iter_mut() {
                        ui.checkbox(sel, g.as_str());
                    }
                    if f.groups.is_empty() {
                        ui.colored_label(MUTED, "(no inventory groups known yet)");
                    }
                });
                ui.end_row();
            });
            let port_ok = f.port.trim().parse::<u16>().is_ok_and(|p| p > 0);
            let ready = !f.name.trim().is_empty()
                && !f.address.trim().is_empty()
                && !f.user.trim().is_empty()
                && port_ok
                && (!f.use_password || !f.password.is_empty())
                && f.groups.iter().any(|(_, s)| *s)
                && !self.servers.onboard_busy;
            if ui.add_enabled(ready, egui::Button::new("Scan host key")).clicked() {
                let req = OnboardRequest {
                    name: f.name.trim().to_string(),
                    address: f.address.trim().to_string(),
                    port: f.port.trim().parse().unwrap_or(22),
                    user: f.user.trim().to_string(),
                    auth: if f.use_password { SshAuth::Password } else { SshAuth::Key },
                    password: if f.use_password { Some(std::mem::take(&mut f.password)) } else { None },
                    groups: f.groups.iter().filter(|(_, s)| *s).map(|(g, _)| g.clone()).collect(),
                    ou: Some(f.ou.clone()).filter(|s| !s.is_empty()),
                    new_ou: Some(f.new_ou.trim().to_string()).filter(|s| !s.is_empty()),
                };
                actions.push(Action::OnboardStart(req));
            }
            if let Some(k) = &self.servers.ssh_key {
                egui::CollapsingHeader::new("adctl's SSH public key (for the key option)")
                    .default_open(false)
                    .show(ui, |ui| {
                        widgets::mono_block(ui, "sshkey", &k.public_key, 60.0);
                        ui.small(format!("pinned host keys: {}", k.known_hosts));
                    });
            }

            // ---- right: current onboarding -------------------------------------------
            let ui = &mut cols[1];
            ui.horizontal(|ui| {
                ui.strong("2. Confirm, 3. Join");
                if self.servers.onboard_busy {
                    ui.spinner();
                }
                if let Some(list) = &self.servers.onboardings {
                    if !list.is_empty() {
                        let cur = self.servers.current.as_ref().map(|o| o.id.clone());
                        egui::ComboBox::from_id_salt("onboardings")
                            .selected_text(
                                self.servers
                                    .current
                                    .as_ref()
                                    .map(|o| format!("{} ({:?})", o.name, o.state))
                                    .unwrap_or_else(|| "earlier onboardings…".into()),
                            )
                            .show_ui(ui, |ui| {
                                for o in list {
                                    let label = format!("{} {} {:?}", widgets::when(&o.created_at), o.name, o.state);
                                    if ui.selectable_label(cur.as_ref() == Some(&o.id), label).clicked() {
                                        actions.push(Action::Select(o.id.clone()));
                                    }
                                }
                            });
                    }
                }
            });
            let Some(o) = self.servers.current.clone() else {
                ui.label(egui::RichText::new("Scan a machine to start.").color(MUTED));
                return;
            };
            ui.horizontal(|ui| {
                ui.heading(&o.name);
                let (c, t) = match o.state {
                    OnboardState::AwaitingConfirm => (WARN, "awaiting host key confirmation"),
                    OnboardState::Preparing => (WARN, "preparing (key install, OS detection, preflight)"),
                    OnboardState::Ready => (OK, "ready to join"),
                    OnboardState::Failed => (ERROR, "failed"),
                    OnboardState::Joining => (WARN, "joining"),
                };
                ui.colored_label(c, t);
            });
            ui.label(format!(
                "{}@{}:{}  auth: {}  groups: {}  started by {} at {}",
                o.user,
                o.address,
                o.port,
                match o.auth {
                    SshAuth::Password => "one-time password",
                    SshAuth::Key => "adctl key",
                },
                o.groups.join(", "),
                o.started_by,
                widgets::when(&o.created_at)
            ));
            ui.add_space(4.0);
            ui.strong("Host key fingerprints");
            widgets::mono_block(ui, "fingerprints", &o.fingerprints.join("\n"), 80.0);
            if matches!(o.state, OnboardState::AwaitingConfirm) {
                ui.label("Compare with the machine's own: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub");
                ui.add_enabled_ui(can_write && !self.servers.onboard_busy, |ui| {
                    if ui.button("Host key matches: confirm and prepare").clicked() {
                        actions.push(Action::OnboardConfirm(o.id.clone()));
                    }
                });
            } else {
                badge(ui, o.host_key_pinned, "host key pinned in known_hosts", "host key not pinned");
            }
            if let Some(os) = &o.os {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.strong("OS");
                    ui.label(format!("{} ({:?}, {})", os.pretty_name, os.family, os.package_manager));
                    badge(ui, os.supported(), "supported", "unsupported");
                    if !o.remote_hostname.is_empty() {
                        ui.label(format!("hostname {}", o.remote_hostname));
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("python3:");
                    opt_badge(ui, o.python3, "present", "missing", "unknown");
                    if o.uses_sudo {
                        ui.label("Ansible will become root with sudo");
                    }
                });
            }
            if !o.preflight.is_empty() {
                ui.add_space(4.0);
                ui.strong("Preflight checks (run on the target)");
                egui::Grid::new("preflight").num_columns(3).striped(true).show(ui, |ui| {
                    for c in &o.preflight {
                        ui.label(&c.name);
                        badge(ui, c.ok, "ok", "failed");
                        ui.label(&c.detail);
                        ui.end_row();
                    }
                });
            }
            if let Some(e) = &o.error {
                ui.add_space(4.0);
                ui.colored_label(ERROR, e);
            }
            if !o.log.is_empty() {
                egui::CollapsingHeader::new("progress log")
                    .default_open(matches!(o.state, OnboardState::Preparing | OnboardState::Failed))
                    .show(ui, |ui| {
                        widgets::mono_block(ui, "onboard-log", &o.log.join("\n"), 160.0);
                    });
            }
            if matches!(o.state, OnboardState::Ready) {
                ui.add_space(4.0);
                ui.add_enabled_ui(can_write && !self.servers.onboard_busy, |ui| {
                    if ui.button("Add to inventory and join the domain").clicked() {
                        actions.push(Action::OnboardJoin(o.id.clone()));
                    }
                });
            }
            if let Some(j) = &o.job {
                ui.label(format!("job {} ({:?})", j.id, j.status));
            }
        });
    }

    fn ui_confirm_remove(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let Some((name, group)) = self.servers.confirm_remove.clone() else {
            return;
        };
        let mut close = false;
        egui::Window::new("Remove host from inventory group?")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!(
                    "Remove {name} from inventory group {group}? The machine itself is not touched; \
                     it only stops receiving this group's policy on the next apply."
                ));
                ui.horizontal(|ui| {
                    if ui.button("Remove").clicked() {
                        actions.push(Action::Remove(name.clone(), group.clone()));
                        close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        if close {
            self.servers.confirm_remove = None;
        }
    }

    /// Dialog: the host's own `ad_computer_ou`, with the optional move.
    fn ui_host_ou(&mut self, ctx: &egui::Context, actions: &mut Vec<Action>) {
        let org = self.org.org.clone();
        let Some((host, ou, move_now)) = self.servers.host_ou.as_mut() else {
            return;
        };
        let mut close = false;
        egui::Window::new(format!("Computer OU of {host}"))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label("The OU the machine's computer account belongs in (ad_computer_ou of this host). It wins over the group value and the inventory default.");
                ui.horizontal(|ui| {
                    ui.label("OU");
                    super::org::ou_combo(ui, "host_ou", org.as_ref(), false, ou, "inherit (remove the host's own setting)");
                });
                ui.checkbox(move_now, "Move the computer object there now")
                    .on_hover_text("Without it, the new OU is used only when the machine (re)joins");
                ui.horizontal(|ui| {
                    if ui.button("Save").clicked() {
                        actions.push(Action::HostOu(
                            host.clone(),
                            HostComputerOuRequest {
                                ou: Some(ou.clone()).filter(|s| !s.is_empty()),
                                new_ou: None,
                                move_now: *move_now,
                            },
                        ));
                        close = true;
                    }
                    if ui.button("Cancel").clicked() {
                        close = true;
                    }
                });
            });
        if close {
            self.servers.host_ou = None;
        }
    }
}
