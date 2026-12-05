//! Access policy: per-group editor (form or YAML), effective policy per
//! host, preview (`--check --diff`) and apply with streamed job output.

use adctl_core::*;
use adctl_gui::policy_edit::{self, EditDir, EditSection, EditSudo};
use egui_extras::{Column, TableBuilder};

use super::widgets::{self, ERROR, MUTED, OK, WARN};
use super::{App, Msg, Origin};

#[derive(Default)]
pub struct PolicyState {
    pub view: Option<PolicyView>,
    pub loading: bool,
    pub saving: bool,
    pub error: Option<String>,
    pub edit: Vec<EditSection>,
    pub yaml_mode: bool,
    pub yaml: String,
    pub yaml_error: Option<String>,
    pub form_error: Option<String>,
    pub new_section: String,
    pub host: Option<String>,
    /// Preview/apply job started from this screen.
    pub job: Option<String>,
}

impl PolicyState {
    fn load_view(&mut self, v: PolicyView) {
        self.edit = policy_edit::from_policy(&v.policy);
        self.yaml = policy_edit::to_yaml(&v.policy);
        self.yaml_error = None;
        self.form_error = None;
        if self.host.is_none() {
            self.host = v.hosts.first().map(|h| h.host.clone());
        }
        self.view = Some(v);
    }

    /// Edited policy differs from what the server has.
    fn dirty(&self) -> bool {
        match (&self.view, policy_edit::to_policy(&self.edit)) {
            (Some(v), Ok(p)) => p != v.policy,
            (Some(_), Err(_)) => true,
            (None, _) => false,
        }
    }
}

impl App {
    pub fn load_policy(&mut self) {
        let Some(c) = self.client() else { return };
        self.policy.loading = true;
        self.spawn(async move { Msg::Policy(c.policy().await) });
    }

    pub fn on_policy(&mut self, res: Result<PolicyView, adctl_gui::Error>) {
        self.policy.loading = false;
        match res {
            Ok(v) => {
                self.policy.load_view(v);
                self.policy.error = None;
            }
            Err(e) => {
                self.policy.error = Some(e.to_string());
                self.report("loading policy", &e);
            }
        }
    }

    pub fn on_policy_saved(&mut self, res: Result<PolicyView, adctl_gui::Error>) {
        self.policy.saving = false;
        match res {
            Ok(v) => {
                self.policy.load_view(v);
                self.set_info("policy saved (not applied yet: run Preview, then Apply)");
            }
            Err(e) => self.report("saving policy", &e),
        }
    }

    fn save_policy(&mut self) {
        let Some(c) = self.client() else { return };
        match policy_edit::to_policy(&self.policy.edit) {
            Ok(p) => {
                self.policy.form_error = None;
                self.policy.saving = true;
                self.spawn(async move { Msg::PolicySaved(c.put_policy(&p).await) });
            }
            Err(e) => self.policy.form_error = Some(e),
        }
    }

    fn start_policy_job(&mut self, apply: bool) {
        let Some(c) = self.client() else { return };
        self.spawn(async move {
            let result = if apply {
                c.policy_apply().await
            } else {
                c.policy_preview().await
            };
            Msg::JobStarted {
                origin: Origin::Policy,
                result,
            }
        });
    }

    pub fn ui_policy(&mut self, ui: &mut egui::Ui) {
        if widgets::header(
            ui,
            "Access policy",
            self.policy.loading || self.policy.saving,
        ) {
            self.load_policy();
        }
        widgets::error_line(ui, &self.policy.error);
        let can_write = self.can_write();
        let dirty = self.policy.dirty();
        let mut save = false;
        let mut discard = false;
        let mut job: Option<bool> = None;

        if let Some(v) = &self.policy.view {
            ui.horizontal_wrapped(|ui| {
                ui.label(egui::RichText::new(&v.path).monospace().color(MUTED));
                for p in &v.problems {
                    ui.colored_label(ERROR, p);
                }
            });
        }
        ui.horizontal(|ui| {
            ui.add_enabled_ui(can_write, |ui| {
                if ui
                    .add_enabled(dirty && !self.policy.saving, egui::Button::new("Save"))
                    .on_hover_text(
                        "Validate and write access_policy.yml (keeps the header comment)",
                    )
                    .clicked()
                {
                    save = true;
                }
                if ui
                    .add_enabled(dirty, egui::Button::new("Discard changes"))
                    .clicked()
                {
                    discard = true;
                }
                ui.separator();
                let hint = if dirty {
                    "Save first: preview and apply use the file on the server"
                } else {
                    "ansible-playbook --check --diff on all hosts"
                };
                if ui
                    .add_enabled(!dirty, egui::Button::new("Preview (--check --diff)"))
                    .on_hover_text(hint)
                    .clicked()
                {
                    job = Some(false);
                }
                if ui
                    .add_enabled(!dirty, egui::Button::new("Apply + commit"))
                    .on_hover_text("Run the playbook for real and git-commit access_policy.yml")
                    .clicked()
                {
                    job = Some(true);
                }
            });
            ui.separator();
            if ui
                .selectable_label(!self.policy.yaml_mode, "Form")
                .clicked()
            {
                self.policy.yaml_mode = false;
            }
            if ui.selectable_label(self.policy.yaml_mode, "YAML").clicked()
                && !self.policy.yaml_mode
            {
                if let Ok(p) = policy_edit::to_policy(&self.policy.edit) {
                    self.policy.yaml = policy_edit::to_yaml(&p);
                }
                self.policy.yaml_mode = true;
            }
            if dirty {
                ui.colored_label(WARN, "unsaved changes");
            }
            widgets::error_line(ui, &self.policy.form_error);
        });
        ui.separator();

        if self.policy.view.is_none() {
            if !self.policy.loading {
                ui.label("No data yet.");
            }
            return;
        }

        if let Some(id) = self.policy.job.clone() {
            egui::TopBottomPanel::bottom("policy_job")
                .resizable(true)
                .default_height(240.0)
                .show_inside(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.strong("Job output");
                        if ui.small_button("hide").clicked() {
                            self.policy.job = None;
                        }
                    });
                    let h = ui.available_height() - 30.0;
                    self.ui_job_output(ui, &id, h.max(80.0));
                });
        }

        egui::SidePanel::right("effective")
            .resizable(true)
            .default_width(420.0)
            .show_inside(ui, |ui| self.ui_effective(ui));

        egui::CentralPanel::default().show_inside(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt("policy_editor")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add_enabled_ui(can_write, |ui| {
                        if self.policy.yaml_mode {
                            self.ui_yaml_editor(ui);
                        } else {
                            self.ui_form_editor(ui);
                        }
                    });
                });
        });

        if save {
            self.save_policy();
        }
        if discard {
            if let Some(v) = self.policy.view.clone() {
                self.policy.load_view(v);
            }
        }
        if let Some(apply) = job {
            self.start_policy_job(apply);
        }
    }

    fn ui_yaml_editor(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("Apply YAML to form").clicked() {
                match policy_edit::from_yaml(&self.policy.yaml) {
                    Ok(p) => {
                        self.policy.edit = policy_edit::from_policy(&p);
                        self.policy.yaml_error = None;
                        self.policy.yaml_mode = false;
                    }
                    Err(e) => self.policy.yaml_error = Some(e),
                }
            }
            ui.small("The header comment of the file is kept by the server; only the access_policy mapping is edited here.");
        });
        widgets::error_line(ui, &self.policy.yaml_error);
        ui.add(
            egui::TextEdit::multiline(&mut self.policy.yaml)
                .code_editor()
                .desired_rows(30)
                .desired_width(f32::INFINITY),
        );
    }

    fn ui_form_editor(&mut self, ui: &mut egui::Ui) {
        let mut remove_section: Option<usize> = None;
        let inventory_groups: Vec<String> = self
            .policy
            .view
            .as_ref()
            .map(|v| v.inventory_groups.clone())
            .unwrap_or_default();
        for (si, sec) in self.policy.edit.iter_mut().enumerate() {
            let known = sec.name == "all" || inventory_groups.contains(&sec.name);
            let title = if known {
                sec.name.clone()
            } else {
                format!("{}  (no such inventory group)", sec.name)
            };
            egui::CollapsingHeader::new(egui::RichText::new(title).strong())
                .id_salt(("section", si))
                .default_open(true)
                .show(ui, |ui| {
                    egui::Grid::new(("login", si))
                        .num_columns(2)
                        .spacing([10.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Login groups").on_hover_text("AD groups whose members (nested too) may log in; rendered into sssd.conf (ad_access_filter with access_provider = ad, simple_allow_groups with simple); comma separated");
                            ui.add(
                                egui::TextEdit::singleline(&mut sec.login_groups)
                                    .desired_width(f32::INFINITY)
                                    .hint_text("linux-login-all, linux-login-production"),
                            );
                            ui.end_row();
                        });

                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.strong("Sudo rules");
                        if ui.small_button("Add rule").clicked() {
                            sec.sudo.push(EditSudo::default());
                        }
                    });
                    let mut remove_rule = None;
                    for (ri, rule) in sec.sudo.iter_mut().enumerate() {
                        ui.group(|ui| {
                            ui.horizontal(|ui| {
                                ui.label("Group");
                                ui.add_sized([220.0, 20.0], egui::TextEdit::singleline(&mut rule.group));
                                ui.label("Run as");
                                ui.add_sized(
                                    [100.0, 20.0],
                                    egui::TextEdit::singleline(&mut rule.runas).hint_text("root"),
                                );
                                if ui.checkbox(&mut rule.nopasswd, "NOPASSWD").changed() {
                                    rule.nopasswd_set = true;
                                }
                                if ui.small_button("Remove rule").clicked() {
                                    remove_rule = Some(ri);
                                }
                            });
                            ui.horizontal(|ui| {
                                ui.label("Commands");
                                let w = (ui.available_width() - 8.0).clamp(200.0, 700.0);
                                ui.add_sized(
                                    [w, 44.0],
                                    egui::TextEdit::multiline(&mut rule.commands)
                                        .hint_text("one absolute command per line, or ALL"),
                                );
                            });
                        });
                    }
                    if let Some(ri) = remove_rule {
                        sec.sudo.remove(ri);
                    }

                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.strong("Directories");
                        if ui.small_button("Add directory").clicked() {
                            sec.directories.push(EditDir::default());
                        }
                    });
                    let mut remove_dir = None;
                    for (di, d) in sec.directories.iter_mut().enumerate() {
                        ui.group(|ui| {
                            ui.horizontal(|ui| {
                                ui.label("Path");
                                ui.add_sized([200.0, 20.0], egui::TextEdit::singleline(&mut d.path));
                                ui.label("Owner");
                                ui.add_sized(
                                    [90.0, 20.0],
                                    egui::TextEdit::singleline(&mut d.owner).hint_text("root"),
                                );
                                ui.label("Group");
                                ui.add_sized([180.0, 20.0], egui::TextEdit::singleline(&mut d.group));
                                ui.label("Mode");
                                ui.add_sized(
                                    [60.0, 20.0],
                                    egui::TextEdit::singleline(&mut d.mode).hint_text("2770"),
                                );
                            });
                            ui.horizontal(|ui| {
                                ui.label("ACL");
                                ui.add_sized(
                                    [300.0, 44.0],
                                    egui::TextEdit::multiline(&mut d.acl).hint_text("group:perms per line"),
                                );
                                if ui.checkbox(&mut d.default_acl, "default ACL").changed() {
                                    d.default_acl_set = true;
                                }
                                if ui.small_button("Remove").clicked() {
                                    remove_dir = Some(di);
                                }
                            });
                            if !d.extra.is_empty() {
                                ui.small(format!(
                                    "other keys kept as-is: {}",
                                    d.extra.keys().cloned().collect::<Vec<_>>().join(", ")
                                ));
                            }
                        });
                    }
                    if let Some(di) = remove_dir {
                        sec.directories.remove(di);
                    }
                    ui.add_space(4.0);
                    if ui.small_button("Remove section").clicked() {
                        remove_section = Some(si);
                    }
                });
            ui.add_space(6.0);
        }
        if let Some(si) = remove_section {
            self.policy.edit.remove(si);
        }
        ui.separator();
        ui.horizontal(|ui| {
            ui.label("Add section for inventory group");
            let existing: Vec<String> = self.policy.edit.iter().map(|s| s.name.clone()).collect();
            egui::ComboBox::from_id_salt("new_section")
                .selected_text(if self.policy.new_section.is_empty() {
                    "choose…"
                } else {
                    self.policy.new_section.as_str()
                })
                .show_ui(ui, |ui| {
                    for g in
                        std::iter::once("all".to_string()).chain(inventory_groups.iter().cloned())
                    {
                        if !existing.contains(&g) {
                            ui.selectable_value(&mut self.policy.new_section, g.clone(), g);
                        }
                    }
                });
            ui.add(egui::TextEdit::singleline(&mut self.policy.new_section).desired_width(140.0));
            let name = self.policy.new_section.trim().to_string();
            let ok = !name.is_empty() && !existing.contains(&name);
            if ui.add_enabled(ok, egui::Button::new("Add")).clicked() {
                self.policy.edit.push(EditSection {
                    name,
                    ..Default::default()
                });
                self.policy.new_section.clear();
            }
        });
    }

    fn ui_effective(&mut self, ui: &mut egui::Ui) {
        ui.strong("Effective policy per host");
        let Some(v) = &self.policy.view else { return };
        ui.horizontal(|ui| {
            ui.label("Host");
            egui::ComboBox::from_id_salt("eff_host")
                .selected_text(self.policy.host.clone().unwrap_or_default())
                .show_ui(ui, |ui| {
                    for h in &v.hosts {
                        ui.selectable_value(&mut self.policy.host, Some(h.host.clone()), &h.host);
                    }
                });
        });
        let Some(hp) = v
            .hosts
            .iter()
            .find(|h| Some(&h.host) == self.policy.host.as_ref())
        else {
            ui.label(egui::RichText::new("no hosts in the inventory").color(MUTED));
            return;
        };
        ui.label(format!("inventory groups: {}", hp.groups.join(", ")));
        ui.small("Computed from the saved file (same algorithm as the Ansible filter).");
        ui.separator();
        egui::ScrollArea::vertical()
            .id_salt("effective_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| match &hp.effective {
                Err(e) => {
                    ui.colored_label(ERROR, e);
                }
                Ok(eff) => {
                    ui.strong("Login groups");
                    if eff.login_groups.is_empty() {
                        ui.colored_label(WARN, "none: nobody can log in");
                    }
                    for g in &eff.login_groups {
                        ui.label(format!("• {g}"));
                    }
                    ui.add_space(6.0);
                    ui.strong("Sudo");
                    if eff.sudo.is_empty() {
                        ui.label(egui::RichText::new("no sudo rules").color(MUTED));
                    } else {
                        TableBuilder::new(ui)
                            .id_salt("eff_sudo")
                            .striped(true)
                            .column(Column::auto())
                            .column(Column::auto())
                            .column(Column::auto())
                            .column(Column::remainder())
                            .header(20.0, |mut h| {
                                for t in ["Group", "Run as", "Passwd", "Commands (source)"] {
                                    h.col(|ui| {
                                        ui.strong(t);
                                    });
                                }
                            })
                            .body(|mut body| {
                                for s in &eff.sudo {
                                    body.row(20.0, |mut row| {
                                        row.col(|ui| {
                                            ui.label(&s.group);
                                        });
                                        row.col(|ui| {
                                            ui.label(&s.runas);
                                        });
                                        row.col(|ui| {
                                            if s.nopasswd {
                                                ui.colored_label(WARN, "NOPASSWD");
                                            } else {
                                                ui.colored_label(OK, "required");
                                            }
                                        });
                                        row.col(|ui| {
                                            ui.label(format!(
                                                "{} ({})",
                                                s.commands.join(", "),
                                                s.source
                                            ));
                                        });
                                    });
                                }
                            });
                    }
                    ui.add_space(6.0);
                    ui.strong("Directories");
                    if eff.directories.is_empty() {
                        ui.label(egui::RichText::new("none").color(MUTED));
                    }
                    for d in &eff.directories {
                        ui.group(|ui| {
                            ui.label(egui::RichText::new(&d.path).monospace());
                            ui.label(format!(
                                "{}:{} mode {}{}  (from {})",
                                d.owner,
                                d.group,
                                d.mode,
                                if d.default_acl { ", default ACL" } else { "" },
                                d.source
                            ));
                            if !d.acl.is_empty() {
                                ui.label(format!(
                                    "acl: {}",
                                    d.acl
                                        .iter()
                                        .map(|a| format!("{}:{}", a.group, a.perms))
                                        .collect::<Vec<_>>()
                                        .join(", ")
                                ));
                            }
                        });
                    }
                }
            });
    }
}
