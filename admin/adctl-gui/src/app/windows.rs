//! Windows machines (Servers tab section): pre-staged accounts, their join
//! state, the one-time join script (saved to a file / copied), remove.

use std::path::PathBuf;

use adctl_core::*;
use egui_extras::{Column, TableBuilder};

use super::widgets::{ERROR, MUTED, OK, WARN};
use super::{App, Msg, Refresh};

#[derive(Default)]
pub struct AddWindowsForm {
    pub name: String,
    pub ou: String,
    pub description: String,
    /// (dc name, selected)
    pub dcs: Vec<(String, bool)>,
}

#[derive(Default)]
pub struct WindowsState {
    pub overview: Option<WindowsOverview>,
    pub loading: bool,
    pub busy: bool,
    pub add: AddWindowsForm,
    /// Last pre-staging answer: the script can be fetched once with its token.
    pub created: Option<WindowsCreated>,
    /// Where the script was saved.
    pub saved_to: Option<PathBuf>,
    /// Machine awaiting a confirmed remove/cancel.
    pub confirm: Option<String>,
}

fn downloads_dir() -> PathBuf {
    directories::UserDirs::new()
        .and_then(|u| u.download_dir().map(|p| p.to_path_buf()))
        .unwrap_or_else(std::env::temp_dir)
}

/// Save a one-time secret under the user's Downloads directory, 0600.
pub fn write_private_in_downloads(name: &str, data: &[u8]) -> std::io::Result<PathBuf> {
    let path = downloads_dir().join(name);
    write_private(&path, data)?;
    Ok(path)
}

/// Write a one-time secret file readable by the user only.
pub fn write_private(path: &PathBuf, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)
}

impl App {
    pub fn load_windows(&mut self) {
        let Some(c) = self.client() else { return };
        self.windows.loading = true;
        self.spawn(async move { Msg::Windows(c.windows().await) });
    }

    pub fn on_windows(&mut self, res: Result<WindowsOverview, adctl_gui::Error>) {
        self.windows.loading = false;
        match res {
            Ok(o) => {
                let f = &mut self.windows.add;
                if f.ou.is_empty() {
                    f.ou = o.default_ou.clone();
                }
                if f.dcs.is_empty() {
                    f.dcs = o.dcs.iter().map(|d| (d.name.clone(), true)).collect();
                }
                self.windows.overview = Some(o);
            }
            Err(e) => self.report("loading Windows machines", &e),
        }
    }

    pub fn on_windows_created(&mut self, res: Result<WindowsCreated, adctl_gui::Error>) {
        self.windows.busy = false;
        match res {
            Ok(c) => {
                self.set_info(format!(
                    "{} pre-staged; download the join script once",
                    c.machine.name
                ));
                self.windows.add.name.clear();
                self.windows.add.description.clear();
                self.windows.saved_to = None;
                self.windows.created = Some(c);
                self.load_windows();
            }
            Err(e) => self.report("pre-staging the Windows account", &e),
        }
    }

    pub fn on_windows_script(&mut self, res: Result<(String, String), adctl_gui::Error>) {
        self.windows.busy = false;
        match res {
            Ok((file, text)) => {
                let path = downloads_dir().join(&file);
                match write_private_in_downloads(&file, text.as_bytes()) {
                    Ok(_) => {
                        self.set_info(format!(
                            "join script saved to {} (0600) — it holds the one-time password; delete it after the join",
                            path.display()
                        ));
                        self.windows.saved_to = Some(path);
                        if let Some(c) = self.windows.created.as_mut() {
                            if let Some(p) = c.machine.pending.as_mut() {
                                p.script_token = None;
                                p.script_available = false;
                            }
                        }
                    }
                    Err(e) => self.set_error(format!(
                        "script fetched but could not be saved to {}: {e} (the one-time download is spent; regenerate)",
                        path.display()
                    )),
                }
                self.load_windows();
            }
            Err(e) => self.report("downloading the join script", &e),
        }
    }

    pub fn ui_windows(&mut self, ui: &mut egui::Ui, can_write: bool) {
        ui.horizontal(|ui| {
            ui.strong("Windows machines");
            ui.label(
                egui::RichText::new(
                    "pre-staged accounts; Group Policy applies, not the Linux policy",
                )
                .color(MUTED),
            );
            if ui.small_button("refresh").clicked() {
                self.load_windows();
            }
            if self.windows.loading {
                ui.spinner();
            }
        });
        let mut remove: Option<(String, bool)> = None;
        let mut regenerate: Option<String> = None;
        if let Some(o) = &self.windows.overview {
            for n in &o.notes {
                ui.colored_label(WARN, n);
            }
            if o.machines.is_empty() {
                ui.label(egui::RichText::new("none").color(MUTED));
            } else {
                let confirm = self.windows.confirm.clone();
                TableBuilder::new(ui)
                    .id_salt("windows")
                    .striped(true)
                    .resizable(true)
                    .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                    .column(Column::auto().at_least(120.0))
                    .column(Column::auto().at_least(90.0))
                    .column(Column::auto().at_least(160.0))
                    .column(Column::auto().at_least(160.0))
                    .column(Column::auto().at_least(160.0))
                    .column(Column::remainder())
                    .header(22.0, |mut h| {
                        for t in ["Computer", "State", "Operating system", "DNS", "OU", ""] {
                            h.col(|ui| {
                                ui.strong(t);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(24.0, o.machines.len(), |mut row| {
                            let m = &o.machines[row.index()];
                            row.col(|ui| {
                                ui.strong(&m.name);
                            });
                            row.col(|ui| {
                                let (c, t) = match m.status {
                                    WindowsStatus::Joined => (OK, "joined"),
                                    WindowsStatus::Pending => (WARN, "pending join"),
                                    WindowsStatus::Expired => (ERROR, "expired"),
                                    WindowsStatus::Unknown => (MUTED, "account only"),
                                };
                                ui.colored_label(c, t);
                            });
                            row.col(|ui| {
                                ui.label(format!(
                                    "{} {}",
                                    m.operating_system, m.operating_system_version
                                ));
                            });
                            row.col(|ui| {
                                let dns = if m.dns_a.is_empty() {
                                    m.dns_host_name.clone()
                                } else {
                                    format!("{} ({})", m.dns_host_name, m.dns_a.join(", "))
                                };
                                ui.label(egui::RichText::new(dns).monospace());
                            });
                            row.col(|ui| {
                                ui.label(egui::RichText::new(&m.ou).monospace());
                            });
                            row.col(|ui| {
                                if !can_write {
                                    return;
                                }
                                let pending = m.status != WindowsStatus::Joined;
                                if confirm.as_deref() == Some(m.name.as_str()) {
                                    if ui
                                        .button(egui::RichText::new("Confirm").color(ERROR))
                                        .clicked()
                                    {
                                        remove = Some((m.name.clone(), pending));
                                    }
                                    if ui.button("Keep").clicked() {
                                        remove = Some((String::new(), false));
                                    }
                                } else {
                                    if pending
                                        && m.pending.is_some()
                                        && ui.button("Regenerate script").clicked()
                                    {
                                        regenerate = Some(m.name.clone());
                                    }
                                    let label = if pending {
                                        "Cancel…"
                                    } else {
                                        "Remove from domain…"
                                    };
                                    if ui.button(label).clicked() {
                                        remove = Some((format!("?{}", m.name), false));
                                    }
                                }
                            });
                        });
                    });
            }
        }
        if let Some((name, pending)) = remove {
            if name.is_empty() {
                self.windows.confirm = None;
            } else if let Some(n) = name.strip_prefix('?') {
                self.windows.confirm = Some(n.to_string());
            } else {
                self.windows.confirm = None;
                if let Some(c) = self.client() {
                    self.spawn(async move {
                        let result = if pending {
                            c.windows_cancel(&name).await
                        } else {
                            c.windows_remove(&name).await
                        };
                        Msg::Mutated {
                            what: format!(
                                "{} {name}",
                                if pending {
                                    "cancel"
                                } else {
                                    "remove from domain"
                                }
                            ),
                            result,
                            refresh: Refresh::Windows,
                        }
                    });
                }
            }
        }
        if let Some(name) = regenerate {
            if let Some(c) = self.client() {
                self.windows.busy = true;
                self.spawn(async move {
                    Msg::WindowsCreated(Box::new(c.windows_regenerate(&name).await))
                });
            }
        }

        if can_write {
            egui::CollapsingHeader::new("Add a Windows machine")
                .id_salt("add_windows")
                .default_open(self.windows.created.is_some())
                .show(ui, |ui| self.ui_add_windows(ui));
        }
    }

    fn ui_add_windows(&mut self, ui: &mut egui::Ui) {
        let mut create = false;
        let mut fetch: Option<(String, String)> = None;
        let mut copy: Option<String> = None;
        {
            let f = &mut self.windows.add;
            egui::Grid::new("add_windows_form")
                .num_columns(2)
                .spacing([10.0, 6.0])
                .show(ui, |ui| {
                    ui.label("Computer name (NetBIOS, ≤ 15)");
                    ui.add(
                        egui::TextEdit::singleline(&mut f.name)
                            .hint_text("WS-FRONT-01")
                            .desired_width(220.0),
                    );
                    ui.end_row();
                    ui.label("OU (relative)");
                    ui.add(egui::TextEdit::singleline(&mut f.ou).desired_width(260.0));
                    ui.end_row();
                    ui.label("Description");
                    ui.add(egui::TextEdit::singleline(&mut f.description).desired_width(260.0));
                    ui.end_row();
                    ui.label("DNS servers (DCs)");
                    ui.horizontal_wrapped(|ui| {
                        for (name, sel) in f.dcs.iter_mut() {
                            ui.checkbox(sel, name.as_str());
                        }
                    });
                    ui.end_row();
                });
            let valid = adctl_core::validate::is_netbios_name(f.name.trim());
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        valid && !self.windows.busy,
                        egui::Button::new("Pre-stage account and generate script"),
                    )
                    .clicked()
                {
                    create = true;
                }
                if !valid && !f.name.is_empty() {
                    ui.colored_label(ERROR, "1–15 letters, digits or dashes; not all digits");
                }
                if self.windows.busy {
                    ui.spinner();
                }
            });
        }
        if let Some(c) = &self.windows.created {
            ui.separator();
            ui.strong(format!("{} is pre-staged", c.machine.name));
            let token = c
                .machine
                .pending
                .as_ref()
                .and_then(|p| p.script_token.clone());
            match (&token, &self.windows.saved_to) {
                (Some(t), None) => {
                    ui.colored_label(
                        WARN,
                        "The join script contains the one-time machine password and can be fetched exactly once.",
                    );
                    if ui
                        .add_enabled(
                            !self.windows.busy,
                            egui::Button::new("Save join script to Downloads"),
                        )
                        .clicked()
                    {
                        fetch = Some((c.machine.name.clone(), t.clone()));
                    }
                }
                (_, Some(p)) => {
                    ui.colored_label(OK, format!("saved to {}", p.display()));
                    ui.label("Copy it to the Windows machine, run it in an elevated PowerShell as a local administrator, delete it after the join.");
                }
                (None, None) => {
                    ui.label(
                        egui::RichText::new(
                            "script already fetched or not available; regenerate for a new one",
                        )
                        .color(MUTED),
                    );
                }
            }
            ui.horizontal(|ui| {
                ui.label("Then run:");
                ui.label(egui::RichText::new(&c.one_liner).monospace());
                if ui.small_button("copy").clicked() {
                    copy = Some(c.one_liner.clone());
                }
            });
        }
        if let Some(text) = copy {
            ui.ctx().copy_text(text);
            self.set_info("command copied to the clipboard");
        }
        if create {
            let f = &self.windows.add;
            let req = AddWindowsRequest {
                name: f.name.trim().to_string(),
                ou: Some(f.ou.trim().to_string()).filter(|s| !s.is_empty()),
                new_ou: None,
                description: f.description.trim().to_string(),
                dns_dcs: f
                    .dcs
                    .iter()
                    .filter(|(_, s)| *s)
                    .map(|(n, _)| n.clone())
                    .collect(),
            };
            if let Some(c) = self.client() {
                self.windows.busy = true;
                self.spawn(
                    async move { Msg::WindowsCreated(Box::new(c.windows_create(&req).await)) },
                );
            }
        }
        if let Some((name, token)) = fetch {
            if let Some(c) = self.client() {
                self.windows.busy = true;
                self.spawn(async move {
                    Msg::WindowsScript(
                        c.windows_script(&name, &token)
                            .await
                            .map(|text| (format!("join-{name}.ps1"), text)),
                    )
                });
            }
        }
    }
}
