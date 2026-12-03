//! Groups: list, create, add/remove members.

use adctl_core::*;
use egui_extras::{Column, TableBuilder};

use super::widgets;
use super::{App, Msg, Refresh};

#[derive(Default)]
pub struct GroupsState {
    pub list: Option<Vec<Group>>,
    pub loading: bool,
    pub error: Option<String>,
    pub filter: String,
    pub selected: Option<String>,
    pub new_name: String,
    pub new_description: String,
    pub add_member: String,
}

enum Action {
    Create(CreateGroupRequest),
    Add(String, String),
    Remove(String, String),
}

impl App {
    pub fn load_groups(&mut self) {
        let Some(c) = self.client() else { return };
        self.groups.loading = true;
        self.spawn(async move { Msg::Groups(c.groups().await) });
    }

    pub fn on_groups(&mut self, res: Result<Vec<Group>, adctl_gui::Error>) {
        self.groups.loading = false;
        match res {
            Ok(mut list) => {
                list.sort_by(|a, b| a.name.cmp(&b.name));
                if self.groups.selected.is_none() {
                    self.groups.selected = list.first().map(|g| g.name.clone());
                }
                self.groups.list = Some(list);
                self.groups.error = None;
            }
            Err(e) => {
                self.groups.error = Some(e.to_string());
                self.report("loading groups", &e);
            }
        }
    }

    pub fn ui_groups(&mut self, ui: &mut egui::Ui) {
        if widgets::header(ui, "Groups", self.groups.loading) {
            self.load_groups();
            self.load_users();
        }
        widgets::error_line(ui, &self.groups.error);
        let can_write = self.can_write();
        let mut actions: Vec<Action> = Vec::new();

        ui.add_enabled_ui(can_write, |ui| {
            egui::CollapsingHeader::new("Create group")
                .default_open(false)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Name");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.groups.new_name)
                                .hint_text("linux-…")
                                .desired_width(200.0),
                        );
                        ui.label("Description");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.groups.new_description)
                                .desired_width(300.0),
                        );
                        let ready = !self.groups.new_name.trim().is_empty();
                        if ui.add_enabled(ready, egui::Button::new("Create")).clicked() {
                            actions.push(Action::Create(CreateGroupRequest {
                                name: self.groups.new_name.trim().to_string(),
                                description: self.groups.new_description.trim().to_string(),
                            }));
                            self.groups.new_name.clear();
                            self.groups.new_description.clear();
                        }
                    });
                });
        });
        ui.separator();

        let filter = self.groups.filter.to_lowercase();
        let selected = self.groups.selected.clone();
        let mut new_selected: Option<String> = None;
        let users: Vec<String> = self
            .users
            .list
            .as_ref()
            .map(|l| l.iter().map(|u| u.name.clone()).collect())
            .unwrap_or_default();

        ui.columns(2, |cols| {
            // ---- left: list ---------------------------------------------------
            let ui = &mut cols[0];
            ui.horizontal(|ui| {
                ui.label("Filter");
                ui.add(egui::TextEdit::singleline(&mut self.groups.filter).desired_width(160.0));
            });
            if let Some(list) = &self.groups.list {
                let rows: Vec<&Group> = list
                    .iter()
                    .filter(|g| filter.is_empty() || g.name.to_lowercase().contains(&filter))
                    .collect();
                egui::ScrollArea::vertical()
                    .id_salt("groups_list")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        TableBuilder::new(ui)
                            .striped(true)
                            .resizable(true)
                            .sense(egui::Sense::click())
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .column(Column::auto().at_least(150.0))
                            .column(Column::auto())
                            .column(Column::auto())
                            .column(Column::remainder())
                            .header(22.0, |mut h| {
                                for t in ["Name", "GID", "Members", "Description"] {
                                    h.col(|ui| {
                                        ui.strong(t);
                                    });
                                }
                            })
                            .body(|body| {
                                body.rows(22.0, rows.len(), |mut row| {
                                    let g = rows[row.index()];
                                    row.set_selected(selected.as_deref() == Some(g.name.as_str()));
                                    row.col(|ui| {
                                        ui.label(&g.name);
                                    });
                                    row.col(|ui| {
                                        ui.label(g.gid.to_string());
                                    });
                                    row.col(|ui| {
                                        ui.label(g.members.len().to_string());
                                    });
                                    row.col(|ui| {
                                        ui.label(&g.description);
                                    });
                                    if row.response().clicked() {
                                        new_selected = Some(g.name.clone());
                                    }
                                });
                            });
                    });
            } else if !self.groups.loading {
                ui.label("No data yet.");
            }

            // ---- right: selected group --------------------------------------------
            let ui = &mut cols[1];
            let group = self
                .groups
                .list
                .as_ref()
                .and_then(|l| l.iter().find(|g| Some(&g.name) == selected.as_ref()))
                .cloned();
            if let Some(g) = group {
                ui.heading(&g.name);
                ui.label(format!("gid {}", g.gid));
                if !g.description.is_empty() {
                    ui.label(&g.description);
                }
                ui.separator();
                ui.add_enabled_ui(can_write, |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Add member");
                        let candidates: Vec<&String> =
                            users.iter().filter(|u| !g.members.contains(*u)).collect();
                        egui::ComboBox::from_id_salt("add_member")
                            .selected_text(if self.groups.add_member.is_empty() {
                                "choose user…"
                            } else {
                                self.groups.add_member.as_str()
                            })
                            .width(180.0)
                            .show_ui(ui, |ui| {
                                for u in candidates {
                                    ui.selectable_value(&mut self.groups.add_member, u.clone(), u);
                                }
                            });
                        ui.add(
                            egui::TextEdit::singleline(&mut self.groups.add_member)
                                .hint_text("or type a user/group name")
                                .desired_width(160.0),
                        );
                        let ready = !self.groups.add_member.trim().is_empty();
                        if ui.add_enabled(ready, egui::Button::new("Add")).clicked() {
                            actions.push(Action::Add(
                                g.name.clone(),
                                self.groups.add_member.trim().to_string(),
                            ));
                            self.groups.add_member.clear();
                        }
                    });
                });
                ui.add_space(6.0);
                ui.strong(format!("Members ({})", g.members.len()));
                egui::ScrollArea::vertical()
                    .id_salt("members")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for m in &g.members {
                            ui.horizontal(|ui| {
                                ui.label(m);
                                ui.add_enabled_ui(can_write, |ui| {
                                    if ui.small_button("Remove").clicked() {
                                        actions.push(Action::Remove(g.name.clone(), m.clone()));
                                    }
                                });
                            });
                        }
                        if g.members.is_empty() {
                            ui.label(egui::RichText::new("no members").color(widgets::MUTED));
                        }
                    });
            } else {
                ui.label("Select a group.");
            }
        });

        if let Some(s) = new_selected {
            self.groups.selected = Some(s);
            self.groups.add_member.clear();
        }
        for a in actions {
            let Some(c) = self.client() else { break };
            match a {
                Action::Create(req) => {
                    let name = req.name.clone();
                    self.groups.selected = Some(name.clone());
                    self.spawn(async move {
                        let result = c.create_group(&req).await;
                        Msg::Mutated {
                            what: format!("create group {name}"),
                            result,
                            refresh: Refresh::Groups,
                        }
                    })
                }
                Action::Add(g, m) => self.spawn(async move {
                    let result = c.add_member(&g, &m).await;
                    Msg::Mutated {
                        what: format!("add {m} to {g}"),
                        result,
                        refresh: Refresh::Groups,
                    }
                }),
                Action::Remove(g, m) => self.spawn(async move {
                    let result = c.remove_member(&g, &m).await;
                    Msg::Mutated {
                        what: format!("remove {m} from {g}"),
                        result,
                        refresh: Refresh::Groups,
                    }
                }),
            }
        }
    }
}
