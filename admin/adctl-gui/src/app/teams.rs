//! Teams: list, the creation wizard and removal.

use adctl_core::*;

use super::org::ou_combo;
use super::widgets;
use super::{App, Msg, Refresh};

#[derive(Default)]
pub struct TeamsState {
    pub view: Option<TeamsView>,
    pub loading: bool,
    pub error: Option<String>,
    pub selected: Option<String>,
    pub name: String,
    pub slug: String,
    pub parent: String,
    pub description: String,
    pub create_list: bool,
    pub manager: String,
    pub members: String,
    pub remove_members: bool,
    pub move_to: String,
    pub confirm_remove: bool,
}

enum Action {
    Create(CreateTeamRequest),
    Remove(String, RemoveTeamRequest),
}

impl App {
    pub fn load_teams(&mut self) {
        let Some(c) = self.client() else { return };
        self.teams.loading = true;
        self.spawn(async move { Msg::Teams(Box::new(c.teams().await)) });
    }

    pub fn on_teams(&mut self, res: Result<TeamsView, adctl_gui::Error>) {
        self.teams.loading = false;
        match res {
            Ok(v) => {
                if !v
                    .teams
                    .iter()
                    .any(|t| Some(&t.slug) == self.teams.selected.as_ref())
                {
                    self.teams.selected = v.teams.first().map(|t| t.slug.clone());
                }
                self.teams.view = Some(v);
                self.teams.error = None;
            }
            Err(e) => {
                self.teams.error = Some(e.to_string());
                self.report("loading teams", &e);
            }
        }
    }

    pub fn ui_teams(&mut self, ui: &mut egui::Ui) {
        if widgets::header(ui, "Teams", self.teams.loading) {
            self.load_teams();
            self.load_org();
        }
        widgets::error_line(ui, &self.teams.error);
        let can_write = self.can_write();
        let mut actions: Vec<Action> = Vec::new();
        let org = self.org.org.clone();
        let (default_parent, mail_domain) = self
            .teams
            .view
            .as_ref()
            .map(|v| (v.default_parent.clone(), v.mail_domain.clone()))
            .unwrap_or_default();

        ui.add_enabled_ui(can_write, |ui| {
            egui::CollapsingHeader::new("New team").default_open(false).show(ui, |ui| {
                let f = &mut self.teams;
                egui::Grid::new("new_team").num_columns(4).spacing([10.0, 6.0]).show(ui, |ui| {
                    ui.label("Name");
                    ui.add(egui::TextEdit::singleline(&mut f.name).hint_text("Front Office"));
                    ui.label("Slug");
                    ui.add(egui::TextEdit::singleline(&mut f.slug).hint_text("derived from the name"));
                    ui.end_row();
                    ui.label("Parent OU");
                    ou_combo(ui, "team_parent", org.as_ref(), true, &mut f.parent, &format!("default ({default_parent})"));
                    ui.label("Description");
                    ui.text_edit_singleline(&mut f.description);
                    ui.end_row();
                    ui.label("Manager");
                    ui.add(egui::TextEdit::singleline(&mut f.manager).hint_text("user name"));
                    ui.label("Members");
                    ui.add(egui::TextEdit::singleline(&mut f.members).hint_text("alice, bob"));
                    ui.end_row();
                });
                ui.checkbox(
                    &mut f.create_list,
                    format!("Create a distribution list <slug>@{mail_domain} (mail only; needs a mail system that reads the directory)"),
                );
                if ui.add_enabled(!f.name.trim().is_empty(), egui::Button::new("Create team")).clicked() {
                    actions.push(Action::Create(CreateTeamRequest {
                        name: f.name.trim().to_string(),
                        slug: Some(f.slug.trim().to_string()).filter(|s| !s.is_empty()),
                        parent: Some(f.parent.clone()).filter(|s| !s.is_empty()),
                        description: f.description.trim().to_string(),
                        create_list: f.create_list,
                        manager: Some(f.manager.trim().to_string()).filter(|s| !s.is_empty()),
                        members: f
                            .members
                            .split(|c: char| c == ',' || c.is_whitespace())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect(),
                    }));
                    f.name.clear();
                    f.slug.clear();
                    f.description.clear();
                    f.members.clear();
                    f.manager.clear();
                }
            });
        });
        ui.separator();

        let Some(view) = self.teams.view.clone() else {
            if !self.teams.loading {
                ui.label("No data yet.");
            }
            return;
        };
        let selected = self.teams.selected.clone();
        let mut new_selected = None;
        ui.columns(2, |cols| {
            let ui = &mut cols[0];
            egui::ScrollArea::vertical().id_salt("teams_list").auto_shrink([false, false]).show(ui, |ui| {
                if view.teams.is_empty() {
                    ui.colored_label(widgets::MUTED, "No teams yet.");
                }
                for t in &view.teams {
                    ui.horizontal(|ui| {
                        if ui.selectable_label(selected.as_deref() == Some(t.slug.as_str()), &t.name).clicked() {
                            new_selected = Some(t.slug.clone());
                        }
                        ui.label(
                            egui::RichText::new(format!(
                                "team-{} · {} member(s){}",
                                t.slug,
                                t.group.as_ref().map(|g| g.members.len()).unwrap_or(0),
                                t.list.as_ref().map(|l| format!(" · {}", l.mail)).unwrap_or_default()
                            ))
                            .small()
                            .color(widgets::MUTED),
                        );
                    });
                }
            });
            let ui = &mut cols[1];
            if let Some(t) = view.teams.iter().find(|t| Some(&t.slug) == selected.as_ref()) {
                ui.heading(&t.name);
                ui.label(egui::RichText::new(&t.ou).monospace());
                if !t.description.is_empty() {
                    ui.label(&t.description);
                }
                match &t.group {
                    Some(g) => {
                        ui.label(format!("Security group {} (gid {})", g.name, g.gid));
                        ui.label(format!(
                            "Members: {}",
                            if g.members.is_empty() { "none".to_string() } else { g.members.join(", ") }
                        ));
                    }
                    None => {
                        ui.colored_label(widgets::WARN, "The team's security group is missing in AD.");
                    }
                }
                match &t.list {
                    Some(l) => ui.label(format!("Distribution list {} <{}> (mail only)", l.name, l.mail)),
                    None => ui.label("No distribution list."),
                };
                if !t.manager.is_empty() {
                    ui.label(format!("Manager: {}", t.manager));
                }
                let others = t
                    .contents
                    .iter()
                    .filter(|o| !(o.kind == ObjectKind::Group && (o.name == format!("team-{}", t.slug) || o.name == format!("dl-{}", t.slug))))
                    .count();
                ui.label(format!("Other objects in the OU: {others}"));
                ui.small("Access: see the Permissions tab for the team's group; members are edited on the Groups tab.");
                ui.separator();
                ui.add_enabled_ui(can_write, |ui| {
                    ui.strong("Remove team");
                    ui.checkbox(&mut self.teams.remove_members, "remove the memberships first (accounts are kept)");
                    ui.horizontal(|ui| {
                        ui.label("move other objects to");
                        ou_combo(ui, "team_move_to", org.as_ref(), false, &mut self.teams.move_to, "(nothing to move)");
                    });
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut self.teams.confirm_remove, "confirm");
                        if ui.add_enabled(self.teams.confirm_remove, egui::Button::new("Remove team")).clicked() {
                            actions.push(Action::Remove(
                                t.slug.clone(),
                                RemoveTeamRequest {
                                    remove_members: self.teams.remove_members,
                                    move_contents_to: Some(self.teams.move_to.clone()).filter(|s| !s.is_empty()),
                                },
                            ));
                            self.teams.confirm_remove = false;
                        }
                    });
                });
            } else {
                ui.label("Select a team.");
            }
        });
        if let Some(s) = new_selected {
            self.teams.selected = Some(s);
            self.teams.confirm_remove = false;
        }
        for a in actions {
            let Some(c) = self.client() else { break };
            match a {
                Action::Create(req) => {
                    let what = format!("create team {}", req.name);
                    self.spawn(async move {
                        let result = c.create_team(&req).await.map(|t| Ok {
                            ok: true,
                            messages: vec![format!("team {} created in {}", t.slug, t.ou)],
                            changed: true,
                        });
                        Msg::Mutated {
                            what,
                            result,
                            refresh: Refresh::Teams,
                        }
                    });
                }
                Action::Remove(slug, req) => self.spawn(async move {
                    let result = c.remove_team(&slug, &req).await;
                    Msg::Mutated {
                        what: format!("remove team {slug}"),
                        result,
                        refresh: Refresh::Teams,
                    }
                }),
            }
        }
    }
}
