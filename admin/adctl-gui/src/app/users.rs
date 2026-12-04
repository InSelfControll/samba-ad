//! Users: list, create, enable/disable, reset password, edit home/shell.

use adctl_core::*;
use egui_extras::{Column, TableBuilder};

use super::widgets::{self, badge, ERROR};
use super::{App, Msg, Origin, Refresh};

#[derive(Default)]
pub struct CreateUserForm {
    pub name: String,
    pub password: String,
    pub password2: String,
    pub given: String,
    pub surname: String,
    pub primary_group: String,
    pub home: String,
    pub shell: String,
    pub ou: String,
}

pub enum UserDialog {
    Password {
        user: String,
        password: String,
        password2: String,
        must_change: bool,
    },
    Posix {
        user: String,
        home: String,
        shell: String,
    },
    /// "Revoke now": refresh the caches on all servers, optionally end
    /// the user's sessions (needs the extra tick).
    Revoke {
        user: String,
        kill_sessions: bool,
        confirm_kill: bool,
    },
}

#[derive(Default)]
pub struct UsersState {
    pub list: Option<Vec<User>>,
    pub loading: bool,
    pub error: Option<String>,
    pub filter: String,
    pub create: CreateUserForm,
    pub dialog: Option<UserDialog>,
    /// The last "Revoke now" job, shown under the table.
    pub job: Option<String>,
}

enum Action {
    Enable(String),
    Disable(String),
    Password(String),
    Posix(String, String, String),
    Revoke(String),
}

impl App {
    pub fn load_users(&mut self) {
        let Some(c) = self.client() else { return };
        self.users.loading = true;
        self.spawn(async move { Msg::Users(c.users().await) });
    }

    pub fn on_users(&mut self, res: Result<Vec<User>, adctl_gui::Error>) {
        self.users.loading = false;
        match res {
            Ok(mut list) => {
                list.sort_by(|a, b| a.name.cmp(&b.name));
                self.users.list = Some(list);
                self.users.error = None;
            }
            Err(e) => {
                self.users.error = Some(e.to_string());
                self.report("loading users", &e);
            }
        }
    }

    fn mutate_user(&mut self, what: String, action: Action) {
        let Some(c) = self.client() else { return };
        self.spawn(async move {
            let result = match action {
                Action::Enable(n) => c.enable_user(&n).await,
                Action::Disable(n) => c.disable_user(&n).await,
                Action::Posix(..) | Action::Password(_) | Action::Revoke(_) => {
                    unreachable!("handled by the dialogs")
                }
            };
            Msg::Mutated {
                what,
                result,
                refresh: Refresh::Users,
            }
        });
    }

    pub fn ui_users(&mut self, ui: &mut egui::Ui) {
        if widgets::header(ui, "Users", self.users.loading) {
            self.load_users();
        }
        widgets::error_line(ui, &self.users.error);
        let can_write = self.can_write();

        if let Some(id) = self.users.job.clone() {
            egui::TopBottomPanel::bottom("users_job")
                .resizable(true)
                .default_height(220.0)
                .show_inside(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.strong("Revoke now: result per server");
                        if ui.small_button("hide").clicked() {
                            self.users.job = None;
                        }
                    });
                    let h = ui.available_height() - 30.0;
                    self.ui_job_output(ui, &id, h.max(80.0));
                });
        }

        ui.add_enabled_ui(can_write, |ui| {
            egui::CollapsingHeader::new("Create user")
                .default_open(false)
                .show(ui, |ui| self.ui_create_user(ui));
        });
        ui.separator();
        ui.horizontal(|ui| {
            ui.label("Filter");
            ui.add(egui::TextEdit::singleline(&mut self.users.filter).desired_width(200.0));
            if let Some(list) = &self.users.list {
                ui.label(format!("{} users", list.len()));
            }
        });

        let mut actions: Vec<Action> = Vec::new();
        let filter = self.users.filter.to_lowercase();
        if let Some(list) = &self.users.list {
            let rows: Vec<&User> = list
                .iter()
                .filter(|u| {
                    filter.is_empty()
                        || u.name.to_lowercase().contains(&filter)
                        || u.display_name.to_lowercase().contains(&filter)
                        || u.groups.iter().any(|g| g.to_lowercase().contains(&filter))
                })
                .collect();
            egui::ScrollArea::both()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    TableBuilder::new(ui)
                        .striped(true)
                        .resizable(true)
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                        .column(Column::auto().at_least(90.0))
                        .column(Column::auto())
                        .column(Column::auto())
                        .column(Column::auto().at_least(120.0))
                        .column(Column::auto().at_least(80.0))
                        .column(Column::auto())
                        .column(Column::initial(220.0).at_least(100.0))
                        .column(Column::remainder().at_least(260.0))
                        .header(22.0, |mut h| {
                            for t in [
                                "Name", "UID", "GID", "Home", "Shell", "State", "Groups", "Actions",
                            ] {
                                h.col(|ui| {
                                    ui.strong(t);
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(24.0, rows.len(), |mut row| {
                                let u = rows[row.index()];
                                row.col(|ui| {
                                    ui.label(&u.name).on_hover_text(&u.display_name);
                                });
                                row.col(|ui| {
                                    ui.label(u.uid.to_string());
                                });
                                row.col(|ui| {
                                    ui.label(u.gid.to_string());
                                });
                                row.col(|ui| {
                                    ui.label(&u.home);
                                });
                                row.col(|ui| {
                                    ui.label(&u.shell);
                                });
                                row.col(|ui| {
                                    badge(ui, u.enabled, "enabled", "disabled");
                                });
                                row.col(|ui| {
                                    ui.label(u.groups.join(", "))
                                        .on_hover_text(u.groups.join("\n"));
                                });
                                row.col(|ui| {
                                    ui.add_enabled_ui(can_write, |ui| {
                                        if u.enabled {
                                            if ui.small_button("Disable").clicked() {
                                                actions.push(Action::Disable(u.name.clone()));
                                            }
                                        } else if ui.small_button("Enable").clicked() {
                                            actions.push(Action::Enable(u.name.clone()));
                                        }
                                        if ui.small_button("Password…").clicked() {
                                            actions.push(Action::Password(u.name.clone()));
                                        }
                                        if ui.small_button("Home/shell…").clicked() {
                                            actions.push(Action::Posix(
                                                u.name.clone(),
                                                u.home.clone(),
                                                u.shell.clone(),
                                            ));
                                        }
                                        if ui
                                            .small_button("Revoke now…")
                                            .on_hover_text("Apply this user's AD state (groups, disabled) on every Linux server now")
                                            .clicked()
                                        {
                                            actions.push(Action::Revoke(u.name.clone()));
                                        }
                                    });
                                });
                            });
                        });
                });
        } else if !self.users.loading {
            ui.label("No data yet.");
        }

        for a in actions {
            match a {
                Action::Enable(n) => self.mutate_user(format!("enable {n}"), Action::Enable(n)),
                Action::Disable(n) => self.mutate_user(format!("disable {n}"), Action::Disable(n)),
                Action::Password(n) => {
                    self.users.dialog = Some(UserDialog::Password {
                        user: n,
                        password: String::new(),
                        password2: String::new(),
                        must_change: true,
                    })
                }
                Action::Revoke(n) => {
                    self.users.dialog = Some(UserDialog::Revoke {
                        user: n,
                        kill_sessions: false,
                        confirm_kill: false,
                    })
                }
                Action::Posix(n, home, shell) => {
                    self.users.dialog = Some(UserDialog::Posix {
                        user: n,
                        home,
                        shell,
                    })
                }
            }
        }
        self.ui_user_dialog(ui.ctx());
    }

    fn ui_create_user(&mut self, ui: &mut egui::Ui) {
        let org = self.org.org.clone();
        let f = &mut self.users.create;
        egui::Grid::new("create_user")
            .num_columns(4)
            .spacing([10.0, 6.0])
            .show(ui, |ui| {
                ui.label("Name");
                ui.text_edit_singleline(&mut f.name);
                ui.label("Primary group");
                ui.add(egui::TextEdit::singleline(&mut f.primary_group).hint_text("linux-users"));
                ui.end_row();
                ui.label("Given name");
                ui.text_edit_singleline(&mut f.given);
                ui.label("Surname");
                ui.text_edit_singleline(&mut f.surname);
                ui.end_row();
                ui.label("Password");
                ui.add(egui::TextEdit::singleline(&mut f.password).password(true));
                ui.label("Repeat");
                ui.add(egui::TextEdit::singleline(&mut f.password2).password(true));
                ui.end_row();
                ui.label("Home");
                ui.add(egui::TextEdit::singleline(&mut f.home).hint_text("/home/%u"));
                ui.label("Shell");
                ui.add(egui::TextEdit::singleline(&mut f.shell).hint_text("/bin/bash"));
                ui.end_row();
                ui.label("OU");
                super::org::ou_combo(
                    ui,
                    "new_user_ou",
                    org.as_ref(),
                    false,
                    &mut f.ou,
                    "default (CN=Users)",
                );
                ui.end_row();
            });
        let mismatch = f.password != f.password2;
        let ready = !f.name.trim().is_empty() && !f.password.is_empty() && !mismatch;
        let mut submit: Option<CreateUserRequest> = None;
        ui.horizontal(|ui| {
            if ui.add_enabled(ready, egui::Button::new("Create")).clicked() {
                submit = Some(CreateUserRequest {
                    name: f.name.trim().to_string(),
                    password: std::mem::take(&mut f.password),
                    given: f.given.trim().to_string(),
                    surname: f.surname.trim().to_string(),
                    primary_group: Some(f.primary_group.trim().to_string())
                        .filter(|s| !s.is_empty()),
                    home: Some(f.home.trim().to_string()).filter(|s| !s.is_empty()),
                    shell: Some(f.shell.trim().to_string()).filter(|s| !s.is_empty()),
                    ou: Some(f.ou.clone()).filter(|s| !s.is_empty()),
                    new_ou: None,
                });
                f.password2.clear();
            } else if mismatch && !f.password2.is_empty() {
                ui.colored_label(ERROR, "passwords differ");
            }
        });
        if let (Some(req), Some(c)) = (submit, self.client()) {
            self.users.create = CreateUserForm::default();
            let name = req.name.clone();
            self.spawn(async move {
                let result = c.create_user(&req).await;
                Msg::Mutated {
                    what: format!("create user {name}"),
                    result,
                    refresh: Refresh::Users,
                }
            });
        }
    }

    fn ui_user_dialog(&mut self, ctx: &egui::Context) {
        enum Submit {
            Password(String, SetPasswordRequest),
            Posix(String, UpdateUserRequest),
            Revoke(String, RevokeNowRequest),
        }
        let Some(dialog) = self.users.dialog.as_mut() else {
            return;
        };
        let mut close = false;
        let mut submit: Option<Submit> = None;
        match dialog {
            UserDialog::Password {
                user,
                password,
                password2,
                must_change,
            } => {
                egui::Window::new(format!("Reset password of {user}"))
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .show(ctx, |ui| {
                        egui::Grid::new("pw").num_columns(2).show(ui, |ui| {
                            ui.label("New password");
                            ui.add(egui::TextEdit::singleline(password).password(true));
                            ui.end_row();
                            ui.label("Repeat");
                            ui.add(egui::TextEdit::singleline(password2).password(true));
                            ui.end_row();
                        });
                        ui.checkbox(must_change, "User must change it at next login");
                        let ok = !password.is_empty() && password == password2;
                        if !ok && !password2.is_empty() {
                            ui.colored_label(ERROR, "passwords differ");
                        }
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(ok, egui::Button::new("Set password"))
                                .clicked()
                            {
                                submit = Some(Submit::Password(
                                    user.clone(),
                                    SetPasswordRequest {
                                        password: std::mem::take(password),
                                        must_change: *must_change,
                                    },
                                ));
                                password2.clear();
                                close = true;
                            }
                            if ui.button("Cancel").clicked() {
                                close = true;
                            }
                        });
                    });
            }
            UserDialog::Posix { user, home, shell } => {
                egui::Window::new(format!("Home directory and shell of {user}"))
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .show(ctx, |ui| {
                        egui::Grid::new("posix").num_columns(2).show(ui, |ui| {
                            ui.label("Home");
                            ui.add(egui::TextEdit::singleline(home).desired_width(300.0));
                            ui.end_row();
                            ui.label("Shell");
                            ui.add(egui::TextEdit::singleline(shell).desired_width(300.0));
                            ui.end_row();
                        });
                        ui.small(
                            "Absolute paths; applied with adposix user ensure --home/--shell.",
                        );
                        ui.horizontal(|ui| {
                            if ui.button("Save").clicked() {
                                submit = Some(Submit::Posix(
                                    user.clone(),
                                    UpdateUserRequest {
                                        home: Some(home.trim().to_string())
                                            .filter(|s| !s.is_empty()),
                                        shell: Some(shell.trim().to_string())
                                            .filter(|s| !s.is_empty()),
                                    },
                                ));
                                close = true;
                            }
                            if ui.button("Cancel").clicked() {
                                close = true;
                            }
                        });
                    });
            }
            UserDialog::Revoke {
                user,
                kill_sessions,
                confirm_kill,
            } => {
                egui::Window::new(format!("Revoke now: {user}"))
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                    .show(ctx, |ui| {
                        ui.label(
                            "Applies the user's current AD state (group membership, disabled) on \
                             every Linux server now: the change is replicated to all DCs and each \
                             server drops what it has cached about the user.",
                        );
                        ui.small("Unreachable servers are listed in the job output.");
                        ui.checkbox(
                            kill_sessions,
                            "Also end the user's running sessions and processes",
                        );
                        if *kill_sessions {
                            ui.checkbox(
                                confirm_kill,
                                format!("Yes, end every session of {user} on all servers"),
                            );
                        }
                        let ok = !*kill_sessions || *confirm_kill;
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(ok, egui::Button::new("Apply on all servers now"))
                                .clicked()
                            {
                                submit = Some(Submit::Revoke(
                                    user.clone(),
                                    RevokeNowRequest {
                                        groups: Vec::new(),
                                        kill_sessions: *kill_sessions,
                                        confirm: if *kill_sessions {
                                            user.clone()
                                        } else {
                                            String::new()
                                        },
                                    },
                                ));
                                close = true;
                            }
                            if ui.button("Cancel").clicked() {
                                close = true;
                            }
                        });
                    });
            }
        }
        if close {
            self.users.dialog = None;
        }
        if let (Some(submit), Some(c)) = (submit, self.client()) {
            match submit {
                Submit::Revoke(name, req) => self.spawn(async move {
                    Msg::JobStarted {
                        origin: Origin::Users,
                        result: c.revoke_now(&name, &req).await,
                    }
                }),
                Submit::Password(name, req) => self.spawn(async move {
                    let result = c.set_password(&name, &req).await;
                    Msg::Mutated {
                        what: format!("reset password of {name}"),
                        result,
                        refresh: Refresh::Users,
                    }
                }),
                Submit::Posix(name, req) => self.spawn(async move {
                    let result = c.update_user(&name, &req).await;
                    Msg::Mutated {
                        what: format!("update {name}"),
                        result,
                        refresh: Refresh::Users,
                    }
                }),
            }
        }
    }
}
