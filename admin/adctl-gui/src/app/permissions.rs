//! Permissions by group: what every AD group grants on Linux hosts
//! (`GET /api/v1/permissions`), read-only for every role.

use adctl_core::*;
use egui_extras::{Column, TableBuilder};

use super::widgets;
use super::{App, Msg};

#[derive(Default)]
pub struct PermissionsState {
    pub report: Option<PermissionsReport>,
    pub loading: bool,
    pub error: Option<String>,
    pub filter: String,
    pub selected: Option<String>,
}

fn sudo_color(level: SudoLevel) -> egui::Color32 {
    match level {
        SudoLevel::Full => widgets::ERROR,
        SudoLevel::Limited => widgets::WARN,
        SudoLevel::None => widgets::MUTED,
    }
}

impl App {
    pub fn load_permissions(&mut self) {
        let Some(c) = self.client() else { return };
        self.permissions.loading = true;
        self.spawn(async move { Msg::Permissions(c.permissions().await) });
    }

    pub fn on_permissions(&mut self, res: Result<PermissionsReport, adctl_gui::Error>) {
        self.permissions.loading = false;
        match res {
            Ok(report) => {
                if self.permissions.selected.is_none() {
                    self.permissions.selected = report.groups.first().map(|g| g.name.clone());
                }
                self.permissions.report = Some(report);
                self.permissions.error = None;
            }
            Err(e) => {
                self.permissions.error = Some(e.to_string());
                self.report("loading permissions", &e);
            }
        }
    }

    pub fn ui_permissions(&mut self, ui: &mut egui::Ui) {
        if widgets::header(ui, "Permissions by group", self.permissions.loading) {
            self.load_permissions();
        }
        widgets::error_line(ui, &self.permissions.error);
        ui.label(
            egui::RichText::new(
                "Everything one AD group grants on Linux hosts: login, sudo, directories, adctl role. \
                 Read-only; edit members on Groups and rules on Policy.",
            )
            .color(widgets::MUTED),
        );
        ui.separator();

        let filter = self.permissions.filter.to_lowercase();
        let selected = self.permissions.selected.clone();
        let mut new_selected: Option<String> = None;

        ui.columns(2, |cols| {
            // ---- left: overview -------------------------------------------------
            let ui = &mut cols[0];
            ui.horizontal(|ui| {
                ui.label("Filter");
                ui.add(
                    egui::TextEdit::singleline(&mut self.permissions.filter).desired_width(160.0),
                );
            });
            if let Some(report) = &self.permissions.report {
                let rows: Vec<&GroupPermissions> = report
                    .groups
                    .iter()
                    .filter(|g| filter.is_empty() || g.name.to_lowercase().contains(&filter))
                    .collect();
                ui.small(format!("{} of {} groups", rows.len(), report.groups.len()));
                egui::ScrollArea::vertical()
                    .id_salt("perm_list")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        TableBuilder::new(ui)
                            .striped(true)
                            .resizable(true)
                            .sense(egui::Sense::click())
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .column(Column::auto().at_least(170.0))
                            .column(Column::auto())
                            .column(Column::auto())
                            .column(Column::auto())
                            .column(Column::auto())
                            .column(Column::remainder())
                            .header(22.0, |mut h| {
                                for t in ["Group", "GID", "Members", "Login", "Sudo", "Dirs / role"]
                                {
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
                                        if g.in_ad {
                                            ui.label(&g.name);
                                        } else {
                                            ui.colored_label(widgets::WARN, &g.name).on_hover_text(
                                                "referenced by the policy, missing in AD",
                                            );
                                        }
                                    });
                                    row.col(|ui| {
                                        ui.label(
                                            g.gid
                                                .map(|v| v.to_string())
                                                .unwrap_or_else(|| "—".into()),
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.label(g.members.len().to_string());
                                    });
                                    row.col(|ui| {
                                        ui.label(if g.login_hosts.is_empty() {
                                            "—".to_string()
                                        } else {
                                            format!("{} hosts", g.login_hosts.len())
                                        });
                                    });
                                    row.col(|ui| {
                                        ui.colored_label(
                                            sudo_color(g.sudo_level),
                                            g.sudo_level.label(),
                                        );
                                    });
                                    row.col(|ui| {
                                        let mut parts: Vec<String> = g
                                            .directories
                                            .iter()
                                            .map(|d| format!("{} {}", d.path, d.access))
                                            .collect();
                                        if let Some(r) = g.role {
                                            parts.push(format!("adctl {}", r.as_str()));
                                        }
                                        ui.label(if parts.is_empty() {
                                            "—".into()
                                        } else {
                                            parts.join(", ")
                                        });
                                    });
                                    if row.response().clicked() {
                                        new_selected = Some(g.name.clone());
                                    }
                                });
                            });
                    });
            } else if !self.permissions.loading {
                ui.label("No data yet.");
            }

            // ---- right: detail --------------------------------------------------
            let ui = &mut cols[1];
            let detail = self
                .permissions
                .report
                .as_ref()
                .and_then(|r| r.groups.iter().find(|g| Some(&g.name) == selected.as_ref()))
                .cloned();
            let policy_path = self
                .permissions
                .report
                .as_ref()
                .map(|r| r.policy_path.clone())
                .unwrap_or_default();
            match detail {
                Some(g) => Self::ui_permission_detail(ui, &g, &policy_path),
                None => {
                    ui.label("Select a group.");
                }
            }
        });

        if let Some(s) = new_selected {
            self.permissions.selected = Some(s);
        }
    }

    fn ui_permission_detail(ui: &mut egui::Ui, g: &GroupPermissions, policy_path: &str) {
        egui::ScrollArea::vertical()
            .id_salt("perm_detail")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.heading(&g.name);
                    if !g.in_ad {
                        ui.colored_label(widgets::WARN, "missing in AD");
                    }
                    if let Some(r) = g.role {
                        ui.colored_label(widgets::OK, format!("adctl {}", r.as_str()));
                    }
                    ui.colored_label(
                        sudo_color(g.sudo_level),
                        format!("sudo: {}", g.sudo_level.label()),
                    );
                });
                match g.gid {
                    Some(gid) => ui.label(format!("gid {gid}")),
                    None => ui.label("no POSIX group with this name in AD"),
                };
                if !g.description.is_empty() {
                    ui.label(&g.description);
                }
                for n in &g.notes {
                    ui.label(egui::RichText::new(n).color(widgets::MUTED).italics());
                }
                ui.separator();

                ui.strong(format!("Members ({})", g.members.len()));
                if g.members.is_empty() {
                    ui.label(egui::RichText::new("no members").color(widgets::MUTED));
                }
                ui.horizontal_wrapped(|ui| {
                    for m in &g.members {
                        match m.kind {
                            MemberKind::User => ui.label(&m.name),
                            MemberKind::Group => {
                                ui.colored_label(widgets::WARN, format!("{} (group)", m.name))
                            }
                            MemberKind::Other => {
                                ui.colored_label(widgets::MUTED, format!("{} (?)", m.name))
                            }
                        };
                    }
                });
                if !g.member_of.is_empty() {
                    ui.small(format!("member of: {}", g.member_of.join(", ")));
                }
                ui.add_space(6.0);

                ui.strong("Login access");
                if g.login.is_empty() {
                    ui.label(egui::RichText::new("not a login group").color(widgets::MUTED));
                }
                for l in &g.login {
                    ui.label(format!(
                        "{} ({}) -> {}   [{}]",
                        l.inventory_group,
                        if l.all_clients {
                            "every managed host"
                        } else {
                            "direct"
                        },
                        if l.hosts.is_empty() {
                            "no hosts".to_string()
                        } else {
                            l.hosts.join(", ")
                        },
                        l.source
                    ));
                }
                ui.add_space(6.0);

                ui.strong("Sudo");
                if g.sudo.is_empty() {
                    ui.label(
                        egui::RichText::new("no sudo rule names this group").color(widgets::MUTED),
                    );
                }
                for s in &g.sudo {
                    ui.label(format!(
                        "{}: runas {}{} · {} -> {}   [{}]",
                        s.inventory_group,
                        s.runas,
                        if s.nopasswd { " NOPASSWD" } else { "" },
                        s.commands.join(", "),
                        if s.hosts.is_empty() {
                            "no hosts".to_string()
                        } else {
                            s.hosts.join(", ")
                        },
                        s.source
                    ));
                }
                ui.add_space(6.0);

                ui.strong("Filesystem");
                if g.directories.is_empty() {
                    ui.label(
                        egui::RichText::new("no directory rule names this group")
                            .color(widgets::MUTED),
                    );
                }
                for d in &g.directories {
                    ui.label(format!(
                        "{} {}:{} {} · {}{}{} -> {}   [{}]",
                        d.path,
                        d.owner,
                        d.group,
                        d.mode,
                        d.access,
                        d.acl_perms
                            .as_ref()
                            .map(|p| format!(
                                " (acl {p}{})",
                                if d.default_acl { " + default" } else { "" }
                            ))
                            .unwrap_or_default(),
                        if d.owning_group {
                            " (owning group)"
                        } else {
                            ""
                        },
                        if d.hosts.is_empty() {
                            "no hosts".to_string()
                        } else {
                            d.hosts.join(", ")
                        },
                        d.source
                    ));
                }
                ui.add_space(6.0);

                ui.strong("Where this comes from");
                if g.sources.is_empty() {
                    ui.label(
                        egui::RichText::new("not mentioned in access_policy.yml")
                            .color(widgets::MUTED),
                    );
                } else {
                    ui.small(policy_path);
                    for s in &g.sources {
                        ui.monospace(s);
                    }
                }
            });
    }
}
