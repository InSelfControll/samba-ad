//! Domain controllers: health, replication, FSMO, backups, POSIX audit.

use adctl_core::*;
use egui_extras::{Column, TableBuilder};

use super::widgets::{self, badge, opt_badge, ERROR, MUTED, OK};
use super::{App, Msg, Origin};

#[derive(Default)]
pub struct DcsState {
    pub overview: Option<DcOverview>,
    pub loading: bool,
    pub error: Option<String>,
    pub audit: Option<PosixAudit>,
    pub audit_loading: bool,
    /// Backup job started from this screen.
    pub job: Option<String>,
}

impl App {
    pub fn load_dcs(&mut self) {
        let Some(c) = self.client() else { return };
        self.dcs.loading = true;
        self.spawn(async move { Msg::Dcs(c.dcs().await) });
    }

    pub fn on_dcs(&mut self, res: Result<DcOverview, adctl_gui::Error>) {
        self.dcs.loading = false;
        match res {
            Ok(o) => {
                self.dcs.overview = Some(o);
                self.dcs.error = None;
            }
            Err(e) => {
                self.dcs.error = Some(e.to_string());
                self.report("loading DC overview", &e);
            }
        }
    }

    pub fn on_posix_audit(&mut self, res: Result<PosixAudit, adctl_gui::Error>) {
        self.dcs.audit_loading = false;
        match res {
            Ok(a) => self.dcs.audit = Some(a),
            Err(e) => self.report("POSIX audit", &e),
        }
    }

    pub fn ui_dcs(&mut self, ui: &mut egui::Ui) {
        if widgets::header(ui, "Domain controllers", self.dcs.loading) {
            self.load_dcs();
        }
        widgets::error_line(ui, &self.dcs.error);
        let can_write = self.can_write();
        let mut run_backup = false;
        let mut run_audit = false;

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if let Some(o) = &self.dcs.overview {
                    ui.columns(o.dcs.len().max(1), |cols| {
                        for (i, dc) in o.dcs.iter().enumerate() {
                            let ui = &mut cols[i];
                            ui.group(|ui| {
                                ui.horizontal(|ui| {
                                    ui.heading(&dc.name);
                                    badge(ui, dc.healthy, "healthy", "unhealthy");
                                    ui.label("replication:");
                                    opt_badge(ui, dc.replication_ok, "ok", "problems", "unknown");
                                });
                                egui::CollapsingHeader::new("dc-health output")
                                    .id_salt(("health", &dc.name))
                                    .default_open(!dc.healthy)
                                    .show(ui, |ui| {
                                        widgets::mono_block(
                                            ui,
                                            &format!("health-{}", dc.name),
                                            &dc.health_output,
                                            220.0,
                                        );
                                    });
                                egui::CollapsingHeader::new("drs showrepl --summary")
                                    .id_salt(("repl", &dc.name))
                                    .default_open(dc.replication_ok == Some(false))
                                    .show(ui, |ui| {
                                        widgets::mono_block(
                                            ui,
                                            &format!("repl-{}", dc.name),
                                            &dc.replication_summary,
                                            160.0,
                                        );
                                    });
                            });
                        }
                    });

                    ui.add_space(8.0);
                    ui.strong("FSMO roles");
                    egui::Grid::new("fsmo")
                        .num_columns(2)
                        .striped(true)
                        .show(ui, |ui| {
                            for (role, owner) in &o.fsmo {
                                ui.label(role);
                                ui.label(owner);
                                ui.end_row();
                            }
                        });

                    ui.add_space(8.0);
                    let configured = self.backups.settings.as_ref().is_some_and(|s| s.configured);
                    ui.horizontal(|ui| {
                        ui.strong("Backups");
                        ui.label(egui::RichText::new(&o.backup_dir).monospace().color(MUTED));
                        if configured {
                            ui.add_enabled_ui(can_write, |ui| {
                                if ui.button("Run backup now").clicked() {
                                    run_backup = true;
                                }
                            });
                        } else {
                            ui.colored_label(
                                super::widgets::WARN,
                                "not configured: set up backups below (encryption key)",
                            );
                        }
                    });
                    match &o.latest_backup {
                        Some(b) => {
                            ui.horizontal(|ui| {
                                ui.label("Latest:");
                                ui.label(egui::RichText::new(&b.file).monospace());
                                let stale = b.age_seconds > 2 * 86400;
                                ui.colored_label(
                                    if stale { ERROR } else { OK },
                                    format!("{} ago", widgets::age(b.age_seconds)),
                                );
                                ui.label(widgets::size(b.size_bytes));
                                badge(ui, b.checksum_present, "checksum", "no checksum");
                            });
                        }
                        None => {
                            ui.colored_label(ERROR, "no backup bundle found");
                        }
                    }
                    if !o.backups.is_empty() {
                        TableBuilder::new(ui)
                            .striped(true)
                            .resizable(true)
                            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                            .column(Column::auto().at_least(300.0))
                            .column(Column::auto().at_least(80.0))
                            .column(Column::auto().at_least(150.0))
                            .column(Column::auto().at_least(80.0))
                            .column(Column::remainder())
                            .header(22.0, |mut h| {
                                for t in ["File", "Size", "Modified", "Age", "Checksum"] {
                                    h.col(|ui| {
                                        ui.strong(t);
                                    });
                                }
                            })
                            .body(|body| {
                                body.rows(22.0, o.backups.len(), |mut row| {
                                    let b = &o.backups[row.index()];
                                    row.col(|ui| {
                                        ui.label(egui::RichText::new(&b.file).monospace());
                                    });
                                    row.col(|ui| {
                                        ui.label(widgets::size(b.size_bytes));
                                    });
                                    row.col(|ui| {
                                        ui.label(widgets::when(&b.modified));
                                    });
                                    row.col(|ui| {
                                        ui.label(widgets::age(b.age_seconds));
                                    });
                                    row.col(|ui| {
                                        badge(ui, b.checksum_present, "yes", "missing");
                                    });
                                });
                            });
                    }
                    if let Some(id) = self.dcs.job.clone() {
                        ui.add_space(6.0);
                        ui.strong("Backup job");
                        self.ui_job_output(ui, &id, 220.0);
                    }
                } else if !self.dcs.loading {
                    ui.label("No data yet.");
                }

                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.strong("POSIX audit (adposix audit)");
                    if ui
                        .add_enabled(!self.dcs.audit_loading, egui::Button::new("Run audit"))
                        .clicked()
                    {
                        run_audit = true;
                    }
                    if self.dcs.audit_loading {
                        ui.spinner();
                    }
                });
                ui.add_space(10.0);
                self.ui_backups(ui, can_write);

                if let Some(a) = &self.dcs.audit {
                    badge(ui, a.ok, "no problems found", "problems found");
                    for p in &a.problems {
                        ui.colored_label(ERROR, p);
                    }
                    if !a.outside_range.is_empty() {
                        ui.label(format!(
                            "IDs outside the managed range: {}",
                            a.outside_range.join(", ")
                        ));
                    }
                    egui::CollapsingHeader::new("raw report")
                        .default_open(false)
                        .show(ui, |ui| {
                            widgets::mono_block(ui, "audit-raw", &a.raw, 300.0);
                        });
                }
            });

        if run_backup {
            if let Some(c) = self.client() {
                self.spawn(async move {
                    Msg::JobStarted {
                        origin: Origin::Dcs,
                        result: c.backup().await,
                    }
                });
            }
        }
        if run_audit {
            if let Some(c) = self.client() {
                self.dcs.audit_loading = true;
                self.spawn(async move { Msg::PosixAudit(c.posix_audit().await) });
            }
        }
    }
}
