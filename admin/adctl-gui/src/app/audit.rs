//! Audit log viewer.

use adctl_core::*;
use egui_extras::{Column, TableBuilder};

use super::widgets::{self, ERROR, OK};
use super::{App, Msg};

pub struct AuditState {
    pub list: Option<Vec<AuditEntry>>,
    pub loading: bool,
    pub error: Option<String>,
    pub limit: usize,
    pub filter: String,
}

impl Default for AuditState {
    fn default() -> Self {
        AuditState {
            list: None,
            loading: false,
            error: None,
            limit: 200,
            filter: String::new(),
        }
    }
}

impl App {
    pub fn load_audit(&mut self) {
        let Some(c) = self.client() else { return };
        self.audit.loading = true;
        let limit = self.audit.limit;
        self.spawn(async move { Msg::Audit(c.audit(limit).await) });
    }

    pub fn on_audit(&mut self, res: Result<Vec<AuditEntry>, adctl_gui::Error>) {
        self.audit.loading = false;
        match res {
            Ok(mut list) => {
                list.sort_by_key(|a| std::cmp::Reverse(a.ts));
                self.audit.list = Some(list);
                self.audit.error = None;
            }
            Err(e) => {
                self.audit.error = Some(e.to_string());
                self.report("loading audit log", &e);
            }
        }
    }

    pub fn ui_audit(&mut self, ui: &mut egui::Ui) {
        if widgets::header(ui, "Audit log", self.audit.loading) {
            self.load_audit();
        }
        widgets::error_line(ui, &self.audit.error);
        ui.horizontal(|ui| {
            ui.label("Entries");
            ui.add(
                egui::DragValue::new(&mut self.audit.limit)
                    .range(10..=5000)
                    .speed(10),
            );
            ui.label("Filter");
            ui.add(egui::TextEdit::singleline(&mut self.audit.filter).desired_width(200.0));
        });
        let filter = self.audit.filter.to_lowercase();
        if let Some(list) = &self.audit.list {
            let rows: Vec<&AuditEntry> = list
                .iter()
                .filter(|a| {
                    filter.is_empty()
                        || a.user.to_lowercase().contains(&filter)
                        || a.action.to_lowercase().contains(&filter)
                        || a.target.to_lowercase().contains(&filter)
                        || a.detail.to_lowercase().contains(&filter)
                })
                .collect();
            egui::ScrollArea::both()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    TableBuilder::new(ui)
                        .striped(true)
                        .resizable(true)
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                        .column(Column::auto().at_least(150.0))
                        .column(Column::auto().at_least(60.0))
                        .column(Column::auto().at_least(100.0))
                        .column(Column::auto().at_least(120.0))
                        .column(Column::auto().at_least(120.0))
                        .column(Column::auto().at_least(50.0))
                        .column(Column::remainder().at_least(200.0))
                        .header(22.0, |mut h| {
                            for t in ["Time", "User", "IP", "Action", "Target", "Result", "Detail"]
                            {
                                h.col(|ui| {
                                    ui.strong(t);
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(22.0, rows.len(), |mut row| {
                                let a = rows[row.index()];
                                row.col(|ui| {
                                    ui.label(widgets::when(&a.ts));
                                });
                                row.col(|ui| {
                                    ui.label(&a.user);
                                });
                                row.col(|ui| {
                                    ui.label(&a.ip);
                                });
                                row.col(|ui| {
                                    ui.label(&a.action);
                                });
                                row.col(|ui| {
                                    ui.label(&a.target);
                                });
                                row.col(|ui| {
                                    let color = if a.result == "ok" { OK } else { ERROR };
                                    ui.colored_label(color, &a.result);
                                });
                                row.col(|ui| {
                                    ui.label(&a.detail).on_hover_text(&a.detail);
                                });
                            });
                        });
                });
        } else if !self.audit.loading {
            ui.label("No data yet.");
        }
    }
}
