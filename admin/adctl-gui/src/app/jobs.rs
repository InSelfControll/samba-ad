//! Jobs: history list and live output over SSE. The output store is shared
//! with the Policy, Servers and DCs screens, which show "their" job inline.

use std::collections::HashMap;

use adctl_core::*;
use egui_extras::{Column, TableBuilder};

use super::widgets::{self, status_color, status_text_color, MUTED};
use super::{App, Msg, Origin};

#[derive(Default)]
pub struct JobOutput {
    pub lines: Vec<String>,
    /// Final status from the `done` event.
    pub status: Option<String>,
    pub streaming: bool,
    pub error: Option<String>,
}

#[derive(Default)]
pub struct JobsState {
    pub list: Option<Vec<JobSummary>>,
    pub loading: bool,
    pub error: Option<String>,
    pub selected: Option<String>,
    pub outputs: HashMap<String, JobOutput>,
}

impl App {
    pub fn load_jobs(&mut self) {
        let Some(c) = self.client() else { return };
        self.jobs.loading = true;
        self.spawn(async move { Msg::Jobs(c.jobs().await) });
    }

    pub fn on_jobs(&mut self, res: Result<Vec<JobSummary>, adctl_gui::Error>) {
        self.jobs.loading = false;
        match res {
            Ok(mut list) => {
                list.sort_by_key(|a| std::cmp::Reverse(a.started_at));
                if self.jobs.selected.is_none() {
                    if let Some(j) = list.first() {
                        self.watch_job(&j.id.clone());
                        self.jobs.selected = Some(j.id.clone());
                    }
                }
                self.jobs.list = Some(list);
                self.jobs.error = None;
            }
            Err(e) => {
                self.jobs.error = Some(e.to_string());
                self.report("loading jobs", &e);
            }
        }
    }

    /// Subscribes to a job's SSE stream (replay + live) unless already done.
    pub fn watch_job(&mut self, id: &str) {
        let Some(c) = self.client() else { return };
        let out = self.jobs.outputs.entry(id.to_string()).or_default();
        if out.streaming || out.status.is_some() {
            return;
        }
        out.lines.clear();
        out.streaming = true;
        out.error = None;
        let id = id.to_string();
        self.worker.spawn_streaming(move |em| async move {
            let id2 = id.clone();
            let em2 = em.clone();
            let res = c
                .stream_job(&id, move |ev| match ev.event.as_str() {
                    "line" => em2.send(Msg::JobLine {
                        id: id2.clone(),
                        line: ev.data,
                    }),
                    "done" => em2.send(Msg::JobDone {
                        id: id2.clone(),
                        status: ev.data,
                    }),
                    _ => {}
                })
                .await;
            em.send(Msg::JobStreamEnded {
                id,
                error: res.err().map(|e| e.to_string()),
            });
        });
    }

    pub fn on_job_line(&mut self, id: &str, line: String) {
        self.jobs
            .outputs
            .entry(id.to_string())
            .or_default()
            .lines
            .push(line);
    }

    pub fn on_job_done(&mut self, id: &str, status: String) {
        let out = self.jobs.outputs.entry(id.to_string()).or_default();
        out.status = Some(status.clone());
        // keep the history list in sync without another round trip
        if let Some(list) = self.jobs.list.as_mut() {
            if let Some(j) = list.iter_mut().find(|j| j.id == id) {
                j.status = match status.as_str() {
                    "succeeded" => JobStatus::Succeeded,
                    "failed" => JobStatus::Failed,
                    _ => JobStatus::Running,
                };
                if j.finished_at.is_none() && j.status != JobStatus::Running {
                    j.finished_at = Some(chrono::Utc::now());
                }
            }
        }
        if self.servers.job.as_deref() == Some(id) {
            self.load_hosts();
        }
        if self.dcs.job.as_deref() == Some(id) {
            self.load_dcs();
        }
    }

    pub fn on_job_stream_ended(&mut self, id: &str, error: Option<String>) {
        let out = self.jobs.outputs.entry(id.to_string()).or_default();
        out.streaming = false;
        if let Some(e) = error {
            out.error = Some(e.clone());
            self.set_error(format!("job output stream {id}: {e}"));
        } else if out.status.is_none() {
            out.error = Some("stream ended without a final status".into());
        }
    }

    pub fn on_job_started(&mut self, origin: Origin, result: Result<JobSummary, adctl_gui::Error>) {
        match result {
            Ok(job) => {
                self.set_info(format!("started {}: {}", job.kind.as_str(), job.title));
                let id = job.id.clone();
                match origin {
                    Origin::Policy => self.policy.job = Some(id.clone()),
                    Origin::Servers => self.servers.job = Some(id.clone()),
                    Origin::Dcs => self.dcs.job = Some(id.clone()),
                    Origin::Users => self.users.job = Some(id.clone()),
                }
                self.jobs.selected = Some(id.clone());
                if let Some(list) = self.jobs.list.as_mut() {
                    list.insert(0, job);
                }
                self.watch_job(&id);
            }
            Err(e) => self.report("starting job", &e),
        }
    }

    /// Streamed output of one job, with status line. Used by several screens.
    pub fn ui_job_output(&mut self, ui: &mut egui::Ui, id: &str, max_height: f32) {
        let Some(out) = self.jobs.outputs.get(id) else {
            ui.label(egui::RichText::new("no output").color(MUTED));
            return;
        };
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(id).monospace().small());
            match &out.status {
                Some(s) => {
                    ui.colored_label(status_text_color(s), s);
                }
                None if out.streaming => {
                    ui.spinner();
                    ui.colored_label(widgets::WARN, "running");
                }
                None => {
                    ui.colored_label(MUTED, "not streamed");
                }
            }
            ui.label(format!("{} lines", out.lines.len()));
            if let Some(e) = &out.error {
                ui.colored_label(widgets::ERROR, e);
            }
        });
        let text = out.lines.join("\n");
        egui::ScrollArea::vertical()
            .id_salt(("job_output", id))
            .max_height(max_height)
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut text.as_str())
                        .font(egui::TextStyle::Monospace)
                        .desired_width(f32::INFINITY)
                        .desired_rows(8),
                );
            });
    }

    pub fn ui_jobs(&mut self, ui: &mut egui::Ui) {
        if widgets::header(ui, "Jobs", self.jobs.loading) {
            self.load_jobs();
        }
        widgets::error_line(ui, &self.jobs.error);
        let selected = self.jobs.selected.clone();
        let mut new_selected: Option<String> = None;
        let avail = ui.available_height();
        egui::TopBottomPanel::top("jobs_list")
            .resizable(true)
            .default_height((avail * 0.45).max(120.0))
            .show_inside(ui, |ui| {
                if let Some(list) = &self.jobs.list {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            TableBuilder::new(ui)
                                .striped(true)
                                .resizable(true)
                                .sense(egui::Sense::click())
                                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                                .column(Column::auto().at_least(150.0))
                                .column(Column::auto().at_least(90.0))
                                .column(Column::auto().at_least(80.0))
                                .column(Column::auto().at_least(140.0))
                                .column(Column::auto().at_least(140.0))
                                .column(Column::auto().at_least(60.0))
                                .column(Column::auto().at_least(50.0))
                                .column(Column::remainder())
                                .header(22.0, |mut h| {
                                    for t in [
                                        "Started", "Kind", "Status", "Target", "Finished", "By",
                                        "Exit", "Title",
                                    ] {
                                        h.col(|ui| {
                                            ui.strong(t);
                                        });
                                    }
                                })
                                .body(|body| {
                                    body.rows(22.0, list.len(), |mut row| {
                                        let j = &list[row.index()];
                                        row.set_selected(
                                            selected.as_deref() == Some(j.id.as_str()),
                                        );
                                        row.col(|ui| {
                                            ui.label(widgets::when(&j.started_at));
                                        });
                                        row.col(|ui| {
                                            ui.label(j.kind.as_str());
                                        });
                                        row.col(|ui| {
                                            ui.colored_label(
                                                status_color(j.status),
                                                format!("{:?}", j.status).to_lowercase(),
                                            );
                                        });
                                        row.col(|ui| {
                                            ui.label(&j.target);
                                        });
                                        row.col(|ui| {
                                            ui.label(
                                                j.finished_at
                                                    .map(|t| widgets::when(&t))
                                                    .unwrap_or_default(),
                                            );
                                        });
                                        row.col(|ui| {
                                            ui.label(&j.started_by);
                                        });
                                        row.col(|ui| {
                                            ui.label(
                                                j.exit_code
                                                    .map(|c| c.to_string())
                                                    .unwrap_or_default(),
                                            );
                                        });
                                        row.col(|ui| {
                                            ui.label(&j.title);
                                        });
                                        if row.response().clicked() {
                                            new_selected = Some(j.id.clone());
                                        }
                                    });
                                });
                        });
                } else if !self.jobs.loading {
                    ui.label("No data yet.");
                }
            });
        if let Some(id) = new_selected {
            self.jobs.selected = Some(id.clone());
            self.watch_job(&id);
        }
        egui::CentralPanel::default().show_inside(ui, |ui| {
            if let Some(id) = self.jobs.selected.clone() {
                let h = ui.available_height() - 30.0;
                self.ui_job_output(ui, &id, h.max(100.0));
            } else {
                ui.label("Select a job to see its output.");
            }
        });
    }
}
