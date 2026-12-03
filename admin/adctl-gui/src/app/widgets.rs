//! Small shared UI helpers.

use chrono::{DateTime, Utc};
use egui::Color32;

pub const ERROR: Color32 = Color32::from_rgb(255, 110, 110);
pub const WARN: Color32 = Color32::from_rgb(255, 200, 90);
pub const OK: Color32 = Color32::from_rgb(120, 220, 130);
pub const MUTED: Color32 = Color32::from_rgb(160, 160, 160);

pub fn badge(ui: &mut egui::Ui, ok: bool, yes: &str, no: &str) {
    if ok {
        ui.colored_label(OK, yes);
    } else {
        ui.colored_label(ERROR, no);
    }
}

pub fn opt_badge(ui: &mut egui::Ui, v: Option<bool>, yes: &str, no: &str, unknown: &str) {
    match v {
        Some(true) => ui.colored_label(OK, yes),
        Some(false) => ui.colored_label(ERROR, no),
        None => ui.colored_label(MUTED, unknown),
    };
}

pub fn when(t: &DateTime<Utc>) -> String {
    t.with_timezone(&chrono::Local)
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

pub fn age(seconds: i64) -> String {
    let s = seconds.max(0);
    if s < 60 {
        format!("{s}s")
    } else if s < 3600 {
        format!("{}m", s / 60)
    } else if s < 86400 {
        format!("{}h {}m", s / 3600, (s % 3600) / 60)
    } else {
        format!("{}d {}h", s / 86400, (s % 86400) / 3600)
    }
}

pub fn size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// Read-only monospace block with its own scroll area.
pub fn mono_block(ui: &mut egui::Ui, id: &str, text: &str, max_height: f32) {
    egui::ScrollArea::vertical()
        .id_salt(id)
        .max_height(max_height)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            ui.add(
                egui::TextEdit::multiline(&mut text.to_string())
                    .font(egui::TextStyle::Monospace)
                    .desired_width(f32::INFINITY)
                    .interactive(false),
            );
        });
}

/// Heading line with a refresh button on the right; returns true when clicked.
pub fn header(ui: &mut egui::Ui, title: &str, loading: bool) -> bool {
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.heading(title);
        if loading {
            ui.spinner();
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui
                .add_enabled(!loading, egui::Button::new("Refresh"))
                .clicked()
            {
                clicked = true;
            }
        });
    });
    clicked
}

pub fn error_line(ui: &mut egui::Ui, err: &Option<String>) {
    if let Some(e) = err {
        ui.colored_label(ERROR, e);
    }
}

pub fn status_color(s: adctl_core::JobStatus) -> Color32 {
    match s {
        adctl_core::JobStatus::Running => WARN,
        adctl_core::JobStatus::Succeeded => OK,
        adctl_core::JobStatus::Failed => ERROR,
    }
}

pub fn status_text_color(s: &str) -> Color32 {
    match s {
        "running" => WARN,
        "succeeded" => OK,
        "failed" => ERROR,
        _ => MUTED,
    }
}
