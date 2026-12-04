//! Backups section of the DCs tab: status, encryption key (generate with a
//! one-time private-key save, or import a public key), off-host target with
//! connection test, retention and schedule, verify.

use std::path::PathBuf;

use adctl_core::*;

use super::widgets::{ERROR, MUTED, OK, WARN};
use super::{App, Msg, Origin};

#[derive(Default)]
pub struct BackupsState {
    pub settings: Option<BackupSettings>,
    pub loading: bool,
    pub busy: bool,
    pub target: String,
    pub keep_local: String,
    pub schedule_time: String,
    pub schedule_enabled: bool,
    pub passphrase: String,
    pub passphrase2: String,
    pub public_key: String,
    /// Generated key waiting for its one-time save.
    pub generated: Option<KeyGenerated>,
    pub key_saved_to: Option<PathBuf>,
    pub test_result: Option<TestConnectionResult>,
    pub form_synced: bool,
}

impl App {
    pub fn load_backups(&mut self) {
        let Some(c) = self.client() else { return };
        self.backups.loading = true;
        self.spawn(async move { Msg::Backups(Box::new(c.backups().await)) });
    }

    pub fn on_backups(&mut self, res: Result<BackupSettings, adctl_gui::Error>) {
        self.backups.loading = false;
        self.backups.busy = false;
        match res {
            Ok(s) => {
                if !self.backups.form_synced {
                    self.backups.target = s.offhost_target.clone();
                    self.backups.keep_local = s.keep_local.to_string();
                    self.backups.schedule_time = s.schedule_time.clone();
                    self.backups.schedule_enabled = s.schedule_enabled;
                    self.backups.form_synced = true;
                }
                self.backups.settings = Some(s);
            }
            Err(e) => self.report("loading backup settings", &e),
        }
    }

    pub fn on_key_generated(&mut self, res: Result<KeyGenerated, adctl_gui::Error>) {
        self.backups.busy = false;
        self.backups.passphrase.clear();
        self.backups.passphrase2.clear();
        match res {
            Ok(k) => {
                self.set_info(format!(
                    "backup key {} generated; save the private key now (offered once)",
                    k.fingerprint
                ));
                self.backups.key_saved_to = None;
                self.backups.generated = Some(k);
                self.load_backups();
            }
            Err(e) => self.report("generating the backup key", &e),
        }
    }

    pub fn on_key_downloaded(&mut self, res: Result<(String, Vec<u8>), adctl_gui::Error>) {
        self.backups.busy = false;
        match res {
            Ok((name, data)) => {
                let path = super::windows::write_private_in_downloads(&name, &data);
                match path {
                    Ok(p) => {
                        self.set_info(format!(
                            "private key saved to {} (0600): move it and the passphrase off-host",
                            p.display()
                        ));
                        self.backups.key_saved_to = Some(p);
                    }
                    Err(e) => self.set_error(format!(
                        "private key fetched but could not be saved: {e} (the one-time download is spent; generate a new key)"
                    )),
                }
            }
            Err(e) => self.report("downloading the private key", &e),
        }
    }

    pub fn on_key_imported(&mut self, res: Result<KeyImported, adctl_gui::Error>) {
        self.backups.busy = false;
        match res {
            Ok(k) => {
                self.set_info(format!("public key {} ({}) imported", k.fingerprint, k.uid));
                self.backups.public_key.clear();
                self.load_backups();
            }
            Err(e) => self.report("importing the public key", &e),
        }
    }

    pub fn on_connection_test(&mut self, res: Result<TestConnectionResult, adctl_gui::Error>) {
        self.backups.busy = false;
        match res {
            Ok(r) => {
                if r.ok {
                    self.set_info(format!("connection test ok: {}", r.detail));
                } else {
                    self.set_error(format!("connection test failed: {}", r.detail));
                }
                self.backups.test_result = Some(r);
            }
            Err(e) => self.report("connection test", &e),
        }
    }

    pub fn ui_backups(&mut self, ui: &mut egui::Ui, can_write: bool) {
        ui.horizontal(|ui| {
            ui.strong("Backup settings");
            if ui.small_button("refresh").clicked() {
                self.backups.form_synced = false;
                self.load_backups();
            }
            if self.backups.loading || self.backups.busy {
                ui.spinner();
            }
        });
        let Some(s) = self.backups.settings.clone() else {
            return;
        };
        for w in &s.warnings {
            ui.colored_label(WARN, w);
        }
        egui::Grid::new("backup_status")
            .num_columns(2)
            .spacing([10.0, 4.0])
            .show(ui, |ui| {
                ui.label("Encryption key");
                if s.configured {
                    ui.colored_label(OK, format!("{} — {}", s.recipient, s.recipient_uid));
                } else {
                    ui.colored_label(ERROR, "none (backups cannot run)");
                }
                ui.end_row();
                ui.label("Off-host copy");
                if s.offhost_target.is_empty() {
                    ui.colored_label(WARN, "local only");
                } else {
                    ui.label(egui::RichText::new(&s.offhost_target).monospace());
                }
                ui.end_row();
                ui.label("Schedule");
                if !s.timer.installed {
                    ui.colored_label(MUTED, "no timer on this host");
                } else if s.timer.enabled {
                    ui.colored_label(
                        OK,
                        format!("daily at {} (next {})", s.schedule_time, s.timer.next_run),
                    );
                } else {
                    ui.colored_label(WARN, "off");
                }
                ui.end_row();
                ui.label("Last run");
                match &s.last_run {
                    Some(r) => {
                        let c = if r.status == "ok" { OK } else { ERROR };
                        ui.colored_label(
                            c,
                            format!("{} {} {} {}", r.status, r.finished, r.bundle, r.offhost),
                        );
                    }
                    None => {
                        ui.colored_label(MUTED, "none recorded");
                    }
                }
                ui.end_row();
            });
        if !can_write {
            return;
        }
        let mut action: Option<Action> = None;

        egui::CollapsingHeader::new("Encryption key")
            .id_salt("bk_key")
            .default_open(!s.configured)
            .show(ui, |ui| {
                ui.label("Generate a key pair: the private key is offered once; keep it off-host.");
                let b = &mut self.backups;
                egui::Grid::new("bk_gen").num_columns(2).show(ui, |ui| {
                    ui.label("Passphrase (≥ 12)");
                    ui.add(egui::TextEdit::singleline(&mut b.passphrase).password(true));
                    ui.end_row();
                    ui.label("Passphrase (again)");
                    ui.add(egui::TextEdit::singleline(&mut b.passphrase2).password(true));
                    ui.end_row();
                });
                let ok = b.passphrase.chars().count() >= 12 && b.passphrase == b.passphrase2;
                if ui
                    .add_enabled(ok && !b.busy, egui::Button::new("Generate key"))
                    .clicked()
                {
                    action = Some(Action::Generate);
                }
                if let Some(k) = &b.generated {
                    ui.separator();
                    ui.strong(format!("key {} generated", k.fingerprint));
                    match &b.key_saved_to {
                        Some(p) => {
                            ui.colored_label(OK, format!("private key saved to {}", p.display()));
                        }
                        None => {
                            ui.colored_label(WARN, "Save the private key now: this works exactly once and the server forgets it.");
                            if ui
                                .add_enabled(!b.busy, egui::Button::new("Save private key to Downloads"))
                                .clicked()
                            {
                                action = Some(Action::Download(k.download_token.clone(), k.fingerprint.clone()));
                            }
                        }
                    }
                }
                ui.separator();
                ui.label("Or paste your own armored public key:");
                ui.add(
                    egui::TextEdit::multiline(&mut b.public_key)
                        .desired_rows(4)
                        .desired_width(f32::INFINITY)
                        .hint_text("-----BEGIN PGP PUBLIC KEY BLOCK-----"),
                );
                if ui
                    .add_enabled(
                        b.public_key.contains("PUBLIC KEY BLOCK") && !b.busy,
                        egui::Button::new("Import public key"),
                    )
                    .clicked()
                {
                    action = Some(Action::Import);
                }
            });

        egui::CollapsingHeader::new("Off-host copy, retention, schedule")
            .id_salt("bk_target")
            .default_open(s.configured && s.offhost_target.is_empty())
            .show(ui, |ui| {
                let b = &mut self.backups;
                egui::Grid::new("bk_settings")
                    .num_columns(2)
                    .show(ui, |ui| {
                        ui.label("Target [user@]host:/path (empty = local only)");
                        ui.add(egui::TextEdit::singleline(&mut b.target).desired_width(320.0));
                        ui.end_row();
                        ui.label("Keep N local bundles");
                        ui.add(egui::TextEdit::singleline(&mut b.keep_local).desired_width(60.0));
                        ui.end_row();
                        ui.label("Daily time (UTC, HH:MM)");
                        ui.add_enabled(
                            s.timer.installed,
                            egui::TextEdit::singleline(&mut b.schedule_time).desired_width(60.0),
                        );
                        ui.end_row();
                        ui.label("Run every day");
                        ui.add_enabled(
                            s.timer.installed,
                            egui::Checkbox::new(&mut b.schedule_enabled, ""),
                        );
                        ui.end_row();
                    });
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!b.busy, egui::Button::new("Save settings"))
                        .clicked()
                    {
                        action = Some(Action::Save);
                    }
                    if ui
                        .add_enabled(
                            !b.busy && !b.target.trim().is_empty(),
                            egui::Button::new("Test connection"),
                        )
                        .clicked()
                    {
                        action = Some(Action::Test);
                    }
                    if ui
                        .add_enabled(
                            !b.busy && s.latest_backup.is_some() && s.configured,
                            egui::Button::new("Verify newest bundle"),
                        )
                        .clicked()
                    {
                        action = Some(Action::Verify);
                    }
                });
                if let Some(r) = &b.test_result {
                    ui.colored_label(if r.ok { OK } else { ERROR }, &r.detail);
                    for f in &r.pinned_fingerprints {
                        ui.colored_label(WARN, format!("host key pinned on first use: {f}"));
                    }
                }
                ui.label("adctl's SSH public key (authorize on the target, e.g. with rrsync):");
                ui.label(egui::RichText::new(&s.ssh_public_key).monospace().small());
            });

        if let Some(a) = action {
            let Some(c) = self.client() else { return };
            self.backups.busy = true;
            match a {
                Action::Generate => {
                    let req = GenerateKeyRequest {
                        passphrase: self.backups.passphrase.clone(),
                        passphrase_confirm: self.backups.passphrase2.clone(),
                    };
                    self.spawn(async move {
                        Msg::KeyGenerated(Box::new(c.backups_generate_key(&req).await))
                    });
                }
                Action::Download(token, fpr) => {
                    let realm = s.recipient_uid.clone();
                    self.spawn(async move {
                        let short = &fpr[fpr.len().saturating_sub(8)..];
                        let _ = realm;
                        Msg::KeyDownloaded(
                            c.backups_download_key(&token)
                                .await
                                .map(|d| (format!("adctl-backup-key-{short}.asc"), d)),
                        )
                    });
                }
                Action::Import => {
                    let req = ImportKeyRequest {
                        public_key: self.backups.public_key.clone(),
                    };
                    self.spawn(async move { Msg::KeyImported(c.backups_import_key(&req).await) });
                }
                Action::Save => {
                    let keep = self.backups.keep_local.trim().parse().unwrap_or(0);
                    let req = UpdateBackupSettingsRequest {
                        offhost_target: self.backups.target.trim().to_string(),
                        keep_local: keep,
                        schedule_time: self.backups.schedule_time.trim().to_string(),
                        schedule_enabled: self.backups.schedule_enabled,
                    };
                    self.spawn(async move { Msg::Backups(Box::new(c.backups_update(&req).await)) });
                }
                Action::Test => {
                    let t = self.backups.target.trim().to_string();
                    self.spawn(
                        async move { Msg::ConnectionTest(c.backups_test_connection(&t).await) },
                    );
                }
                Action::Verify => {
                    self.backups.busy = false;
                    self.spawn(async move {
                        Msg::JobStarted {
                            origin: Origin::Dcs,
                            result: c.backups_verify().await,
                        }
                    });
                }
            }
        }
    }
}

enum Action {
    Generate,
    Download(String, String),
    Import,
    Save,
    Test,
    Verify,
}
