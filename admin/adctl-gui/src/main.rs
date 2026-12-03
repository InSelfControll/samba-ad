//! `adctl-gui`: native desktop admin for the Samba AD lab, on adctl-server's
//! `/api/v1` JSON API. See `docs/admin-app.md` (GUI section).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;

use std::path::PathBuf;

/// Command-line / environment options.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Server URL pre-filled in the connect dialog (`--url`, `ADCTL_GUI_URL`).
    pub url: Option<String>,
    /// User name pre-filled in the connect dialog (`--user`, `ADCTL_GUI_USER`).
    pub user: Option<String>,
    /// Unattended run for the visual test: log in with the password read
    /// from `ADCTL_GUI_PASSWORD_FILE`, walk every screen, save PNGs to
    /// `ADCTL_GUI_SCREENSHOT_DIR` and exit (`--autopilot`).
    pub autopilot: Option<app::autopilot::Config>,
}

fn usage() -> ! {
    eprintln!(
        "usage: adctl-gui [--url https://host:8443] [--user NAME] [--autopilot]\n\
         \n\
         Environment: ADCTL_GUI_URL, ADCTL_GUI_USER, ADCTL_GUI_CONFIG_DIR (pins.json location)\n\
         Autopilot (visual test): ADCTL_GUI_PASSWORD_FILE, ADCTL_GUI_SCREENSHOT_DIR,\n\
         ADCTL_GUI_TRUST_FIRST=1 (accept the server certificate on first contact)"
    );
    std::process::exit(2)
}

fn parse_options() -> Options {
    let mut opts = Options {
        url: std::env::var("ADCTL_GUI_URL")
            .ok()
            .filter(|s| !s.is_empty()),
        user: std::env::var("ADCTL_GUI_USER")
            .ok()
            .filter(|s| !s.is_empty()),
        autopilot: None,
    };
    let mut autopilot = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--url" => opts.url = args.next().or_else(|| usage()),
            "--user" => opts.user = args.next().or_else(|| usage()),
            "--autopilot" => autopilot = true,
            "-h" | "--help" => usage(),
            _ => usage(),
        }
    }
    if autopilot {
        let password_file = std::env::var_os("ADCTL_GUI_PASSWORD_FILE")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                eprintln!("--autopilot needs ADCTL_GUI_PASSWORD_FILE");
                std::process::exit(2)
            });
        let dir = std::env::var_os("ADCTL_GUI_SCREENSHOT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("screenshots"));
        let (Some(url), Some(user)) = (opts.url.clone(), opts.user.clone()) else {
            eprintln!("--autopilot needs --url/ADCTL_GUI_URL and --user/ADCTL_GUI_USER");
            std::process::exit(2)
        };
        opts.autopilot = Some(app::autopilot::Config {
            url,
            user,
            password_file,
            dir,
            trust_first: std::env::var("ADCTL_GUI_TRUST_FIRST").is_ok_and(|v| v == "1"),
        });
    }
    opts
}

fn main() -> eframe::Result {
    let opts = parse_options();
    let native = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("adctl")
            .with_inner_size([1280.0, 820.0])
            .with_min_inner_size([900.0, 600.0]),
        ..Default::default()
    };
    eframe::run_native(
        "adctl-gui",
        native,
        Box::new(move |cc| Ok(Box::new(app::App::new(cc, opts)))),
    )
}
