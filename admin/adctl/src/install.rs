//! `adctl install`: the ordered, idempotent steps that turn a rootful Podman
//! host into a Samba AD DC (+ the adctl web admin on the first DC).

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};

use crate::answers::Answers;
use crate::assets::{self, ImageAssets};
use crate::cmd;
use crate::fsutil;
use crate::layout;
use crate::preflight;
use crate::render::{self, DcVars};
use crate::secrets::Secrets;
use crate::seed;
use crate::ui;
use crate::{ansible_env, webapp};

pub struct Options {
    pub join: bool,
    /// Only the DC (no Ansible venv, no web admin). Default for `--join`.
    pub dc_only: bool,
    pub health_timeout: Duration,
}

/// Exit code of samba-dc-provision / dc-entrypoint when data already exists.
const RC_EXISTS: i32 = 66;

pub fn run(a: &Answers, secrets: &Secrets, opts: &Options) -> Result<()> {
    // the backup step may fill in the generated key's fingerprint
    let mut a = a.clone();
    let a = &mut a;
    let mode = if opts.join { "join" } else { "provision" };
    println!(
        "adctl install ({mode}) — realm {} · DC {} @ {} · data {}",
        a.realm,
        a.dc_fqdn(),
        a.dc_ip,
        a.data_root.display()
    );

    ui::step("Preflight (and host packages)");
    let (_os, python) = preflight::run(a, opts.join, !opts.dc_only)?;

    ui::step("DC image");
    let dc_image = image(a)?;

    if !opts.join {
        ui::step("Backup encryption key");
        crate::backup_setup::run(a, secrets)?;
    }

    ui::step("Units, environment files and admin scripts");
    let vars = DcVars::from_answers(a, &dc_image, opts.join);
    let existing = existing_domain(&a.data_root)?;
    if let Some(realm) = &existing {
        if !realm.eq_ignore_ascii_case(&a.realm) {
            bail!(
                "{} holds a DC of realm {realm}, but the answers say {}. Refusing to touch it.",
                a.data_root.display(),
                a.realm
            );
        }
    }
    let changed_units = files(a, &vars)?;

    ui::step(if opts.join {
        "Join the domain (one-shot container)"
    } else {
        "Provision the domain (one-shot container)"
    });
    match &existing {
        Some(realm) => ui::skip(&format!(
            "{} already holds a DC for {realm} (sam.ldb present): NOT re-provisioning",
            a.data_root.display()
        )),
        None => provision(a, secrets, mode)?,
    }

    ui::step("Start samba-dc.service and wait for readiness");
    // Re-run/upgrade path: an existing DC whose unit changed (new image
    // digest, options) is restarted so the change actually applies.
    start_dc(a, opts.health_timeout, changed_units && existing.is_some())?;

    if !opts.join {
        ui::step("Seed identities (ID range, groups, join account, first admin)");
        seed::id_range(a)?;
        seed::groups()?;
        seed::join_account(a)?;
        if !opts.dc_only {
            seed::admin_user(a, secrets)?;
        }
    }

    if opts.dc_only {
        ui::step("Save answers and install the adctl binary");
        // `adctl status` / `adctl uninstall` must work on a DC-only host too
        webapp::install_binary()?;
    } else {
        ui::step("Ansible control node (venv, repository, inventory)");
        ansible_env::venv(python.as_deref().unwrap_or("python3"), &a.ansible_core_spec)?;
        ansible_env::repo(a, &dc_image)?;
        ansible_env::verify()?;

        ui::step("adctl web admin service");
        webapp::install(a)?;
    }
    fsutil::ensure_dir(Path::new(layout::ETC), 0o700)?;
    a.save(&layout::answers_file())?;
    ui::ok(&format!(
        "answers saved to {} (no passwords)",
        layout::answers_file().display()
    ));

    summary(a, opts);
    Ok(())
}

/// Realm of the DC already stored in `data_root`, if any.
pub fn existing_domain(data_root: &Path) -> Result<Option<String>> {
    let sam = layout::sam_ldb(data_root);
    let conf = layout::smb_conf(data_root);
    if !sam.exists() && !conf.exists() {
        return Ok(None);
    }
    if !(sam.exists() && conf.exists()) {
        bail!(
            "{} holds PARTIAL DC state ({} or {} missing). Refusing to continue; inspect or move it away.",
            data_root.display(),
            sam.display(),
            conf.display()
        );
    }
    let text = std::fs::read_to_string(&conf)?;
    let realm = text
        .lines()
        .map(str::trim)
        .find_map(|l| {
            l.strip_prefix("realm")
                .map(|r| r.trim_start_matches([' ', '\t', '=']).trim().to_string())
        })
        .unwrap_or_else(|| "(unknown realm)".into());
    Ok(Some(realm))
}

/// Build the pinned image from the embedded Containerfile (or pull the given
/// digest) and return the reference to put into the Quadlet (by digest).
fn image(a: &Answers) -> Result<String> {
    if let Some(reference) = &a.image {
        if !image_exists(reference)? {
            cmd::stream_ok(&["podman", "pull", reference], None)?;
            ui::changed(&format!("pulled {reference}"));
        } else {
            ui::ok(&format!("{reference} present"));
        }
        return Ok(reference.clone());
    }
    let name = assets::version("IMAGE_NAME")?;
    let tag = assets::version("IMAGE_TAG")?;
    let tagged = format!("{name}:{tag}");
    if image_exists(&tagged)? {
        ui::ok(&format!("{tagged} present (not rebuilt)"));
    } else {
        let dir = tempfile::Builder::new().prefix("adctl-image-").tempdir()?;
        assets::extract::<ImageAssets>(dir.path(), &["bin/"], &[])?;
        let ctx = dir.path().to_string_lossy().into_owned();
        let file = dir
            .path()
            .join("Containerfile")
            .to_string_lossy()
            .into_owned();
        let v = |k: &str| assets::version(k);
        let args = [
            format!("BASE_IMAGE={}", v("BASE_IMAGE")?),
            format!("BASE_DIGEST={}", v("BASE_DIGEST")?),
            format!("SAMBA_VERSION={}", v("SAMBA_VERSION")?),
            format!("CHRONY_VERSION={}", v("CHRONY_VERSION")?),
            format!("KRB5_VERSION={}", v("KRB5_VERSION")?),
        ];
        let labels = [
            format!("org.opencontainers.image.base.name={}", v("BASE_IMAGE")?),
            format!("org.opencontainers.image.base.digest={}", v("BASE_DIGEST")?),
            format!("org.opencontainers.image.version={tag}"),
        ];
        // identical to image/build.sh
        let mut argv = vec!["podman", "build", "--pull=missing"];
        for a in &args {
            argv.extend(["--build-arg", a.as_str()]);
        }
        for l in &labels {
            argv.extend(["--label", l.as_str()]);
        }
        argv.extend(["-t", &tagged, "-f", &file, &ctx]);
        ui::info(&format!(
            "building {tagged} (Samba {}, this takes a few minutes)",
            v("SAMBA_VERSION")?
        ));
        cmd::stream_ok(&argv, None)?;
        ui::changed(&format!("built {tagged}"));
    }
    let digest = cmd::check(
        &[
            "podman",
            "image",
            "inspect",
            &tagged,
            "--format",
            "{{.Digest}}",
        ],
        None,
    )?
    .stdout
    .trim()
    .to_string();
    if !digest.starts_with("sha256:") {
        bail!("cannot determine the digest of {tagged}");
    }
    let by_digest = format!("{name}@{digest}");
    ui::ok(&format!("Quadlet references {by_digest}"));
    Ok(by_digest)
}

fn image_exists(reference: &str) -> Result<bool> {
    Ok(cmd::run(&["podman", "image", "exists", reference], None)?.success())
}

/// The persistent DC directories, same modes as the samba_dc_podman role.
/// `state/` (= /var/lib/samba in the container) must be
/// [`layout::STATE_DIR_MODE`]: SYSVOL is read as the requesting user. Returns
/// whether the state directory was created or its mode repaired, so a 0700
/// directory left by an earlier installer is reported as a change on re-run.
pub fn data_dirs(data_root: &Path) -> Result<bool> {
    fsutil::ensure_dir(data_root, layout::RESTRICTED_DIR_MODE)?;
    for d in ["etc", "backup"] {
        fsutil::ensure_dir(&data_root.join(d), layout::RESTRICTED_DIR_MODE)?;
    }
    let state = data_root.join("state");
    let before = if state.is_dir() {
        Some(fsutil::dir_mode(&state)?)
    } else {
        None
    };
    let changed = fsutil::ensure_dir_changed(&state, layout::STATE_DIR_MODE)?;
    match (changed, before) {
        (true, Some(old)) => ui::changed(&format!(
            "{} mode {old:04o} -> {:04o} (SYSVOL is read as the requesting user; 0700 denied every non-root principal and broke Group Policy)",
            state.display(),
            layout::STATE_DIR_MODE
        )),
        (true, None) => ui::changed(&format!(
            "{} created (mode {:04o})",
            state.display(),
            layout::STATE_DIR_MODE
        )),
        (false, _) => ui::ok(&format!(
            "{} mode {:04o}",
            state.display(),
            layout::STATE_DIR_MODE
        )),
    }
    Ok(changed)
}

/// Same files, same places, same modes as the samba_dc_podman role. Returns
/// whether a systemd unit changed (the running DC then needs a restart).
fn files(a: &Answers, vars: &DcVars) -> Result<bool> {
    data_dirs(&a.data_root)?;
    fsutil::ensure_dir(Path::new(layout::SAMBA_ETC), layout::RESTRICTED_DIR_MODE)?;
    fsutil::ensure_dir(Path::new(layout::QUADLET_DIR), 0o755)?;
    let mut changed_units = false;
    for (name, text) in render::render_all(vars)? {
        let (path, mode) = match name {
            "samba-dc.network" | "samba-dc.container" => {
                (Path::new(layout::QUADLET_DIR).join(name), 0o644)
            }
            "samba-dc-backup.service" | "samba-dc-backup.timer" => {
                (Path::new(layout::SYSTEMD_DIR).join(name), 0o644)
            }
            "dc.env" | "backup.env" => (Path::new(layout::SAMBA_ETC).join(name), 0o600),
            _ => unreachable!(),
        };
        let c = fsutil::write_if_changed(&path, text.as_bytes(), mode)?;
        if c && mode == 0o644 {
            changed_units = true;
        }
        ui::changed_or_ok(c, &path.display().to_string());
    }
    for (src, dest) in [
        ("dc-provision.sh", "samba-dc-provision"),
        ("dc-backup.sh", "samba-dc-backup"),
        ("dc-restore-test.sh", "samba-dc-restore-test"),
        ("sysvol-sync.sh", "samba-dc-sysvol-sync"),
    ] {
        let text = assets::podman_file(src)?;
        let path = Path::new(layout::SBIN).join(dest);
        let c = fsutil::write_if_changed(&path, text.as_bytes(), 0o755)?;
        ui::changed_or_ok(c, &path.display().to_string());
    }
    if changed_units {
        cmd::check(&["systemctl", "daemon-reload"], None)?;
        ui::changed("systemctl daemon-reload");
        if cmd::unit_active("samba-dc.service") {
            ui::info("samba-dc.service is running with the previous unit (image/options); it is restarted in the start step");
        }
    }
    // Quadlet must have produced the units
    let out = cmd::run(
        &[
            "systemctl",
            "cat",
            "samba-dc.service",
            "samba-dc-network.service",
        ],
        None,
    )?;
    if !out.success() {
        bail!(
            "Quadlet did not generate samba-dc.service/samba-dc-network.service: {}",
            out.message()
        );
    }
    Ok(changed_units)
}

/// The explicit one-shot creation through the installed wrapper (it creates
/// the transient podman secret from stdin and removes it afterwards).
fn provision(a: &Answers, secrets: &Secrets, mode: &str) -> Result<()> {
    if cmd::unit_active("samba-dc.service") {
        bail!(
            "samba-dc.service is running but {} has no sam.ldb; stop it and inspect",
            a.data_root.display()
        );
    }
    let mut pw = secrets.admin_password(mode)?;
    pw.push('\n');
    let wrapper = format!("{}/samba-dc-provision", layout::SBIN);
    ui::info(&format!(
        "running {wrapper} {mode} (password via transient podman secret)"
    ));
    let rc = cmd::stream(&[&wrapper, mode], Some(pw.as_bytes()))?;
    match rc {
        Some(0) => {}
        Some(RC_EXISTS) => bail!("{wrapper} refused: {} already holds a DC (never re-provision an existing domain)", a.data_root.display()),
        Some(c) => bail!("{wrapper} {mode} failed (exit {c}); see the output above. The data directory may hold partial state: inspect {} before retrying", a.data_root.display()),
        None => bail!("{wrapper} killed"),
    }
    if !layout::sam_ldb(&a.data_root).exists() {
        bail!(
            "{mode} reported success but {} is missing",
            layout::sam_ldb(&a.data_root).display()
        );
    }
    ui::changed(&format!(
        "{mode} completed: {}",
        layout::sam_ldb(&a.data_root).display()
    ));
    Ok(())
}

fn start_dc(a: &Answers, timeout: Duration, restart: bool) -> Result<()> {
    if cmd::unit_active("samba-dc.service") {
        if restart {
            cmd::check(&["systemctl", "restart", "samba-dc.service"], None)
                .map_err(|e| anyhow!("{e}\n{}", journal("samba-dc.service")))?;
            ui::changed("samba-dc.service restarted (unit changed: new image/options now apply)");
        } else {
            ui::ok("samba-dc.service active");
        }
    } else {
        // Quadlet-generated units cannot be `enable`d; their [Install] section
        // makes them start at boot. `start` is all that is needed.
        cmd::check(&["systemctl", "start", "samba-dc.service"], None)
            .map_err(|e| anyhow!("{e}\n{}", journal("samba-dc.service")))?;
        ui::changed("samba-dc.service started (boot start via the Quadlet [Install] section)");
    }
    if !a.backup_gpg_recipient.is_empty() {
        if cmd::unit_enabled("samba-dc-backup.timer") && cmd::unit_active("samba-dc-backup.timer") {
            ui::ok("samba-dc-backup.timer active");
        } else {
            cmd::check(
                &["systemctl", "enable", "--now", "samba-dc-backup.timer"],
                None,
            )?;
            ui::changed("samba-dc-backup.timer enabled (daily encrypted backup)");
        }
        if a.backup_offhost_target.is_empty() {
            ui::info("backups stay on this host (no backup_offhost_target): configure an off-host copy in the web admin -> Backups");
        }
    } else {
        ui::skip("samba-dc-backup.timer not enabled: no backup key (backup_generate_key / backup_public_key_file / backup_gpg_recipient; or web admin -> Backups)");
    }
    let start = Instant::now();
    loop {
        let out = cmd::podman_exec(layout::CONTAINER, &["dc-health"], None)?;
        if out.success() {
            ui::ok(&format!(
                "dc-health: {} ({}s)",
                out.stdout.trim(),
                start.elapsed().as_secs()
            ));
            return Ok(());
        }
        if !cmd::unit_active("samba-dc.service") {
            bail!(
                "samba-dc.service stopped while waiting for readiness\n{}",
                journal("samba-dc.service")
            );
        }
        if start.elapsed() > timeout {
            bail!(
                "DC not ready after {timeout:?}: {}\n{}",
                out.message(),
                journal("samba-dc.service")
            );
        }
        std::thread::sleep(Duration::from_secs(3));
    }
}

fn journal(unit: &str) -> String {
    cmd::run(&["journalctl", "-u", unit, "--no-pager", "-n", "25"], None)
        .map(|o| o.stdout)
        .unwrap_or_default()
}

fn summary(a: &Answers, opts: &Options) {
    println!("\n==== adctl install: done ====");
    println!(
        "Domain      {} (NetBIOS {}), DC {} at {}",
        a.realm,
        a.netbios,
        a.dc_fqdn(),
        a.dc_ip
    );
    println!(
        "DC data     {}  (sam.ldb, SYSVOL, smb.conf; never re-provisioned)",
        a.data_root.display()
    );
    println!(
        "DC units    samba-dc.service (Quadlet {}/samba-dc.container), samba-dc-backup.timer",
        layout::QUADLET_DIR
    );
    println!(
        "DC env      {}/dc.env, backup.env (0600, no secrets)",
        layout::SAMBA_ETC
    );
    println!(
        "Scripts     {}/samba-dc-provision | samba-dc-backup | samba-dc-restore-test | samba-dc-sysvol-sync",
        layout::SBIN
    );
    match seed::domain_info(&a.dc_ip) {
        Ok(info) => println!("Domain info\n{}", indent(&info)),
        Err(e) => println!("Domain info unavailable right now ({e}); `adctl status` shows it"),
    }
    if !opts.join && !opts.dc_only {
        println!(
            "Web admin   https://{}/  (login: {} — member of {})",
            a.web_bind,
            a.admin_user,
            seed::GROUP_ADMINS
        );
        println!(
            "            unit adctl.service, env {}, state {}",
            layout::service_env().display(),
            layout::state().display()
        );
        println!(
            "Ansible     venv {}, repo {} (inventory {})",
            layout::venv().display(),
            layout::repo().display(),
            layout::INVENTORY
        );
        println!(
            "Secrets     {} (join account {}), TLS key {}/tls/key.pem, SSH key {}/ssh/id_ed25519",
            layout::join_password_file().display(),
            a.join_account,
            layout::state().display(),
            layout::state().display()
        );
        println!("            The domain Administrator password was used once (transient podman secret) and is NOT stored.");
    } else if opts.join {
        println!("Next        on the PDC emulator host: samba-dc-sysvol-sync; check `podman exec samba-dc samba-tool drs showrepl`");
    }
    println!("Answers     {} (re-run `adctl install --answers-file` to converge; `adctl status`; `adctl uninstall`)", layout::answers_file().display());
    if !opts.join {
        if a.backup_gpg_recipient.is_empty() {
            println!("\nWARNING     BACKUPS ARE NOT CONFIGURED: no encryption key, so samba-dc-backup.timer is off and `Run backup` is disabled.");
            println!("            Fix: web admin -> Domain controllers -> Backups -> Set up backups (generate a key: private key offered once, keep it off-host),");
            println!(
                "            or re-run with --backup-generate-key / --backup-public-key-file FILE."
            );
        } else if a.backup_offhost_target.is_empty() {
            println!("\nWARNING     Backups are encrypted to {} but NOT copied off-host (local only). Set backup_offhost_target or use the Backups page.", a.backup_gpg_recipient);
        } else {
            println!("\nBackups     encrypted to {}, copied to {} (authorize adctl's key {}/ssh/id_ed25519.pub there and run Test connection on the Backups page to pin the host key)", a.backup_gpg_recipient, a.backup_offhost_target, layout::state().display());
        }
    }
    println!("\nCommands run (argv only; secrets went through stdin):");
    for c in cmd::history() {
        println!("  {c}");
    }
}

fn indent(s: &str) -> String {
    s.lines()
        .map(|l| format!("            {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
    }

    /// Regression: the state dir (/var/lib/samba in the container) was created
    /// 0700, which denied SYSVOL to every non-root principal (Group Policy
    /// event 1058 on the pilot). It must be 0755; the rest stays 0700.
    #[test]
    fn data_dirs_create_state_0755_and_rest_0700() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("srv/samba-dc");
        assert!(data_dirs(&root).unwrap(), "first run creates the state dir");
        assert_eq!(mode(&root.join("state")), 0o755);
        assert_eq!(mode(&root), 0o700);
        assert_eq!(mode(&root.join("etc")), 0o700);
        assert_eq!(mode(&root.join("backup")), 0o700);
        assert!(!data_dirs(&root).unwrap(), "re-run: nothing to change");
    }

    /// Regression: a re-run repairs a 0700 state dir left by the old
    /// installer/role and reports it as a change.
    #[test]
    fn data_dirs_repair_0700_state_dir_on_rerun() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("data");
        let state = root.join("state");
        std::fs::create_dir_all(state.join("private")).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(
            state.join("private"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        assert!(data_dirs(&root).unwrap(), "0700 -> 0755 is a change");
        assert_eq!(mode(&state), 0o755);
        // private/ is Samba's own (0700, enforced by Samba); never touched
        assert_eq!(mode(&state.join("private")), 0o700);
        assert!(!data_dirs(&root).unwrap());
    }

    #[test]
    fn existing_domain_detection() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(existing_domain(d.path()).unwrap(), None);
        std::fs::create_dir_all(d.path().join("state/private")).unwrap();
        std::fs::write(d.path().join("state/private/sam.ldb"), b"x").unwrap();
        // partial state is an error, never "empty"
        assert!(existing_domain(d.path()).is_err());
        std::fs::create_dir_all(d.path().join("etc")).unwrap();
        std::fs::write(
            d.path().join("etc/smb.conf"),
            "[global]\n\trealm = AD.EXAMPLE.COM\n\tworkgroup = EXAMPLE\n",
        )
        .unwrap();
        assert_eq!(
            existing_domain(d.path()).unwrap(),
            Some("AD.EXAMPLE.COM".into())
        );
    }
}
