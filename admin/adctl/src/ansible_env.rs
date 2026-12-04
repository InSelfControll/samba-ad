//! Ansible control node for the web admin: a venv under /opt/adctl, the
//! embedded `ansible/` tree as a git repository under /var/lib/adctl/repo, and
//! a production inventory + group_vars generated from the answers.

use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::answers::Answers;
use crate::assets::{self, AnsibleAssets};
use crate::cmd;
use crate::fsutil;
use crate::layout;
use crate::ui;

const COLLECTIONS: &[&str] = &["ansible.posix", "community.general", "containers.podman"];

/// `python3 -m venv` + `pip install ansible-core` + collections. Skipped when
/// `ansible-playbook` already exists in the venv.
pub fn venv(python: &str, spec: &str) -> Result<()> {
    let venv = layout::venv();
    let playbook = venv.join("bin/ansible-playbook");
    if playbook.exists() {
        let v = cmd::run(&[&playbook.to_string_lossy(), "--version"], None)
            .map(|o| o.stdout.lines().next().unwrap_or("").to_string())
            .unwrap_or_default();
        ui::ok(&format!("venv {} present ({v})", venv.display()));
    } else {
        fsutil::ensure_dir(Path::new(layout::OPT), 0o755)?;
        cmd::stream_ok(&[python, "-m", "venv", &venv.to_string_lossy()], None)?;
        let pip = venv.join("bin/pip");
        cmd::stream_ok(
            &[
                &pip.to_string_lossy(),
                "install",
                "--quiet",
                "--upgrade",
                "pip",
            ],
            None,
        )?;
        cmd::stream_ok(&[&pip.to_string_lossy(), "install", "--quiet", spec], None)?;
        ui::changed(&format!("venv {} with {spec}", venv.display()));
    }
    // pypsrp: the WinRM remote mode of "Add Windows machine" (optional
    // feature; a failed download must not stop the installation)
    let py = venv.join("bin/python3");
    let have_psrp = cmd::run(&[&py.to_string_lossy(), "-c", "import pypsrp"], None)
        .map(|o| o.success())
        .unwrap_or(false);
    if have_psrp {
        ui::ok("pypsrp (WinRM remote join) present in the venv");
    } else {
        let pip = venv.join("bin/pip");
        match cmd::stream_ok(&[&pip.to_string_lossy(), "install", "--quiet", "pypsrp"], None) {
            Ok(()) => ui::changed("pypsrp installed in the venv (WinRM remote join)"),
            Err(e) => ui::info(&format!(
                "WARNING pypsrp could not be installed ({e}); the WinRM remote join stays unavailable until `{} install pypsrp` works",
                pip.display()
            )),
        }
    }
    let galaxy = venv.join("bin/ansible-galaxy");
    let have = cmd::run(&[&galaxy.to_string_lossy(), "collection", "list"], None)
        .map(|o| o.stdout)
        .unwrap_or_default();
    let missing: Vec<&str> = COLLECTIONS
        .iter()
        .copied()
        .filter(|c| !have.contains(c))
        .collect();
    if missing.is_empty() {
        ui::ok(&format!("collections {}", COLLECTIONS.join(", ")));
    } else {
        let mut argv = vec![
            galaxy.to_string_lossy().into_owned(),
            "collection".into(),
            "install".into(),
        ];
        argv.extend(missing.iter().map(|s| s.to_string()));
        let refs: Vec<&str> = argv.iter().map(String::as_str).collect();
        cmd::stream_ok(&refs, None)?;
        ui::changed(&format!("collections installed: {}", missing.join(", ")));
    }
    Ok(())
}

/// The managed repository: roles/playbooks/filters are overwritten from the
/// embedded tree on every install; the inventory is created once and then
/// owned by the administrator (and by adctl-server).
pub fn repo(a: &Answers, dc_image: &str) -> Result<()> {
    let repo = layout::repo();
    fsutil::ensure_dir(&repo, 0o750)?;
    let n = assets::extract::<AnsibleAssets>(&repo.join("ansible"), &[], &["ansible.cfg"])?;
    ui::changed_or_ok(
        n > 0,
        &format!(
            "ansible tree in {} ({n} files updated)",
            repo.join("ansible").display()
        ),
    );

    let inv = layout::inventory_dir();
    let gv = inv.join("group_vars/all");
    fsutil::ensure_dir(&gv, 0o750)?;

    let hosts = inv.join("hosts.yml");
    if hosts.exists() {
        ui::ok(&format!("{} exists (kept)", hosts.display()));
    } else {
        fsutil::write_if_changed(&hosts, hosts_yml(a).as_bytes(), 0o640)?;
        ui::changed(&format!("{}", hosts.display()));
    }
    let policy = gv.join("access_policy.yml");
    if policy.exists() {
        ui::ok(&format!("{} exists (kept)", policy.display()));
    } else {
        let example = assets::ansible_file("inventories/example/group_vars/all/access_policy.yml")?;
        fsutil::write_if_changed(&policy, example.as_bytes(), 0o640)?;
        ui::changed(&format!("{} (from the example policy)", policy.display()));
    }
    for msg in seed_optional(&gv)? {
        ui::changed(&msg);
    }
    let domain = gv.join("domain.yml");
    let changed = fsutil::write_if_changed(&domain, domain_yml(a, dc_image).as_bytes(), 0o640)?;
    ui::changed_or_ok(changed, &format!("{}", domain.display()));

    // ansible.cfg: default inventory = the production one
    let cfg = repo.join("ansible/ansible.cfg");
    let text = assets::ansible_file("ansible.cfg")?.replace(
        "inventory = inventories/example/hosts.yml",
        "inventory = inventories/prod/hosts.yml",
    );
    let changed = fsutil::write_if_changed(&cfg, text.as_bytes(), 0o644)?;
    ui::changed_or_ok(changed, &cfg.display().to_string());

    // git: adctl-server commits policy/inventory changes here
    if !repo.join(".git").exists() {
        cmd::check(&["git", "-C", &repo.to_string_lossy(), "init", "-q"], None)?;
        ui::changed("git init");
    }
    let gi = repo.join(".gitignore");
    fsutil::write_if_changed(&gi, b"__pycache__/\n*.retry\n", 0o644)?;
    let r = repo.to_string_lossy().into_owned();
    cmd::check(&["git", "-C", &r, "add", "-A"], None)?;
    let staged = cmd::run(&["git", "-C", &r, "diff", "--cached", "--quiet"], None)?;
    if !staged.success() {
        cmd::check(
            &[
                "git",
                "-C",
                &r,
                "-c",
                "user.name=adctl",
                "-c",
                "user.email=adctl@localhost",
                "commit",
                "-q",
                "-m",
                "adctl install: ansible tree and inventory",
            ],
            None,
        )?;
        ui::changed("git commit");
    } else {
        ui::ok("git repository up to date");
    }

    // wrapper used by adctl-server (ADCTL_ANSIBLE_CMD)
    fsutil::ensure_dir(&layout::opt_bin(), 0o755)?;
    let wrapper = format!(
        "#!/bin/bash\n# Managed by adctl install. Runs a client playbook with the adctl venv:\n# linux-clients.yml, or the one named in ADCTL_PLAYBOOK (adctl sets it for \"Revoke now\").\nset -euo pipefail\ncd {r}/ansible\nexport ANSIBLE_CONFIG={r}/ansible/ansible.cfg\ncase \"${{ADCTL_PLAYBOOK:-linux-clients.yml}}\" in\n  linux-clients.yml|revoke-now.yml) ;;\n  *) echo \"unknown playbook ${{ADCTL_PLAYBOOK}}\" >&2; exit 2 ;;\nesac\nexec {venv}/bin/ansible-playbook -i {inv}/hosts.yml \"playbooks/${{ADCTL_PLAYBOOK:-linux-clients.yml}}\" \"$@\"\n",
        venv = layout::venv().display(),
        inv = inv.display()
    );
    let c1 = fsutil::write_if_changed(&layout::ansible_wrapper(), wrapper.as_bytes(), 0o755)?;
    let c2 = fsutil::write_if_changed(&layout::askpass(), assets::ASKPASS.as_bytes(), 0o755)?;
    ui::changed_or_ok(
        c1 || c2,
        &format!("{} and askpass helper", layout::ansible_wrapper().display()),
    );
    Ok(())
}

pub fn hosts_yml(a: &Answers) -> String {
    format!(
        "# Production inventory, created by adctl install. Hosts are assigned to\n\
         # inventory groups; the access rules for those groups live ONLY in\n\
         # group_vars/all/access_policy.yml. adctl-server edits this file.\n\
         all:\n  children:\n    samba_dcs:\n      hosts:\n        {fqdn}:\n          dc_host_ip: {ip}\n          dc_parent_iface: {iface}\n          dc_role: {role}\n          ansible_connection: local\n\
         \x20   linux_clients:\n      children:\n        production:\n          hosts: {{}}\n        staging:\n          hosts: {{}}\n",
        fqdn = a.dc_fqdn(),
        ip = a.dc_ip,
        iface = a.parent_iface,
        role = if a.join_server.is_some() { "join" } else { "provision" },
    )
}

pub fn domain_yml(a: &Answers, dc_image: &str) -> String {
    let mut dc_ips = vec![a.dc_ip.clone()];
    dc_ips.extend(a.other_dc_ips.iter().cloned());
    let fw = a.dns_forwarders.join(", ");
    format!(
        "# Generated by adctl install from /etc/adctl/answers.toml (re-run adctl install to update).\n\
         ad_realm: {realm}\nad_domain: {domain}\nad_netbios: {netbios}\nad_base_dn: \"{base_dn}\"\nad_dc_ips: [{dc_ips}]\nad_dns_forwarders: [{fw}]\nad_join_user: {join}\n\
         # the delegated join account password lives only in {pwfile} (0600)\n\
         ad_join_password: \"{{{{ lookup('ansible.builtin.file', '{pwfile}') }}}}\"\n\
         ad_computer_ou: \"OU=Linux,OU=Computers\"\n\n\
         dc_image: \"{image}\"\ndc_data_root: {data_root}\ndc_lan_subnet: {subnet}\ndc_lan_gateway: {gw}\ndc_network_driver: {driver}\n\n\
         sssd_revocation_window: 300\nsssd_offline_credentials_days: 1\nsssd_offline_failed_login_attempts: 3\nsssd_offline_failed_login_delay: 5\nsssd_dyndns_update: true\n\n\
         # break-glass local admin: set breakglass_password_hash (mkpasswd -m sha-512)\n\
         # and breakglass_ssh_keys in an ansible-vault encrypted group_vars/all/vault.yml\n\
         breakglass_user: breakglass\n",
        realm = a.realm,
        domain = a.domain(),
        netbios = a.netbios,
        base_dn = a.domain().split('.').map(|l| format!("DC={l}")).collect::<Vec<_>>().join(","),
        dc_ips = dc_ips.join(", "),
        join = a.join_account,
        pwfile = layout::join_password_file().display(),
        image = dc_image,
        data_root = a.data_root.display(),
        subnet = a.lan_subnet,
        gw = a.lan_gateway,
        driver = a.network_driver.as_str(),
    )
}

/// Sanity check: the generated inventory parses with the installed Ansible.
pub fn verify() -> Result<()> {
    let inv = layout::inventory_dir().join("hosts.yml");
    let ai = layout::venv().join("bin/ansible-inventory");
    if !ai.exists() {
        bail!("{} missing", ai.display());
    }
    let out = cmd::run(
        &[
            &ai.to_string_lossy(),
            "-i",
            &inv.to_string_lossy(),
            "--list",
        ],
        None,
    )?;
    if !out.success() {
        bail!(
            "ansible-inventory rejects {}: {}",
            inv.display(),
            out.message()
        );
    }
    let v: serde_json::Value =
        serde_json::from_str(&out.stdout).context("ansible-inventory output")?;
    if v.get("samba_dcs").is_none() {
        bail!("inventory has no samba_dcs group");
    }
    ui::ok("ansible-inventory --list parses the production inventory");
    Ok(())
}

/// Optional inventory files the web admin shows and admins edit: seeded from
/// the example inventory when missing (also on a re-run over an older
/// install), never overwritten. Returns one line per file created.
pub fn seed_optional(group_vars_all: &Path) -> Result<Vec<String>> {
    let mut created = Vec::new();
    for name in ["login_messages.yml"] {
        let dest = group_vars_all.join(name);
        if dest.exists() {
            continue;
        }
        let text = assets::ansible_file(&format!("inventories/example/group_vars/all/{name}"))?;
        fsutil::write_if_changed(&dest, text.as_bytes(), 0o640)?;
        created.push(format!("{} (from the example inventory)", dest.display()));
    }
    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_files_are_seeded_once_and_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("adctl-seed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let created = seed_optional(&dir).unwrap();
        assert_eq!(created.len(), 1, "{created:?}");
        let f = dir.join("login_messages.yml");
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(text.contains("login_messages:"));
        adctl_core::LoginMessages::parse(&text).unwrap();
        // a re-run changes nothing
        assert!(seed_optional(&dir).unwrap().is_empty());
        // an edited file is kept
        std::fs::write(&f, "login_messages:\n  disabled: Call the help desk.\n").unwrap();
        assert!(seed_optional(&dir).unwrap().is_empty());
        assert!(std::fs::read_to_string(&f).unwrap().contains("help desk"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The web admin against exactly what the installer generates, minus
    /// every optional file: no page may fail on a missing file.
    #[test]
    fn server_reads_a_minimal_installer_layout() {
        use clap::Parser;
        let a = Answers::example();
        let root = std::env::temp_dir().join(format!("adctl-min-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let gv = root.join("ansible/inventories/prod/group_vars/all");
        std::fs::create_dir_all(&gv).unwrap();
        std::fs::write(
            root.join("ansible/inventories/prod/hosts.yml"),
            hosts_yml(&a),
        )
        .unwrap();
        std::fs::write(
            gv.join("access_policy.yml"),
            assets::ansible_file("inventories/example/group_vars/all/access_policy.yml").unwrap(),
        )
        .unwrap();
        // no login_messages.yml, no domain.yml, no vault, no backup env
        let state_dir = root.join("state");
        let cfg = adctl_server::Config::try_parse_from([
            "adctl-server",
            "--repo-root",
            root.to_str().unwrap(),
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--inventory",
            "ansible/inventories/prod",
            "--askpass",
            "/bin/true",
            "--backup-env",
            root.join("backup.env").to_str().unwrap(),
        ])
        .unwrap()
        .normalize()
        .unwrap();
        let state = std::sync::Arc::new(adctl_server::state::AppState::new(cfg).unwrap());
        // Policy page / API
        let view = adctl_server::files::policy_view(&state).unwrap();
        assert!(view.problems.is_empty(), "{:?}", view.problems);
        assert!(view.login_messages_defaults);
        assert_eq!(
            view.login_messages,
            Some(adctl_core::LoginMessages::default())
        );
        assert!(view.login_messages_problem.is_none());
        // Servers page: inventory, per-host policy, default computer OU
        let (_, inv) = adctl_server::files::load_inventory(&state).unwrap();
        assert!(inv.groups.iter().any(|g| g == "production"));
        assert_eq!(adctl_server::files::default_computer_ou(&state), "");
        // Group permissions page with an empty directory
        let report =
            adctl_server::files::permissions_report(&state, &adctl_core::Directory::default())
                .unwrap();
        assert!(!report.groups.is_empty());
        // with the installer's domain.yml the default OU is the Linux OU
        std::fs::write(gv.join("domain.yml"), domain_yml(&a, "img@sha256:1")).unwrap();
        assert_eq!(
            adctl_server::files::default_computer_ou(&state),
            "OU=Linux,OU=Computers"
        );
        // seeding adds the file and the page then shows it as a real file
        assert_eq!(seed_optional(&gv).unwrap().len(), 1);
        let view = adctl_server::files::policy_view(&state).unwrap();
        assert!(!view.login_messages_defaults && view.login_messages.is_some());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn generated_yaml_is_valid() {
        let a = Answers::example();
        let h: serde_json::Value = serde_yaml::from_str(&hosts_yml(&a)).unwrap();
        assert!(
            h["all"]["children"]["samba_dcs"]["hosts"]["dc1.ad.example.com"]["dc_host_ip"]
                == "192.0.2.10"
        );
        assert!(h["all"]["children"]["linux_clients"]["children"]["production"].is_object());
        let d: serde_json::Value = serde_yaml::from_str(&domain_yml(&a, "img@sha256:1")).unwrap();
        assert_eq!(d["ad_base_dn"], "DC=ad,DC=example,DC=com");
        assert_eq!(d["ad_dns_forwarders"][0], "192.0.2.1");
        assert_eq!(d["dc_image"], "img@sha256:1");
        assert!(d["ad_join_password"].as_str().unwrap().contains("lookup("));
    }
}
