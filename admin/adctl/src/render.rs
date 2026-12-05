//! Render the Quadlet units and the role's env files from the very same `.j2`
//! templates Ansible uses (embedded from `podman/quadlet` and
//! `ansible/roles/samba_dc_podman/templates`), with Ansible's Jinja settings
//! (`trim_blocks`, `keep_trailing_newline`).

use anyhow::{Context, Result};
use minijinja::{context, Environment, Value};
use serde::Serialize;

use crate::answers::Answers;
use crate::assets;

pub const MANAGED: &str = "Managed by adctl install; re-run `adctl install` instead of editing";

/// The variables the `samba_dc_podman` role would pass (same names).
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq)]
pub struct DcVars {
    pub ansible_managed: String,
    pub ad_realm: String,
    pub ad_domain: String,
    pub ad_netbios: String,
    pub ad_dns_forwarders: Vec<String>,
    pub dc_fqdn: String,
    pub dc_host_ip: String,
    pub dc_mac_address: String,
    pub dc_resolvers: Vec<String>,
    pub dc_data_root: String,
    pub dc_image: String,
    pub dc_parent_iface: String,
    pub dc_network_driver: String,
    pub dc_lan_subnet: String,
    pub dc_lan_gateway: String,
    pub dc_ntp_allow: Vec<String>,
    pub dc_ntp_servers: Vec<String>,
    pub dc_backup_calendar: String,
    pub dc_backup_gpg_recipient: String,
    pub dc_backup_offhost_target: String,
    pub dc_backup_keep_local: u32,
    pub dc_backup_ssh_key: String,
    pub dc_backup_ssh_opts: String,
    pub dc_role: String,
    pub dc_join_server: String,
}

impl DcVars {
    pub fn from_answers(a: &Answers, dc_image: &str, join: bool) -> Self {
        Self {
            ansible_managed: MANAGED.into(),
            ad_realm: a.realm.clone(),
            ad_domain: a.domain(),
            ad_netbios: a.netbios.clone(),
            ad_dns_forwarders: a.dns_forwarders.clone(),
            dc_fqdn: a.dc_fqdn(),
            dc_host_ip: a.dc_ip.clone(),
            dc_mac_address: mac_for_ip(&a.dc_ip).unwrap_or_default(),
            dc_resolvers: a.resolvers(),
            dc_data_root: a.data_root.to_string_lossy().into_owned(),
            dc_image: dc_image.to_string(),
            dc_parent_iface: a.parent_iface.clone(),
            dc_network_driver: a.network_driver.as_str().into(),
            dc_lan_subnet: a.lan_subnet.clone(),
            dc_lan_gateway: a.lan_gateway.clone(),
            dc_ntp_allow: vec![a.lan_subnet.clone()],
            dc_ntp_servers: a.ntp_servers.clone(),
            dc_backup_calendar: a
                .backup_calendar
                .clone()
                .unwrap_or_else(|| "*-*-* 02:17:00".into()),
            dc_backup_gpg_recipient: a.backup_gpg_recipient.clone(),
            dc_backup_offhost_target: a.backup_offhost_target.clone(),
            dc_backup_keep_local: a.backup_keep_local,
            // the off-host copy uses adctl's own SSH key and its pinned known_hosts
            // (Backups page -> Test connection pins the target's host key)
            dc_backup_ssh_key: if a.backup_offhost_target.is_empty() {
                "/etc/samba-dc/backup_ed25519".into()
            } else {
                crate::layout::state()
                    .join("ssh/id_ed25519")
                    .display()
                    .to_string()
            },
            dc_backup_ssh_opts: if a.backup_offhost_target.is_empty() {
                String::new()
            } else {
                format!(
                    "-o UserKnownHostsFile={} -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o ConnectTimeout=15",
                    crate::layout::state().join("ssh/known_hosts").display()
                )
            },
            dc_role: if join { "join" } else { "provision" }.into(),
            dc_join_server: a.join_server.clone().unwrap_or_default(),
        }
    }
}

/// The DC container's fixed MAC address: `02:00` + the IPv4 address in hex, the
/// same derivation as `roles/samba_dc_podman/defaults` (`dc_mac_address`) and
/// the Kubernetes NetworkAttachmentDefinitions. A recreated container with a
/// random MAC leaves every LAN neighbour with a stale ARP entry for the DC IP
/// (docs/linux-clients.md#failover). `None` for anything but an IPv4 address;
/// `Answers::validate` has already required one.
pub fn mac_for_ip(ip: &str) -> Option<String> {
    let o = ip.parse::<std::net::Ipv4Addr>().ok()?.octets();
    Some(format!(
        "02:00:{:02x}:{:02x}:{:02x}:{:02x}",
        o[0], o[1], o[2], o[3]
    ))
}

/// Template name → embedded source.
const TEMPLATES: &[(&str, Source)] = &[
    (
        "samba-dc.network",
        Source::Podman("quadlet/samba-dc.network.j2"),
    ),
    (
        "samba-dc.container",
        Source::Podman("quadlet/samba-dc.container.j2"),
    ),
    (
        "samba-dc-backup.service",
        Source::Podman("quadlet/samba-dc-backup.service.j2"),
    ),
    (
        "samba-dc-backup.timer",
        Source::Podman("quadlet/samba-dc-backup.timer.j2"),
    ),
    (
        "dc.env",
        Source::Ansible("roles/samba_dc_podman/templates/dc.env.j2"),
    ),
    (
        "backup.env",
        Source::Ansible("roles/samba_dc_podman/templates/backup.env.j2"),
    ),
];

#[derive(Clone, Copy)]
enum Source {
    Podman(&'static str),
    Ansible(&'static str),
}

pub fn environment() -> Result<Environment<'static>> {
    let mut env = Environment::new();
    // ansible.builtin.template defaults: trim_blocks=True, lstrip_blocks=False,
    // keep_trailing_newline=True, undefined raises.
    env.set_trim_blocks(true);
    env.set_lstrip_blocks(false);
    env.set_keep_trailing_newline(true);
    env.set_undefined_behavior(minijinja::UndefinedBehavior::Strict);
    for (name, src) in TEMPLATES {
        let text = match src {
            Source::Podman(p) => assets::podman_file(p)?,
            Source::Ansible(p) => assets::ansible_file(p)?,
        };
        env.add_template_owned((*name).to_string(), text)
            .with_context(|| format!("template {name}"))?;
    }
    Ok(env)
}

/// Render one template with a serializable context. `extra` may override
/// variables (e.g. `ansible_managed` for a byte-identical Ansible comparison).
pub fn render(name: &str, vars: &DcVars) -> Result<String> {
    render_with(name, Value::from_serialize(vars))
}

pub fn render_with(name: &str, ctx: Value) -> Result<String> {
    let env = environment()?;
    let tmpl = env.get_template(name)?;
    Ok(tmpl.render(context! { ..ctx })?)
}

/// All six rendered files for an installation: (template name, content).
pub fn render_all(vars: &DcVars) -> Result<Vec<(&'static str, String)>> {
    TEMPLATES
        .iter()
        .map(|(n, _)| Ok((*n, render(n, vars)?)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars() -> DcVars {
        let mut a = Answers::example();
        a.other_dc_ips = vec!["192.0.2.11".into()];
        DcVars::from_answers(&a, "localhost/samba-ad-dc@sha256:0123", false)
    }

    #[test]
    fn container_unit_has_the_role_values() {
        let v = vars();
        let s = render("samba-dc.container", &v).unwrap();
        assert!(s.contains("ContainerName=samba-dc\n"));
        assert!(s.contains("Image=localhost/samba-ad-dc@sha256:0123\n"));
        assert!(s.contains("HostName=dc1.ad.example.com\n"));
        assert!(s.contains("IP=192.0.2.10\n"));
        assert!(s.contains("PodmanArgs=--mac-address=02:00:c0:00:02:0a\n"));
        assert!(s.contains("DNS=192.0.2.10\nDNS=192.0.2.11\nDNSSearch=ad.example.com\n"));
        assert!(s.contains("ConditionPathExists=/srv/samba-dc/state/private/sam.ldb\n"));
        assert!(s.contains("Environment=\"NTP_ALLOW=192.0.2.0/24\"\n"));
        assert!(s.contains("Environment=\"NTP_SERVERS=\"\n"));
        assert!(s.contains("AddCapability=CHOWN DAC_OVERRIDE FOWNER FSETID KILL SETGID SETUID SETPCAP NET_BIND_SERVICE SYS_CHROOT SYS_ADMIN\n"));
        assert!(s.ends_with("WantedBy=multi-user.target\n"));
        assert!(!s.contains("{{"));
    }

    #[test]
    fn network_unit_macvlan_and_bridge() {
        let mut v = vars();
        let s = render("samba-dc.network", &v).unwrap();
        assert!(s.contains("Driver=macvlan\nOptions=parent=eth0\nSubnet=192.0.2.0/24\nGateway=192.0.2.1\nIPRange=192.0.2.10/32\nDisableDNS=true\n"));
        v.dc_network_driver = "bridge".into();
        let s = render("samba-dc.network", &v).unwrap();
        assert!(s.contains("Driver=bridge\nSubnet=192.0.2.0/24\n"));
        assert!(!s.contains("parent="));
    }

    #[test]
    fn env_files() {
        let mut v = vars();
        let s = render("dc.env", &v).unwrap();
        assert_eq!(
            s,
            format!(
                "# {MANAGED}\nAD_REALM=AD.EXAMPLE.COM\nAD_DOMAIN=EXAMPLE\nDC_FQDN=dc1.ad.example.com\nDC_HOST_IP=192.0.2.10\nDC_RESOLVERS=\"192.0.2.10 192.0.2.11\"\nDNS_FORWARDERS=\"192.0.2.1\"\nDATA_ROOT=/srv/samba-dc\nDC_IMAGE=localhost/samba-ad-dc@sha256:0123\n"
            )
        );
        v.dc_role = "join".into();
        v.dc_join_server = "dc1.ad.example.com".into();
        let s = render("dc.env", &v).unwrap();
        assert!(s.ends_with(
            "DC_IMAGE=localhost/samba-ad-dc@sha256:0123\nJOIN_SERVER=dc1.ad.example.com\n"
        ));
        let b = render("backup.env", &v).unwrap();
        assert!(b.contains("DATA_ROOT=/srv/samba-dc\nGPG_RECIPIENT=\nGNUPGHOME=/etc/samba-dc/gnupg\nOFFHOST_TARGET=\nOFFHOST_SSH_KEY=/etc/samba-dc/backup_ed25519\nOFFHOST_SSH_OPTS=\"\"\nKEEP_LOCAL=7\n"));
        let t = render("samba-dc-backup.timer", &v).unwrap();
        assert!(t.contains("OnCalendar=*-*-* 02:17:00\n"));
    }

    /// Byte-identical to ansible.builtin.template for the same variables
    /// (golden files from tests/regen-fixtures.sh, rendered by Ansible).
    #[test]
    fn identical_to_ansible_output() {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut cases = 0;
        for case in std::fs::read_dir(&base).unwrap() {
            let dir = case.unwrap().path();
            let vars: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(dir.join("vars.json")).unwrap())
                    .unwrap();
            let typed: DcVars = serde_json::from_value(vars.clone()).unwrap();
            for (name, _) in TEMPLATES {
                let expected =
                    std::fs::read_to_string(dir.join(format!("{name}.expected"))).unwrap();
                let got = render_with(name, Value::from_serialize(&vars)).unwrap();
                assert_eq!(got, expected, "{}/{name} (raw vars)", dir.display());
                let got = render(name, &typed).unwrap();
                assert_eq!(got, expected, "{}/{name} (DcVars)", dir.display());
                cases += 1;
            }
        }
        assert_eq!(cases, 2 * TEMPLATES.len());
    }

    #[test]
    fn mac_is_02_00_plus_ipv4_hex() {
        assert_eq!(mac_for_ip("192.0.2.10").unwrap(), "02:00:c0:00:02:0a");
        assert_eq!(mac_for_ip("10.0.11.3").unwrap(), "02:00:0a:00:0b:03");
        assert_eq!(mac_for_ip("10.1.0.11").unwrap(), "02:00:0a:01:00:0b");
        assert!(mac_for_ip("dc1.example.com").is_none());
        assert!(mac_for_ip("2001:db8::10").is_none());
    }

    #[test]
    fn undefined_variables_are_errors() {
        let env = environment().unwrap();
        let t = env.get_template("samba-dc.network").unwrap();
        assert!(t.render(context! { dc_host_ip => "1.2.3.4" }).is_err());
    }
}
