//! Installation answers: from an answers file (TOML), flags, or interactive
//! prompts. Never contains passwords (those are read separately, see
//! [`crate::secrets`]).

use std::io::{BufRead, IsTerminal, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

pub const DEFAULT_DATA_ROOT: &str = "/srv/samba-dc";
pub const DEFAULT_RANGE: &str = "200000-299999";
pub const DEFAULT_WEB_PORT: u16 = 8443;
pub const DEFAULT_JOIN_ACCOUNT: &str = "svc-linux-join";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum NetworkDriver {
    #[default]
    Macvlan,
    /// Isolated test hosts only: the DC sits on a Podman bridge instead of
    /// the LAN.
    Bridge,
}

impl NetworkDriver {
    pub fn as_str(self) -> &'static str {
        match self {
            NetworkDriver::Macvlan => "macvlan",
            NetworkDriver::Bridge => "bridge",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Answers {
    /// Kerberos realm, e.g. AD.EXAMPLE.COM (upper case, never .local).
    #[serde(default)]
    pub realm: String,
    /// NetBIOS domain name, 1-15 characters.
    #[serde(default)]
    pub netbios: String,
    /// Short host name of this DC (the FQDN is <dc_hostname>.<realm lower>).
    #[serde(default)]
    pub dc_hostname: String,
    /// Dedicated, static, free LAN IPv4 address of this DC.
    #[serde(default)]
    pub dc_ip: String,
    /// Host interface the macvlan network attaches to.
    #[serde(default)]
    pub parent_iface: String,
    /// LAN subnet in CIDR notation; must contain dc_ip and lan_gateway.
    #[serde(default)]
    pub lan_subnet: String,
    #[serde(default)]
    pub lan_gateway: String,
    /// Upstream resolvers for non-AD names. Must not include the DC itself.
    #[serde(default)]
    pub dns_forwarders: Vec<String>,
    /// Persistent DC data (state/, etc/, backup/).
    #[serde(default = "default_data_root")]
    pub data_root: PathBuf,
    /// POSIX uid range MIN-MAX (gid range is the same unless gid_range is set).
    #[serde(default = "default_range")]
    pub uid_range: String,
    #[serde(default)]
    pub gid_range: Option<String>,
    /// IP:port the adctl web admin listens on (HTTPS).
    #[serde(default)]
    pub web_bind: String,
    /// First administrator account for the web admin (member of linux-identity-admins).
    #[serde(default)]
    pub admin_user: String,
    #[serde(default)]
    pub network_driver: NetworkDriver,
    /// Do not require host time synchronisation (containers under test only).
    #[serde(default)]
    pub skip_time_check: bool,
    /// Do not install host packages (attr, acl, git, python) automatically.
    #[serde(default)]
    pub no_package_install: bool,
    /// IPs of the other DCs of the domain (resolvers after this DC).
    #[serde(default)]
    pub other_dc_ips: Vec<String>,
    /// `--join`: FQDN or IP of an existing DC.
    #[serde(default)]
    pub join_server: Option<String>,
    /// Use this image (must be referenced by digest) instead of building.
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub ntp_servers: Vec<String>,
    #[serde(default)]
    pub ad_site: Option<String>,
    /// systemd OnCalendar for the backup timer.
    #[serde(default)]
    pub backup_calendar: Option<String>,
    /// Backup encryption recipient (GPG fingerprint); empty = backups not configured.
    #[serde(default)]
    pub backup_gpg_recipient: String,
    /// `[user@]host:/path` for the rsync-over-SSH copy; empty = local only.
    #[serde(default)]
    pub backup_offhost_target: String,
    #[serde(default = "default_keep_local")]
    pub backup_keep_local: u32,
    /// Generate the backup key pair during install (passphrase asked or from
    /// --backup-passphrase-file); the private key is written to
    /// `backup_private_key_out` and must be moved off-host.
    #[serde(default)]
    pub backup_generate_key: bool,
    /// Armored OpenPGP public key file to use as the backup recipient.
    #[serde(default)]
    pub backup_public_key_file: Option<PathBuf>,
    /// Where the generated private key is written (0600). Default
    /// /root/adctl-backup-key-<realm>.asc.
    #[serde(default)]
    pub backup_private_key_out: Option<PathBuf>,
    /// Delegated join account name.
    #[serde(default = "default_join_account")]
    pub join_account: String,
    /// pip requirement for the Ansible control node, e.g. "ansible-core==2.17.*".
    #[serde(default = "default_ansible_spec")]
    pub ansible_core_spec: String,
}

fn default_data_root() -> PathBuf {
    PathBuf::from(DEFAULT_DATA_ROOT)
}
fn default_range() -> String {
    DEFAULT_RANGE.into()
}
fn default_keep_local() -> u32 {
    7
}
fn default_join_account() -> String {
    DEFAULT_JOIN_ACCOUNT.into()
}
fn default_ansible_spec() -> String {
    // Cap below 2.19: ansible-core 2.19+ dropped support for Python 3.8 on
    // managed nodes, which breaks Ubuntu 20.04 clients (they ship only 3.8,
    // and no python3-apt exists for a hand-installed 3.9). 2.18 still supports
    // Python 3.8-3.13 targets. Override with `ansible_core_spec` if every
    // client is new enough.
    "ansible-core<2.19".into()
}

impl Default for Answers {
    /// The serde defaults (same as an empty answers file).
    fn default() -> Self {
        toml::from_str("").expect("every field has a default")
    }
}

impl Answers {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("reading answers file {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self)?;
        crate::fsutil::write_if_changed(path, text.as_bytes(), 0o600)?;
        Ok(())
    }

    pub fn example() -> Self {
        Self {
            realm: "AD.EXAMPLE.COM".into(),
            netbios: "EXAMPLE".into(),
            dc_hostname: "dc1".into(),
            dc_ip: "192.0.2.10".into(),
            parent_iface: "eth0".into(),
            lan_subnet: "192.0.2.0/24".into(),
            lan_gateway: "192.0.2.1".into(),
            dns_forwarders: vec!["192.0.2.1".into()],
            data_root: default_data_root(),
            uid_range: default_range(),
            gid_range: None,
            web_bind: "192.0.2.5:8443".into(),
            admin_user: "alice".into(),
            network_driver: NetworkDriver::Macvlan,
            skip_time_check: false,
            no_package_install: false,
            other_dc_ips: vec![],
            join_server: None,
            image: None,
            ntp_servers: vec![],
            ad_site: None,
            backup_calendar: None,
            backup_gpg_recipient: String::new(),
            backup_offhost_target: String::new(),
            backup_keep_local: 7,
            backup_generate_key: false,
            backup_public_key_file: None,
            backup_private_key_out: None,
            join_account: default_join_account(),
            ansible_core_spec: default_ansible_spec(),
        }
    }

    pub fn domain(&self) -> String {
        self.realm.to_ascii_lowercase()
    }

    pub fn dc_fqdn(&self) -> String {
        format!(
            "{}.{}",
            self.dc_hostname.to_ascii_lowercase(),
            self.domain()
        )
    }

    pub fn gid_range(&self) -> &str {
        self.gid_range.as_deref().unwrap_or(&self.uid_range)
    }

    /// Resolvers inside the DC container: itself first, then the other DCs
    /// (same rule as the samba_dc_podman role's `dc_resolvers`).
    pub fn resolvers(&self) -> Vec<String> {
        let mut v = vec![self.dc_ip.clone()];
        for ip in &self.other_dc_ips {
            if ip != &self.dc_ip && !v.contains(ip) {
                v.push(ip.clone());
            }
        }
        v
    }

    pub fn web_addr(&self) -> Result<SocketAddr> {
        self.web_bind
            .parse()
            .map_err(|e| anyhow!("web_bind {:?}: {e}", self.web_bind))
    }

    /// Fill missing answers interactively (TTY required); fail otherwise.
    pub fn complete_interactively(&mut self, join: bool) -> Result<()> {
        let tty = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        let ask = |field: &str, label: &str, default: &str, current: &mut String| -> Result<()> {
            if !current.trim().is_empty() {
                return Ok(());
            }
            if !tty {
                bail!("answer `{field}` is missing and there is no terminal to ask; pass --{} or --answers-file", field.replace('_', "-"));
            }
            *current = prompt(label, default)?;
            Ok(())
        };
        ask(
            "realm",
            "Kerberos realm (e.g. AD.EXAMPLE.COM, never .local)",
            "",
            &mut self.realm,
        )?;
        self.realm = self.realm.trim().to_ascii_uppercase();
        let default_netbios = self
            .realm
            .split('.')
            .next()
            .unwrap_or("")
            .chars()
            .take(15)
            .collect::<String>();
        ask(
            "netbios",
            "NetBIOS domain name",
            &default_netbios,
            &mut self.netbios,
        )?;
        ask(
            "dc_hostname",
            "Short host name of this DC",
            "dc1",
            &mut self.dc_hostname,
        )?;
        ask(
            "dc_ip",
            "Dedicated static IPv4 address for the DC",
            "",
            &mut self.dc_ip,
        )?;
        ask(
            "parent_iface",
            "Host interface for the macvlan network",
            &default_iface(),
            &mut self.parent_iface,
        )?;
        ask(
            "lan_subnet",
            "LAN subnet (CIDR)",
            &guess_subnet(&self.dc_ip),
            &mut self.lan_subnet,
        )?;
        ask(
            "lan_gateway",
            "LAN gateway",
            &guess_gateway(&self.lan_subnet),
            &mut self.lan_gateway,
        )?;
        if self.dns_forwarders.is_empty() {
            let mut s = String::new();
            ask(
                "dns_forwarders",
                "DNS forwarders for non-AD names (space separated, not the DC IP)",
                &self.lan_gateway.clone(),
                &mut s,
            )?;
            self.dns_forwarders = s.split_whitespace().map(str::to_string).collect();
        }
        if join && self.join_server.as_deref().unwrap_or("").is_empty() {
            let mut s = String::new();
            ask(
                "join_server",
                "Existing DC to join (FQDN or IP)",
                "",
                &mut s,
            )?;
            self.join_server = Some(s);
        }
        if !join {
            ask(
                "web_bind",
                "IP:port for the adctl web admin (HTTPS)",
                &format!("{}:{DEFAULT_WEB_PORT}", default_host_ip()),
                &mut self.web_bind,
            )?;
            ask(
                "admin_user",
                "First web administrator account (will be created)",
                "",
                &mut self.admin_user,
            )?;
        }
        Ok(())
    }

    /// Validate everything that can be checked without touching the host.
    pub fn validate(&self, join: bool) -> Result<()> {
        validate_realm(&self.realm)?;
        validate_netbios(&self.netbios)?;
        validate_label(&self.dc_hostname, "dc_hostname")?;
        let dc_ip = parse_ipv4(&self.dc_ip, "dc_ip")?;
        let (net, prefix) = parse_cidr(&self.lan_subnet)?;
        if prefix == 0 || prefix > 30 {
            bail!("lan_subnet prefix /{prefix} is not a usable LAN size");
        }
        let gw = parse_ipv4(&self.lan_gateway, "lan_gateway")?;
        if !in_subnet(dc_ip, net, prefix) {
            bail!("dc_ip {dc_ip} is not inside lan_subnet {}", self.lan_subnet);
        }
        if !in_subnet(gw, net, prefix) {
            bail!(
                "lan_gateway {gw} is not inside lan_subnet {}",
                self.lan_subnet
            );
        }
        if gw == dc_ip {
            bail!("lan_gateway must differ from dc_ip");
        }
        if self.network_driver == NetworkDriver::Macvlan {
            validate_iface(&self.parent_iface)?;
        }
        if self.dns_forwarders.is_empty() {
            bail!("at least one DNS forwarder is required");
        }
        for f in &self.dns_forwarders {
            let ip = parse_ip(f, "dns_forwarders")?;
            if ip == IpAddr::V4(dc_ip) || ip.is_loopback() {
                bail!("DNS forwarder {f} points at the DC itself (forwarding loop)");
            }
        }
        for ip in &self.other_dc_ips {
            parse_ip(ip, "other_dc_ips")?;
        }
        parse_range(&self.uid_range).context("uid_range")?;
        parse_range(self.gid_range()).context("gid_range")?;
        if !self.data_root.is_absolute() {
            bail!("data_root must be an absolute path");
        }
        if join {
            match self.join_server.as_deref().map(str::trim) {
                None | Some("") => bail!("--join needs join_server"),
                Some(s) => {
                    if s.eq_ignore_ascii_case(&self.dc_fqdn()) || s == self.dc_ip {
                        bail!("join_server must be another DC, not this one");
                    }
                    validate_hostname_or_ip(s, "join_server")?;
                }
            }
        } else {
            self.web_addr()?;
            adctl_core::validate::posix_name(&self.admin_user, "admin_user")
                .map_err(|e| anyhow!("{}", e))?;
            if self.admin_user.eq_ignore_ascii_case("administrator") {
                bail!("admin_user must be a new account, not Administrator");
            }
        }
        adctl_core::validate::posix_name(&self.join_account, "join_account")
            .map_err(|e| anyhow!("{}", e))?;
        if let Some(img) = &self.image {
            if !img.contains("@sha256:") {
                bail!("image must be referenced by digest (…@sha256:…)");
            }
        }
        for s in &self.ntp_servers {
            validate_hostname_or_ip(s, "ntp_servers")?;
        }
        if !self.backup_offhost_target.is_empty() {
            adctl_core::validate::parse_offhost_target(&self.backup_offhost_target)
                .map_err(|e| anyhow!("backup_offhost_target: {e}"))?;
        }
        adctl_core::validate::keep_local(self.backup_keep_local)
            .map_err(|e| anyhow!("backup_keep_local: {e}"))?;
        if !self.backup_gpg_recipient.is_empty()
            && !adctl_core::validate::is_gpg_fingerprint(&self.backup_gpg_recipient)
        {
            bail!("backup_gpg_recipient must be a 40-hex-digit OpenPGP fingerprint");
        }
        if self.backup_generate_key && self.backup_public_key_file.is_some() {
            bail!("backup_generate_key and backup_public_key_file exclude each other");
        }
        if let Some(c) = &self.backup_calendar {
            if !c.starts_with("*-*-* ")
                || adctl_core::validate::parse_time_of_day(&c[6..c.len().min(11)]).is_err()
            {
                bail!("backup_calendar must look like '*-*-* HH:MM:00'");
            }
        }
        Ok(())
    }

    /// Where a generated backup private key goes.
    pub fn backup_private_key_out(&self) -> PathBuf {
        self.backup_private_key_out.clone().unwrap_or_else(|| {
            PathBuf::from(format!("/root/adctl-backup-key-{}.asc", self.domain()))
        })
    }
}

// ------------------------------------------------------------ validation --

pub fn validate_realm(realm: &str) -> Result<()> {
    if realm.is_empty() {
        bail!("realm is required");
    }
    if realm != realm.to_ascii_uppercase() {
        bail!("realm must be upper case ({})", realm.to_ascii_uppercase());
    }
    let labels: Vec<&str> = realm.split('.').collect();
    if labels.len() < 2 {
        bail!("realm {realm} must be a DNS name with at least two labels (a subdomain of a domain you own)");
    }
    for l in &labels {
        validate_label(l, "realm label")?;
    }
    if labels.last().map(|l| l.eq_ignore_ascii_case("local")) == Some(true) {
        bail!(".local AD domains are not allowed (mDNS conflict)");
    }
    if realm.len() > 253 {
        bail!("realm too long");
    }
    Ok(())
}

pub fn validate_label(l: &str, what: &str) -> Result<()> {
    if l.is_empty() || l.len() > 63 {
        bail!("{what} {l:?}: must be 1-63 characters");
    }
    if !l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        || l.starts_with('-')
        || l.ends_with('-')
    {
        bail!("{what} {l:?}: letters, digits and '-' only, not at the ends");
    }
    Ok(())
}

pub fn validate_netbios(n: &str) -> Result<()> {
    if n.is_empty() || n.len() > 15 {
        bail!("netbios name must be 1-15 characters");
    }
    if n != n.to_ascii_uppercase() {
        bail!("netbios name must be upper case");
    }
    if !n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        || n.chars().all(|c| c.is_ascii_digit())
    {
        bail!("netbios name: letters, digits and '-' only, not all digits");
    }
    Ok(())
}

pub fn validate_iface(i: &str) -> Result<()> {
    if i.is_empty()
        || i.len() > 15
        || !i
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    {
        bail!("parent_iface {i:?} is not a valid interface name");
    }
    Ok(())
}

pub fn validate_hostname_or_ip(s: &str, what: &str) -> Result<()> {
    if s.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    for l in s.trim_end_matches('.').split('.') {
        validate_label(l, what)?;
    }
    Ok(())
}

pub fn parse_ipv4(s: &str, what: &str) -> Result<Ipv4Addr> {
    s.trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| anyhow!("{what} {s:?} is not an IPv4 address"))
}

pub fn parse_ip(s: &str, what: &str) -> Result<IpAddr> {
    s.trim()
        .parse::<IpAddr>()
        .map_err(|_| anyhow!("{what} {s:?} is not an IP address"))
}

pub fn parse_cidr(s: &str) -> Result<(Ipv4Addr, u8)> {
    let (a, p) = s
        .trim()
        .split_once('/')
        .ok_or_else(|| anyhow!("lan_subnet {s:?} must be CIDR (a.b.c.d/nn)"))?;
    let net = parse_ipv4(a, "lan_subnet")?;
    let prefix: u8 = p.parse().map_err(|_| anyhow!("lan_subnet prefix {p:?}"))?;
    if prefix > 32 {
        bail!("lan_subnet prefix /{prefix} > 32");
    }
    let mask = mask(prefix);
    if u32::from(net) & mask != u32::from(net) {
        bail!(
            "lan_subnet {s}: host bits set (network address is {})",
            Ipv4Addr::from(u32::from(net) & mask)
        );
    }
    Ok((net, prefix))
}

fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

pub fn in_subnet(ip: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    u32::from(ip) & mask(prefix) == u32::from(net)
}

/// "MIN-MAX" with 1000 <= MIN < MAX < 2^31 (adposix's rules).
pub fn parse_range(s: &str) -> Result<(u32, u32)> {
    let (a, b) = s
        .trim()
        .split_once('-')
        .ok_or_else(|| anyhow!("ID range {s:?} must be MIN-MAX"))?;
    let lo: u32 = a
        .trim()
        .parse()
        .map_err(|_| anyhow!("ID range {s:?}: bad MIN"))?;
    let hi: u32 = b
        .trim()
        .parse()
        .map_err(|_| anyhow!("ID range {s:?}: bad MAX"))?;
    if lo < 1000 || lo >= hi || hi >= 1 << 31 {
        bail!("ID range {s:?}: need 1000 <= MIN < MAX < 2^31");
    }
    Ok((lo, hi))
}

// --------------------------------------------------------------- prompts --

pub fn prompt(label: &str, default: &str) -> Result<String> {
    let mut out = std::io::stdout().lock();
    if default.is_empty() {
        write!(out, "{label}: ")?;
    } else {
        write!(out, "{label} [{default}]: ")?;
    }
    out.flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let v = line.trim();
    Ok(if v.is_empty() {
        default.to_string()
    } else {
        v.to_string()
    })
}

fn default_iface() -> String {
    // The interface of the default route, if `ip` is available.
    if let Ok(out) = crate::cmd::run(&["ip", "-o", "-4", "route", "show", "default"], None) {
        let mut it = out.stdout.split_whitespace();
        while let Some(tok) = it.next() {
            if tok == "dev" {
                if let Some(dev) = it.next() {
                    return dev.to_string();
                }
            }
        }
    }
    String::new()
}

fn default_host_ip() -> String {
    if let Ok(out) = crate::cmd::run(&["ip", "-o", "-4", "route", "get", "1.1.1.1"], None) {
        let mut it = out.stdout.split_whitespace();
        while let Some(tok) = it.next() {
            if tok == "src" {
                if let Some(ip) = it.next() {
                    return ip.to_string();
                }
            }
        }
    }
    "127.0.0.1".into()
}

fn guess_subnet(ip: &str) -> String {
    match ip.parse::<Ipv4Addr>() {
        Ok(a) => {
            let o = a.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        Err(_) => String::new(),
    }
}

fn guess_gateway(cidr: &str) -> String {
    match parse_cidr(cidr) {
        Ok((net, _)) => Ipv4Addr::from(u32::from(net) + 1).to_string(),
        Err(_) => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_has_serde_defaults() {
        let a = Answers::default();
        assert_eq!(a.uid_range, DEFAULT_RANGE);
        assert_eq!(a.data_root, PathBuf::from(DEFAULT_DATA_ROOT));
        assert_eq!(a.join_account, DEFAULT_JOIN_ACCOUNT);
        assert_eq!(a.backup_keep_local, 7);
        assert!(a.realm.is_empty());
    }

    #[test]
    fn example_validates() {
        let a = Answers::example();
        a.validate(false).unwrap();
        assert_eq!(a.dc_fqdn(), "dc1.ad.example.com");
        assert_eq!(a.domain(), "ad.example.com");
        assert_eq!(a.gid_range(), DEFAULT_RANGE);
        assert_eq!(a.resolvers(), vec!["192.0.2.10".to_string()]);
    }

    #[test]
    fn rejects_local_and_lowercase_realm() {
        let mut a = Answers::example();
        a.realm = "CORP.LOCAL".into();
        assert!(a
            .validate(false)
            .unwrap_err()
            .to_string()
            .contains(".local"));
        a.realm = "ad.example.com".into();
        assert!(a
            .validate(false)
            .unwrap_err()
            .to_string()
            .contains("upper case"));
        a.realm = "EXAMPLE".into();
        assert!(a
            .validate(false)
            .unwrap_err()
            .to_string()
            .contains("two labels"));
    }

    #[test]
    fn rejects_forwarder_equal_to_dc() {
        let mut a = Answers::example();
        a.dns_forwarders = vec!["192.0.2.10".into()];
        assert!(a
            .validate(false)
            .unwrap_err()
            .to_string()
            .contains("forwarding loop"));
        a.dns_forwarders = vec![];
        assert!(a
            .validate(false)
            .unwrap_err()
            .to_string()
            .contains("forwarder"));
    }

    #[test]
    fn subnet_checks() {
        let mut a = Answers::example();
        a.dc_ip = "192.0.3.10".into();
        assert!(a
            .validate(false)
            .unwrap_err()
            .to_string()
            .contains("not inside"));
        a = Answers::example();
        a.lan_subnet = "192.0.2.5/24".into();
        assert!(a
            .validate(false)
            .unwrap_err()
            .to_string()
            .contains("host bits"));
        a = Answers::example();
        a.lan_gateway = "192.0.2.10".into();
        assert!(a
            .validate(false)
            .unwrap_err()
            .to_string()
            .contains("differ"));
        assert!(parse_range("200000-299999").is_ok());
        assert!(parse_range("500-600").is_err());
        assert!(parse_range("3000-2000").is_err());
        assert!(parse_range("abc").is_err());
    }

    #[test]
    fn netbios_rules() {
        assert!(validate_netbios("EXAMPLE").is_ok());
        assert!(validate_netbios("example").is_err());
        assert!(validate_netbios("ABCDEFGHIJKLMNOP").is_err());
        assert!(validate_netbios("12345").is_err());
        assert!(validate_netbios("").is_err());
    }

    #[test]
    fn join_mode() {
        let mut a = Answers::example();
        assert!(a
            .validate(true)
            .unwrap_err()
            .to_string()
            .contains("join_server"));
        a.join_server = Some("dc1.ad.example.com".into());
        a.dc_hostname = "dc2".into();
        a.dc_ip = "192.0.2.11".into();
        a.other_dc_ips = vec!["192.0.2.10".into()];
        a.validate(true).unwrap();
        assert_eq!(
            a.resolvers(),
            vec!["192.0.2.11".to_string(), "192.0.2.10".to_string()]
        );
        a.join_server = Some("dc2.ad.example.com".into());
        assert!(a
            .validate(true)
            .unwrap_err()
            .to_string()
            .contains("another DC"));
    }

    #[test]
    fn web_and_admin_user() {
        let mut a = Answers::example();
        a.web_bind = "nonsense".into();
        assert!(a.validate(false).is_err());
        a = Answers::example();
        a.admin_user = "Administrator".into();
        assert!(a.validate(false).is_err());
        a.admin_user = "bad name".into();
        assert!(a.validate(false).is_err());
        a.image = Some("registry/x:1".into());
        a.admin_user = "alice".into();
        assert!(a
            .validate(false)
            .unwrap_err()
            .to_string()
            .contains("digest"));
    }

    #[test]
    fn backup_answers() {
        let mut a = Answers::example();
        a.backup_offhost_target = "nohost".into();
        assert!(a
            .validate(false)
            .unwrap_err()
            .to_string()
            .contains("backup_offhost_target"));
        a.backup_offhost_target = "backup@10.0.11.14:/var/lib/adpilot-offhost".into();
        a.validate(false).unwrap();
        a.backup_keep_local = 0;
        assert!(a.validate(false).is_err());
        a.backup_keep_local = 7;
        a.backup_gpg_recipient = "nothex".into();
        assert!(a.validate(false).is_err());
        a.backup_gpg_recipient = "A".repeat(40);
        a.validate(false).unwrap();
        a.backup_generate_key = true;
        a.backup_public_key_file = Some("/x.asc".into());
        assert!(a
            .validate(false)
            .unwrap_err()
            .to_string()
            .contains("exclude"));
        a.backup_public_key_file = None;
        a.backup_calendar = Some("daily".into());
        assert!(a.validate(false).is_err());
        a.backup_calendar = Some("*-*-* 03:30:00".into());
        a.validate(false).unwrap();
        assert_eq!(
            a.backup_private_key_out(),
            PathBuf::from("/root/adctl-backup-key-ad.example.com.asc")
        );
    }

    #[test]
    fn toml_roundtrip_and_unknown_fields() {
        let a = Answers::example();
        let text = toml::to_string_pretty(&a).unwrap();
        let b: Answers = toml::from_str(&text).unwrap();
        assert_eq!(a, b);
        assert!(!text.contains("password"));
        assert!(toml::from_str::<Answers>("realm = \"X.Y\"\nadmin_password = \"nope\"\n").is_err());
    }
}
