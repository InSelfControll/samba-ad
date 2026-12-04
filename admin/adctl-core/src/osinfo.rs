//! `/etc/os-release` → distribution family and package manager; `uname -s` /
//! `sw_vers` → macOS.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    Rhel,
    Debian,
    Suse,
    /// macOS (Darwin). Handled by the `macos_client` role, which is built but
    /// has never run against a real Mac: see [`OsInfo::unverified`].
    Macos,
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    pub id: String,
    pub name: String,
    pub version: String,
    pub pretty_name: String,
    pub family: OsFamily,
    /// `dnf`, `apt` or `zypper`; empty when unsupported.
    pub package_manager: String,
}

impl OsInfo {
    pub fn supported(&self) -> bool {
        self.family != OsFamily::Unsupported
    }
    /// The platform has a role but no test evidence yet; the UI warns.
    pub fn unverified(&self) -> bool {
        self.family == OsFamily::Macos
    }
    pub fn is_macos(&self) -> bool {
        self.family == OsFamily::Macos
    }
}

/// Value of the per-host inventory variable [`PLATFORM_VAR`] for a Mac.
pub const PLATFORM_MACOS: &str = "macos";
/// Inventory host variable that routes a host to the `macos_client` role
/// (absent = Linux roles).
pub const PLATFORM_VAR: &str = "ad_client_platform";

/// `uname -s` said Darwin: build the OS description from `sw_vers`
/// (`productName`, `productVersion`). Missing values are tolerated.
pub fn macos(product_name: &str, product_version: &str) -> OsInfo {
    let name = if product_name.trim().is_empty() {
        "macOS"
    } else {
        product_name.trim()
    };
    let version = product_version.trim();
    OsInfo {
        id: "macos".into(),
        name: name.to_string(),
        version: version.to_string(),
        pretty_name: format!("{name} {version}").trim().to_string(),
        family: OsFamily::Macos,
        package_manager: String::new(),
    }
}

fn unquote(v: &str) -> String {
    let v = v.trim();
    if (v.starts_with('"') && v.ends_with('"') || v.starts_with('\'') && v.ends_with('\''))
        && v.len() >= 2
    {
        v[1..v.len() - 1].to_string()
    } else {
        v.to_string()
    }
}

/// Parse the text of `/etc/os-release`.
pub fn parse_os_release(text: &str) -> OsInfo {
    let mut id = String::new();
    let mut id_like = String::new();
    let mut name = String::new();
    let mut version = String::new();
    let mut pretty = String::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = unquote(v);
        match k.trim() {
            "ID" => id = v.to_ascii_lowercase(),
            "ID_LIKE" => id_like = v.to_ascii_lowercase(),
            "NAME" => name = v,
            "VERSION_ID" => version = v,
            "PRETTY_NAME" => pretty = v,
            _ => {}
        }
    }
    let ids: Vec<&str> = std::iter::once(id.as_str())
        .chain(id_like.split_whitespace())
        .collect();
    let has = |xs: &[&str]| ids.iter().any(|i| xs.contains(i));
    let (family, pm) = if has(&["rhel", "fedora", "centos", "rocky", "almalinux", "ol"]) {
        (OsFamily::Rhel, "dnf")
    } else if has(&["debian", "ubuntu", "raspbian", "linuxmint", "pop"]) {
        (OsFamily::Debian, "apt")
    } else if has(&[
        "suse",
        "opensuse",
        "opensuse-leap",
        "opensuse-tumbleweed",
        "sles",
        "sled",
    ]) {
        (OsFamily::Suse, "zypper")
    } else {
        (OsFamily::Unsupported, "")
    };
    OsInfo {
        id,
        name,
        version,
        pretty_name: pretty,
        family,
        package_manager: pm.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families() {
        let r = parse_os_release("NAME=\"Rocky Linux\"\nVERSION_ID=\"9.4\"\nID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\nPRETTY_NAME=\"Rocky Linux 9.4 (Blue Onyx)\"\n");
        assert_eq!(
            (
                r.family.clone(),
                r.package_manager.as_str(),
                r.version.as_str()
            ),
            (OsFamily::Rhel, "dnf", "9.4")
        );
        let d = parse_os_release("PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nNAME=\"Debian GNU/Linux\"\nVERSION_ID=\"13\"\nID=debian\n");
        assert_eq!(
            (d.family.clone(), d.package_manager.as_str()),
            (OsFamily::Debian, "apt")
        );
        let u = parse_os_release("ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\n");
        assert_eq!(u.family, OsFamily::Debian);
        let s = parse_os_release("NAME=\"openSUSE Leap\"\nID=\"opensuse-leap\"\nID_LIKE=\"suse opensuse\"\nVERSION_ID=\"15.6\"\n");
        assert_eq!(
            (s.family.clone(), s.package_manager.as_str()),
            (OsFamily::Suse, "zypper")
        );
        let m = macos("macOS", "14.5");
        assert_eq!(
            (m.family.clone(), m.pretty_name.as_str(), m.id.as_str()),
            (OsFamily::Macos, "macOS 14.5", "macos")
        );
        assert!(m.supported() && m.unverified() && m.package_manager.is_empty());
        assert_eq!(macos("", "").pretty_name, "macOS");
        assert!(!r.unverified());
        let a = parse_os_release("ID=alpine\nVERSION_ID=3.20\n");
        assert_eq!(a.family, OsFamily::Unsupported);
        assert!(!a.supported());
    }
}
