//! WinRM remote mode for "Add Windows machine": adctl runs the generated join
//! script on the machine itself instead of handing it to an administrator.
//!
//! Two steps, like the SSH onboarding: [`probe`] looks at the listener and
//! returns the certificate fingerprint (no credential is sent); the
//! administrator compares it with the machine and confirms; [`join`] starts a
//! job that connects with exactly that certificate pinned and runs the script,
//! handling rename → restart → join → restart. The work is done by a Python
//! helper (`adwinrm.py`, library `pypsrp`) that receives everything secret on
//! stdin. HTTP is accepted only with NTLM/Kerberos message encryption; Basic
//! authentication is never used.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use serde::Deserialize;

use adctl_core::validate;
use adctl_core::{JobKind, JobSummary, WinrmJoinRequest, WinrmPin, WinrmProbe, WinrmProbeRequest};

use crate::auth::CurrentUser;
use crate::cmd;
use crate::errors::AppError;
use crate::jobs::Step;
use crate::state::SharedState;

const HELPER: &str = include_str!("adwinrm.py");

/// Certificate fingerprints confirmed by an administrator, by `address:port`
/// (`<state>/winrm_pins.json`). Like `known_hosts` for SSH.
pub struct WinrmPins {
    file: PathBuf,
    pins: Mutex<BTreeMap<String, String>>,
}

impl WinrmPins {
    pub fn load(file: PathBuf) -> Self {
        let pins = std::fs::read_to_string(&file)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        Self {
            file,
            pins: Mutex::new(pins),
        }
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.pins
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(key)
            .cloned()
    }

    fn set(&self, key: &str, fingerprint: &str) {
        let mut m = self.pins.lock().unwrap_or_else(|p| p.into_inner());
        m.insert(key.to_string(), fingerprint.to_string());
        let text = serde_json::to_string_pretty(&*m).unwrap_or_default();
        let tmp = self.file.with_extension("json.tmp");
        if let Err(e) = std::fs::write(&tmp, text).and_then(|_| std::fs::rename(&tmp, &self.file)) {
            tracing::error!("winrm_pins.json write: {e}");
        }
    }
}

/// IP address or host name; returned trimmed.
pub fn check_address(s: &str) -> Result<String, AppError> {
    let s = s.trim();
    if s.parse::<std::net::IpAddr>().is_ok() || validate::is_hostname(&s.to_ascii_lowercase()) {
        Ok(s.to_string())
    } else {
        Err(AppError::BadRequest(format!(
            "invalid address {s:?}: give an IP address or a host name"
        )))
    }
}

/// A Windows account name as typed (`Administrator`, `.\admin`,
/// `PC1\admin`, `admin@domain`): 1-104 printable characters, none of the
/// characters Windows forbids in account names except the `\` and `@`
/// separators.
pub fn check_username(s: &str) -> Result<String, AppError> {
    let s = s.trim();
    let bad = s.is_empty()
        || s.chars().count() > 104
        || s.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '"' | '/'
                        | '['
                        | ']'
                        | ':'
                        | ';'
                        | '|'
                        | '='
                        | ','
                        | '+'
                        | '*'
                        | '?'
                        | '<'
                        | '>'
                )
        });
    if bad {
        Err(AppError::BadRequest(
            "invalid user name: give a local administrator such as Administrator or .\\admin"
                .into(),
        ))
    } else {
        Ok(s.to_string())
    }
}

/// 64 hex digits, with or without `:` separators; returned lower-case.
pub fn normalize_fingerprint(s: &str) -> Result<String, AppError> {
    let f: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-'))
        .collect::<String>()
        .to_ascii_lowercase();
    if f.len() == 64 && f.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(f)
    } else {
        Err(AppError::BadRequest(
            "the certificate fingerprint must be 64 hexadecimal digits (SHA-256)".into(),
        ))
    }
}

pub fn display_fingerprint(f: &str) -> String {
    f.as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join(":")
}

fn default_port(https: bool) -> u16 {
    if https {
        5986
    } else {
        5985
    }
}

/// PowerShell for the Windows machine that prints the SHA-256 fingerprint of
/// the certificate its HTTPS listener uses.
pub const VERIFY_COMMAND: &str = "$t = (Get-ChildItem WSMan:\\localhost\\Listener | Where-Object Keys -contains 'Transport=HTTPS' | Get-ChildItem | Where-Object Name -eq CertificateThumbprint).Value; (Get-FileHash -Algorithm SHA256 -InputStream ([IO.MemoryStream]::new((Get-Item Cert:\\LocalMachine\\My\\$t).RawData))).Hash";

fn helper_argv(state: &SharedState) -> Vec<String> {
    vec![
        state.config.winrm_python().to_string_lossy().into_owned(),
        "-I".into(),
        "-c".into(),
        HELPER.into(),
    ]
}

#[derive(Deserialize)]
struct ProbeOut {
    ok: bool,
    #[serde(default)]
    fingerprint: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    not_after: String,
    #[serde(default)]
    detail: String,
}

/// Look at the WinRM listener. Sends no credential.
pub async fn probe(state: &SharedState, req: &WinrmProbeRequest) -> Result<WinrmProbe, AppError> {
    let address = check_address(&req.address)?;
    let port = req.port.unwrap_or(default_port(req.https));
    let input =
        serde_json::json!({"mode": "probe", "address": address, "port": port, "https": req.https})
            .to_string();
    let out = cmd::run(
        &helper_argv(state),
        Some(input.as_bytes()),
        std::time::Duration::from_secs(25),
    )
    .await?;
    let parsed: ProbeOut = serde_json::from_str(out.stdout.trim()).map_err(|_| {
        AppError::Internal(format!(
            "WinRM helper failed: {}",
            out.message().lines().last().unwrap_or("no output")
        ))
    })?;
    if !parsed.ok {
        return Err(AppError::BadRequest(format!(
            "no WinRM {} listener on {address}:{port} ({}). On the machine: Enable-PSRemoting, and for HTTPS a listener with a certificate; see the Windows help page.",
            if req.https { "HTTPS" } else { "HTTP" },
            parsed.detail
        )));
    }
    let pin = if !req.https {
        WinrmPin::None
    } else {
        match state.winrm.get(&format!("{address}:{port}")) {
            None => WinrmPin::New,
            Some(known) if known == parsed.fingerprint => WinrmPin::Known,
            Some(_) => WinrmPin::Changed,
        }
    };
    Ok(WinrmProbe {
        address,
        port,
        https: req.https,
        fingerprint_display: display_fingerprint(&parsed.fingerprint),
        fingerprint: parsed.fingerprint,
        subject: parsed.subject,
        not_after: parsed.not_after,
        pin,
        verify_command: if req.https {
            VERIFY_COMMAND.to_string()
        } else {
            String::new()
        },
    })
}

/// Start the remote join job for the pre-staged machine `name`.
pub async fn join(
    state: &SharedState,
    user: &CurrentUser,
    name: &str,
    req: &WinrmJoinRequest,
) -> Result<JobSummary, AppError> {
    let res = async {
        let address = check_address(&req.address)?;
        let username = check_username(&req.username)?;
        if req.password.is_empty() {
            return Err(AppError::BadRequest("the password is empty".into()));
        }
        if req.password.len() > 256 || req.password.chars().any(|c| c == '\n' || c == '\r') {
            return Err(AppError::BadRequest("invalid password".into()));
        }
        let port = req.port.unwrap_or(default_port(req.https));
        let fingerprint = if req.https {
            let f = normalize_fingerprint(&req.fingerprint)?;
            if let Some(known) = state.winrm.get(&format!("{address}:{port}")) {
                if known != f {
                    tracing::warn!("WinRM certificate of {address}:{port} replaced by {}", user.username);
                }
            }
            f
        } else {
            String::new()
        };
        let (computer, domain, script) = crate::windows::remote_script(state, user, name).await?;
        let mut input = serde_json::json!({
            "mode": "join",
            "address": address,
            "port": port,
            "https": req.https,
            "fingerprint": fingerprint,
            "username": username,
            "password": req.password,
            "computer": computer,
            "domain": domain,
            "script": script,
        })
        .to_string()
        .into_bytes();
        let scheme = if req.https { "https" } else { "http" };
        let label = format!(
            "WinRM join of {computer} at {scheme}://{address}:{port} as {username} (credentials and script on stdin)"
        );
        let job = state.jobs.start(
            JobKind::WindowsJoin,
            crate::files::kind_title(JobKind::WindowsJoin, &computer),
            &user.username,
            &computer,
            vec![Step::CommandStdin {
                label,
                argv: helper_argv(state),
                env: vec![],
                stdin: input.clone(),
            }],
            None,
        );
        input.iter_mut().for_each(|b| *b = 0);
        let job = job?;
        if req.https {
            // the administrator confirmed this certificate: remember it
            state.winrm.set(&format!("{address}:{port}"), &fingerprint);
        }
        Ok((job, format!("{scheme}://{address}:{port} as {username}")))
    }
    .await;
    match res {
        Ok((job, how)) => {
            state.audit.record(
                &user.username,
                &user.ip,
                "windows.winrm_join",
                name,
                "ok",
                &format!("job {} over {how}", job.id),
            );
            Ok(job)
        }
        Err(e) => {
            state.audit.record(
                &user.username,
                &user.ip,
                "windows.winrm_join",
                name,
                "error",
                &e.to_string(),
            );
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_users_fingerprints() {
        assert_eq!(check_address(" 10.0.11.28 ").unwrap(), "10.0.11.28");
        assert!(check_address("pc1.ad.example.com").is_ok());
        assert!(check_address("fe80::1").is_ok());
        for bad in ["", "10.0.0.1; rm", "a b", "http://x", "x/y"] {
            assert!(check_address(bad).is_err(), "{bad}");
        }
        for ok in ["Administrator", ".\\admin", "PC1\\local admin", "admin@pc1"] {
            assert!(check_username(ok).is_ok(), "{ok}");
        }
        for bad in ["", "a\nb", "a\"b", "a;b", "x|y"] {
            assert!(check_username(bad).is_err(), "{bad}");
        }
        let f = "AB:".repeat(31) + "AB";
        assert_eq!(normalize_fingerprint(&f).unwrap(), "ab".repeat(32));
        assert_eq!(display_fingerprint(&"ab".repeat(32)), f);
        assert!(normalize_fingerprint("abcd").is_err());
        assert!(normalize_fingerprint(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn helper_never_offers_basic_auth_and_pins_https() {
        // the security properties the help page promises are in the helper
        assert!(HELPER.contains("auth=\"negotiate\""));
        assert!(!HELPER.contains("auth=\"basic\""));
        assert!(HELPER.contains("encryption=\"auto\" if self.https else \"always\""));
        assert!(HELPER.contains("assert_fingerprint"));
        assert!(HELPER.contains("the WinRM certificate changed"));
    }

    #[test]
    fn join_request_debug_hides_the_password() {
        let r = WinrmJoinRequest {
            address: "10.0.0.1".into(),
            username: "Administrator".into(),
            password: "hunter2hunter2".into(),
            ..Default::default()
        };
        assert!(!format!("{r:?}").contains("hunter2"));
    }
}
