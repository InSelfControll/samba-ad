//! Certificate pinning.
//!
//! The lab server uses a self-signed certificate, so the usual chain
//! validation is useless. Instead the GUI remembers the SHA-256 fingerprint of
//! the server certificate per `host:port` (trust on first use, confirmed by the
//! user) and refuses any connection presenting a different certificate.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::{Digest, Sha256};

/// SHA-256 over the DER encoding of the server's end-entity certificate
/// (the same value `openssl x509 -fingerprint -sha256` prints).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    pub fn of_der(der: &[u8]) -> Self {
        let digest = Sha256::digest(der);
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        Fingerprint(out)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// `AB:CD:...` upper-case colon-separated hex, as OpenSSL prints it.
    pub fn to_colon_hex(&self) -> String {
        self.0
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    /// Accepts colon-separated or plain hex, any case, optional `sha256`
    /// prefix (`SHA256:...` / `sha256 Fingerprint=...`).
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let s = s.rsplit(['=', ' ']).next().unwrap_or(s);
        let s = s
            .strip_prefix("SHA256:")
            .or_else(|| s.strip_prefix("sha256:"))
            .unwrap_or(s);
        let hex_str: String = s.chars().filter(|c| *c != ':').collect();
        let bytes = hex::decode(&hex_str).map_err(|e| format!("not a hex fingerprint: {e}"))?;
        if bytes.len() != 32 {
            return Err(format!(
                "a SHA-256 fingerprint has 32 bytes, got {}",
                bytes.len()
            ));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(Fingerprint(out))
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_colon_hex())
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", self.to_colon_hex())
    }
}

/// Key under which a server is pinned: `host:port`, lower-case.
pub fn pin_key(url: &url::Url) -> Result<String, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "URL has no host".to_string())?
        .to_ascii_lowercase();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| "URL has no port".to_string())?;
    Ok(format!("{host}:{port}"))
}

/// Pinned fingerprints, one JSON object `{ "host:port": "AB:CD:..." }`
/// in the user's config directory.
#[derive(Debug, Clone)]
pub struct PinStore {
    path: PathBuf,
    pins: BTreeMap<String, String>,
}

impl PinStore {
    /// `$ADCTL_GUI_CONFIG_DIR/pins.json` or
    /// `<user config dir>/adctl-gui/pins.json` (`~/.config/adctl-gui` on Linux).
    pub fn default_path() -> Option<PathBuf> {
        if let Some(dir) = std::env::var_os("ADCTL_GUI_CONFIG_DIR") {
            return Some(PathBuf::from(dir).join("pins.json"));
        }
        directories::ProjectDirs::from("", "", "adctl-gui")
            .map(|d| d.config_dir().join("pins.json"))
    }

    /// Opens the store; a missing file is an empty store.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let pins = match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str::<BTreeMap<String, String>>(&text)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e),
        };
        Ok(PinStore { path, pins })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn get(&self, key: &str) -> Option<Fingerprint> {
        self.pins.get(key).and_then(|s| Fingerprint::parse(s).ok())
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.pins.keys().map(String::as_str)
    }

    /// Pins (or re-pins) a server and writes the file (0600, atomic rename).
    pub fn set(&mut self, key: &str, fp: Fingerprint) -> io::Result<()> {
        self.pins.insert(key.to_string(), fp.to_colon_hex());
        self.save()
    }

    pub fn remove(&mut self, key: &str) -> io::Result<bool> {
        let removed = self.pins.remove(key).is_some();
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    fn save(&self) -> io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let text = serde_json::to_string_pretty(&self.pins)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp)?;
            io::Write::write_all(&mut f, text.as_bytes())?;
            io::Write::write_all(&mut f, b"\n")?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, &self.path)
    }
}

/// How the verifier treats the presented certificate.
#[derive(Debug, Clone)]
pub enum PinMode {
    /// Accept anything, just record the fingerprint (used once, before the
    /// user has confirmed; no credentials are sent on a probe connection).
    Probe,
    /// Accept only this fingerprint.
    Pinned(Fingerprint),
}

/// A `rustls` verifier that compares the leaf certificate's SHA-256 with the
/// pin instead of validating a chain. Always records what the server sent so
/// the client can report a mismatch precisely.
#[derive(Debug)]
pub struct PinVerifier {
    mode: PinMode,
    seen: Mutex<Option<Fingerprint>>,
    provider: Arc<CryptoProvider>,
}

impl PinVerifier {
    pub fn new(mode: PinMode) -> Self {
        PinVerifier {
            mode,
            seen: Mutex::new(None),
            provider: Arc::new(rustls::crypto::ring::default_provider()),
        }
    }

    pub fn mode(&self) -> &PinMode {
        &self.mode
    }

    /// Fingerprint of the certificate presented in the most recent handshake.
    pub fn seen(&self) -> Option<Fingerprint> {
        *self.seen.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// `Some((expected, actual))` when the last handshake was rejected.
    pub fn mismatch(&self) -> Option<(Fingerprint, Fingerprint)> {
        match (&self.mode, self.seen()) {
            (PinMode::Pinned(expected), Some(actual)) if *expected != actual => {
                Some((*expected, actual))
            }
            _ => None,
        }
    }

    /// A TLS client configuration that uses this verifier (HTTP/1.1 only).
    pub fn tls_config(self: &Arc<Self>) -> rustls::ClientConfig {
        let mut cfg = rustls::ClientConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()
            .expect("ring provider supports the default protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(self.clone())
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        cfg
    }
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let actual = Fingerprint::of_der(end_entity.as_ref());
        *self.seen.lock().unwrap_or_else(|p| p.into_inner()) = Some(actual);
        match self.mode {
            PinMode::Probe => Ok(ServerCertVerified::assertion()),
            PinMode::Pinned(expected) if expected == actual => Ok(ServerCertVerified::assertion()),
            PinMode::Pinned(_) => Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_formats_and_parses() {
        let fp = Fingerprint::of_der(b"not really a certificate");
        let text = fp.to_colon_hex();
        assert_eq!(text.len(), 32 * 3 - 1);
        assert_eq!(Fingerprint::parse(&text).unwrap(), fp);
        assert_eq!(
            Fingerprint::parse(&text.to_lowercase().replace(':', "")).unwrap(),
            fp
        );
        assert_eq!(
            Fingerprint::parse(&format!("sha256 Fingerprint={text}")).unwrap(),
            fp
        );
        assert!(Fingerprint::parse("AB:CD").is_err());
        assert!(Fingerprint::parse("zz").is_err());
    }

    #[test]
    fn pin_key_uses_host_and_port() {
        let u = url::Url::parse("https://10.0.11.14:8443/").unwrap();
        assert_eq!(pin_key(&u).unwrap(), "10.0.11.14:8443");
        let u = url::Url::parse("https://ADCTL.Example.com/api").unwrap();
        assert_eq!(pin_key(&u).unwrap(), "adctl.example.com:443");
    }

    #[test]
    fn store_round_trip() {
        let dir = std::env::temp_dir().join(format!("adctl-gui-pins-{}", std::process::id()));
        let path = dir.join("pins.json");
        let fp = Fingerprint::of_der(b"cert");
        {
            let mut s = PinStore::open(&path).unwrap();
            assert!(s.get("a:1").is_none());
            s.set("a:1", fp).unwrap();
        }
        let s = PinStore::open(&path).unwrap();
        assert_eq!(s.get("a:1"), Some(fp));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let mut s = s;
        assert!(s.remove("a:1").unwrap());
        assert!(PinStore::open(&path).unwrap().get("a:1").is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn verifier_accepts_pin_and_rejects_other() {
        let good = CertificateDer::from(b"good cert".to_vec());
        let bad = CertificateDer::from(b"bad cert".to_vec());
        let fp = Fingerprint::of_der(good.as_ref());
        let v = PinVerifier::new(PinMode::Pinned(fp));
        let name = ServerName::try_from("example.com").unwrap();
        assert!(v
            .verify_server_cert(&good, &[], &name, &[], UnixTime::now())
            .is_ok());
        assert!(v.mismatch().is_none());
        assert!(v
            .verify_server_cert(&bad, &[], &name, &[], UnixTime::now())
            .is_err());
        let (expected, actual) = v.mismatch().unwrap();
        assert_eq!(expected, fp);
        assert_eq!(actual, Fingerprint::of_der(bad.as_ref()));

        let probe = PinVerifier::new(PinMode::Probe);
        assert!(probe
            .verify_server_cert(&bad, &[], &name, &[], UnixTime::now())
            .is_ok());
        assert_eq!(probe.seen(), Some(Fingerprint::of_der(bad.as_ref())));
    }
}
