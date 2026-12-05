//! Authentication and sessions.
//!
//! * Login verifies the password with `kinit` inside the primary DC container
//!   (password on stdin only, memory credential cache that dies with the
//!   process), then maps AD group membership to a role.
//! * Sessions are 256-bit random ids in a server-side map; the cookie is
//!   `HttpOnly; Secure; SameSite=Strict`; 30 minutes idle timeout.
//! * Every state-changing request carries the session's CSRF token (form field
//!   `csrf` or header `X-CSRF-Token`).
//! * The HTML login form itself is protected against login CSRF with a
//!   pre-session token ([`LoginCsrf`]): a signed `adctl_login` cookie plus a
//!   hidden field, double-submit. The JSON API login needs no token: it only
//!   accepts `Content-Type: application/json`, which a cross-site form cannot
//!   send without a CORS preflight (and the server never answers one).
//! * Failed logins are rate limited per user+IP.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::{FromRequest, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, Method};
use axum::middleware::Next;
use axum::response::Response;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use subtle::ConstantTimeEq;

use adctl_core::{validate, Role};

use crate::errors::AppError;
use crate::state::SharedState;

pub const COOKIE: &str = "adctl_session";

#[derive(Debug, Clone)]
pub struct Session {
    pub id: String,
    pub username: String,
    pub role: Role,
    pub csrf: String,
    pub ip: String,
    last_seen: Instant,
}

/// What handlers see about the caller.
#[derive(Debug, Clone)]
pub struct CurrentUser {
    pub username: String,
    pub role: Role,
    pub csrf: String,
    pub ip: String,
    pub session_id: String,
}

impl CurrentUser {
    pub fn check_csrf(&self, token: &str) -> Result<(), AppError> {
        if token.len() == self.csrf.len()
            && bool::from(token.as_bytes().ct_eq(self.csrf.as_bytes()))
        {
            Ok(())
        } else {
            Err(AppError::Forbidden("missing or invalid CSRF token".into()))
        }
    }
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("OS randomness");
    hex::encode(buf)
}

pub struct SessionStore {
    idle: Duration,
    inner: Mutex<HashMap<String, Session>>,
}

impl SessionStore {
    pub fn new(idle: Duration) -> Self {
        Self {
            idle,
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn create(&self, username: &str, role: Role, ip: &str) -> Session {
        let s = Session {
            id: random_hex(32),
            username: username.to_string(),
            role,
            csrf: random_hex(32),
            ip: ip.to_string(),
            last_seen: Instant::now(),
        };
        let mut map = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let idle = self.idle;
        map.retain(|_, v| v.last_seen.elapsed() < idle);
        map.insert(s.id.clone(), s.clone());
        s
    }

    /// Look up and refresh a session; expired sessions are dropped.
    pub fn touch(&self, id: &str) -> Option<CurrentUser> {
        let mut map = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let s = map.get_mut(id)?;
        if s.last_seen.elapsed() >= self.idle {
            map.remove(id);
            return None;
        }
        s.last_seen = Instant::now();
        Some(CurrentUser {
            username: s.username.clone(),
            role: s.role,
            csrf: s.csrf.clone(),
            ip: s.ip.clone(),
            session_id: s.id.clone(),
        })
    }

    pub fn remove(&self, id: &str) {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(id);
    }

    pub fn idle(&self) -> Duration {
        self.idle
    }
}

pub struct RateLimiter {
    max: u32,
    window: Duration,
    inner: Mutex<HashMap<String, Vec<Instant>>>,
}

impl RateLimiter {
    pub fn new(max: u32, window: Duration) -> Self {
        Self {
            max,
            window,
            inner: Mutex::new(HashMap::new()),
        }
    }

    fn key(user: &str, ip: &str) -> String {
        format!("{user}|{ip}")
    }

    pub fn check(&self, user: &str, ip: &str) -> Result<(), AppError> {
        let mut map = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let window = self.window;
        map.retain(|_, v| {
            v.retain(|t| t.elapsed() < window);
            !v.is_empty()
        });
        match map.get(&Self::key(user, ip)) {
            Some(v) if v.len() >= self.max as usize => Err(AppError::RateLimited),
            _ => Ok(()),
        }
    }

    pub fn failure(&self, user: &str, ip: &str) {
        let mut map = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        map.entry(Self::key(user, ip))
            .or_default()
            .push(Instant::now());
    }

    pub fn success(&self, user: &str, ip: &str) {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&Self::key(user, ip));
    }
}

/// Verify a password with `kinit` on the primary DC and return the user's role.
pub async fn login(
    state: &SharedState,
    username: &str,
    password: &str,
    ip: &str,
) -> Result<Session, AppError> {
    if !validate::is_posix_name(username) {
        // generic message: do not reveal which part failed
        return Err(AppError::Unauthorized);
    }
    validate::password(password).map_err(|_| AppError::Unauthorized)?;
    state.rate.check(username, ip)?;
    let cfg = &state.config;
    let dc = cfg.primary_dc();
    let principal = format!("{username}@{}", cfg.realm);
    let mut secret = password.as_bytes().to_vec();
    secret.push(b'\n');
    let out = state
        .backend
        .run(
            dc,
            &["kinit", &principal],
            &[("KRB5CCNAME", "MEMORY:adctl")],
            Some(&secret),
            state.cmd_timeout(),
        )
        .await?;
    secret.iter_mut().for_each(|b| *b = 0);
    if !out.success() {
        state.rate.failure(username, ip);
        state
            .audit
            .record(username, ip, "login", "", "denied", "bad credentials");
        tracing::warn!(
            "login failed for {username} from {ip}: {}",
            out.stderr.trim()
        );
        return Err(AppError::Unauthorized);
    }
    let role = match lookup_role(state, username).await? {
        Some(r) => r,
        None => {
            state.rate.failure(username, ip);
            state
                .audit
                .record(username, ip, "login", "", "denied", "not in an adctl group");
            return Err(AppError::Forbidden(format!(
                "{username} is not a member of {} or {}",
                cfg.admin_group, cfg.viewer_group
            )));
        }
    };
    state.rate.success(username, ip);
    let session = state.sessions.create(username, role, ip);
    state
        .audit
        .record(username, ip, "login", "", "ok", role.as_str());
    Ok(session)
}

#[derive(Deserialize)]
struct ShowOut {
    #[serde(default)]
    object: Option<ShowObject>,
    #[serde(default)]
    failed: bool,
    #[serde(default)]
    msg: String,
}

#[derive(Deserialize)]
struct ShowObject {
    #[serde(default, rename = "memberOf")]
    member_of: Vec<String>,
    #[serde(default)]
    disabled: bool,
}

/// `adposix --json show <user>` → role from direct group membership.
pub async fn lookup_role(state: &SharedState, username: &str) -> Result<Option<Role>, AppError> {
    let cfg = &state.config;
    let out = state
        .backend
        .run(
            cfg.primary_dc(),
            &["adposix", "--json", "show", username],
            &[],
            None,
            state.cmd_timeout(),
        )
        .await?;
    let parsed: ShowOut = serde_json::from_str(out.stdout.trim()).map_err(|e| {
        AppError::Internal(format!("adposix show {username}: unparsable output ({e})"))
    })?;
    if parsed.failed {
        return Err(AppError::Internal(format!(
            "adposix show {username}: {}",
            parsed.msg
        )));
    }
    let Some(obj) = parsed.object else {
        return Ok(None);
    };
    if obj.disabled {
        return Ok(None);
    }
    let cns: Vec<String> = obj
        .member_of
        .iter()
        .filter_map(|dn| dn.split(',').next())
        .filter_map(|rdn| rdn.strip_prefix("CN="))
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if cns
        .iter()
        .any(|c| *c == cfg.admin_group.to_ascii_lowercase())
    {
        Ok(Some(Role::Admin))
    } else if cns
        .iter()
        .any(|c| *c == cfg.viewer_group.to_ascii_lowercase())
    {
        Ok(Some(Role::Viewer))
    } else {
        Ok(None)
    }
}

// ------------------------------------------------------- login CSRF token --

pub const LOGIN_COOKIE: &str = "adctl_login";
/// A login form must be submitted within this time.
const LOGIN_TOKEN_TTL: Duration = Duration::from_secs(15 * 60);

/// Pre-session CSRF protection for `/login` (double submit with a signed
/// cookie): the login page sets `adctl_login=<issued>.<nonce>.<hmac>` and
/// puts `<nonce>` into a hidden field. The key is random per process, so
/// tokens die with a restart, like sessions.
pub struct LoginCsrf {
    key: ring::hmac::Key,
}

impl Default for LoginCsrf {
    fn default() -> Self {
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).expect("OS randomness");
        Self {
            key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &secret),
        }
    }
}

impl LoginCsrf {
    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn mac(&self, payload: &str) -> String {
        hex::encode(ring::hmac::sign(&self.key, payload.as_bytes()).as_ref())
    }

    /// (cookie value, hidden field value)
    pub fn issue(&self) -> (String, String) {
        self.issue_at(Self::now())
    }

    fn issue_at(&self, issued: u64) -> (String, String) {
        let nonce = random_hex(16);
        let payload = format!("{issued}.{nonce}");
        let mac = self.mac(&payload);
        (format!("{payload}.{mac}"), nonce)
    }

    /// The cookie must carry a valid, unexpired signature and the form field
    /// must equal the nonce inside it.
    pub fn verify(&self, cookie: &str, field: &str) -> bool {
        self.verify_at(cookie, field, Self::now())
    }

    fn verify_at(&self, cookie: &str, field: &str, now: u64) -> bool {
        let mut parts = cookie.splitn(3, '.');
        let (Some(issued), Some(nonce), Some(mac)) = (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        let Ok(issued_at) = issued.parse::<u64>() else {
            return false;
        };
        if nonce.len() != 32 || !nonce.chars().all(|c| c.is_ascii_hexdigit()) {
            return false;
        }
        let expected = self.mac(&format!("{issued}.{nonce}"));
        let mac_ok =
            mac.len() == expected.len() && bool::from(mac.as_bytes().ct_eq(expected.as_bytes()));
        let field_ok =
            field.len() == nonce.len() && bool::from(field.as_bytes().ct_eq(nonce.as_bytes()));
        let fresh = now >= issued_at && now - issued_at <= LOGIN_TOKEN_TTL.as_secs();
        mac_ok && field_ok && fresh
    }
}

pub fn login_cookie(headers: &HeaderMap) -> Option<String> {
    cookie_value(headers, LOGIN_COOKIE)
        .filter(|v| v.len() <= 128 && v.chars().all(|c| c.is_ascii_hexdigit() || c == '.'))
}

pub fn set_login_cookie(value: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{LOGIN_COOKIE}={value}; Path=/login; HttpOnly; Secure; SameSite=Strict; Max-Age={}",
        LOGIN_TOKEN_TTL.as_secs()
    ))
    .expect("ascii cookie")
}

pub fn clear_login_cookie() -> HeaderValue {
    HeaderValue::from_static(
        "adctl_login=; Path=/login; HttpOnly; Secure; SameSite=Strict; Max-Age=0",
    )
}

// ---------------------------------------------------------------- cookies --

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(';'))
        .map(str::trim)
        .find_map(|kv| kv.strip_prefix(&format!("{name}=")).map(|v| v.to_string()))
}

pub fn session_cookie(headers: &HeaderMap) -> Option<String> {
    cookie_value(headers, COOKIE)
        .filter(|v| v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()))
}

pub fn set_cookie(session_id: &str, idle: Duration) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{COOKIE}={session_id}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age={}",
        idle.as_secs()
    ))
    .expect("ascii cookie")
}

pub fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static("adctl_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0")
}

// ------------------------------------------------------------- middleware --

fn is_api(path: &str) -> bool {
    path.starts_with("/api/")
}

fn reject(path: &str, e: AppError) -> Response {
    if is_api(path) {
        e.into_json_response()
    } else {
        e.into_html_response()
    }
}

/// Require a valid session; attach `CurrentUser`; enforce the CSRF header on
/// unsafe API methods (HTML forms are checked by [`CsrfForm`]).
pub async fn require_session(
    State(state): State<SharedState>,
    mut req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path().to_string();
    let Some(user) = session_cookie(req.headers()).and_then(|id| state.sessions.touch(&id)) else {
        return reject(&path, AppError::Unauthorized);
    };
    let safe = matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if is_api(&path) && !safe {
        let token = req
            .headers()
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if let Err(e) = user.check_csrf(token) {
            return reject(&path, e);
        }
    }
    req.extensions_mut().insert(user);
    next.run(req).await
}

// ------------------------------------------------------------- extractors --

/// Any logged-in user.
pub struct Auth(pub CurrentUser);

impl<S: Send + Sync> FromRequestParts<S> for Auth {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<CurrentUser>()
            .cloned()
            .map(Auth)
            .ok_or_else(|| reject(parts.uri.path(), AppError::Unauthorized))
    }
}

/// A logged-in user with the admin role (read-write).
pub struct Admin(pub CurrentUser);

impl<S: Send + Sync> FromRequestParts<S> for Admin {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let Auth(user) = Auth::from_request_parts(parts, state).await?;
        if user.role.can_write() {
            Ok(Admin(user))
        } else {
            Err(reject(
                parts.uri.path(),
                AppError::Forbidden(format!("{} has read-only access", user.username)),
            ))
        }
    }
}

#[derive(Deserialize)]
struct CsrfField {
    #[serde(default)]
    csrf: String,
}

/// An HTML form body whose `csrf` field must match the session token.
pub struct CsrfForm<T>(pub T);

impl<T, S> FromRequest<S> for CsrfForm<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let (mut parts, body) = req.into_parts();
        let Auth(user) = Auth::from_request_parts(&mut parts, state).await?;
        let path = parts.uri.path().to_string();
        let bytes = axum::body::to_bytes(body, 1 << 20)
            .await
            .map_err(|e| reject(&path, AppError::BadRequest(format!("body: {e}"))))?;
        let csrf: CsrfField = serde_urlencoded::from_bytes(&bytes)
            .map_err(|e| reject(&path, AppError::BadRequest(format!("form: {e}"))))?;
        user.check_csrf(&csrf.csrf).map_err(|e| reject(&path, e))?;
        let value: T = serde_urlencoded::from_bytes(&bytes)
            .map_err(|e| reject(&path, AppError::BadRequest(format!("form: {e}"))))?;
        Ok(CsrfForm(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn login_csrf_round_trip() {
        let c = LoginCsrf::default();
        let (cookie, field) = c.issue();
        assert!(c.verify(&cookie, &field));
        // field must match the nonce in the cookie
        assert!(!c.verify(&cookie, "0000"));
        let (other_cookie, other_field) = c.issue();
        assert!(!c.verify(&cookie, &other_field));
        assert!(c.verify(&other_cookie, &other_field));
        // tampering with the cookie breaks the signature
        let mut bad = cookie.clone();
        bad.replace_range(0..1, if cookie.starts_with('1') { "2" } else { "1" });
        assert!(!c.verify(&bad, &field));
        // a different key (restart) rejects old tokens
        assert!(!LoginCsrf::default().verify(&cookie, &field));
        // garbage
        assert!(!c.verify("", ""));
        assert!(!c.verify("a.b", &field));
    }

    #[test]
    fn login_csrf_expires() {
        let c = LoginCsrf::default();
        let (cookie, field) = c.issue_at(1_000_000);
        assert!(c.verify_at(&cookie, &field, 1_000_000 + 60));
        assert!(!c.verify_at(&cookie, &field, 1_000_000 + 15 * 60 + 1));
        // not valid before it was issued (clock moved back)
        assert!(!c.verify_at(&cookie, &field, 999_999));
    }

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("adctl_login=1.ab.cd; adctl_session=zz"),
        );
        assert_eq!(login_cookie(&h).as_deref(), Some("1.ab.cd"));
        assert_eq!(session_cookie(&h), None, "session id must be 64 hex chars");
        let sid = "a".repeat(64);
        h.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("adctl_session={sid}")).unwrap(),
        );
        assert_eq!(session_cookie(&h).as_deref(), Some(sid.as_str()));
    }
}
