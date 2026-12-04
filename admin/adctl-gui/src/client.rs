//! Async client for `adctl-server`'s `/api/v1` JSON interface.
//!
//! * TLS: the server certificate is pinned by SHA-256 fingerprint
//!   ([`crate::pin`]); nothing else is trusted.
//! * Auth: `POST /login` sets the `adctl_session` cookie and returns a CSRF
//!   token; both are kept in memory only and sent on every later request.
//!   The password is passed through to the login request and dropped.
//! * Errors: the server's `{ "error": "..." }` body becomes
//!   [`Error::Api`] with the HTTP status, so a viewer's `403` reads clearly.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::header::{CONTENT_TYPE, COOKIE, SET_COOKIE};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use adctl_core::*;

use crate::pin::{Fingerprint, PinMode, PinVerifier};
use crate::sse::{Parser, SseEvent};

pub const COOKIE_NAME: &str = "adctl_session";
const CSRF_HEADER: &str = "x-csrf-token";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    #[error("server certificate changed: pinned {expected}, presented {actual}")]
    PinMismatch {
        expected: Fingerprint,
        actual: Fingerprint,
    },
    /// The server answered with an error status. `message` is the server's
    /// `error` field when present, otherwise the body/status text.
    #[error("{message} (HTTP {status})")]
    Api { status: u16, message: String },
    #[error("{0}")]
    Transport(String),
    #[error("invalid server URL: {0}")]
    Url(String),
    #[error("not logged in")]
    NotLoggedIn,
    #[error("unexpected response: {0}")]
    Decode(String),
}

impl Error {
    pub fn status(&self) -> Option<u16> {
        match self {
            Error::Api { status, .. } => Some(*status),
            _ => None,
        }
    }
    pub fn is_forbidden(&self) -> bool {
        self.status() == Some(403)
    }
    pub fn is_unauthorized(&self) -> bool {
        self.status() == Some(401)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// `POST /api/v1/hosts` answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddHostResponse {
    pub ok: bool,
    pub host: String,
    pub group: String,
    pub job: Option<JobSummary>,
}

/// `GET /api/v1/ssh/public_key` answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshPublicKey {
    pub public_key: String,
    pub known_hosts: String,
}

#[derive(Debug, Default)]
struct Session {
    cookie: Option<String>,
    csrf: Option<String>,
    me: Option<Me>,
}

/// One server connection. Cheap to clone through an `Arc`; safe to use from
/// many tasks at once.
#[derive(Debug)]
pub struct Client {
    http: reqwest::Client,
    base: url::Url,
    verifier: Arc<PinVerifier>,
    session: Mutex<Session>,
}

fn normalize_base(base: &str) -> Result<url::Url> {
    let mut s = base.trim().to_string();
    if !s.contains("://") {
        s = format!("https://{s}");
    }
    let mut url = url::Url::parse(&s).map_err(|e| Error::Url(e.to_string()))?;
    if url.scheme() != "https" {
        return Err(Error::Url("only https:// servers are supported".into()));
    }
    if url.host_str().is_none() {
        return Err(Error::Url("missing host".into()));
    }
    url.set_query(None);
    url.set_fragment(None);
    let mut path = url.path().trim_end_matches('/').to_string();
    path.push('/');
    url.set_path(&path);
    Ok(url)
}

fn build_http(verifier: &Arc<PinVerifier>) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .use_preconfigured_tls(verifier.tls_config())
        .http1_only()
        .connect_timeout(CONNECT_TIMEOUT)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("adctl-gui/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| Error::Transport(e.to_string()))
}

impl Client {
    /// Connects once without checking the certificate and returns the
    /// fingerprint the server presented, for the user to confirm. No
    /// credentials are sent (`GET /api/v1/me` answers `401`).
    pub async fn probe(base: &str) -> Result<Fingerprint> {
        let base = normalize_base(base)?;
        let verifier = Arc::new(PinVerifier::new(PinMode::Probe));
        let http = build_http(&verifier)?;
        let url = base
            .join("api/v1/me")
            .map_err(|e| Error::Url(e.to_string()))?;
        let res = http.get(url).timeout(REQUEST_TIMEOUT).send().await;
        match (res, verifier.seen()) {
            (_, Some(fp)) => Ok(fp),
            (Err(e), None) => Err(Error::Transport(describe(&e))),
            (Ok(_), None) => Err(Error::Transport("no TLS certificate was presented".into())),
        }
    }

    /// A client that only talks to a server presenting `pin`.
    pub fn new(base: &str, pin: Fingerprint) -> Result<Self> {
        let base = normalize_base(base)?;
        let verifier = Arc::new(PinVerifier::new(PinMode::Pinned(pin)));
        let http = build_http(&verifier)?;
        Ok(Client {
            http,
            base,
            verifier,
            session: Mutex::new(Session::default()),
        })
    }

    pub fn base_url(&self) -> &url::Url {
        &self.base
    }

    pub fn pinned(&self) -> Option<Fingerprint> {
        match self.verifier.mode() {
            PinMode::Pinned(fp) => Some(*fp),
            PinMode::Probe => None,
        }
    }

    /// Who is logged in (cached from the login answer / `GET /me`).
    pub fn me(&self) -> Option<Me> {
        self.session
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .me
            .clone()
    }

    pub fn can_write(&self) -> bool {
        self.me().map(|m| m.role.can_write()).unwrap_or(false)
    }

    pub fn is_logged_in(&self) -> bool {
        self.session
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .cookie
            .is_some()
    }

    fn url(&self, path: &str) -> Result<url::Url> {
        self.base
            .join(path.trim_start_matches('/'))
            .map_err(|e| Error::Url(e.to_string()))
    }

    fn transport_error(&self, e: &reqwest::Error) -> Error {
        if let Some((expected, actual)) = self.verifier.mismatch() {
            return Error::PinMismatch { expected, actual };
        }
        Error::Transport(describe(e))
    }

    fn request(&self, method: Method, path: &str, auth: bool) -> Result<reqwest::RequestBuilder> {
        let mut req = self.http.request(method.clone(), self.url(path)?);
        if auth {
            let s = self.session.lock().unwrap_or_else(|p| p.into_inner());
            let cookie = s.cookie.as_ref().ok_or(Error::NotLoggedIn)?;
            req = req.header(COOKIE, format!("{COOKIE_NAME}={cookie}"));
            if method != Method::GET {
                let csrf = s.csrf.as_ref().ok_or(Error::NotLoggedIn)?;
                req = req.header(CSRF_HEADER, csrf.as_str());
            }
        }
        Ok(req)
    }

    async fn send_json<T: DeserializeOwned>(&self, req: reqwest::RequestBuilder) -> Result<T> {
        let res = req
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|e| self.transport_error(&e))?;
        let status = res.status();
        let body = res.bytes().await.map_err(|e| self.transport_error(&e))?;
        if !status.is_success() {
            return Err(api_error(status, &body));
        }
        serde_json::from_slice(&body).map_err(|e| {
            Error::Decode(format!(
                "{e}: {}",
                String::from_utf8_lossy(&body[..body.len().min(200)])
            ))
        })
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.send_json(self.request(Method::GET, path, true)?).await
    }

    async fn post<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        path: &str,
        body: Option<&B>,
    ) -> Result<T> {
        let mut req = self.request(Method::POST, path, true)?;
        req = match body {
            Some(b) => req.json(b),
            // axum's `Json` extractor is not involved for body-less routes,
            // but send an explicit empty JSON object anyway so proxies are happy.
            None => req.header(CONTENT_TYPE, "application/json").body("{}"),
        };
        self.send_json(req).await
    }

    async fn put<T: DeserializeOwned, B: Serialize + ?Sized>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<T> {
        self.send_json(self.request(Method::PUT, path, true)?.json(body))
            .await
    }

    async fn delete<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.send_json(self.request(Method::DELETE, path, true)?)
            .await
    }

    // ------------------------------------------------------------------ auth --

    /// Logs in; on success the session cookie and CSRF token are kept for
    /// later calls. The password is only ever part of this one request body.
    pub async fn login(&self, username: &str, password: &str) -> Result<Me> {
        let body = LoginRequest {
            username: username.to_string(),
            password: password.to_string(),
        };
        let res = self
            .request(Method::POST, "api/v1/login", false)?
            .json(&body)
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|e| self.transport_error(&e))?;
        drop(body);
        let status = res.status();
        let cookie = res
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|h| h.to_str().ok())
            .find_map(session_cookie_value);
        let bytes = res.bytes().await.map_err(|e| self.transport_error(&e))?;
        if !status.is_success() {
            return Err(api_error(status, &bytes));
        }
        let me: Me = serde_json::from_slice(&bytes).map_err(|e| Error::Decode(e.to_string()))?;
        let cookie =
            cookie.ok_or_else(|| Error::Decode("login answer has no session cookie".into()))?;
        let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
        s.cookie = Some(cookie);
        s.csrf = Some(me.csrf_token.clone());
        s.me = Some(me.clone());
        Ok(me)
    }

    /// Ends the server session and forgets cookie and token locally even if
    /// the request fails.
    pub async fn logout(&self) -> Result<()> {
        let res: Result<Ok> = self.post::<Ok, ()>("api/v1/logout", None).await;
        *self.session.lock().unwrap_or_else(|p| p.into_inner()) = Session::default();
        res.map(|_| ())
    }

    pub async fn refresh_me(&self) -> Result<Me> {
        let me: Me = self.get("api/v1/me").await?;
        let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
        s.csrf = Some(me.csrf_token.clone());
        s.me = Some(me.clone());
        Ok(me)
    }

    // -------------------------------------------------------------- identity --

    pub async fn directory(&self) -> Result<Directory> {
        self.get("api/v1/directory").await
    }
    pub async fn users(&self) -> Result<Vec<User>> {
        self.get("api/v1/users").await
    }
    pub async fn groups(&self) -> Result<Vec<Group>> {
        self.get("api/v1/groups").await
    }
    pub async fn create_user(&self, req: &CreateUserRequest) -> Result<Ok> {
        self.post("api/v1/users", Some(req)).await
    }
    pub async fn enable_user(&self, name: &str) -> Result<Ok> {
        self.post::<Ok, ()>(&format!("api/v1/users/{}/enable", enc(name)), None)
            .await
    }
    pub async fn disable_user(&self, name: &str) -> Result<Ok> {
        self.post::<Ok, ()>(&format!("api/v1/users/{}/disable", enc(name)), None)
            .await
    }
    pub async fn set_password(&self, name: &str, req: &SetPasswordRequest) -> Result<Ok> {
        self.post(&format!("api/v1/users/{}/password", enc(name)), Some(req))
            .await
    }
    /// Change home directory and/or shell (`POST /users/{name}/posix`).
    /// "Revoke now": apply the user's AD state on every Linux host (job).
    pub async fn revoke_now(&self, name: &str, req: &RevokeNowRequest) -> Result<JobSummary> {
        let j: JobStarted = self
            .post(&format!("api/v1/users/{}/revoke-now", enc(name)), Some(req))
            .await?;
        Ok(j.job)
    }
    pub async fn update_user(&self, name: &str, req: &UpdateUserRequest) -> Result<Ok> {
        self.post(&format!("api/v1/users/{}/posix", enc(name)), Some(req))
            .await
    }
    pub async fn create_group(&self, req: &CreateGroupRequest) -> Result<Ok> {
        self.post("api/v1/groups", Some(req)).await
    }
    pub async fn convert_group(&self, name: &str, req: &ConvertGroupRequest) -> Result<Ok> {
        self.post(&format!("api/v1/groups/{}/convert", enc(name)), Some(req))
            .await
    }
    pub async fn delete_group(&self, name: &str) -> Result<Ok> {
        self.delete(&format!("api/v1/groups/{}", enc(name))).await
    }

    // ---------------------------------------------------------- organization --

    pub async fn organization(&self) -> Result<Organization> {
        self.get("api/v1/ous").await
    }
    pub async fn create_ou(&self, req: &CreateOuRequest) -> Result<OuResult> {
        self.post("api/v1/ous", Some(req)).await
    }
    pub async fn update_ou(&self, rel: &str, req: &UpdateOuRequest) -> Result<OuResult> {
        let r = self
            .request(Method::PATCH, &format!("api/v1/ous?ou={}", enc(rel)), true)?
            .json(req);
        self.send_json(r).await
    }
    pub async fn delete_ou(&self, rel: &str) -> Result<Ok> {
        self.delete(&format!("api/v1/ous?ou={}", enc(rel))).await
    }
    /// `purpose`: `linux` or `windows`.
    pub async fn delegate_ou(&self, rel: &str, purpose: &str) -> Result<Ok> {
        self.post(
            &format!("api/v1/ous/delegate?ou={}", enc(rel)),
            Some(&DelegateOuRequest {
                purpose: purpose.to_string(),
            }),
        )
        .await
    }
    /// `rel` empty = the domain root.
    pub async fn link_gpo(&self, rel: &str, req: &GpoLinkRequest) -> Result<Ok> {
        self.post(&format!("api/v1/ous/gpo-links?ou={}", enc(rel)), Some(req))
            .await
    }
    pub async fn unlink_gpo(&self, rel: &str, guid: &str) -> Result<Ok> {
        self.delete(&format!(
            "api/v1/ous/gpo-links?ou={}&gpo={}",
            enc(rel),
            enc(guid)
        ))
        .await
    }
    pub async fn set_host_computer_ou(
        &self,
        host: &str,
        req: &HostComputerOuRequest,
    ) -> Result<Ok> {
        self.put(&format!("api/v1/hosts/{}/computer_ou", enc(host)), req)
            .await
    }
    pub async fn contacts(&self) -> Result<Vec<Contact>> {
        self.get("api/v1/contacts").await
    }
    pub async fn create_contact(&self, req: &CreateContactRequest) -> Result<Ok> {
        self.post("api/v1/contacts", Some(req)).await
    }
    pub async fn delete_contact(&self, name: &str) -> Result<Ok> {
        self.delete(&format!("api/v1/contacts/{}", enc(name))).await
    }
    pub async fn move_objects(&self, req: &MoveObjectsRequest) -> Result<Ok> {
        self.post("api/v1/move", Some(req)).await
    }
    pub async fn set_group_computer_ou(&self, group: &str, req: &ComputerOuRequest) -> Result<Ok> {
        self.put(
            &format!("api/v1/hosts/groups/{}/computer_ou", enc(group)),
            req,
        )
        .await
    }

    // ----------------------------------------------------------------- teams --

    pub async fn teams(&self) -> Result<TeamsView> {
        self.get("api/v1/teams").await
    }
    pub async fn create_team(&self, req: &CreateTeamRequest) -> Result<Team> {
        self.post("api/v1/teams", Some(req)).await
    }
    pub async fn remove_team(&self, slug: &str, req: &RemoveTeamRequest) -> Result<Ok> {
        let mut path = format!(
            "api/v1/teams/{}?remove_members={}",
            enc(slug),
            req.remove_members
        );
        if let Some(t) = &req.move_contents_to {
            path.push_str(&format!("&move_contents_to={}", enc(t)));
        }
        self.delete(&path).await
    }

    pub async fn add_member(&self, group: &str, member: &str) -> Result<Ok> {
        self.post(
            &format!("api/v1/groups/{}/members", enc(group)),
            Some(&MemberRequest {
                member: member.to_string(),
            }),
        )
        .await
    }
    pub async fn remove_member(&self, group: &str, member: &str) -> Result<Ok> {
        self.delete(&format!(
            "api/v1/groups/{}/members/{}",
            enc(group),
            enc(member)
        ))
        .await
    }

    // ---------------------------------------------------------------- policy --

    pub async fn policy(&self) -> Result<PolicyView> {
        self.get("api/v1/policy").await
    }
    pub async fn put_policy(&self, policy: &PolicyFile) -> Result<PolicyView> {
        self.put("api/v1/policy", policy).await
    }
    pub async fn effective(&self, host: &str) -> Result<HostPolicy> {
        self.get(&format!("api/v1/policy/effective/{}", enc(host)))
            .await
    }
    pub async fn permissions(&self) -> Result<PermissionsReport> {
        self.get("api/v1/permissions").await
    }
    pub async fn group_permissions(&self, group: &str) -> Result<GroupPermissions> {
        self.get(&format!("api/v1/permissions/{}", enc(group)))
            .await
    }
    pub async fn policy_preview(&self) -> Result<JobSummary> {
        let j: JobStarted = self
            .post::<JobStarted, ()>("api/v1/policy/preview", None)
            .await?;
        Ok(j.job)
    }
    pub async fn policy_apply(&self) -> Result<JobSummary> {
        let j: JobStarted = self
            .post::<JobStarted, ()>("api/v1/policy/apply", None)
            .await?;
        Ok(j.job)
    }

    // --------------------------------------------------------------- servers --

    pub async fn hosts(&self) -> Result<Vec<HostStatus>> {
        self.get("api/v1/hosts").await
    }
    pub async fn add_host(&self, req: &AddHostRequest) -> Result<AddHostResponse> {
        self.post("api/v1/hosts", Some(req)).await
    }
    pub async fn remove_host(&self, name: &str, group: &str) -> Result<Ok> {
        self.delete(&format!("api/v1/hosts/{}?group={}", enc(name), enc(group)))
            .await
    }
    pub async fn join_host(&self, name: &str) -> Result<JobSummary> {
        let j: JobStarted = self
            .post::<JobStarted, ()>(&format!("api/v1/hosts/{}/join", enc(name)), None)
            .await?;
        Ok(j.job)
    }
    pub async fn onboardings(&self) -> Result<Vec<Onboarding>> {
        self.get("api/v1/onboard").await
    }
    pub async fn onboarding(&self, id: &str) -> Result<Onboarding> {
        self.get(&format!("api/v1/onboard/{}", enc(id))).await
    }
    pub async fn onboard_start(&self, req: &OnboardRequest) -> Result<Onboarding> {
        self.post("api/v1/onboard", Some(req)).await
    }
    pub async fn onboard_confirm(&self, id: &str) -> Result<Onboarding> {
        self.post::<Onboarding, ()>(&format!("api/v1/onboard/{}/confirm", enc(id)), None)
            .await
    }
    pub async fn onboard_join(&self, id: &str) -> Result<Onboarding> {
        self.post::<Onboarding, ()>(&format!("api/v1/onboard/{}/join", enc(id)), None)
            .await
    }
    pub async fn ssh_public_key(&self) -> Result<SshPublicKey> {
        self.get("api/v1/ssh/public_key").await
    }

    // ------------------------------------------------------------------- DCs --

    pub async fn dcs(&self) -> Result<DcOverview> {
        self.get("api/v1/dcs").await
    }
    pub async fn posix_audit(&self) -> Result<PosixAudit> {
        self.get("api/v1/dcs/audit").await
    }
    pub async fn backup(&self) -> Result<JobSummary> {
        let j: JobStarted = self
            .post::<JobStarted, ()>("api/v1/dcs/backup", None)
            .await?;
        Ok(j.job)
    }

    // --------------------------------------------------------------- backups --

    pub async fn backups(&self) -> Result<BackupSettings> {
        self.get("api/v1/backups").await
    }
    pub async fn backups_update(
        &self,
        req: &UpdateBackupSettingsRequest,
    ) -> Result<BackupSettings> {
        self.put("api/v1/backups/settings", req).await
    }
    pub async fn backups_generate_key(&self, req: &GenerateKeyRequest) -> Result<KeyGenerated> {
        self.post("api/v1/backups/key/generate", Some(req)).await
    }
    pub async fn backups_import_key(&self, req: &ImportKeyRequest) -> Result<KeyImported> {
        self.post("api/v1/backups/key/import", Some(req)).await
    }
    pub async fn backups_test_connection(&self, target: &str) -> Result<TestConnectionResult> {
        self.post(
            "api/v1/backups/test-connection",
            Some(&serde_json::json!({ "offhost_target": target })),
        )
        .await
    }
    /// The generated private key, armored: works exactly once per token.
    pub async fn backups_download_key(&self, token: &str) -> Result<Vec<u8>> {
        self.get_bytes(&format!("api/v1/backups/key/{}", enc(token)))
            .await
    }
    pub async fn backups_run(&self) -> Result<JobSummary> {
        let j: JobStarted = self
            .post::<JobStarted, ()>("api/v1/backups/run", None)
            .await?;
        Ok(j.job)
    }
    pub async fn backups_verify(&self) -> Result<JobSummary> {
        let j: JobStarted = self
            .post::<JobStarted, ()>("api/v1/backups/verify", None)
            .await?;
        Ok(j.job)
    }

    // --------------------------------------------------------------- windows --

    pub async fn windows(&self) -> Result<WindowsOverview> {
        self.get("api/v1/windows").await
    }
    pub async fn windows_create(&self, req: &AddWindowsRequest) -> Result<WindowsCreated> {
        self.post("api/v1/windows", Some(req)).await
    }
    /// WinRM remote mode, step 1: the listener's certificate (no credentials).
    pub async fn windows_winrm_probe(
        &self,
        name: &str,
        req: &WinrmProbeRequest,
    ) -> Result<WinrmProbe> {
        self.post(
            &format!("api/v1/windows/{}/winrm/probe", enc(name)),
            Some(req),
        )
        .await
    }
    /// WinRM remote mode, step 2: run the join script on the machine (job).
    pub async fn windows_winrm_join(
        &self,
        name: &str,
        req: &WinrmJoinRequest,
    ) -> Result<JobSummary> {
        let j: JobStarted = self
            .post(
                &format!("api/v1/windows/{}/winrm/join", enc(name)),
                Some(req),
            )
            .await?;
        Ok(j.job)
    }
    pub async fn windows_regenerate(&self, name: &str) -> Result<WindowsCreated> {
        self.post::<WindowsCreated, ()>(&format!("api/v1/windows/{}/regenerate", enc(name)), None)
            .await
    }
    pub async fn windows_cancel(&self, name: &str) -> Result<Ok> {
        self.post::<Ok, ()>(&format!("api/v1/windows/{}/cancel", enc(name)), None)
            .await
    }
    pub async fn windows_remove(&self, name: &str) -> Result<Ok> {
        self.delete(&format!("api/v1/windows/{}", enc(name))).await
    }
    /// The join script (contains the one-time password): once per token.
    pub async fn windows_script(&self, name: &str, token: &str) -> Result<String> {
        let b = self
            .get_bytes(&format!(
                "api/v1/windows/{}/script/{}",
                enc(name),
                enc(token)
            ))
            .await?;
        Ok(String::from_utf8_lossy(&b).into_owned())
    }

    async fn get_bytes(&self, path: &str) -> Result<Vec<u8>> {
        let res = self
            .request(Method::GET, path, true)?
            .timeout(REQUEST_TIMEOUT)
            .send()
            .await
            .map_err(|e| self.transport_error(&e))?;
        let status = res.status();
        let body = res.bytes().await.map_err(|e| self.transport_error(&e))?;
        if !status.is_success() {
            return Err(api_error(status, &body));
        }
        Ok(body.to_vec())
    }

    // ------------------------------------------------------------------ jobs --

    pub async fn jobs(&self) -> Result<Vec<JobSummary>> {
        self.get("api/v1/jobs").await
    }
    pub async fn job(&self, id: &str) -> Result<JobDetail> {
        self.get(&format!("api/v1/jobs/{}", enc(id))).await
    }

    /// Streams `/jobs/{id}/events`, calling `on_event` for every SSE event
    /// until the server sends `done` (or the stream ends). Returns the final
    /// status string from the `done` event when there was one.
    pub async fn stream_job(
        &self,
        id: &str,
        mut on_event: impl FnMut(SseEvent),
    ) -> Result<Option<String>> {
        let res = self
            .request(
                Method::GET,
                &format!("api/v1/jobs/{}/events", enc(id)),
                true,
            )?
            .header("accept", "text/event-stream")
            .send()
            .await
            .map_err(|e| self.transport_error(&e))?;
        let status = res.status();
        if !status.is_success() {
            let body = res.bytes().await.unwrap_or_default();
            return Err(api_error(status, &body));
        }
        let mut parser = Parser::new();
        let mut stream = res.bytes_stream();
        let mut done = None;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| self.transport_error(&e))?;
            for ev in parser.feed(&chunk) {
                if ev.event == "done" {
                    done = Some(ev.data.clone());
                }
                on_event(ev);
            }
            if done.is_some() {
                break;
            }
        }
        Ok(done)
    }

    pub async fn audit(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        self.get(&format!("api/v1/audit?limit={limit}")).await
    }
}

/// Percent-encodes a path segment (names are validated server-side, but a
/// stray `/` or `?` must not change the route).
fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn session_cookie_value(header: &str) -> Option<String> {
    let first = header.split(';').next()?.trim();
    let value = first.strip_prefix(&format!("{COOKIE_NAME}="))?;
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn api_error(status: StatusCode, body: &[u8]) -> Error {
    let message = serde_json::from_slice::<ApiError>(body)
        .map(|e| e.error)
        .ok()
        .filter(|m| !m.is_empty())
        .unwrap_or_else(|| {
            let text = String::from_utf8_lossy(body).trim().to_string();
            if text.is_empty() || text.starts_with('<') {
                status
                    .canonical_reason()
                    .unwrap_or("request failed")
                    .to_string()
            } else {
                text.chars().take(300).collect()
            }
        });
    Error::Api {
        status: status.as_u16(),
        message,
    }
}

/// `reqwest::Error`'s Display hides the interesting part behind "error
/// sending request"; walk the source chain for the root cause.
fn describe(e: &reqwest::Error) -> String {
    let mut msg = e.to_string();
    let mut src: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(e);
    while let Some(s) = src {
        let t = s.to_string();
        if !msg.contains(&t) {
            msg.push_str(": ");
            msg.push_str(&t);
        }
        src = s.source();
    }
    if e.is_timeout() {
        msg.push_str(" (timed out)");
    }
    msg
}

#[allow(dead_code)]
fn _assert_send_sync() {
    fn check<T: Send + Sync>() {}
    check::<Client>();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_url_normalization() {
        assert_eq!(
            normalize_base("10.0.11.14:8443").unwrap().as_str(),
            "https://10.0.11.14:8443/"
        );
        assert_eq!(
            normalize_base("https://adctl.example.com/prefix")
                .unwrap()
                .as_str(),
            "https://adctl.example.com/prefix/"
        );
        assert_eq!(
            normalize_base(" https://10.0.11.14:8443/?x=1#f ")
                .unwrap()
                .as_str(),
            "https://10.0.11.14:8443/"
        );
        assert!(matches!(
            normalize_base("http://10.0.11.14:8443"),
            Err(Error::Url(_))
        ));
        assert!(matches!(normalize_base("https://"), Err(Error::Url(_))));
    }

    #[test]
    fn url_joins_under_base_path() {
        let fp = Fingerprint::of_der(b"x");
        let c = Client::new("https://h:1/prefix", fp).unwrap();
        assert_eq!(
            c.url("api/v1/users").unwrap().as_str(),
            "https://h:1/prefix/api/v1/users"
        );
        assert_eq!(c.pinned(), Some(fp));
        assert!(!c.is_logged_in());
        assert!(!c.can_write());
        // every authenticated call fails fast before touching the network
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let err = rt.block_on(c.users()).unwrap_err();
        assert!(matches!(err, Error::NotLoggedIn), "{err:?}");
    }

    #[test]
    fn cookie_and_error_parsing() {
        assert_eq!(
            session_cookie_value("adctl_session=abc123; Path=/; HttpOnly; Secure"),
            Some("abc123".to_string())
        );
        assert_eq!(session_cookie_value("other=1"), None);
        assert_eq!(session_cookie_value("adctl_session=; Max-Age=0"), None);

        let e = api_error(
            StatusCode::FORBIDDEN,
            br#"{"error":"viewer role is read-only"}"#,
        );
        assert_eq!(e.status(), Some(403));
        assert!(e.is_forbidden());
        assert_eq!(e.to_string(), "viewer role is read-only (HTTP 403)");
        let e = api_error(StatusCode::BAD_GATEWAY, b"<html>nginx</html>");
        assert_eq!(e.to_string(), "Bad Gateway (HTTP 502)");
        let e = api_error(StatusCode::INTERNAL_SERVER_ERROR, b"plain text");
        assert_eq!(e.to_string(), "plain text (HTTP 500)");
    }

    #[test]
    fn path_segments_are_encoded() {
        assert_eq!(enc("linux-users"), "linux-users");
        assert_eq!(enc("a/b?c d"), "a%2Fb%3Fc%20d");
    }
}
