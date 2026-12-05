//! Server-rendered HTML pages (askama) and their form handlers. Every form
//! posts through [`CsrfForm`]; mutations additionally require [`Admin`].

use std::net::SocketAddr;

use askama::Template;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Form, Router};
use serde::Deserialize;

use adctl_core::login_messages::LoginMessages;
use adctl_core::policy::{DirectoryRule, EffectivePolicy, SudoRule};
use adctl_core::*;

use crate::auth::{self, Admin, Auth, CsrfForm, CurrentUser};
use crate::errors::{AppError, HtmlResult};
use crate::state::SharedState;
use crate::web_org::{picker, OuPicker, Pick};
use crate::{ad, api, dcs, docs, files, media, ops, org};

const STYLE: &str = include_str!("../static/style.css");
const APP_JS: &str = include_str!("../static/app.js");
const THEME_JS: &str = include_str!("../static/theme.js");

pub fn public_routes() -> Router<SharedState> {
    Router::new()
        .route("/login", get(login_page).post(login_submit))
        .route(
            "/static/style.css",
            get(|| async { static_file("text/css; charset=utf-8", STYLE) }),
        )
        .route(
            "/static/app.js",
            get(|| async { static_file("application/javascript; charset=utf-8", APP_JS) }),
        )
        .route(
            "/static/theme.js",
            get(|| async { static_file("application/javascript; charset=utf-8", THEME_JS) }),
        )
}

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/", get(dashboard_page))
        .route("/logout", post(logout))
        .route("/users", get(users_page).post(create_user))
        .route("/users/{name}/enable", post(enable_user))
        .route("/users/{name}/disable", post(disable_user))
        .route("/users/{name}/password", post(set_password))
        .route("/users/{name}/revoke-now", post(revoke_now))
        .route("/groups", get(groups_page).post(create_group))
        .route("/groups/contacts", post(create_contact))
        .route("/groups/contacts/{name}/delete", post(delete_contact))
        .route("/groups/{name}/members/add", post(add_member))
        .route("/groups/{name}/members/remove", post(remove_member))
        .route("/policy", get(policy_page))
        .route("/permissions", get(permissions_page))
        .route("/permissions/{group}", get(permission_page))
        .route("/help", get(help_index))
        .route("/help/{slug}", get(help_page))
        .route("/static/media/adctl-tour.webm", get(tour_video))
        .route("/static/media/adctl-tour.png", get(tour_poster))
        .route("/static/media/adctl-tour.vtt", get(tour_captions))
        .route("/policy/sections", post(add_section))
        .route("/policy/preview", post(policy_preview))
        .route("/policy/apply", post(policy_apply))
        .route("/policy/{group}/remove", post(remove_section))
        .route("/policy/{group}/login_groups", post(set_login_groups))
        .route("/policy/{group}/sudo", post(add_sudo))
        .route("/policy/{group}/sudo/{index}/remove", post(remove_sudo))
        .route("/policy/{group}/directories", post(add_directory))
        .route(
            "/policy/{group}/directories/{index}/remove",
            post(remove_directory),
        )
        .route("/servers", get(servers_page).post(add_host))
        .route("/servers/onboard", get(onboard_form).post(onboard_start))
        .route("/servers/onboard/{id}", get(onboard_page))
        .route("/servers/onboard/{id}/confirm", post(onboard_confirm))
        .route("/servers/onboard/{id}/join", post(onboard_join))
        .route("/servers/windows", post(windows_create))
        .route("/servers/windows/new", get(windows_new))
        .route("/servers/windows/{name}", get(windows_page))
        .route(
            "/servers/windows/{name}/script/{token}",
            get(windows_script),
        )
        .route(
            "/servers/windows/{name}/regenerate",
            post(windows_regenerate),
        )
        .route("/servers/windows/{name}/cancel", post(windows_cancel))
        .route(
            "/servers/windows/{name}/winrm/probe",
            post(windows_winrm_probe),
        )
        .route(
            "/servers/windows/{name}/winrm/join",
            post(windows_winrm_join),
        )
        .route("/servers/windows/{name}/remove", post(windows_remove))
        .route("/servers/{name}/join", post(join_host))
        .route("/servers/{name}/remove", post(remove_host))
        .route("/dcs", get(dcs_page))
        .route("/dcs/backup", post(backup))
        .route("/dcs/backups", get(backups_page))
        .route("/dcs/backups/settings", post(backups_settings))
        .route("/dcs/backups/test", post(backups_test))
        .route("/dcs/backups/verify", post(backups_verify))
        .route("/dcs/backups/key/generate", post(backups_key_generate))
        .route("/dcs/backups/key/import", post(backups_key_import))
        .route("/dcs/backups/key/{token}", get(backups_key_download))
        .route("/jobs", get(jobs_page))
        .route("/jobs/{id}", get(job_page))
        .route("/audit", get(audit_page))
        .route("/servers/computer-ou", post(set_group_computer_ou))
        .route("/servers/host-computer-ou", post(set_host_computer_ou))
        .route("/groups/{name}/convert", post(convert_group))
        .merge(crate::web_org::routes())
}

fn static_file(ct: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(ct)),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("max-age=300"),
            ),
        ],
        body,
    )
        .into_response()
}

// ------------------------------------------------------------------- common --

#[derive(Debug, Clone, Default)]
pub struct Page {
    pub username: String,
    /// First character of the user name, for the avatar.
    pub initial: String,
    pub role: String,
    pub can_write: bool,
    pub csrf: String,
    pub active: &'static str,
    pub ok: Option<String>,
    pub err: Option<String>,
    /// "Apply on all servers now" offer after a disable or a group removal.
    pub revoke: Option<RevokeOffer>,
}

/// The user (and the group they were removed from) a revocation was just
/// stored for; rendered as an offer to start "Revoke now".
#[derive(Debug, Clone)]
pub struct RevokeOffer {
    pub user: String,
    pub group: String,
}

#[derive(Debug, Deserialize, Default)]
pub struct Flash {
    #[serde(default)]
    pub ok: Option<String>,
    #[serde(default)]
    pub err: Option<String>,
    /// User name for the "apply on all servers now" offer.
    #[serde(default)]
    pub revoke: Option<String>,
    #[serde(default)]
    pub rgroup: Option<String>,
}

pub(crate) fn page(user: &CurrentUser, active: &'static str, flash: Flash) -> Page {
    Page {
        username: user.username.clone(),
        initial: user
            .username
            .chars()
            .next()
            .map(|c| c.to_string())
            .unwrap_or_default(),
        role: user.role.as_str().to_string(),
        can_write: user.role.can_write(),
        csrf: user.csrf.clone(),
        active,
        ok: flash.ok.filter(|s| !s.is_empty()),
        err: flash.err.filter(|s| !s.is_empty()),
        // query values are only echoed when they are plain account names
        revoke: flash
            .revoke
            .filter(|u| user.role.can_write() && validate::posix_name(u, "user").is_ok())
            .map(|u| RevokeOffer {
                user: u,
                group: flash
                    .rgroup
                    .filter(|g| validate::posix_name(g, "group").is_ok())
                    .unwrap_or_default(),
            }),
    }
}

/// Like [`flash_redirect`], and on success adds the "apply on all servers
/// now" offer for `user` (removed from `group`, or disabled when empty).
fn revoke_offer_redirect(
    path: &str,
    res: Result<String, AppError>,
    user: &str,
    group: &str,
) -> Response {
    match res {
        Ok(msg) => Redirect::to(&format!(
            "{path}?ok={}&revoke={}&rgroup={}",
            enc(&msg),
            enc(user),
            enc(group)
        ))
        .into_response(),
        Err(e) => flash_redirect(path, Err(e)),
    }
}

pub(crate) fn render<T: Template>(t: T) -> HtmlResult<Html<String>> {
    Ok(Html(t.render()?))
}

pub(crate) fn enc(s: &str) -> String {
    serde_urlencoded::to_string([("v", s)])
        .unwrap_or_default()
        .trim_start_matches("v=")
        .to_string()
}

/// Redirect back with the outcome in the query string.
pub(crate) fn flash_redirect(path: &str, res: Result<String, AppError>) -> Response {
    let url = match res {
        Ok(msg) => format!("{path}?ok={}", enc(&msg)),
        Err(e) => format!("{path}?err={}", enc(&e.to_string())),
    };
    Redirect::to(&url).into_response()
}

pub(crate) fn ok_msg(r: Result<Ok, AppError>) -> Result<String, AppError> {
    r.map(|o| {
        if o.messages.is_empty() {
            if o.changed {
                "changed".into()
            } else {
                "ok (no change)".into()
            }
        } else {
            o.messages.join("; ")
        }
    })
}

fn job_redirect(r: Result<JobSummary, AppError>, back: &str) -> Response {
    match r {
        Ok(j) => Redirect::to(&format!("/jobs/{}", j.id)).into_response(),
        Err(e) => flash_redirect(back, Err(e)),
    }
}

// ------------------------------------------------------------ display helpers --

/// Badge label and class for a job status.
fn job_status_view(status: JobStatus, exit_code: Option<i32>) -> (String, &'static str) {
    match status {
        JobStatus::Running => ("running".into(), "badge-warn"),
        JobStatus::Succeeded => ("succeeded".into(), "badge-ok"),
        JobStatus::Failed => (
            match exit_code {
                Some(c) => format!("failed ({c})"),
                None => "failed".into(),
            },
            "badge-danger",
        ),
    }
}

/// Human duration between two instants (`3s`, `2m 05s`, `1h 12m`).
fn duration_str(
    start: chrono::DateTime<chrono::Utc>,
    end: chrono::DateTime<chrono::Utc>,
) -> String {
    let secs = (end - start).num_seconds().max(0);
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m {:02}s", secs / 60, secs % 60)
    } else {
        format!("{}h {:02}m", secs / 3600, (secs % 3600) / 60)
    }
}

/// Human age (`just now`, `12 min ago`, `3 h ago`, `2 days ago`).
fn age_str(secs: i64) -> String {
    match secs {
        s if s < 60 => "just now".into(),
        s if s < 3600 => format!("{} min ago", s / 60),
        s if s < 172_800 => format!("{} h ago", s / 3600),
        s => format!("{} days ago", s / 86_400),
    }
}

/// Row of the job list and the dashboard: a `JobSummary` with its display strings.
pub struct JobRow {
    pub id: String,
    pub title: String,
    pub target: String,
    pub started_by: String,
    pub started: String,
    pub started_short: String,
    pub duration: String,
    pub status_label: String,
    pub status_class: &'static str,
}

fn job_row(j: &JobSummary) -> JobRow {
    let (status_label, status_class) = job_status_view(j.status, j.exit_code);
    let end = j.finished_at.unwrap_or_else(chrono::Utc::now);
    JobRow {
        id: j.id.clone(),
        title: j.title.clone(),
        target: j.target.clone(),
        started_by: j.started_by.clone(),
        started: j.started_at.format("%Y-%m-%d %H:%M:%S").to_string(),
        started_short: j.started_at.format("%m-%d %H:%M").to_string(),
        duration: if j.status == JobStatus::Running {
            format!("{} so far", duration_str(j.started_at, end))
        } else {
            duration_str(j.started_at, end)
        },
        status_label,
        status_class,
    }
}

fn join_class(join: &JoinState) -> &'static str {
    match join {
        JoinState::Joined | JoinState::DcHealthy => "badge-ok",
        JoinState::NotJoined | JoinState::Unknown => "badge-warn",
        JoinState::Unreachable | JoinState::DcUnhealthy => "badge-danger",
    }
}

// --------------------------------------------------------------------- auth --

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTpl {
    error: Option<String>,
    login_csrf: String,
}

/// The login page issues a fresh pre-session CSRF token: signed cookie plus
/// hidden field (see `auth::LoginCsrf`).
async fn login_page(
    State(state): State<SharedState>,
    headers: axum::http::HeaderMap,
    Query(f): Query<Flash>,
) -> HtmlResult<Response> {
    // Already logged in (e.g. the browser's Back button landed here): go on to
    // the dashboard instead of showing a login form that would only confuse.
    if auth::session_cookie(&headers)
        .and_then(|id| state.sessions.touch(&id))
        .is_some()
    {
        return Ok(Redirect::to("/").into_response());
    }
    let (cookie, field) = state.login_csrf.issue();
    let mut resp = render(LoginTpl {
        error: f.err,
        login_csrf: field,
    })?
    .into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, auth::set_login_cookie(&cookie));
    Ok(resp)
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
    #[serde(default)]
    login_csrf: String,
}

async fn login_submit(
    State(state): State<SharedState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let ip = addr.ip().to_string();
    let token_ok = auth::login_cookie(&headers)
        .map(|c| state.login_csrf.verify(&c, &form.login_csrf))
        .unwrap_or(false);
    if !token_ok {
        // a stale form (Back/Forward, a restored tab) from someone who is already
        // logged in: nothing to do but continue
        if auth::session_cookie(&headers)
            .and_then(|id| state.sessions.touch(&id))
            .is_some()
        {
            return Redirect::to("/").into_response();
        }
        tracing::warn!("login form from {ip} without a valid login token");
        return Redirect::to(&format!(
            "/login?err={}",
            enc("the login form has expired; please try again")
        ))
        .into_response();
    }
    match auth::login(&state, &form.username, &form.password, &ip).await {
        Ok(session) => {
            let mut resp = Redirect::to("/").into_response();
            resp.headers_mut().insert(
                header::SET_COOKIE,
                auth::set_cookie(&session.id, state.sessions.idle()),
            );
            resp.headers_mut()
                .append(header::SET_COOKIE, auth::clear_login_cookie());
            resp
        }
        Err(AppError::Unauthorized) => Redirect::to(&format!(
            "/login?err={}",
            enc("invalid username or password")
        ))
        .into_response(),
        Err(e) => Redirect::to(&format!("/login?err={}", enc(&e.to_string()))).into_response(),
    }
}

#[derive(Deserialize)]
pub(crate) struct Empty {}

async fn logout(
    State(state): State<SharedState>,
    Auth(user): Auth,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    state.sessions.remove(&user.session_id);
    state
        .audit
        .record(&user.username, &user.ip, "logout", "", "ok", "");
    let mut resp = Redirect::to("/login").into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, auth::clear_cookie());
    resp
}

// ---------------------------------------------------------------- dashboard --

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTpl {
    page: Page,
    users_total: usize,
    users_disabled: usize,
    groups_total: usize,
    hosts_total: usize,
    hosts_joined: usize,
    hosts_unreachable: usize,
    hosts_other: usize,
    dcs: Vec<DcStatus>,
    dcs_total: usize,
    dcs_healthy: usize,
    repl_ok: Option<bool>,
    fsmo: Vec<(String, String)>,
    backup: Option<BackupInfo>,
    backup_age: String,
    backup_stale: bool,
    backup_configured: bool,
    backup_offhost: bool,
    recent_jobs: Vec<JobRow>,
    recent_audit: Vec<AuditEntry>,
}

async fn dashboard_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let (_, inv) = files::load_inventory(&state)?;
    let doc = files::load_policy(&state)?;
    let policies = files::host_policies(&doc.policy, &inv);
    let (dir, statuses, overview, bk) = futures::join!(
        ad::list(&state),
        dcs::host_statuses(&state, &inv.hosts, &policies),
        dcs::overview(&state),
        crate::backup::settings(&state)
    );
    let dir = dir?;
    let clients: Vec<_> = statuses
        .iter()
        .filter(|s| !matches!(s.join, JoinState::DcHealthy | JoinState::DcUnhealthy))
        .collect();
    let hosts_joined = clients
        .iter()
        .filter(|s| s.join == JoinState::Joined)
        .count();
    let hosts_unreachable = clients
        .iter()
        .filter(|s| s.join == JoinState::Unreachable)
        .count();
    let dcs_healthy = overview.dcs.iter().filter(|d| d.healthy).count();
    let repl_ok = overview
        .dcs
        .iter()
        .map(|d| d.replication_ok)
        .reduce(|a, b| match (a, b) {
            (Some(x), Some(y)) => Some(x && y),
            _ => None,
        })
        .flatten();
    let (backup_age, backup_stale) = match &overview.latest_backup {
        Some(b) => (age_str(b.age_seconds), b.age_seconds > 172_800),
        None => ("never".to_string(), true),
    };
    render(DashboardTpl {
        page: page(&user, "dashboard", f),
        users_total: dir.users.len(),
        users_disabled: dir.users.iter().filter(|u| !u.enabled).count(),
        groups_total: dir.groups.len(),
        hosts_total: clients.len(),
        hosts_joined,
        hosts_unreachable,
        hosts_other: clients.len() - hosts_joined - hosts_unreachable,
        dcs_total: overview.dcs.len(),
        dcs_healthy,
        dcs: overview.dcs,
        repl_ok,
        fsmo: overview.fsmo,
        backup: overview.latest_backup,
        backup_age,
        backup_stale,
        backup_configured: bk.configured,
        backup_offhost: !bk.offhost_target.is_empty(),
        recent_jobs: state.jobs.list().iter().take(6).map(job_row).collect(),
        recent_audit: state.audit.tail(8),
    })
}

// -------------------------------------------------------------------- users --

#[derive(Template)]
#[template(path = "users.html")]
struct UsersTpl {
    page: Page,
    users: Vec<User>,
    groups: Vec<Group>,
    ou_picker: OuPicker,
    move_picker: OuPicker,
}

async fn users_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let (dir, organization) = futures::join!(ad::list(&state), org::load(&state));
    let (dir, organization) = (dir?, organization?);
    render(UsersTpl {
        page: page(&user, "users", f),
        users: dir.users,
        groups: dir
            .groups
            .into_iter()
            .filter(|g| !g.kind.is_distribution())
            .collect(),
        ou_picker: picker(&organization, &state.config.users_ou, Pick::Objects, true),
        move_picker: picker(&organization, &state.config.users_ou, Pick::Objects, true),
    })
}

#[derive(Deserialize)]
struct CreateUserForm {
    name: String,
    password: String,
    #[serde(default)]
    given: String,
    #[serde(default)]
    surname: String,
    #[serde(default)]
    primary_group: String,
    #[serde(default)]
    home: String,
    #[serde(default)]
    shell: String,
    #[serde(default)]
    ou: String,
    #[serde(default)]
    new_ou: String,
}

async fn create_user(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(f): CsrfForm<CreateUserForm>,
) -> Response {
    let req = CreateUserRequest {
        name: f.name,
        password: f.password,
        given: f.given,
        surname: f.surname,
        primary_group: Some(f.primary_group).filter(|s| !s.is_empty()),
        home: Some(f.home).filter(|s| !s.is_empty()),
        shell: Some(f.shell).filter(|s| !s.is_empty()),
        ou: Some(f.ou).filter(|s| !s.is_empty()),
        new_ou: Some(f.new_ou).filter(|s| !s.trim().is_empty()),
    };
    flash_redirect(
        "/users",
        ok_msg(ops::create_user(&state, &user, &req).await),
    )
}

async fn enable_user(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    flash_redirect(
        "/users",
        ok_msg(ops::set_enabled(&state, &user, &name, true).await),
    )
}

async fn disable_user(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    revoke_offer_redirect(
        "/users",
        ok_msg(ops::set_enabled(&state, &user, &name, false).await),
        &name,
        "",
    )
}

#[derive(Deserialize)]
struct RevokeForm {
    /// Group the user was removed from (optional).
    #[serde(default)]
    group: String,
    #[serde(default)]
    kill_sessions: Option<String>,
}

/// "Revoke now": starts the job and shows its live log.
async fn revoke_now(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    CsrfForm(f): CsrfForm<RevokeForm>,
) -> Response {
    let kill = f.kill_sessions.is_some();
    let req = adctl_core::RevokeNowRequest {
        groups: Some(f.group)
            .filter(|g| !g.is_empty())
            .into_iter()
            .collect(),
        kill_sessions: kill,
        // the browser form is confirmed in the dialog (and by the checkbox)
        confirm: if kill { name.clone() } else { String::new() },
    };
    job_redirect(ops::revoke_now(&state, &user, &name, &req).await, "/users")
}

#[derive(Deserialize)]
struct PasswordForm {
    password: String,
    #[serde(default)]
    must_change: Option<String>,
}

async fn set_password(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    CsrfForm(f): CsrfForm<PasswordForm>,
) -> Response {
    flash_redirect(
        "/users",
        ok_msg(ops::set_password(&state, &user, &name, &f.password, f.must_change.is_some()).await),
    )
}

// ------------------------------------------------------------------- groups --

#[derive(Template)]
#[template(path = "groups.html")]
struct GroupsTpl {
    page: Page,
    groups: Vec<Group>,
    users: Vec<User>,
    contacts: Vec<Contact>,
    lists: usize,
    ou_picker: OuPicker,
    move_picker: OuPicker,
    contact_picker: OuPicker,
    mail_domain: String,
}

async fn groups_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let (dir, organization) = futures::join!(ad::list(&state), org::load(&state));
    let (dir, organization) = (dir?, organization?);
    render(GroupsTpl {
        page: page(&user, "groups", f),
        lists: dir
            .groups
            .iter()
            .filter(|g| g.kind.is_distribution())
            .count(),
        groups: dir.groups,
        users: dir.users,
        contacts: dir.contacts,
        ou_picker: picker(&organization, &state.config.groups_ou, Pick::Objects, true),
        move_picker: picker(&organization, &state.config.groups_ou, Pick::Objects, true),
        contact_picker: picker(&organization, &state.config.groups_ou, Pick::Objects, false),
        mail_domain: state.config.mail_domain().to_string(),
    })
}

#[derive(Deserialize)]
struct ContactForm {
    name: String,
    mail: String,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    ou: String,
}

async fn create_contact(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(f): CsrfForm<ContactForm>,
) -> Response {
    let req = CreateContactRequest {
        name: f.name.trim().to_string(),
        mail: f.mail.trim().to_string(),
        display_name: f.display_name,
        description: f.description,
        ou: Some(f.ou).filter(|s| !s.is_empty() && s != crate::web_org::ROOT),
    };
    flash_redirect(
        "/groups#contacts",
        ok_msg(org::create_contact(&state, &user, &req).await),
    )
}

async fn delete_contact(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    flash_redirect(
        "/groups#contacts",
        ok_msg(org::delete_contact(&state, &user, &name).await),
    )
}

#[derive(Deserialize)]
struct CreateGroupForm {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    mail: String,
    #[serde(default)]
    managed_by: String,
    #[serde(default)]
    ou: String,
    #[serde(default)]
    new_ou: String,
}

fn group_kind(s: &str) -> GroupKind {
    if s == "distribution" {
        GroupKind::Distribution
    } else {
        GroupKind::Security
    }
}

async fn create_group(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(f): CsrfForm<CreateGroupForm>,
) -> Response {
    let req = CreateGroupRequest {
        name: f.name,
        description: f.description,
        kind: group_kind(&f.kind),
        scope: if f.scope == "universal" {
            GroupScope::Universal
        } else {
            GroupScope::Global
        },
        mail: Some(f.mail).filter(|s| !s.trim().is_empty()),
        managed_by: Some(f.managed_by).filter(|s| !s.trim().is_empty()),
        ou: Some(f.ou).filter(|s| !s.is_empty()),
        new_ou: Some(f.new_ou).filter(|s| !s.trim().is_empty()),
    };
    flash_redirect(
        "/groups",
        ok_msg(ops::create_group(&state, &user, &req).await),
    )
}

#[derive(Deserialize)]
struct ConvertForm {
    kind: String,
    #[serde(default)]
    mail: String,
}

async fn convert_group(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    CsrfForm(f): CsrfForm<ConvertForm>,
) -> Response {
    let req = ConvertGroupRequest {
        kind: group_kind(&f.kind),
        mail: Some(f.mail).filter(|s| !s.trim().is_empty()),
    };
    flash_redirect(
        "/groups",
        ok_msg(org::convert_group(&state, &user, &name, &req).await),
    )
}

#[derive(Deserialize)]
struct MemberForm {
    member: String,
}

async fn add_member(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    CsrfForm(f): CsrfForm<MemberForm>,
) -> Response {
    flash_redirect(
        "/groups",
        ok_msg(ops::member(&state, &user, &name, &f.member, true).await),
    )
}

async fn remove_member(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    CsrfForm(f): CsrfForm<MemberForm>,
) -> Response {
    revoke_offer_redirect(
        "/groups",
        ok_msg(ops::member(&state, &user, &name, &f.member, false).await),
        &f.member,
        &name,
    )
}

// ------------------------------------------------------------------- policy --

pub struct SectionView {
    pub name: String,
    pub login_groups: String,
    pub sudo: Vec<SudoView>,
    pub directories: Vec<DirView>,
}

pub struct SudoView {
    pub group: String,
    pub runas: String,
    pub nopasswd: bool,
    pub commands: Vec<String>,
}

pub struct DirView {
    pub path: String,
    pub owner: String,
    pub group: String,
    pub mode: String,
    pub acl: Vec<String>,
    pub default_acl: bool,
}

pub struct HostView {
    pub host: String,
    pub groups: String,
    pub effective: Option<EffectivePolicy>,
    pub error: Option<String>,
}

#[derive(Template)]
#[template(path = "policy.html")]
struct PolicyTpl {
    page: Page,
    path: String,
    problems: Vec<String>,
    sections: Vec<SectionView>,
    unused_groups: Vec<String>,
    hosts: Vec<HostView>,
    login_messages: Option<LoginMessages>,
    login_messages_path: String,
    login_messages_problem: Option<String>,
    login_messages_defaults: bool,
    access_provider: String,
}

fn section_views(p: &PolicyFile) -> Vec<SectionView> {
    p.access_policy
        .iter()
        .map(|(name, rules)| {
            let r = rules.clone().unwrap_or_default();
            SectionView {
                name: name.clone(),
                login_groups: r.login_groups.join(" "),
                sudo: r
                    .sudo
                    .iter()
                    .map(|s| SudoView {
                        group: s.group.clone(),
                        runas: s.runas.clone().unwrap_or_else(|| "root".into()),
                        nopasswd: s.nopasswd.unwrap_or(false),
                        commands: s.commands.clone(),
                    })
                    .collect(),
                directories: r
                    .directories
                    .iter()
                    .map(|d| DirView {
                        path: d.path.clone(),
                        owner: d.owner.clone().unwrap_or_else(|| "root".into()),
                        group: d.group.clone(),
                        mode: d
                            .mode
                            .as_ref()
                            .map(|m| {
                                serde_yaml::to_string(m)
                                    .unwrap_or_default()
                                    .trim()
                                    .trim_matches('\'')
                                    .to_string()
                            })
                            .unwrap_or_else(|| "2770".into()),
                        acl: d
                            .acl
                            .iter()
                            .map(|a| format!("{}:{}", a.group, a.perms))
                            .collect(),
                        default_acl: d.default_acl.unwrap_or(true),
                    })
                    .collect(),
            }
        })
        .collect()
}

fn host_views(hosts: &[HostPolicy]) -> Vec<HostView> {
    hosts
        .iter()
        .map(|h| HostView {
            host: h.host.clone(),
            groups: h.groups.join(", "),
            effective: h.effective.clone().ok(),
            error: h.effective.clone().err(),
        })
        .collect()
}

async fn policy_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let view = files::policy_view(&state)?;
    let unused_groups = view
        .inventory_groups
        .iter()
        .filter(|g| !view.policy.access_policy.contains_key(*g))
        .cloned()
        .collect();
    render(PolicyTpl {
        page: page(&user, "policy", f),
        path: view.path,
        problems: view.problems,
        sections: section_views(&view.policy),
        unused_groups,
        hosts: host_views(&view.hosts),
        login_messages: view.login_messages,
        login_messages_path: view.login_messages_path,
        login_messages_problem: view.login_messages_problem,
        login_messages_defaults: view.login_messages_defaults,
        access_provider: view.access_provider,
    })
}

#[derive(Deserialize)]
struct SectionForm {
    group: String,
}

async fn add_section(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(f): CsrfForm<SectionForm>,
) -> Response {
    let res = async {
        let (_, inv) = files::load_inventory(&state)?;
        ops::add_section(&state, &user, &f.group, &inv.groups).await?;
        Ok(format!("section {} added", f.group))
    }
    .await;
    flash_redirect("/policy", res)
}

async fn remove_section(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(group): Path<String>,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    flash_redirect(
        "/policy",
        ops::remove_section(&state, &user, &group)
            .await
            .map(|_| format!("section {group} removed")),
    )
}

#[derive(Deserialize)]
struct LoginGroupsForm {
    #[serde(default)]
    login_groups: String,
}

async fn set_login_groups(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(group): Path<String>,
    CsrfForm(f): CsrfForm<LoginGroupsForm>,
) -> Response {
    let groups = ops::parse_list(&f.login_groups);
    flash_redirect(
        "/policy",
        ops::set_login_groups(&state, &user, &group, groups)
            .await
            .map(|_| format!("login groups of {group} saved")),
    )
}

#[derive(Deserialize)]
struct SudoForm {
    group: String,
    #[serde(default)]
    runas: String,
    #[serde(default)]
    nopasswd: Option<String>,
    #[serde(default)]
    commands: String,
}

async fn add_sudo(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(group): Path<String>,
    CsrfForm(f): CsrfForm<SudoForm>,
) -> Response {
    let rule = SudoRule {
        group: f.group,
        runas: Some(f.runas).filter(|s| !s.is_empty() && s != "root"),
        nopasswd: if f.nopasswd.is_some() {
            Some(true)
        } else {
            None
        },
        commands: ops::parse_lines(&f.commands),
    };
    flash_redirect(
        "/policy",
        ops::add_sudo(&state, &user, &group, rule)
            .await
            .map(|_| format!("sudo rule added to {group}")),
    )
}

async fn remove_sudo(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path((group, index)): Path<(String, usize)>,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    flash_redirect(
        "/policy",
        ops::remove_sudo(&state, &user, &group, index)
            .await
            .map(|_| format!("sudo rule removed from {group}")),
    )
}

#[derive(Deserialize)]
struct DirectoryForm {
    path: String,
    #[serde(default)]
    owner: String,
    group: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    acl: String,
    #[serde(default)]
    default_acl: Option<String>,
}

async fn add_directory(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(group): Path<String>,
    CsrfForm(f): CsrfForm<DirectoryForm>,
) -> Response {
    let res = async {
        let rule = DirectoryRule {
            path: f.path,
            owner: Some(f.owner).filter(|s| !s.is_empty() && s != "root"),
            group: f.group,
            mode: Some(f.mode.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(serde_yaml::Value::String),
            acl: ops::parse_acl(&f.acl)?,
            default_acl: if f.default_acl.is_some() {
                None
            } else {
                Some(false)
            },
            extra: Default::default(),
        };
        ops::add_directory(&state, &user, &group, rule).await?;
        Ok(format!("directory rule added to {group}"))
    }
    .await;
    flash_redirect("/policy", res)
}

async fn remove_directory(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path((group, index)): Path<(String, usize)>,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    flash_redirect(
        "/policy",
        ops::remove_directory(&state, &user, &group, index)
            .await
            .map(|_| format!("directory rule removed from {group}")),
    )
}

async fn policy_preview(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    job_redirect(
        ops::start_job(&state, &user, JobKind::PolicyPreview, "access_policy.yml"),
        "/policy",
    )
}

async fn policy_apply(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    job_redirect(
        ops::start_job(&state, &user, JobKind::PolicyApply, "access_policy.yml"),
        "/policy",
    )
}

// -------------------------------------------------------------- permissions --

#[derive(Deserialize, Default)]
struct PermissionsQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    ok: Option<String>,
    #[serde(default)]
    err: Option<String>,
}

#[derive(Template)]
#[template(path = "permissions.html")]
struct PermissionsTpl {
    page: Page,
    rows: Vec<GroupPermissions>,
    q: String,
    total: usize,
    missing: usize,
    notes: Vec<String>,
}

/// Overview: one row per group. `?q=` filters by name without JavaScript;
/// `app.js` adds live filtering on top.
async fn permissions_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(qs): Query<PermissionsQuery>,
) -> HtmlResult<Html<String>> {
    let dir = ad::list(&state).await?;
    let report = files::permissions_report(&state, &dir)?;
    let q = qs.q.unwrap_or_default().trim().to_lowercase();
    let total = report.groups.len();
    let missing = report.groups.iter().filter(|g| !g.in_ad).count();
    let rows = report
        .groups
        .into_iter()
        .filter(|g| {
            q.is_empty()
                || g.name.to_lowercase().contains(&q)
                || g.description.to_lowercase().contains(&q)
        })
        .collect();
    render(PermissionsTpl {
        page: page(
            &user,
            "permissions",
            Flash {
                ok: qs.ok,
                err: qs.err,
                ..Default::default()
            },
        ),
        rows,
        q,
        total,
        missing,
        notes: report.notes,
    })
}

#[derive(Template)]
#[template(path = "permission.html")]
struct PermissionTpl {
    page: Page,
    g: GroupPermissions,
    policy_path: String,
    access_provider: String,
}

async fn permission_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Path(name): Path<String>,
) -> HtmlResult<Html<String>> {
    let dir = ad::list(&state).await?;
    let report = files::permissions_report(&state, &dir)?;
    let policy_path = report.policy_path.clone();
    let g = api::find_group(report, &name)?;
    render(PermissionTpl {
        page: page(&user, "permissions", Flash::default()),
        g,
        policy_path,
        access_provider: files::access_provider(&state),
    })
}

// --------------------------------------------------------------------- help --

pub struct HelpNav {
    pub slug: &'static str,
    pub title: String,
}

#[derive(Template)]
#[template(path = "help.html")]
struct HelpTpl {
    page: Page,
    doc: &'static docs::Rendered,
    pages: Vec<HelpNav>,
    video_size: String,
    transcript: &'static [String],
}

fn help_tpl(user: &CurrentUser, slug: &str) -> HtmlResult<Html<String>> {
    let doc = docs::page(slug).ok_or_else(|| AppError::NotFound("no such help page".into()))?;
    render(HelpTpl {
        page: page(user, "help", Flash::default()),
        doc,
        pages: docs::all()
            .iter()
            .map(|p| HelpNav {
                slug: p.slug,
                title: p.title.clone(),
            })
            .collect(),
        video_size: media::human_size(media::TOUR_WEBM.len()),
        transcript: media::transcript(),
    })
}

async fn help_index(Auth(user): Auth) -> HtmlResult<Html<String>> {
    help_tpl(&user, "getting-started")
}

async fn help_page(Auth(user): Auth, Path(slug): Path<String>) -> HtmlResult<Html<String>> {
    help_tpl(&user, &slug)
}

async fn tour_video(Auth(_): Auth, headers: axum::http::HeaderMap) -> Response {
    media::serve(&headers, media::TOUR_WEBM, "video/webm")
}

async fn tour_poster(Auth(_): Auth, headers: axum::http::HeaderMap) -> Response {
    media::serve(&headers, media::TOUR_POSTER, "image/png")
}

async fn tour_captions(Auth(_): Auth, headers: axum::http::HeaderMap) -> Response {
    media::serve(&headers, media::TOUR_VTT, "text/vtt; charset=utf-8")
}

// ------------------------------------------------------------------ servers --

pub struct ServerView {
    pub name: String,
    pub groups: Vec<String>,
    pub join: String,
    pub join_class: &'static str,
    pub join_detail: String,
    pub probe: String,
    pub login_groups: String,
    pub sudo_groups: String,
    pub policy_error: Option<String>,
    pub last_job: Option<JobSummary>,
    pub last_job_label: String,
    pub last_job_class: &'static str,
    /// OU new joins of this host use (host var, group var or the default).
    pub computer_ou: String,
    pub is_dc: bool,
}

pub struct GroupOuRow {
    pub group: String,
    /// Set on the group itself (empty = inherited).
    pub own: String,
}

pub struct WinRow {
    pub name: String,
    pub status: &'static str,
    pub status_class: &'static str,
    pub os: String,
    pub dns: String,
    pub expires: String,
    pub ou: String,
}

fn win_status_view(st: WindowsStatus) -> (&'static str, &'static str) {
    match st {
        WindowsStatus::Joined => ("joined", "badge-ok"),
        WindowsStatus::Pending => ("pending join", "badge-warn"),
        WindowsStatus::Expired => ("expired", "badge-danger"),
        WindowsStatus::Unknown => ("account only", "badge-plain"),
    }
}

fn win_row(m: &WindowsMachine) -> WinRow {
    let (status, status_class) = win_status_view(m.status);
    WinRow {
        name: m.name.clone(),
        status,
        status_class,
        os: if m.operating_system.is_empty() {
            String::new()
        } else {
            format!("{} {}", m.operating_system, m.operating_system_version)
                .trim()
                .to_string()
        },
        dns: if m.dns_a.is_empty() {
            m.dns_host_name.clone()
        } else {
            format!("{} ({})", m.dns_host_name, m.dns_a.join(", "))
        },
        expires: m
            .pending
            .as_ref()
            .map(|p| p.expires_at.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_default(),
        ou: m.ou.clone(),
    }
}

#[derive(Template)]
#[template(path = "servers.html")]
struct ServersTpl {
    page: Page,
    hosts: Vec<ServerView>,
    inventory_groups: Vec<String>,
    windows: Vec<WinRow>,
    windows_error: Option<String>,
    linux_picker: OuPicker,
    group_picker: OuPicker,
    host_picker: OuPicker,
    win_move_picker: OuPicker,
    group_ous: Vec<GroupOuRow>,
    default_computer_ou: String,
    linux_join_account: String,
    org_error: Option<String>,
}

async fn servers_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let (_, inv) = files::load_inventory(&state)?;
    let doc = files::load_policy(&state)?;
    let policies = files::host_policies(&doc.policy, &inv);
    let (statuses, win, organization) = futures::join!(
        dcs::host_statuses(&state, &inv.hosts, &policies),
        crate::windows::overview(&state),
        org::load(&state)
    );
    let default_computer_ou = files::default_computer_ou(&state);
    let default_label = if default_computer_ou.is_empty() {
        "CN=Computers (built-in default)".to_string()
    } else {
        default_computer_ou.clone()
    };
    let (organization, org_error) = match organization {
        Ok(o) => (Some(o), None),
        Err(e) => (None, Some(e.to_string())),
    };
    let empty_org = Organization {
        base_dn: String::new(),
        domain: state.config.domain.clone(),
        ous: vec![],
        objects: vec![],
        gpos: vec![],
        domain_links: vec![],
        defaults: org::defaults(&state),
    };
    let o = organization.as_ref().unwrap_or(&empty_org);
    let group_ous = inv
        .groups
        .iter()
        .map(|g| GroupOuRow {
            group: g.clone(),
            own: inv
                .group_vars
                .get(g)
                .and_then(|m| m.get(adctl_core::inventory::COMPUTER_OU_VAR))
                .cloned()
                .unwrap_or_default(),
        })
        .collect();
    let (windows, windows_error) = match win {
        Ok(o) => (o.machines.iter().map(win_row).collect(), None),
        Err(e) => (Vec::new(), Some(e.to_string())),
    };
    let hosts = statuses
        .into_iter()
        .map(|s| {
            let (last_job_label, last_job_class) = s
                .last_job
                .as_ref()
                .map(|j| job_status_view(j.status, j.exit_code))
                .unwrap_or_default();
            ServerView {
                name: s.host.name.clone(),
                groups: s.host.groups.clone(),
                join_class: join_class(&s.join),
                join: s.join.label().to_string(),
                join_detail: s.join_detail,
                probe: s.probe,
                login_groups: s
                    .effective
                    .as_ref()
                    .map(|e| e.login_groups.join(", "))
                    .unwrap_or_default(),
                sudo_groups: s
                    .effective
                    .as_ref()
                    .map(|e| {
                        e.sudo
                            .iter()
                            .map(|r| r.group.clone())
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default(),
                policy_error: s.effective.err(),
                last_job: s.last_job,
                last_job_label,
                last_job_class,
                is_dc: matches!(s.join, JoinState::DcHealthy | JoinState::DcUnhealthy),
                computer_ou: s
                    .host
                    .vars
                    .get(adctl_core::inventory::COMPUTER_OU_VAR)
                    .cloned()
                    .unwrap_or_else(|| default_label.clone()),
            }
        })
        .collect();
    render(ServersTpl {
        page: page(&user, "servers", f),
        hosts,
        inventory_groups: inv.groups,
        windows,
        windows_error,
        linux_picker: picker(o, &state.config.linux_ou, Pick::OusOnly, true)
            .with_inherit(format!("Inventory default ({default_label})")),
        group_picker: picker(o, &state.config.linux_ou, Pick::OusOnly, true)
            .with_inherit("Inherit (remove the group setting)".to_string()),
        host_picker: picker(o, &state.config.linux_ou, Pick::OusOnly, true)
            .with_inherit("Inherit (remove the host's own setting)".to_string()),
        win_move_picker: picker(o, &state.config.windows_ou, Pick::OusOnly, true),
        group_ous,
        default_computer_ou: default_label,
        linux_join_account: state.config.linux_join_account.clone(),
        org_error,
    })
}

// ---------------------------------------------------------- Windows machines --

#[derive(Template)]
#[template(path = "windows_new.html")]
struct WindowsNewTpl {
    page: Page,
    dcs: Vec<DcAddress>,
    ou_picker: OuPicker,
    join_account: String,
    domain: String,
    expiry_hours: u64,
}

async fn windows_new(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let (ov, organization) = futures::join!(crate::windows::overview(&state), org::load(&state));
    let (ov, organization) = (ov?, organization?);
    render(WindowsNewTpl {
        page: page(&user, "servers", f),
        dcs: ov.dcs,
        ou_picker: picker(&organization, &ov.default_ou, Pick::OusOnly, true),
        join_account: state.config.windows_join_account.clone(),
        domain: ov.domain,
        expiry_hours: state.config.windows_expiry_hours,
    })
}

/// Raw pairs: the DC check boxes repeat `dns_dcs`.
async fn windows_create(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(pairs): CsrfForm<Vec<(String, String)>>,
) -> Response {
    let field = |k: &str| -> String {
        pairs
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_default()
    };
    let req = AddWindowsRequest {
        name: field("name"),
        ou: Some(field("ou")).filter(|s| !s.is_empty()),
        new_ou: Some(field("new_ou")).filter(|s| !s.is_empty()),
        description: field("description"),
        dns_dcs: pairs
            .iter()
            .filter(|(k, v)| k == "dns_dcs" && !v.trim().is_empty())
            .map(|(_, v)| v.trim().to_string())
            .collect(),
    };
    match crate::windows::create(&state, &user, &req).await {
        Ok(c) => {
            let token = c
                .machine
                .pending
                .as_ref()
                .and_then(|p| p.script_token.clone())
                .unwrap_or_default();
            Redirect::to(&format!(
                "/servers/windows/{}?token={token}&ok={}",
                c.machine.name,
                enc("computer account pre-staged; download the join script (once)")
            ))
            .into_response()
        }
        Err(e) => flash_redirect("/servers/windows/new", Err(e)),
    }
}

#[derive(Deserialize, Default)]
struct WindowsQuery {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    ok: Option<String>,
    #[serde(default)]
    err: Option<String>,
    /// Result of the WinRM probe (step 1 of the remote mode), carried in the
    /// redirect: nothing secret, and every value is validated again.
    #[serde(default)]
    wa: Option<String>,
    #[serde(default)]
    wp: Option<u16>,
    #[serde(default)]
    ws: Option<String>,
    #[serde(default)]
    wf: Option<String>,
    #[serde(default)]
    wsub: Option<String>,
    #[serde(default)]
    wexp: Option<String>,
    #[serde(default)]
    wpin: Option<String>,
}

/// A probed WinRM listener, shown for confirmation.
pub struct WinrmView {
    pub address: String,
    pub port: u16,
    pub https: bool,
    pub fingerprint: String,
    pub fingerprint_display: String,
    pub subject: String,
    pub not_after: String,
    /// `new`, `known`, `changed` or `none`
    pub pin: String,
    pub verify_command: &'static str,
}

fn winrm_view(q: &WindowsQuery) -> Option<WinrmView> {
    let address = crate::winrm::check_address(q.wa.as_deref()?).ok()?;
    let https = q.ws.as_deref() != Some("http");
    let fingerprint = if https {
        crate::winrm::normalize_fingerprint(q.wf.as_deref()?).ok()?
    } else {
        String::new()
    };
    let clean = |s: &Option<String>| {
        s.clone()
            .unwrap_or_default()
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect::<String>()
    };
    Some(WinrmView {
        port: q.wp.unwrap_or(if https { 5986 } else { 5985 }),
        fingerprint_display: crate::winrm::display_fingerprint(&fingerprint),
        fingerprint,
        subject: clean(&q.wsub),
        not_after: clean(&q.wexp),
        pin: match q.wpin.as_deref() {
            Some("known") => "known",
            Some("changed") => "changed",
            _ if https => "new",
            _ => "none",
        }
        .to_string(),
        verify_command: crate::winrm::VERIFY_COMMAND,
        address,
        https,
    })
}

#[derive(Deserialize)]
struct WinrmProbeForm {
    address: String,
    #[serde(default)]
    port: String,
    #[serde(default)]
    scheme: String,
}

/// Remote mode step 1: look at the listener, come back with its fingerprint.
async fn windows_winrm_probe(
    State(state): State<SharedState>,
    Admin(_): Admin,
    Path(name): Path<String>,
    CsrfForm(f): CsrfForm<WinrmProbeForm>,
) -> Response {
    let back = format!("/servers/windows/{name}");
    let https = f.scheme != "http";
    let port = match f.port.trim() {
        "" => None,
        p => match p.parse::<u16>() {
            Ok(n) if n > 0 => Some(n),
            _ => {
                return flash_redirect(&back, Err(AppError::BadRequest("invalid port".into())));
            }
        },
    };
    let req = WinrmProbeRequest {
        address: f.address,
        port,
        https,
    };
    match crate::winrm::probe(&state, &req).await {
        Ok(p) => Redirect::to(&format!(
            "{back}?wa={}&wp={}&ws={}&wf={}&wsub={}&wexp={}&wpin={}#winrm",
            enc(&p.address),
            p.port,
            if p.https { "https" } else { "http" },
            p.fingerprint,
            enc(&p.subject),
            enc(&p.not_after),
            match p.pin {
                WinrmPin::Known => "known",
                WinrmPin::Changed => "changed",
                WinrmPin::New => "new",
                WinrmPin::None => "none",
            }
        ))
        .into_response(),
        Err(e) => flash_redirect(&back, Err(e)),
    }
}

#[derive(Deserialize)]
struct WinrmJoinForm {
    address: String,
    port: u16,
    #[serde(default)]
    scheme: String,
    #[serde(default)]
    fingerprint: String,
    username: String,
    password: String,
    #[serde(default)]
    confirmed: Option<String>,
}

/// Remote mode step 2: run the join over WinRM as a job.
async fn windows_winrm_join(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    CsrfForm(f): CsrfForm<WinrmJoinForm>,
) -> Response {
    let back = format!("/servers/windows/{name}");
    if f.confirmed.is_none() {
        return flash_redirect(
            &back,
            Err(AppError::BadRequest(
                "confirm that you checked the machine's identity before sending credentials".into(),
            )),
        );
    }
    let req = WinrmJoinRequest {
        address: f.address,
        port: Some(f.port),
        https: f.scheme != "http",
        username: f.username,
        password: f.password,
        fingerprint: f.fingerprint,
    };
    job_redirect(crate::winrm::join(&state, &user, &name, &req).await, &back)
}

#[derive(Template)]
#[template(path = "windows.html")]
struct WindowsTpl {
    page: Page,
    m: WindowsMachine,
    status_label: &'static str,
    status_class: &'static str,
    step2: &'static str,
    step3: &'static str,
    step4: &'static str,
    token: String,
    one_liner: String,
    domain: String,
    netbios: String,
    expiry_hours: u64,
    winrm: Option<WinrmView>,
}

fn token_ok(t: &str) -> bool {
    t.len() == 32 && t.chars().all(|c| c.is_ascii_hexdigit())
}

async fn windows_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Path(name): Path<String>,
    Query(q): Query<WindowsQuery>,
) -> HtmlResult<Html<String>> {
    let (m, ov) = crate::windows::get(&state, &name).await?;
    let (status_label, status_class) = win_status_view(m.status);
    let downloaded = m.pending.as_ref().is_some_and(|p| p.downloads > 0);
    let [step2, step3, step4] = match m.status {
        WindowsStatus::Joined => ["step-done", "step-done", "step-done"],
        WindowsStatus::Pending if downloaded => ["step-done", "step-current", ""],
        WindowsStatus::Pending => ["step-current", "", ""],
        WindowsStatus::Expired => ["step-failed", "", ""],
        WindowsStatus::Unknown => ["", "", ""],
    };
    let winrm = winrm_view(&q);
    let token = q.token.filter(|t| token_ok(t)).unwrap_or_default();
    render(WindowsTpl {
        winrm,
        page: page(
            &user,
            "servers",
            Flash {
                ok: q.ok,
                err: q.err,
                ..Default::default()
            },
        ),
        one_liner: adctl_core::windows_script::one_liner(&m.name),
        domain: ov.domain,
        netbios: ov.netbios,
        expiry_hours: state.config.windows_expiry_hours,
        m,
        status_label,
        status_class,
        step2,
        step3,
        step4,
        token,
    })
}

async fn windows_script(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path((name, token)): Path<(String, String)>,
) -> HtmlResult<Response> {
    let (file, text) = crate::windows::script(&state, &user, &name, &token).await?;
    Ok(api::attachment(
        &file,
        "text/plain; charset=utf-8",
        text.into_bytes(),
    ))
}

async fn windows_regenerate(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    match crate::windows::regenerate(&state, &user, &name).await {
        Ok(c) => {
            let token = c
                .machine
                .pending
                .as_ref()
                .and_then(|p| p.script_token.clone())
                .unwrap_or_default();
            Redirect::to(&format!(
                "/servers/windows/{}?token={token}&ok={}",
                c.machine.name,
                enc("new one-time password set; download the new script (once)")
            ))
            .into_response()
        }
        Err(e) => flash_redirect(&format!("/servers/windows/{name}"), Err(e)),
    }
}

async fn windows_cancel(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    match crate::windows::remove(&state, &user, &name, "windows.cancel").await {
        Ok(msgs) => flash_redirect(
            "/servers",
            Ok(format!(
                "{name}: pre-staging cancelled; {}",
                msgs.join("; ")
            )),
        ),
        Err(e) => flash_redirect(&format!("/servers/windows/{name}"), Err(e)),
    }
}

async fn windows_remove(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    match crate::windows::remove(&state, &user, &name, "windows.remove").await {
        Ok(msgs) => flash_redirect(
            "/servers",
            Ok(format!(
                "{name} removed from the domain; {}",
                msgs.join("; ")
            )),
        ),
        Err(e) => flash_redirect(&format!("/servers/windows/{name}"), Err(e)),
    }
}

#[derive(Deserialize)]
struct AddHostForm {
    name: String,
    group: String,
    #[serde(default)]
    join: Option<String>,
    #[serde(default)]
    ou: String,
    #[serde(default)]
    new_ou: String,
}

async fn add_host(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(f): CsrfForm<AddHostForm>,
) -> Response {
    let req = AddHostRequest {
        name: f.name.clone(),
        group: f.group,
        join: f.join.is_some(),
        ou: Some(f.ou).filter(|s| !s.is_empty()),
        new_ou: Some(f.new_ou).filter(|s| !s.trim().is_empty()),
    };
    match ops::add_host(&state, &user, &req).await {
        Ok(Some(job)) => Redirect::to(&format!("/jobs/{}", job.id)).into_response(),
        Ok(None) => flash_redirect("/servers", Ok(format!("{} added to the inventory", f.name))),
        Err(e) => flash_redirect("/servers", Err(e)),
    }
}

async fn join_host(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    let res = (|| {
        validate::hostname(&name)?;
        let (_, inv) = files::load_inventory(&state)?;
        if inv.host(&name).is_none() {
            return Err(AppError::NotFound(format!(
                "{name} is not in the inventory"
            )));
        }
        ops::start_job(&state, &user, JobKind::HostJoin, &name)
    })();
    job_redirect(res, "/servers")
}

#[derive(Deserialize)]
struct GroupOuForm {
    group: String,
    #[serde(default)]
    ou: String,
    #[serde(default)]
    new_ou: String,
}

/// Per-inventory-group `ad_computer_ou` (written to hosts.yml).
async fn set_group_computer_ou(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(f): CsrfForm<GroupOuForm>,
) -> Response {
    flash_redirect(
        "/servers",
        ok_msg(
            org::set_group_computer_ou(
                &state,
                &user,
                &f.group,
                Some(f.ou.as_str()),
                Some(f.new_ou.as_str()),
            )
            .await,
        ),
    )
}

#[derive(Deserialize)]
struct HostOuForm {
    host: String,
    #[serde(default)]
    ou: String,
    #[serde(default)]
    new_ou: String,
    #[serde(default)]
    move_now: Option<String>,
}

/// `ad_computer_ou` of one existing host, optionally moving its computer
/// object now.
async fn set_host_computer_ou(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(f): CsrfForm<HostOuForm>,
) -> Response {
    let req = HostComputerOuRequest {
        ou: Some(f.ou),
        new_ou: Some(f.new_ou),
        move_now: f.move_now.is_some(),
    };
    flash_redirect(
        "/servers",
        ok_msg(org::set_host_computer_ou(&state, &user, &f.host, &req).await),
    )
}

#[derive(Deserialize)]
struct RemoveHostForm {
    group: String,
}

async fn remove_host(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    CsrfForm(f): CsrfForm<RemoveHostForm>,
) -> Response {
    flash_redirect(
        "/servers",
        ops::remove_host(&state, &user, &f.group, &name)
            .await
            .map(|_| format!("{name} removed from {}", f.group)),
    )
}

// --------------------------------------------------------- remote onboarding --

#[derive(Template)]
#[template(path = "onboard_form.html")]
struct OnboardFormTpl {
    page: Page,
    inventory_groups: Vec<String>,
    public_key: String,
    pending: Vec<Onboarding>,
    ou_picker: OuPicker,
}

async fn onboard_form(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let (_, inv) = files::load_inventory(&state)?;
    let organization = org::load(&state).await?;
    let default = files::default_computer_ou(&state);
    render(OnboardFormTpl {
        page: page(&user, "servers", f),
        inventory_groups: inv.groups,
        public_key: state.ssh.public_key.clone(),
        pending: state.onboard.list(),
        ou_picker: picker(&organization, &state.config.linux_ou, Pick::OusOnly, true).with_inherit(
            format!(
                "Inventory default ({})",
                if default.is_empty() {
                    "CN=Computers"
                } else {
                    &default
                }
            ),
        ),
    })
}

/// The onboarding form is read as raw `(key, value)` pairs: the inventory
/// groups are check boxes that repeat the `groups` key, which
/// `serde_urlencoded` cannot map onto a `Vec` field of a struct.
async fn onboard_start(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(pairs): CsrfForm<Vec<(String, String)>>,
) -> Response {
    let field = |k: &str| -> String {
        pairs
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_default()
    };
    let port_s = field("port");
    let port = if port_s.is_empty() {
        22
    } else {
        port_s.parse().unwrap_or(0)
    };
    let mut groups: Vec<String> = pairs
        .iter()
        .filter(|(k, v)| k == "groups" && !v.trim().is_empty())
        .map(|(_, v)| v.trim().to_string())
        .collect();
    let single = field("group");
    if groups.is_empty() && !single.is_empty() {
        groups.push(single);
    }
    let req = OnboardRequest {
        name: field("name"),
        address: field("address"),
        port,
        user: field("user"),
        auth: if field("auth") == "key" {
            SshAuth::Key
        } else {
            SshAuth::Password
        },
        password: Some(field("password")).filter(|p| !p.is_empty()),
        groups,
        ou: Some(field("ou")).filter(|s| !s.is_empty()),
        new_ou: Some(field("new_ou")).filter(|s| !s.is_empty()),
    };
    match crate::onboard::start(&state, &user, &req).await {
        Ok(o) => Redirect::to(&format!("/servers/onboard/{}", o.id)).into_response(),
        Err(e) => flash_redirect("/servers/onboard", Err(e)),
    }
}

#[derive(Template)]
#[template(path = "onboard.html")]
struct OnboardTpl {
    page: Page,
    o: Onboarding,
    state_label: String,
    state_class: &'static str,
    step2: &'static str,
    step3: &'static str,
    step4: &'static str,
}

/// Stepper classes for steps 2–4 plus the state badge of an onboarding.
fn onboard_view(o: &Onboarding) -> (String, &'static str, [&'static str; 3]) {
    const DONE: &str = "step-done";
    const CUR: &str = "step-current";
    const TODO: &str = "";
    const FAIL: &str = "step-failed";
    match o.state {
        OnboardState::AwaitingConfirm => (
            "awaiting confirmation".into(),
            "badge-warn",
            [CUR, TODO, TODO],
        ),
        OnboardState::Preparing => ("preparing".into(), "badge-info", [DONE, CUR, TODO]),
        OnboardState::Ready => ("ready to join".into(), "badge-ok", [DONE, DONE, CUR]),
        OnboardState::Joining => ("joining".into(), "badge-info", [DONE, DONE, DONE]),
        OnboardState::Failed => {
            let steps = if !o.host_key_pinned {
                [FAIL, TODO, TODO]
            } else if o.preflight.iter().any(|c| !c.ok) || o.job.is_none() {
                [DONE, FAIL, TODO]
            } else {
                [DONE, DONE, FAIL]
            };
            ("failed".into(), "badge-danger", steps)
        }
    }
}

fn onboard_id_ok(id: &str) -> bool {
    id.len() == 16 && id.chars().all(|c| c.is_ascii_hexdigit())
}

async fn onboard_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Path(id): Path<String>,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    if !onboard_id_ok(&id) {
        return Err(AppError::NotFound("no such onboarding".into()));
    }
    let o = state.onboard.get(&id)?;
    let (state_label, state_class, [step2, step3, step4]) = onboard_view(&o);
    render(OnboardTpl {
        page: page(&user, "servers", f),
        o,
        state_label,
        state_class,
        step2,
        step3,
        step4,
    })
}

async fn onboard_confirm(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(id): Path<String>,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    if !onboard_id_ok(&id) {
        return flash_redirect(
            "/servers/onboard",
            Err(AppError::NotFound("no such onboarding".into())),
        );
    }
    let back = format!("/servers/onboard/{id}");
    match crate::onboard::confirm(&state, &user, &id).await {
        Ok(o) if o.state == OnboardState::Ready => {
            flash_redirect(&back, Ok("host prepared; preflight passed".into()))
        }
        Ok(o) => flash_redirect(
            &back,
            Err(AppError::BadRequest(
                o.error.unwrap_or_else(|| "preparation failed".into()),
            )),
        ),
        Err(e) => flash_redirect(&back, Err(e)),
    }
}

async fn onboard_join(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(id): Path<String>,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    if !onboard_id_ok(&id) {
        return flash_redirect(
            "/servers/onboard",
            Err(AppError::NotFound("no such onboarding".into())),
        );
    }
    match crate::onboard::join(&state, &user, &id).await {
        Ok(o) => match o.job {
            Some(j) => Redirect::to(&format!("/jobs/{}", j.id)).into_response(),
            None => flash_redirect(&format!("/servers/onboard/{id}"), Ok("joined".into())),
        },
        Err(e) => flash_redirect(&format!("/servers/onboard/{id}"), Err(e)),
    }
}

// ---------------------------------------------------------------------- DCs --

#[derive(Template)]
#[template(path = "dcs.html")]
struct DcsTpl {
    page: Page,
    overview: DcOverview,
    audit: Option<PosixAudit>,
    audit_error: Option<String>,
    backups: BackupSettings,
}

async fn dcs_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let (overview, audit, backups) = futures::join!(
        dcs::overview(&state),
        dcs::posix_audit(&state),
        crate::backup::settings(&state)
    );
    let (audit, audit_error) = match audit {
        Ok(a) => (Some(a), None),
        Err(e) => (None, Some(e.to_string())),
    };
    render(DcsTpl {
        page: page(&user, "dcs", f),
        overview,
        audit,
        audit_error,
        backups,
    })
}

async fn backup(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    if let Err(e) = crate::backup::ensure_configured(&state).await {
        return flash_redirect("/dcs/backups", Err(e));
    }
    job_redirect(
        ops::start_job(&state, &user, JobKind::DcBackup, state.config.primary_dc()),
        "/dcs",
    )
}

// ------------------------------------------------------------------ backups --

#[derive(Deserialize, Default)]
struct BackupsQuery {
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    ok: Option<String>,
    #[serde(default)]
    err: Option<String>,
}

#[derive(Template)]
#[template(path = "backups.html")]
struct BackupsTpl {
    page: Page,
    s: BackupSettings,
    key_download: Option<String>,
    key_token: String,
    latest_age: String,
    timer_unit: String,
}

async fn backups_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(q): Query<BackupsQuery>,
) -> HtmlResult<Html<String>> {
    let s = crate::backup::settings(&state).await;
    let key_token = q
        .key
        .filter(|t| token_ok(t) && user.role.can_write())
        .unwrap_or_default();
    let key_download = if key_token.is_empty() {
        None
    } else {
        state.backup.peek(&key_token)
    };
    render(BackupsTpl {
        page: page(
            &user,
            "backups",
            Flash {
                ok: q.ok,
                err: q.err,
                ..Default::default()
            },
        ),
        latest_age: s
            .latest_backup
            .as_ref()
            .map(|b| age_str(b.age_seconds))
            .unwrap_or_default(),
        timer_unit: state.config.backup_timer.clone(),
        s,
        key_download,
        key_token,
    })
}

#[derive(Deserialize)]
struct GenerateKeyForm {
    passphrase: String,
    #[serde(default)]
    passphrase_confirm: String,
}

async fn backups_key_generate(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(f): CsrfForm<GenerateKeyForm>,
) -> Response {
    let req = GenerateKeyRequest {
        passphrase: f.passphrase,
        passphrase_confirm: f.passphrase_confirm,
    };
    match crate::backup::generate_key(&state, &user, &req).await {
        Ok(k) => Redirect::to(&format!(
            "/dcs/backups?key={}&ok={}",
            k.download_token,
            enc(&format!(
                "backup key {} generated; the public key is installed. Download the private key now — it is offered once.",
                k.fingerprint
            ))
        ))
        .into_response(),
        Err(e) => flash_redirect("/dcs/backups", Err(e)),
    }
}

async fn backups_key_download(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(token): Path<String>,
) -> HtmlResult<Response> {
    let (name, data) = crate::backup::download_key(&state, &user, &token)?;
    Ok(api::attachment(&name, "application/pgp-keys", data))
}

#[derive(Deserialize)]
struct ImportKeyForm {
    public_key: String,
}

async fn backups_key_import(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(f): CsrfForm<ImportKeyForm>,
) -> Response {
    let req = ImportKeyRequest {
        public_key: f.public_key,
    };
    flash_redirect(
        "/dcs/backups",
        crate::backup::import_key(&state, &user, &req)
            .await
            .map(|k| {
                format!(
                    "public key {} ({}) imported and set as backup recipient",
                    k.fingerprint, k.uid
                )
            }),
    )
}

#[derive(Deserialize)]
struct BackupSettingsForm {
    #[serde(default)]
    offhost_target: String,
    #[serde(default)]
    keep_local: String,
    #[serde(default)]
    schedule_time: String,
    #[serde(default)]
    schedule_enabled: Option<String>,
}

async fn backups_settings(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(f): CsrfForm<BackupSettingsForm>,
) -> Response {
    let keep_local = match f.keep_local.trim().parse::<u32>() {
        Ok(n) => n,
        Err(_) => {
            return flash_redirect(
                "/dcs/backups",
                Err(AppError::BadRequest(
                    "keep N local bundles: not a number".into(),
                )),
            )
        }
    };
    let req = UpdateBackupSettingsRequest {
        offhost_target: f.offhost_target,
        keep_local,
        schedule_time: f.schedule_time,
        schedule_enabled: f.schedule_enabled.is_some(),
    };
    flash_redirect(
        "/dcs/backups",
        crate::backup::update_settings(&state, &user, &req)
            .await
            .map(|s| {
                let mut msg = "backup settings saved".to_string();
                if !s.warnings.is_empty() {
                    msg.push_str(" — ");
                    msg.push_str(&s.warnings.join(" "));
                }
                msg
            }),
    )
}

async fn backups_test(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(f): CsrfForm<BackupSettingsForm>,
) -> Response {
    let res = crate::backup::test_connection(&state, &user, &f.offhost_target).await;
    flash_redirect(
        "/dcs/backups",
        res.and_then(|r| {
            let pinned = if r.pinned_fingerprints.is_empty() {
                String::new()
            } else {
                format!(
                    " Host key pinned on first use: {} — verify it on the target.",
                    r.pinned_fingerprints.join(" | ")
                )
            };
            if r.ok {
                Ok(format!("connection test ok: {}{pinned}", r.detail))
            } else {
                Err(AppError::BadRequest(format!(
                    "connection test failed: {}{pinned}",
                    r.detail
                )))
            }
        }),
    )
}

async fn backups_verify(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    job_redirect(
        ops::start_job(
            &state,
            &user,
            JobKind::BackupVerify,
            state.config.primary_dc(),
        ),
        "/dcs/backups",
    )
}

// --------------------------------------------------------------------- jobs --

#[derive(Template)]
#[template(path = "jobs.html")]
struct JobsTpl {
    page: Page,
    jobs: Vec<JobRow>,
}

async fn jobs_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    render(JobsTpl {
        page: page(&user, "jobs", f),
        jobs: state.jobs.list().iter().map(job_row).collect(),
    })
}

#[derive(Template)]
#[template(path = "job.html")]
struct JobTpl {
    page: Page,
    job: JobDetail,
    running: bool,
    status_label: String,
    status_class: &'static str,
    started: String,
    duration: String,
}

async fn job_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Path(id): Path<String>,
) -> HtmlResult<Html<String>> {
    if id.len() > 64 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(AppError::NotFound("job not found".into()));
    }
    let job = api::job_detail(&state, &id)?;
    let running = job.summary.status == JobStatus::Running;
    let (status_label, status_class) = job_status_view(job.summary.status, job.summary.exit_code);
    let row = job_row(&job.summary);
    render(JobTpl {
        page: page(&user, "jobs", Flash::default()),
        started: row.started,
        duration: row.duration,
        job,
        running,
        status_label,
        status_class,
    })
}

// -------------------------------------------------------------------- audit --

#[derive(Template)]
#[template(path = "audit.html")]
struct AuditTpl {
    page: Page,
    entries: Vec<AuditEntry>,
}

async fn audit_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
) -> HtmlResult<Html<String>> {
    render(AuditTpl {
        page: page(&user, "audit", Flash::default()),
        entries: state.audit.tail(500),
    })
}

pub fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        AppError::NotFound("no such page".into()).into_html_response(),
    )
        .into_response()
}
