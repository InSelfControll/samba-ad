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

use adctl_core::policy::{DirectoryRule, EffectivePolicy, SudoRule};
use adctl_core::*;

use crate::auth::{self, Admin, Auth, CsrfForm, CurrentUser};
use crate::errors::{AppError, HtmlResult};
use crate::state::SharedState;
use crate::{ad, api, dcs, files, ops};

const STYLE: &str = include_str!("../static/style.css");
const APP_JS: &str = include_str!("../static/app.js");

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
}

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/", get(|| async { Redirect::to("/users") }))
        .route("/logout", post(logout))
        .route("/users", get(users_page).post(create_user))
        .route("/users/{name}/enable", post(enable_user))
        .route("/users/{name}/disable", post(disable_user))
        .route("/users/{name}/password", post(set_password))
        .route("/groups", get(groups_page).post(create_group))
        .route("/groups/{name}/members/add", post(add_member))
        .route("/groups/{name}/members/remove", post(remove_member))
        .route("/policy", get(policy_page))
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
        .route("/servers/{name}/join", post(join_host))
        .route("/servers/{name}/remove", post(remove_host))
        .route("/dcs", get(dcs_page))
        .route("/dcs/backup", post(backup))
        .route("/jobs", get(jobs_page))
        .route("/jobs/{id}", get(job_page))
        .route("/audit", get(audit_page))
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
    pub role: String,
    pub can_write: bool,
    pub csrf: String,
    pub active: &'static str,
    pub ok: Option<String>,
    pub err: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct Flash {
    #[serde(default)]
    ok: Option<String>,
    #[serde(default)]
    err: Option<String>,
}

fn page(user: &CurrentUser, active: &'static str, flash: Flash) -> Page {
    Page {
        username: user.username.clone(),
        role: user.role.as_str().to_string(),
        can_write: user.role.can_write(),
        csrf: user.csrf.clone(),
        active,
        ok: flash.ok.filter(|s| !s.is_empty()),
        err: flash.err.filter(|s| !s.is_empty()),
    }
}

fn render<T: Template>(t: T) -> HtmlResult<Html<String>> {
    Ok(Html(t.render()?))
}

fn enc(s: &str) -> String {
    serde_urlencoded::to_string([("v", s)])
        .unwrap_or_default()
        .trim_start_matches("v=")
        .to_string()
}

/// Redirect back with the outcome in the query string.
fn flash_redirect(path: &str, res: Result<String, AppError>) -> Response {
    let url = match res {
        Ok(msg) => format!("{path}?ok={}", enc(&msg)),
        Err(e) => format!("{path}?err={}", enc(&e.to_string())),
    };
    Redirect::to(&url).into_response()
}

fn ok_msg(r: Result<Ok, AppError>) -> Result<String, AppError> {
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
    Query(f): Query<Flash>,
) -> HtmlResult<Response> {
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
        tracing::warn!("login form from {ip} without a valid login token");
        return Redirect::to(&format!(
            "/login?err={}",
            enc("the login form has expired; please try again")
        ))
        .into_response();
    }
    match auth::login(&state, &form.username, &form.password, &ip).await {
        Ok(session) => {
            let mut resp = Redirect::to("/users").into_response();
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
struct Empty {}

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

// -------------------------------------------------------------------- users --

#[derive(Template)]
#[template(path = "users.html")]
struct UsersTpl {
    page: Page,
    users: Vec<User>,
    groups: Vec<Group>,
}

async fn users_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let dir = ad::list(&state).await?;
    render(UsersTpl {
        page: page(&user, "users", f),
        users: dir.users,
        groups: dir.groups,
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
    flash_redirect(
        "/users",
        ok_msg(ops::set_enabled(&state, &user, &name, false).await),
    )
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
}

async fn groups_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let dir = ad::list(&state).await?;
    render(GroupsTpl {
        page: page(&user, "groups", f),
        groups: dir.groups,
        users: dir.users,
    })
}

#[derive(Deserialize)]
struct CreateGroupForm {
    name: String,
    #[serde(default)]
    description: String,
}

async fn create_group(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(f): CsrfForm<CreateGroupForm>,
) -> Response {
    let req = CreateGroupRequest {
        name: f.name,
        description: f.description,
    };
    flash_redirect(
        "/groups",
        ok_msg(ops::create_group(&state, &user, &req).await),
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
    flash_redirect(
        "/groups",
        ok_msg(ops::member(&state, &user, &name, &f.member, false).await),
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

// ------------------------------------------------------------------ servers --

pub struct ServerView {
    pub name: String,
    pub groups: Vec<String>,
    pub join: String,
    pub join_detail: String,
    pub probe: String,
    pub login_groups: String,
    pub sudo_groups: String,
    pub policy_error: Option<String>,
    pub last_job: Option<JobSummary>,
}

#[derive(Template)]
#[template(path = "servers.html")]
struct ServersTpl {
    page: Page,
    hosts: Vec<ServerView>,
    inventory_groups: Vec<String>,
}

async fn servers_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let (_, inv) = files::load_inventory(&state)?;
    let doc = files::load_policy(&state)?;
    let policies = files::host_policies(&doc.policy, &inv);
    let statuses = dcs::host_statuses(&state, &inv.hosts, &policies).await;
    let hosts = statuses
        .into_iter()
        .map(|s| ServerView {
            name: s.host.name,
            groups: s.host.groups,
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
        })
        .collect();
    render(ServersTpl {
        page: page(&user, "servers", f),
        hosts,
        inventory_groups: inv.groups,
    })
}

#[derive(Deserialize)]
struct AddHostForm {
    name: String,
    group: String,
    #[serde(default)]
    join: Option<String>,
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
}

async fn onboard_form(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let (_, inv) = files::load_inventory(&state)?;
    render(OnboardFormTpl {
        page: page(&user, "servers", f),
        inventory_groups: inv.groups,
        public_key: state.ssh.public_key.clone(),
        pending: state.onboard.list(),
    })
}

#[derive(Deserialize)]
struct OnboardForm {
    name: String,
    address: String,
    #[serde(default)]
    port: String,
    user: String,
    auth: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    group: String,
}

async fn onboard_start(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(f): CsrfForm<OnboardForm>,
) -> Response {
    let port = if f.port.trim().is_empty() {
        22
    } else {
        f.port.trim().parse().unwrap_or(0)
    };
    let mut groups = f.groups;
    if groups.is_empty() && !f.group.is_empty() {
        groups.push(f.group);
    }
    let req = OnboardRequest {
        name: f.name,
        address: f.address,
        port,
        user: f.user,
        auth: if f.auth == "key" {
            SshAuth::Key
        } else {
            SshAuth::Password
        },
        password: Some(f.password).filter(|p| !p.is_empty()),
        groups,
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
    render(OnboardTpl {
        page: page(&user, "servers", f),
        o,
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
}

async fn dcs_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    let (overview, audit) = futures::join!(dcs::overview(&state), dcs::posix_audit(&state));
    let (audit, audit_error) = match audit {
        Ok(a) => (Some(a), None),
        Err(e) => (None, Some(e.to_string())),
    };
    render(DcsTpl {
        page: page(&user, "dcs", f),
        overview,
        audit,
        audit_error,
    })
}

async fn backup(
    State(state): State<SharedState>,
    Admin(user): Admin,
    CsrfForm(_): CsrfForm<Empty>,
) -> Response {
    job_redirect(
        ops::start_job(&state, &user, JobKind::DcBackup, state.config.primary_dc()),
        "/dcs",
    )
}

// --------------------------------------------------------------------- jobs --

#[derive(Template)]
#[template(path = "jobs.html")]
struct JobsTpl {
    page: Page,
    jobs: Vec<JobSummary>,
}

async fn jobs_page(
    State(state): State<SharedState>,
    Auth(user): Auth,
    Query(f): Query<Flash>,
) -> HtmlResult<Html<String>> {
    render(JobsTpl {
        page: page(&user, "jobs", f),
        jobs: state.jobs.list(),
    })
}

#[derive(Template)]
#[template(path = "job.html")]
struct JobTpl {
    page: Page,
    job: JobDetail,
    running: bool,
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
    render(JobTpl {
        page: page(&user, "jobs", Flash::default()),
        job,
        running,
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
