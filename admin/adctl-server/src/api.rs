//! `/api/v1/*` JSON interface (same operations as the HTML pages).

use std::convert::Infallible;
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::stream::{self, Stream, StreamExt};
use serde::Deserialize;
use tokio_stream::wrappers::BroadcastStream;

use adctl_core::*;

use crate::auth::{self, Admin, Auth};
use crate::errors::{ApiErr, ApiResult, AppError};
use crate::state::SharedState;
use crate::{ad, dcs, files, ops};

pub fn public_routes() -> Router<SharedState> {
    Router::new().route("/api/v1/login", post(login))
}

pub fn routes() -> Router<SharedState> {
    Router::new()
        .route("/api/v1/logout", post(logout))
        .route("/api/v1/me", get(me))
        .route("/api/v1/directory", get(directory))
        .route("/api/v1/users", get(users).post(create_user))
        .route("/api/v1/users/{name}/enable", post(enable_user))
        .route("/api/v1/users/{name}/disable", post(disable_user))
        .route("/api/v1/users/{name}/password", post(set_password))
        .route("/api/v1/users/{name}/revoke-now", post(revoke_now))
        .route("/api/v1/users/{name}/posix", post(update_user))
        .route("/api/v1/groups", get(groups).post(create_group))
        .route("/api/v1/contacts", get(contacts).post(create_contact))
        .route(
            "/api/v1/contacts/{name}",
            axum::routing::delete(delete_contact),
        )
        .route("/api/v1/groups/{name}/members", post(add_member))
        .route(
            "/api/v1/groups/{name}/members/{member}",
            axum::routing::delete(remove_member),
        )
        .route("/api/v1/groups/{name}", axum::routing::delete(delete_group))
        .route("/api/v1/groups/{name}/convert", post(convert_group))
        .route(
            "/api/v1/ous",
            get(ous).post(create_ou).patch(update_ou).delete(delete_ou),
        )
        .route("/api/v1/ous/delegate", post(delegate_ou))
        .route("/api/v1/ous/gpo-links", post(link_gpo).delete(unlink_gpo))
        .route("/api/v1/move", post(move_objects))
        .route("/api/v1/teams", get(teams).post(create_team))
        .route("/api/v1/teams/{slug}", get(team).delete(remove_team))
        .route(
            "/api/v1/hosts/groups/{group}/computer_ou",
            axum::routing::put(set_group_computer_ou),
        )
        .route("/api/v1/policy", get(policy).put(put_policy))
        .route("/api/v1/policy/effective/{host}", get(effective))
        .route("/api/v1/policy/preview", post(policy_preview))
        .route("/api/v1/policy/apply", post(policy_apply))
        .route("/api/v1/permissions", get(permissions))
        .route("/api/v1/permissions/{group}", get(group_permissions))
        .route("/api/v1/hosts", get(hosts).post(add_host))
        .route("/api/v1/hosts/{name}", axum::routing::delete(remove_host))
        .route("/api/v1/hosts/{name}/join", post(join_host))
        .route(
            "/api/v1/hosts/{name}/computer_ou",
            axum::routing::put(set_host_computer_ou),
        )
        .route("/api/v1/onboard", get(onboard_list).post(onboard_start))
        .route("/api/v1/onboard/{id}", get(onboard_get))
        .route("/api/v1/onboard/{id}/confirm", post(onboard_confirm))
        .route("/api/v1/onboard/{id}/join", post(onboard_join))
        .route("/api/v1/ssh/public_key", get(ssh_public_key))
        .route("/api/v1/dcs", get(dc_overview))
        .route("/api/v1/dcs/audit", get(posix_audit))
        .route("/api/v1/dcs/backup", post(backup))
        .route("/api/v1/backups", get(backup_settings))
        .route(
            "/api/v1/backups/settings",
            axum::routing::put(backup_update),
        )
        .route("/api/v1/backups/key/generate", post(backup_key_generate))
        .route("/api/v1/backups/key/import", post(backup_key_import))
        .route("/api/v1/backups/key/{token}", get(backup_key_download))
        .route(
            "/api/v1/backups/test-connection",
            post(backup_test_connection),
        )
        .route("/api/v1/backups/run", post(backup))
        .route("/api/v1/backups/verify", post(backup_verify))
        .route("/api/v1/windows", get(windows_list).post(windows_create))
        .route(
            "/api/v1/windows/{name}",
            get(windows_get).delete(windows_remove),
        )
        .route(
            "/api/v1/windows/{name}/regenerate",
            post(windows_regenerate),
        )
        .route("/api/v1/windows/{name}/cancel", post(windows_cancel))
        .route(
            "/api/v1/windows/{name}/winrm/probe",
            post(windows_winrm_probe),
        )
        .route(
            "/api/v1/windows/{name}/winrm/join",
            post(windows_winrm_join),
        )
        .route("/api/v1/windows/{name}/script/{token}", get(windows_script))
        .route("/api/v1/jobs", get(jobs))
        .route("/api/v1/jobs/{id}", get(job))
        .route("/api/v1/jobs/{id}/events", get(job_events))
        .route("/api/v1/audit", get(audit))
}

// --------------------------------------------------------------------- auth --

async fn login(
    State(state): State<SharedState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<LoginRequest>,
) -> ApiResult<Response> {
    let ip = addr.ip().to_string();
    let session = auth::login(&state, &req.username, &req.password, &ip).await?;
    let me = Me {
        username: session.username.clone(),
        role: session.role,
        csrf_token: session.csrf.clone(),
    };
    let mut resp = Json(me).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        auth::set_cookie(&session.id, state.sessions.idle()),
    );
    Ok(resp)
}

async fn logout(State(state): State<SharedState>, Auth(user): Auth) -> ApiResult<Response> {
    state.sessions.remove(&user.session_id);
    state
        .audit
        .record(&user.username, &user.ip, "logout", "", "ok", "");
    let mut resp = Json(Ok {
        ok: true,
        messages: vec![],
        changed: false,
    })
    .into_response();
    resp.headers_mut()
        .insert(header::SET_COOKIE, auth::clear_cookie());
    Ok(resp)
}

async fn me(Auth(user): Auth) -> Json<Me> {
    Json(Me {
        username: user.username,
        role: user.role,
        csrf_token: user.csrf,
    })
}

// ----------------------------------------------------------------- identity --

async fn directory(State(state): State<SharedState>, Auth(_): Auth) -> ApiResult<Json<Directory>> {
    Ok(Json(ad::list(&state).await?))
}

async fn users(State(state): State<SharedState>, Auth(_): Auth) -> ApiResult<Json<Vec<User>>> {
    Ok(Json(ad::list(&state).await?.users))
}

async fn groups(State(state): State<SharedState>, Auth(_): Auth) -> ApiResult<Json<Vec<Group>>> {
    Ok(Json(ad::list(&state).await?.groups))
}

async fn contacts(
    State(state): State<SharedState>,
    Auth(_): Auth,
) -> ApiResult<Json<Vec<adctl_core::Contact>>> {
    Ok(Json(ad::list(&state).await?.contacts))
}

async fn create_contact(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Json(req): Json<adctl_core::CreateContactRequest>,
) -> ApiResult<(StatusCode, Json<Ok>)> {
    Ok((
        StatusCode::CREATED,
        Json(crate::org::create_contact(&state, &user, &req).await?),
    ))
}

async fn delete_contact(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(
        crate::org::delete_contact(&state, &user, &name).await?,
    ))
}

async fn create_user(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Json(req): Json<CreateUserRequest>,
) -> ApiResult<(StatusCode, Json<Ok>)> {
    Ok((
        StatusCode::CREATED,
        Json(ops::create_user(&state, &user, &req).await?),
    ))
}

async fn enable_user(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(ops::set_enabled(&state, &user, &name, true).await?))
}

async fn disable_user(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(ops::set_enabled(&state, &user, &name, false).await?))
}

/// Apply a revocation on every Linux host now (job in the Ansible lane).
async fn revoke_now(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    Json(req): Json<adctl_core::RevokeNowRequest>,
) -> ApiResult<(StatusCode, Json<JobStarted>)> {
    let job = ops::revoke_now(&state, &user, &name, &req).await?;
    Ok((StatusCode::ACCEPTED, Json(JobStarted { job })))
}

async fn set_password(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    Json(req): Json<SetPasswordRequest>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(
        ops::set_password(&state, &user, &name, &req.password, req.must_change).await?,
    ))
}

async fn update_user(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    Json(req): Json<UpdateUserRequest>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(ops::update_user(&state, &user, &name, &req).await?))
}

async fn create_group(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Json(req): Json<CreateGroupRequest>,
) -> ApiResult<(StatusCode, Json<Ok>)> {
    Ok((
        StatusCode::CREATED,
        Json(ops::create_group(&state, &user, &req).await?),
    ))
}

async fn add_member(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    Json(req): Json<MemberRequest>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(
        ops::member(&state, &user, &name, &req.member, true).await?,
    ))
}

async fn remove_member(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path((name, member)): Path<(String, String)>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(
        ops::member(&state, &user, &name, &member, false).await?,
    ))
}

async fn convert_group(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    Json(req): Json<ConvertGroupRequest>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(
        crate::org::convert_group(&state, &user, &name, &req).await?,
    ))
}

/// Delete an empty group or distribution list (never a built-in one, never
/// one that is still referenced by the policy).
async fn delete_group(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
) -> ApiResult<Json<Ok>> {
    let res = async {
        adctl_core::validate::posix_name(&name, "group name")?;
        let doc = files::load_policy(&state)?;
        if adctl_core::permissions::referenced_groups(&doc.policy).contains(&name) {
            return Err(AppError::Conflict(format!(
                "{name} is referenced in the access policy"
            )));
        }
        if name == state.config.admin_group || name == state.config.viewer_group {
            return Err(AppError::Conflict(format!("{name} is an adctl role group")));
        }
        crate::org::delete_group(&state, &name, false).await
    }
    .await;
    state.audit.record(
        &user.username,
        &user.ip,
        "group.delete",
        &name,
        if res.is_ok() { "ok" } else { "error" },
        &match &res {
            std::result::Result::Ok(o) => o.messages.join("; "),
            Err(e) => e.to_string(),
        },
    );
    Ok(Json(res?))
}

// ------------------------------------------------------------ organization --

#[derive(Deserialize)]
struct OuQuery {
    /// Relative DN; empty or `@root` = the domain root.
    #[serde(default)]
    ou: String,
    #[serde(default)]
    gpo: String,
}

impl OuQuery {
    fn rel(&self) -> &str {
        if self.ou == crate::web_org::ROOT {
            ""
        } else {
            &self.ou
        }
    }
}

async fn ous(State(state): State<SharedState>, Auth(_): Auth) -> ApiResult<Json<Organization>> {
    Ok(Json(crate::org::load(&state).await?))
}

async fn create_ou(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Json(req): Json<CreateOuRequest>,
) -> ApiResult<(StatusCode, Json<OuResult>)> {
    let (rel, o) = crate::org::create_ou(&state, &user, &req).await?;
    Ok((
        StatusCode::CREATED,
        Json(OuResult {
            rel,
            changed: o.changed,
            messages: o.messages,
        }),
    ))
}

async fn update_ou(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Query(q): Query<OuQuery>,
    Json(req): Json<UpdateOuRequest>,
) -> ApiResult<Json<OuResult>> {
    let (rel, o) = crate::org::update_ou(&state, &user, q.rel(), &req).await?;
    Ok(Json(OuResult {
        rel,
        changed: o.changed,
        messages: o.messages,
    }))
}

async fn delete_ou(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Query(q): Query<OuQuery>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(crate::org::delete_ou(&state, &user, q.rel()).await?))
}

async fn delegate_ou(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Query(q): Query<OuQuery>,
    Json(req): Json<DelegateOuRequest>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(
        crate::org::delegate(&state, &user, q.rel(), &req.purpose).await?,
    ))
}

async fn link_gpo(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Query(q): Query<OuQuery>,
    Json(req): Json<GpoLinkRequest>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(
        crate::org::link_gpo(&state, &user, q.rel(), &req).await?,
    ))
}

async fn unlink_gpo(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Query(q): Query<OuQuery>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(
        crate::org::unlink_gpo(&state, &user, q.rel(), &q.gpo).await?,
    ))
}

async fn move_objects(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Json(req): Json<MoveObjectsRequest>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(crate::org::move_objects(&state, &user, &req).await?))
}

async fn set_group_computer_ou(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(group): Path<String>,
    Json(req): Json<ComputerOuRequest>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(
        crate::org::set_group_computer_ou(
            &state,
            &user,
            &group,
            req.ou.as_deref(),
            req.new_ou.as_deref(),
        )
        .await?,
    ))
}

async fn set_host_computer_ou(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    Json(req): Json<HostComputerOuRequest>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(
        crate::org::set_host_computer_ou(&state, &user, &name, &req).await?,
    ))
}

// -------------------------------------------------------------------- teams --

async fn teams(State(state): State<SharedState>, Auth(_): Auth) -> ApiResult<Json<TeamsView>> {
    Ok(Json(crate::teams::view(&state).await?))
}

async fn team(
    State(state): State<SharedState>,
    Auth(_): Auth,
    Path(slug): Path<String>,
) -> ApiResult<Json<Team>> {
    Ok(Json(crate::teams::get(&state, &slug).await?))
}

async fn create_team(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Json(req): Json<CreateTeamRequest>,
) -> ApiResult<(StatusCode, Json<Team>)> {
    let (t, _) = crate::teams::create(&state, &user, &req).await?;
    Ok((StatusCode::CREATED, Json(t)))
}

async fn remove_team(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(slug): Path<String>,
    Query(req): Query<RemoveTeamRequest>,
) -> ApiResult<Json<Ok>> {
    Ok(Json(
        crate::teams::remove(&state, &user, &slug, &req).await?,
    ))
}

// ------------------------------------------------------------------- policy --

async fn policy(State(state): State<SharedState>, Auth(_): Auth) -> ApiResult<Json<PolicyView>> {
    Ok(Json(files::policy_view(&state)?))
}

async fn put_policy(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Json(p): Json<PolicyFile>,
) -> ApiResult<Json<PolicyView>> {
    ops::put_policy(&state, &user, p).await?;
    Ok(Json(files::policy_view(&state)?))
}

async fn effective(
    State(state): State<SharedState>,
    Auth(_): Auth,
    Path(host): Path<String>,
) -> ApiResult<Json<HostPolicy>> {
    let view = files::policy_view(&state)?;
    view.hosts
        .into_iter()
        .find(|h| h.host == host)
        .map(Json)
        .ok_or_else(|| ApiErr(AppError::NotFound(format!("host {host} not in inventory"))))
}

fn started(job: JobSummary) -> (StatusCode, Json<JobStarted>) {
    (StatusCode::ACCEPTED, Json(JobStarted { job }))
}

async fn policy_preview(
    State(state): State<SharedState>,
    Admin(user): Admin,
) -> ApiResult<(StatusCode, Json<JobStarted>)> {
    Ok(started(ops::start_job(
        &state,
        &user,
        JobKind::PolicyPreview,
        "access_policy.yml",
    )?))
}

async fn policy_apply(
    State(state): State<SharedState>,
    Admin(user): Admin,
) -> ApiResult<(StatusCode, Json<JobStarted>)> {
    Ok(started(ops::start_job(
        &state,
        &user,
        JobKind::PolicyApply,
        "access_policy.yml",
    )?))
}

// -------------------------------------------------------------- permissions --

async fn permissions(
    State(state): State<SharedState>,
    Auth(_): Auth,
) -> ApiResult<Json<PermissionsReport>> {
    let dir = ad::list(&state).await?;
    Ok(Json(files::permissions_report(&state, &dir)?))
}

/// One group of the report; `404` for a name the report does not contain
/// (neither in the policy nor a `linux-*`/role group in AD).
pub fn find_group(report: PermissionsReport, name: &str) -> Result<GroupPermissions, AppError> {
    if !adctl_core::validate::is_posix_name(name) {
        return Err(AppError::NotFound(format!("no such group {name:?}")));
    }
    report
        .groups
        .into_iter()
        .find(|g| g.name == name)
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "group {name} is neither referenced by the access policy nor a linux-* group in AD"
            ))
        })
}

async fn group_permissions(
    State(state): State<SharedState>,
    Auth(_): Auth,
    Path(name): Path<String>,
) -> ApiResult<Json<GroupPermissions>> {
    let dir = ad::list(&state).await?;
    let report = files::permissions_report(&state, &dir)?;
    Ok(Json(find_group(report, &name)?))
}

// ------------------------------------------------------------------ servers --

async fn hosts(
    State(state): State<SharedState>,
    Auth(_): Auth,
) -> ApiResult<Json<Vec<HostStatus>>> {
    let (_, inv) = files::load_inventory(&state)?;
    let doc = files::load_policy(&state)?;
    let policies = files::host_policies(&doc.policy, &inv);
    Ok(Json(
        dcs::host_statuses(&state, &inv.hosts, &policies).await,
    ))
}

async fn add_host(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Json(req): Json<AddHostRequest>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    let job = ops::add_host(&state, &user, &req).await?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({ "ok": true, "host": req.name, "group": req.group, "job": job })),
    ))
}

#[derive(Deserialize)]
struct GroupQuery {
    group: String,
}

async fn remove_host(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    Query(q): Query<GroupQuery>,
) -> ApiResult<Json<Ok>> {
    ops::remove_host(&state, &user, &q.group, &name).await?;
    Ok(Json(Ok {
        ok: true,
        messages: vec![],
        changed: true,
    }))
}

async fn join_host(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
) -> ApiResult<(StatusCode, Json<JobStarted>)> {
    adctl_core::validate::hostname(&name)?;
    let (_, inv) = files::load_inventory(&state)?;
    if inv.host(&name).is_none() {
        return Err(ApiErr(AppError::NotFound(format!(
            "host {name} not in inventory"
        ))));
    }
    Ok(started(ops::start_job(
        &state,
        &user,
        JobKind::HostJoin,
        &name,
    )?))
}

// --------------------------------------------------------- remote onboarding --

async fn onboard_list(State(state): State<SharedState>, Auth(_): Auth) -> Json<Vec<Onboarding>> {
    Json(state.onboard.list())
}

async fn onboard_get(
    State(state): State<SharedState>,
    Auth(_): Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<Onboarding>> {
    Ok(Json(state.onboard.get(&id)?))
}

async fn onboard_start(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Json(req): Json<OnboardRequest>,
) -> ApiResult<(StatusCode, Json<Onboarding>)> {
    Ok((
        StatusCode::CREATED,
        Json(crate::onboard::start(&state, &user, &req).await?),
    ))
}

async fn onboard_confirm(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(id): Path<String>,
) -> ApiResult<Json<Onboarding>> {
    Ok(Json(crate::onboard::confirm(&state, &user, &id).await?))
}

async fn onboard_join(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(id): Path<String>,
) -> ApiResult<(StatusCode, Json<Onboarding>)> {
    Ok((
        StatusCode::ACCEPTED,
        Json(crate::onboard::join(&state, &user, &id).await?),
    ))
}

async fn ssh_public_key(
    State(state): State<SharedState>,
    Auth(_): Auth,
) -> Json<serde_json::Value> {
    Json(
        serde_json::json!({ "public_key": state.ssh.public_key, "known_hosts": state.ssh.known_hosts }),
    )
}

// --------------------------------------------------------------------- DCs --

async fn dc_overview(State(state): State<SharedState>, Auth(_): Auth) -> Json<DcOverview> {
    Json(dcs::overview(&state).await)
}

async fn posix_audit(
    State(state): State<SharedState>,
    Auth(_): Auth,
) -> ApiResult<Json<PosixAudit>> {
    Ok(Json(dcs::posix_audit(&state).await?))
}

async fn backup(
    State(state): State<SharedState>,
    Admin(user): Admin,
) -> ApiResult<(StatusCode, Json<JobStarted>)> {
    crate::backup::ensure_configured(&state).await?;
    Ok(started(ops::start_job(
        &state,
        &user,
        JobKind::DcBackup,
        state.config.primary_dc(),
    )?))
}

// ----------------------------------------------------------------- backups --

async fn backup_settings(State(state): State<SharedState>, Auth(_): Auth) -> Json<BackupSettings> {
    Json(crate::backup::settings(&state).await)
}

async fn backup_update(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Json(req): Json<UpdateBackupSettingsRequest>,
) -> ApiResult<Json<BackupSettings>> {
    Ok(Json(
        crate::backup::update_settings(&state, &user, &req).await?,
    ))
}

async fn backup_key_generate(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Json(req): Json<GenerateKeyRequest>,
) -> ApiResult<(StatusCode, Json<KeyGenerated>)> {
    Ok((
        StatusCode::CREATED,
        Json(crate::backup::generate_key(&state, &user, &req).await?),
    ))
}

async fn backup_key_import(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Json(req): Json<ImportKeyRequest>,
) -> ApiResult<Json<KeyImported>> {
    Ok(Json(crate::backup::import_key(&state, &user, &req).await?))
}

/// One-time download of a generated private key (armored).
async fn backup_key_download(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(token): Path<String>,
) -> ApiResult<Response> {
    let (name, data) = crate::backup::download_key(&state, &user, &token)?;
    Ok(attachment(&name, "application/pgp-keys", data))
}

pub fn attachment(name: &str, content_type: &'static str, body: Vec<u8>) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{name}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        body,
    )
        .into_response()
}

#[derive(Deserialize)]
struct TargetBody {
    #[serde(default)]
    offhost_target: String,
}

async fn backup_test_connection(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Json(req): Json<TargetBody>,
) -> ApiResult<Json<TestConnectionResult>> {
    Ok(Json(
        crate::backup::test_connection(&state, &user, &req.offhost_target).await?,
    ))
}

async fn backup_verify(
    State(state): State<SharedState>,
    Admin(user): Admin,
) -> ApiResult<(StatusCode, Json<JobStarted>)> {
    Ok(started(ops::start_job(
        &state,
        &user,
        JobKind::BackupVerify,
        state.config.primary_dc(),
    )?))
}

// ----------------------------------------------------------------- windows --

async fn windows_list(
    State(state): State<SharedState>,
    Auth(_): Auth,
) -> ApiResult<Json<WindowsOverview>> {
    Ok(Json(crate::windows::overview(&state).await?))
}

async fn windows_get(
    State(state): State<SharedState>,
    Auth(_): Auth,
    Path(name): Path<String>,
) -> ApiResult<Json<WindowsMachine>> {
    Ok(Json(crate::windows::get(&state, &name).await?.0))
}

async fn windows_create(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Json(req): Json<AddWindowsRequest>,
) -> ApiResult<(StatusCode, Json<WindowsCreated>)> {
    Ok((
        StatusCode::CREATED,
        Json(crate::windows::create(&state, &user, &req).await?),
    ))
}

async fn windows_regenerate(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
) -> ApiResult<Json<WindowsCreated>> {
    Ok(Json(
        crate::windows::regenerate(&state, &user, &name).await?,
    ))
}

async fn windows_cancel(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
) -> ApiResult<Json<Ok>> {
    let messages = crate::windows::remove(&state, &user, &name, "windows.cancel").await?;
    Ok(Json(Ok {
        ok: true,
        messages,
        changed: true,
    }))
}

async fn windows_remove(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
) -> ApiResult<Json<Ok>> {
    let messages = crate::windows::remove(&state, &user, &name, "windows.remove").await?;
    Ok(Json(Ok {
        ok: true,
        messages,
        changed: true,
    }))
}

/// One-time download of the join script (contains the one-time password).
/// WinRM remote mode, step 1: the listener's certificate fingerprint.
async fn windows_winrm_probe(
    State(state): State<SharedState>,
    Admin(_): Admin,
    Path(name): Path<String>,
    Json(req): Json<WinrmProbeRequest>,
) -> ApiResult<Json<WinrmProbe>> {
    crate::windows::normalize_name(&name)?;
    Ok(Json(crate::winrm::probe(&state, &req).await?))
}

/// WinRM remote mode, step 2: run the join script on the machine (job).
async fn windows_winrm_join(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path(name): Path<String>,
    Json(req): Json<WinrmJoinRequest>,
) -> ApiResult<(StatusCode, Json<JobStarted>)> {
    let job = crate::winrm::join(&state, &user, &name, &req).await?;
    Ok((StatusCode::ACCEPTED, Json(JobStarted { job })))
}

async fn windows_script(
    State(state): State<SharedState>,
    Admin(user): Admin,
    Path((name, token)): Path<(String, String)>,
) -> ApiResult<Response> {
    let (file, text) = crate::windows::script(&state, &user, &name, &token).await?;
    Ok(attachment(
        &file,
        "text/plain; charset=utf-8",
        text.into_bytes(),
    ))
}

// -------------------------------------------------------------------- jobs --

async fn jobs(State(state): State<SharedState>, Auth(_): Auth) -> Json<Vec<JobSummary>> {
    Json(state.jobs.list())
}

pub fn job_detail(state: &SharedState, id: &str) -> Result<JobDetail, AppError> {
    state
        .jobs
        .get(id)
        .map(|j| j.detail())
        .or_else(|| state.jobs.historic(id))
        .ok_or_else(|| AppError::NotFound(format!("job {id} not found")))
}

async fn job(
    State(state): State<SharedState>,
    Auth(_): Auth,
    Path(id): Path<String>,
) -> ApiResult<Json<JobDetail>> {
    Ok(Json(job_detail(&state, &id)?))
}

/// Server-sent events: `line` events for output, one final `done` event.
pub async fn job_events(
    State(state): State<SharedState>,
    Auth(_): Auth,
    Path(id): Path<String>,
) -> ApiResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let (lines, rx, status) = match state.jobs.get(&id) {
        Some(job) => job.subscribe(),
        None => {
            let d = job_detail(&state, &id)?;
            (d.output, None, d.summary.status)
        }
    };
    let replay = stream::iter(
        lines
            .into_iter()
            .map(|l| Event::default().event("line").data(l)),
    );
    let live: futures::stream::BoxStream<'static, (Event, bool)> = match rx {
        Some(rx) => BroadcastStream::new(rx)
            .filter_map(|ev| async move {
                match ev {
                    Ok(crate::jobs::Event::Line(l)) => {
                        Some((Event::default().event("line").data(l), false))
                    }
                    Ok(crate::jobs::Event::Done(s)) => {
                        Some((Event::default().event("done").data(status_str(s)), true))
                    }
                    Err(_) => Some((
                        Event::default()
                            .event("line")
                            .data("... stream lagged; reload the page for the full output ..."),
                        false,
                    )),
                }
            })
            .boxed(),
        None => stream::once(async move {
            (
                Event::default().event("done").data(status_str(status)),
                true,
            )
        })
        .boxed(),
    };
    // end the stream right after the `done` event: a `None` marker follows it
    let live = live
        .flat_map(|(ev, is_done)| {
            stream::iter(if is_done {
                vec![Some(ev), None]
            } else {
                vec![Some(ev)]
            })
        })
        .take_while(|item| futures::future::ready(item.is_some()))
        .filter_map(futures::future::ready);
    let stream = replay.chain(live).map(Result::<Event, Infallible>::Ok);
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

fn status_str(s: JobStatus) -> &'static str {
    match s {
        JobStatus::Running => "running",
        JobStatus::Succeeded => "succeeded",
        JobStatus::Failed => "failed",
    }
}

// -------------------------------------------------------------------- audit --

#[derive(Deserialize)]
struct Limit {
    #[serde(default = "default_limit")]
    limit: usize,
}

fn default_limit() -> usize {
    200
}

async fn audit(
    State(state): State<SharedState>,
    Auth(_): Auth,
    Query(q): Query<Limit>,
) -> Json<Vec<AuditEntry>> {
    Json(state.audit.tail(q.limit.min(5000)))
}
