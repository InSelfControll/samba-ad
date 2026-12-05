//! adctl-server: web admin for the Samba AD lab (library; `main.rs` and the
//! `adctl serve` subcommand are thin wrappers around [`serve`]).

pub mod ad;
pub mod api;
pub mod audit;
pub mod auth;
pub mod backend;
pub mod backup;
pub mod cmd;
pub mod config;
pub mod dcs;
pub mod docs;
pub mod errors;
pub mod files;
pub mod gpg;
pub mod jobs;
pub mod kube;
pub mod kube_backup;
pub mod media;
pub mod onboard;
pub mod ops;
pub mod org;
pub mod ssh;
pub mod state;
pub mod teams;
pub mod web;
pub mod web_org;
pub mod windows;
pub mod winrm;

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

pub use crate::config::Config;
use crate::state::{AppState, SharedState};
use axum::http::{header, HeaderValue};
use axum::middleware;
use axum::Router;

fn ensure_tls(
    dir: &Path,
    bind: SocketAddr,
    extra_names: &[String],
) -> std::io::Result<(std::path::PathBuf, std::path::PathBuf)> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    if cert.exists() && key.exists() {
        return Ok((cert, key));
    }
    let mut names = vec![bind.ip().to_string(), "localhost".to_string()];
    for n in extra_names {
        if !n.is_empty() && !names.contains(n) {
            names.push(n.clone());
        }
    }
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        let h = h.trim().to_string();
        if !h.is_empty() {
            names.push(h);
        }
    }
    let generated = rcgen::generate_simple_self_signed(names)
        .map_err(|e| std::io::Error::other(format!("rcgen: {e}")))?;
    std::fs::write(&cert, generated.cert.pem())?;
    std::fs::write(&key, generated.signing_key.serialize_pem())?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))?;
    tracing::info!("generated self-signed TLS certificate in {}", dir.display());
    Ok((cert, key))
}

async fn security_headers(
    req: axum::extract::Request,
    next: middleware::Next,
) -> axum::response::Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("referrer-policy", HeaderValue::from_static("same-origin"));
    h.insert(
        "content-security-policy",
        HeaderValue::from_static("default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self'; media-src 'self'; frame-ancestors 'none'"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn router(state: SharedState) -> Router {
    let protected = Router::new()
        .merge(web::routes())
        .merge(api::routes())
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_session,
        ));
    Router::new()
        .merge(web::public_routes())
        .merge(api::public_routes())
        .merge(protected)
        .fallback(|| async { web::not_found() })
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// Initialise logging and the TLS provider, validate the configuration and
/// serve until the process is stopped.
pub async fn serve(config: Config) -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_target(false)
        .init();
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| "rustls provider already installed")?;

    let config = config.normalize()?;
    for p in [config.policy_file(), config.hosts_file()] {
        if !p.exists() {
            return Err(format!("{} not found; check --repo-root/--inventory", p.display()).into());
        }
    }
    let (cert, key) = ensure_tls(
        &config.state_dir().join("tls"),
        config.bind,
        &config.public_host().into_iter().collect::<Vec<_>>(),
    )?;
    let bind = config.bind;
    let backend = backend::Backend::from_config(&config).await?;
    tracing::info!(
        "adctl-server: repo {} · backend {} · DCs {} · inventory {} · https://{bind}/ ({})",
        config.repo_root.display(),
        backend.describe(config.primary_dc()),
        config.dcs.join(","),
        config.inventory_dir().display(),
        config.base_url()
    );
    // render the in-app documentation once, so a broken page fails at start-up
    tracing::info!("help: {} pages rendered", docs::all().len());
    let state: SharedState = Arc::new(AppState::with_backend(config, backend)?);
    dcs::spawn_refresher(state.clone());
    {
        // write session activity (last-seen times) out every 20 s
        let s = state.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                s.sessions.save_if_dirty();
            }
        });
    }
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key).await?;
    axum_server::bind_rustls(bind, tls)
        .serve(router(state).into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}
