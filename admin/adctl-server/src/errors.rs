//! One error type for every handler. API routes get JSON, HTML routes get a
//! small error page (or a redirect to the login form).

use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::Json;

use adctl_core::validate::ValidationError;
use adctl_core::ApiError;

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("{0}")]
    BadRequest(String),
    #[error("authentication required")]
    Unauthorized,
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("too many failed logins; try again later")]
    RateLimited,
    #[error("{0}")]
    Internal(String),
}

impl AppError {
    pub fn status(&self) -> StatusCode {
        match self {
            AppError::BadRequest(_) => StatusCode::BAD_REQUEST,
            AppError::Unauthorized => StatusCode::UNAUTHORIZED,
            AppError::Forbidden(_) => StatusCode::FORBIDDEN,
            AppError::NotFound(_) => StatusCode::NOT_FOUND,
            AppError::Conflict(_) => StatusCode::CONFLICT,
            AppError::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            AppError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn into_json_response(self) -> Response {
        let status = self.status();
        if status.is_server_error() {
            tracing::error!("{self}");
        }
        (
            status,
            Json(ApiError {
                error: self.to_string(),
            }),
        )
            .into_response()
    }

    pub fn into_html_response(self) -> Response {
        let status = self.status();
        if status.is_server_error() {
            tracing::error!("{self}");
        }
        if matches!(self, AppError::Unauthorized) {
            return Redirect::to("/login").into_response();
        }
        let body = format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>adctl: {}</title>\
             <link rel=\"stylesheet\" href=\"/static/style.css\"></head><body class=\"error\">\
             <main class=\"card\"><h1>{}</h1><p>{}</p><p><a href=\"javascript:history.back()\">Back</a> \
             &middot; <a href=\"/\">Home</a></p></main></body></html>",
            status.as_u16(),
            status.canonical_reason().unwrap_or("Error"),
            askama::filters::escape(self.to_string(), askama::filters::Html)
                .map(|e| e.to_string())
                .unwrap_or_default()
        );
        (
            status,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            body,
        )
            .into_response()
    }
}

/// Default conversion: HTML. API handlers wrap their errors with `ApiResult`.
impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        self.into_html_response()
    }
}

impl From<ValidationError> for AppError {
    fn from(e: ValidationError) -> Self {
        AppError::BadRequest(e.0)
    }
}

impl From<crate::cmd::CmdError> for AppError {
    fn from(e: crate::cmd::CmdError) -> Self {
        AppError::Internal(e.to_string())
    }
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        AppError::Internal(e.to_string())
    }
}

impl From<askama::Error> for AppError {
    fn from(e: askama::Error) -> Self {
        AppError::Internal(format!("template: {e}"))
    }
}

/// Wrapper so that `?` in API handlers produces JSON errors.
pub struct ApiErr(pub AppError);

impl<E: Into<AppError>> From<E> for ApiErr {
    fn from(e: E) -> Self {
        ApiErr(e.into())
    }
}

impl IntoResponse for ApiErr {
    fn into_response(self) -> Response {
        self.0.into_json_response()
    }
}

pub type HtmlResult<T> = Result<T, AppError>;
pub type ApiResult<T> = Result<T, ApiErr>;
