mod cookies;
mod extractors;
mod handlers;
mod middleware;

use crate::presentation::http::handlers::confirm_totp_mfa::confirm_totp_mfa;
use crate::presentation::http::handlers::disable_totp_mfa::disable_totp_mfa;
use crate::presentation::http::handlers::get_current_user::get_current_user;
use crate::presentation::http::handlers::setup_totp_mfa::setup_totp_mfa;
use crate::presentation::http::handlers::verify_totp_mfa::verify_totp_mfa;
use crate::presentation::http::middleware::require_auth::require_auth;
use crate::{
    app::AppState, presentation::http::handlers::login_with_password::login_with_password,
    presentation::http::handlers::logout::logout,
    presentation::http::handlers::register_user::register_user,
};
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::{
    Json, Router,
    routing::{get, post},
};
use axum_client_ip::ClientIpSource;
use serde_json::json;
use tower_http::trace::{DefaultMakeSpan, DefaultOnResponse, TraceLayer};
use tracing::Level;

pub fn create_router(state: AppState) -> Router {
    let with_auth = Router::new()
        .route("/auth/me", get(get_current_user))
        .route("/auth/mfa/totp", post(setup_totp_mfa))
        .route("/auth/mfa/totp/confirm", post(confirm_totp_mfa))
        .route("/auth/mfa/totp/disable", post(disable_totp_mfa))
        .route_layer(from_fn_with_state(state.clone(), require_auth));

    let no_auth = Router::new()
        .route("/auth/register", post(register_user))
        .route("/auth/login/password", post(login_with_password))
        .route("/auth/logout", post(logout))
        .route("/auth/mfa/totp/verify", post(verify_totp_mfa));

    Router::new()
        .merge(with_auth)
        .merge(no_auth)
        .fallback(|| async { (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))) })
        .with_state(state)
        .layer(ClientIpSource::ConnectInfo.into_extension())
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(DefaultMakeSpan::new().level(Level::INFO))
                .on_response(DefaultOnResponse::new().level(Level::INFO)),
        )
}
