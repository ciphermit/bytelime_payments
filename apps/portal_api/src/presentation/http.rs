pub mod cookies;
mod extractors;
mod handlers;

use crate::{
    app::AppState, presentation::http::handlers::login_with_password::login_with_password,
    presentation::http::handlers::logout::logout,
    presentation::http::handlers::register_user::register_user,
};
use axum::{
    Router,
    routing::{any, post},
};
use axum_client_ip::ClientIpSource;

pub fn create_router(state: AppState) -> Router {
    Router::new()
        .route("/auth/register", post(register_user))
        .route("/auth/login/password", post(login_with_password))
        .route("/auth/logout", post(logout))
        .fallback(any(|| async { "Resource not found" }))
        .with_state(state)
        .layer(ClientIpSource::ConnectInfo.into_extension())
}
