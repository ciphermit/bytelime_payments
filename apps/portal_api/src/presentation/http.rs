mod handlers;

use crate::{app::AppState, presentation::http::handlers::register_user, presentation::http::handlers::login_with_password};
use axum::{
    Router,
    routing::{any, post},
};

pub fn create_router(state: AppState) -> Router {
    Router::new()
        .route("/auth/register", post(register_user::register_user))
        .route("/auth/login/password", post(login_with_password::login_with_password))
        .fallback(any(|| async { "Resource not found" }))
        .with_state(state)
}
