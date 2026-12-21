mod handlers;

use crate::{app::AppState, presentation::http::handlers::register_user};
use axum::{
    Router,
    routing::{any, post},
};

pub fn create_router(state: AppState) -> Router {
    Router::new()
        .route("/auth/register", post(register_user::register_user))
        .fallback(any(|| async { "Resource not found" }))
        .with_state(state)
}
