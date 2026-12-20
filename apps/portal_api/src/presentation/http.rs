mod handlers;

use axum::{Router, routing::any};
use std::sync::Arc;

use crate::{app::AppState, presentation::http::portal::portal_router};

pub fn create_router(state: Arc<AppState>) -> Router {
    Router::new()
        .nest("/api/portal", portal_router(state.clone()))
        .fallback(any(|| async { "Resource not found" }))
        .with_state(state)
}
