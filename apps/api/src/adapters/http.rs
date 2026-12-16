mod portal;
pub mod state;

use axum::{Router, routing::any};
use std::sync::Arc;

use crate::adapters::http::{portal::portal_router, state::AppState};

pub fn create_router(state: Arc<AppState>) -> Router {
    Router::new()
        .nest("/api/portal", portal_router(state.clone()))
        .fallback(any(|| async { "Resource not found" }))
        .with_state(state)
}
