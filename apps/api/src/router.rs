use axum::{Json, Router, http::StatusCode, response::IntoResponse};
use serde_json::json;
use std::sync::Arc;

use crate::app::AppState;

pub fn create_router(state: Arc<AppState>) -> Router {
    Router::new().fallback(fallback).with_state(state)
}

pub async fn fallback() -> impl IntoResponse {
    (
        StatusCode::NOT_FOUND,
        Json(json!({
            "error": "Resource not found"
        })),
    )
}
