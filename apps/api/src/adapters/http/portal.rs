use std::sync::Arc;

use axum::Router;

use crate::app::AppState;

pub fn portal_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new()
}
