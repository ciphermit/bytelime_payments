use axum::Router;

use crate::app::AppState;

pub fn create_router(state: AppState) -> Router {
    Router::new().with_state(state)
}
