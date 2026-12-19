mod register_user;

use axum::{Router, routing::post};
use register_user::register_user;
use std::sync::Arc;

use crate::app::AppState;

pub fn portal_router(state: Arc<AppState>) -> Router<Arc<AppState>> {
    Router::new().route("/auth/register", post(register_user))
}
