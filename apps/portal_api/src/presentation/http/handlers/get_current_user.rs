use crate::presentation::http::extractors::current_user::CurrentUser;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::{Extension, Json};
use serde_json::json;

pub async fn get_current_user(Extension(CurrentUser(user)): Extension<CurrentUser>) -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(json!({
            "id": user.id.to_string(),
            "display_name": user.display_name.as_str(),
        })),
    )
}
