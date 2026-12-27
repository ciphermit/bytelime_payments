use crate::presentation::http::extractors::current_user::CurrentUser;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;

pub async fn require_auth(user: CurrentUser, mut request: Request, next: Next) -> Response {
    request.extensions_mut().insert(user);

    next.run(request).await
}
