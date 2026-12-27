use crate::app::AppState;
use crate::presentation::http::extractors::current_user::CurrentUser;
use axum::Extension;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use bytelime_payments_core::session::authenticator::AuthenticatedUser;
use bytelime_payments_core::use_cases::auth::setup_totp_mfa::SetupTotpMfaCommand;

pub async fn setup_totp_mfa(
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    State(app_state): State<AppState>,
) -> impl IntoResponse {
    let uc = &app_state.setup_totp_mfa;

    let command = SetupTotpMfaCommand {
        authenticated_user: AuthenticatedUser {
            id: user.id,
            display_name: user.display_name,
            status: user.status,
        },
    };

    match uc.execute(command).await {
        Ok(_) => (StatusCode::OK),
        Err(err) => (StatusCode::BAD_REQUEST),
    }
}
