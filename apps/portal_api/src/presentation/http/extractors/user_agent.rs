    use bytelime_payments_core::vo::identity::user_agent::UserAgent;
    use std::convert::Infallible;
    use axum::{
        extract::FromRequestParts,
        http::{header::USER_AGENT, request::Parts},
    };

    pub struct ExtractUserAgent(pub UserAgent);


    impl <S: Send + Sync> FromRequestParts<S> for ExtractUserAgent {
        type Rejection = Infallible;
        async fn from_request_parts(
            parts: &mut Parts,
            _state: &S,
        ) -> Result<Self, Self::Rejection> {
            let value = parts
                .headers
                .get(USER_AGENT)
                .and_then(|v| v.to_str().ok());

            Ok(Self(UserAgent::new(value)))
        }
    }