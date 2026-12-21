// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;

/// Extractor that only lets administrators through.
pub struct AdminUser;

#[axum::async_trait]
impl<S: Send + Sync> FromRequestParts<S> for AdminUser {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let role = parts.headers.get("x-role").and_then(|v| v.to_str().ok()).unwrap_or("");
        if role == "admin" {
            Ok(AdminUser)
        } else {
            Err(StatusCode::FORBIDDEN)
        }
    }
}
