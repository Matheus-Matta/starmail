//! Master-key rotation progress, for platform administrators.

use axum::{Json, Router, extract::State, routing::get};
use serde_json::{Value, json};

use crate::{api::AppState, auth::Actor, error::ApiError, keys, rbac};

pub fn routes() -> Router<AppState> {
    Router::new().route("/platform/keys", get(key_status))
}

/// Which master keys are configured and how many stored values each one
/// sealed. Key ids are public fingerprints; no key material is returned.
async fn key_status(State(state): State<AppState>, actor: Actor) -> Result<Json<Value>, ApiError> {
    rbac::require_platform_admin(&actor)?;
    let status = keys::status(&state.pool, &state.secrets).await?;
    Ok(Json(json!({ "data": status })))
}
