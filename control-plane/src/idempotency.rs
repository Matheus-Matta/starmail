use axum::http::{HeaderMap, StatusCode};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};

use crate::{auth::Actor, error::ApiError};

const IDEMPOTENCY_KEY: &str = "idempotency-key";

pub struct Key {
    value: String,
    request_hash: String,
    method: &'static str,
    route: String,
}

pub struct CachedResponse {
    pub status: StatusCode,
    pub body: Value,
}

impl Key {
    pub fn from_request<T: Serialize>(
        headers: &HeaderMap,
        method: &'static str,
        route: impl Into<String>,
        request: &T,
    ) -> Result<Self, ApiError> {
        let value = headers
            .get(IDEMPOTENCY_KEY)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                ApiError::bad_request(
                    "idempotency_key_required",
                    "Idempotency-Key header is required for mutations",
                )
            })?;

        if value.len() > 128
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
        {
            return Err(ApiError::bad_request(
                "invalid_idempotency_key",
                "Idempotency-Key must contain at most 128 safe ASCII characters",
            ));
        }

        let payload = serde_json::to_vec(request).map_err(ApiError::internal)?;
        let request_hash = hex::encode(Sha256::digest(payload));

        Ok(Self {
            value: value.to_owned(),
            request_hash,
            method,
            route: route.into(),
        })
    }

    pub async fn begin(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        actor: &Actor,
    ) -> Result<Option<CachedResponse>, ApiError> {
        let inserted = sqlx::query(
            r#"
            INSERT INTO idempotency_keys
                (actor_id, method, route, key, request_hash)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT DO NOTHING
            "#,
        )
        .bind(&actor.id)
        .bind(self.method)
        .bind(&self.route)
        .bind(&self.value)
        .bind(&self.request_hash)
        .execute(&mut **tx)
        .await?
        .rows_affected();

        if inserted == 1 {
            return Ok(None);
        }

        let existing: (String, Option<i32>, Option<Value>) = sqlx::query_as(
            r#"
            SELECT request_hash, status_code, response_body
            FROM idempotency_keys
            WHERE actor_id = $1 AND method = $2 AND route = $3 AND key = $4
            FOR UPDATE
            "#,
        )
        .bind(&actor.id)
        .bind(self.method)
        .bind(&self.route)
        .bind(&self.value)
        .fetch_one(&mut **tx)
        .await?;

        if existing.0 != self.request_hash {
            return Err(ApiError::conflict(
                "idempotency_key_reused",
                "this Idempotency-Key was already used with a different request",
            ));
        }

        match (existing.1, existing.2) {
            (Some(status), Some(body)) => Ok(Some(CachedResponse {
                status: StatusCode::from_u16(status as u16).map_err(ApiError::internal)?,
                body,
            })),
            _ => Err(ApiError::conflict(
                "request_in_progress",
                "a request with this Idempotency-Key is still in progress",
            )),
        }
    }

    pub async fn finish(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        actor: &Actor,
        status: StatusCode,
        body: &Value,
    ) -> Result<(), ApiError> {
        sqlx::query(
            r#"
            UPDATE idempotency_keys
            SET status_code = $5, response_body = $6, completed_at = now()
            WHERE actor_id = $1 AND method = $2 AND route = $3 AND key = $4
            "#,
        )
        .bind(&actor.id)
        .bind(self.method)
        .bind(&self.route)
        .bind(&self.value)
        .bind(i32::from(status.as_u16()))
        .bind(body)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}
