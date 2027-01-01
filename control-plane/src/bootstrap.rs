//! The first platform administrator of an OIDC deployment.
//!
//! With `STARMAIL_AUTH_MODE=oidc` only a platform administrator may grant
//! `platform_admin`, so the first one is created from the command line:
//!
//! ```text
//! starmail-control-plane bootstrap-platform-admin <oidc-subject>
//! ```
//!
//! It works once: when any platform administrator exists it changes nothing,
//! and further administrators are granted through `POST /v1/role-bindings`.
//! The binding and its audit event are written in one transaction.

use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

/// The actor the bootstrap binding and its audit event name.
pub const BOOTSTRAP_ACTOR: &str = "system:bootstrap";

#[derive(Debug, thiserror::Error)]
pub enum BootstrapError {
    #[error("the OIDC subject must be 1-255 characters without control characters")]
    InvalidSubject,
    #[error(
        "a platform administrator already exists: grant further ones with POST /v1/role-bindings"
    )]
    AdminExists,
    #[error(transparent)]
    Database(#[from] sqlx::Error),
}

/// True for a subject `POST /v1/role-bindings` would also accept as an actor.
pub fn valid_subject(subject: &str) -> bool {
    let subject = subject.trim();
    !subject.is_empty() && subject.len() <= 255 && !subject.chars().any(char::is_control)
}

/// Grants `platform_admin` to `subject` when no platform administrator
/// exists, and audits it as `role_binding.created`. Returns the binding id.
pub async fn platform_admin(pool: &PgPool, subject: &str) -> Result<Uuid, BootstrapError> {
    if !valid_subject(subject) {
        return Err(BootstrapError::InvalidSubject);
    }
    let subject = subject.trim();
    let mut tx = pool.begin().await?;
    // Two bootstraps at once must not both see "no administrator".
    sqlx::query("LOCK TABLE role_bindings IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM role_bindings WHERE role = 'platform_admin')",
    )
    .fetch_one(&mut *tx)
    .await?;
    if exists {
        return Err(BootstrapError::AdminExists);
    }
    let binding_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO role_bindings (id, actor_id, tenant_id, role, created_by)
         VALUES ($1, $2, NULL, 'platform_admin', $3)",
    )
    .bind(binding_id)
    .bind(subject)
    .bind(BOOTSTRAP_ACTOR)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO audit_events
             (id, tenant_id, actor_id, action, resource_type, resource_id, metadata)
         VALUES ($1, NULL, $2, 'role_binding.created', 'role_binding', $3, $4)",
    )
    .bind(Uuid::now_v7())
    .bind(BOOTSTRAP_ACTOR)
    .bind(binding_id.to_string())
    .bind(json!({"actorId": subject, "role": "platform_admin", "bootstrap": true}))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(binding_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subjects_are_checked_like_role_bindings() {
        assert!(valid_subject("auth0|5f1c"));
        assert!(valid_subject("  a2b9c0d1-0000-4000-8000-000000000000 "));
        assert!(!valid_subject(""));
        assert!(!valid_subject("   "));
        assert!(!valid_subject(&"a".repeat(256)));
        assert!(!valid_subject("alice\nbob"));
    }
}
