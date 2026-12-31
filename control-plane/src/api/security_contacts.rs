//! A tenant's security contacts: the addresses StarMail e-mails security
//! notices to, such as a derivation-root rotation that needs the tenant to
//! rotate its webhook secrets and SCIM tokens (R3). Role bindings name OIDC
//! subjects, not addresses, so administrators set these themselves.

use axum::{
    Json, Router,
    extract::{Path, State},
    routing::get,
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    auth::Actor,
    error::ApiError,
    notify,
    rbac::{self, Permission},
};

use super::{
    AppState,
    tenants::{find_tenant, insert_audit},
};

pub fn routes() -> Router<AppState> {
    Router::new().route(
        "/tenants/{tenant_id}/security-contacts",
        get(list).put(replace),
    )
}

async fn contacts(state: &AppState, tenant_id: Uuid) -> Result<Vec<String>, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT email FROM tenant_security_contacts WHERE tenant_id = $1 ORDER BY email",
    )
    .bind(tenant_id)
    .fetch_all(&state.pool)
    .await?)
}

async fn list(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ViewAudit).await?;
    find_tenant(&state, tenant_id).await?;
    Ok(Json(json!({"data": {
        "emails": contacts(&state, tenant_id).await?,
    }})))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplaceRequest {
    emails: Vec<String>,
}

/// The addresses, lower-cased, without duplicates, at most
/// [`notify::MAX_CONTACTS`]; an empty list stops the e-mails.
fn normalize(emails: Vec<String>) -> Result<Vec<String>, ApiError> {
    let mut out: Vec<String> = Vec::with_capacity(emails.len());
    for email in emails {
        let email = email.trim().to_lowercase();
        if !notify::valid_address(&email) {
            return Err(ApiError::bad_request(
                "invalid_email",
                "each security contact must be a single e-mail address",
            ));
        }
        if !out.contains(&email) {
            out.push(email);
        }
    }
    if out.len() > notify::MAX_CONTACTS {
        return Err(ApiError::bad_request(
            "too_many_contacts",
            format!("at most {} security contacts", notify::MAX_CONTACTS),
        ));
    }
    out.sort();
    Ok(out)
}

/// Replaces the tenant's security contacts.
async fn replace(
    State(state): State<AppState>,
    actor: Actor,
    Path(tenant_id): Path<Uuid>,
    Json(request): Json<ReplaceRequest>,
) -> Result<Json<Value>, ApiError> {
    rbac::require_tenant(&state.pool, &actor, tenant_id, Permission::ManageAccess).await?;
    find_tenant(&state, tenant_id).await?;
    let emails = normalize(request.emails)?;
    let mut tx = state.pool.begin().await?;
    // Serializes concurrent replacements of the same tenant's list.
    sqlx::query("SELECT id FROM tenants WHERE id = $1 FOR UPDATE")
        .bind(tenant_id)
        .execute(&mut *tx)
        .await?;
    let before: Vec<String> = sqlx::query_scalar(
        "DELETE FROM tenant_security_contacts WHERE tenant_id = $1 RETURNING email",
    )
    .bind(tenant_id)
    .fetch_all(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO tenant_security_contacts (tenant_id, email, created_by)
         SELECT $1, email, $3 FROM unnest($2::text[]) AS email",
    )
    .bind(tenant_id)
    .bind(&emails)
    .bind(&actor.id)
    .execute(&mut *tx)
    .await?;
    // Counts only: the audit log goes to the tenant's webhooks and archive,
    // and the addresses are personal data.
    let added = emails.iter().filter(|e| !before.contains(e)).count();
    let removed = before.iter().filter(|e| !emails.contains(e)).count();
    insert_audit(
        &mut tx,
        &actor,
        Some(tenant_id),
        "tenant.security_contacts_updated",
        "tenant",
        tenant_id.to_string(),
        json!({"contacts": emails.len(), "added": added, "removed": removed}),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"data": {"emails": emails}})))
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn contacts_are_single_addresses_deduplicated_and_bounded() {
        assert_eq!(
            normalize(vec![
                " Sec@Acme.example ".into(),
                "sec@acme.example".into(),
                "ops@acme.example".into()
            ])
            .unwrap(),
            vec!["ops@acme.example", "sec@acme.example"]
        );
        assert!(normalize(vec![]).unwrap().is_empty());
        assert!(normalize(vec!["a@b.example, c@d.example".into()]).is_err());
        assert!(normalize(vec!["x@y.example\r\nBcc: z@w.example".into()]).is_err());
        assert!(normalize((0..11).map(|i| format!("u{i}@acme.example")).collect()).is_err());
    }
}
