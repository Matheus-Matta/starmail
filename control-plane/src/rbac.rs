use sqlx::PgPool;
use uuid::Uuid;

use crate::{auth::Actor, error::ApiError};

#[derive(Debug, Clone, Copy)]
pub enum Permission {
    ReadTenant,
    ManageDomains,
    ManageLifecycle,
    ViewJobs,
    ViewAudit,
    ManageAccess,
    ManageMailboxes,
    ViewUsage,
    ManageBranding,
    ManageWebhooks,
    ManagePolicy,
    ManageScim,
    ManageSso,
    ManageBackups,
    ManageLegalHolds,
}

impl Permission {
    pub const ALL: [Permission; 15] = [
        Permission::ReadTenant,
        Permission::ManageDomains,
        Permission::ManageLifecycle,
        Permission::ViewJobs,
        Permission::ViewAudit,
        Permission::ManageAccess,
        Permission::ManageMailboxes,
        Permission::ViewUsage,
        Permission::ManageBranding,
        Permission::ManageWebhooks,
        Permission::ManagePolicy,
        Permission::ManageScim,
        Permission::ManageSso,
        Permission::ManageBackups,
        Permission::ManageLegalHolds,
    ];

    /// Stable wire name, used by `GET /v1/me` so clients can hide controls
    /// the actor cannot use. Authorization is still enforced per request.
    pub fn as_str(self) -> &'static str {
        match self {
            Permission::ReadTenant => "read_tenant",
            Permission::ManageDomains => "manage_domains",
            Permission::ManageLifecycle => "manage_lifecycle",
            Permission::ViewJobs => "view_jobs",
            Permission::ViewAudit => "view_audit",
            Permission::ManageAccess => "manage_access",
            Permission::ManageMailboxes => "manage_mailboxes",
            Permission::ViewUsage => "view_usage",
            Permission::ManageBranding => "manage_branding",
            Permission::ManageWebhooks => "manage_webhooks",
            Permission::ManagePolicy => "manage_policy",
            Permission::ManageScim => "manage_scim",
            Permission::ManageSso => "manage_sso",
            Permission::ManageBackups => "manage_backups",
            Permission::ManageLegalHolds => "manage_legal_holds",
        }
    }
}

/// Every permission any of `roles` grants, in `Permission::ALL` order.
pub fn permissions_for<'a>(roles: impl IntoIterator<Item = &'a str> + Clone) -> Vec<&'static str> {
    Permission::ALL
        .into_iter()
        .filter(|permission| {
            roles
                .clone()
                .into_iter()
                .any(|role| role_allows(role, *permission))
        })
        .map(Permission::as_str)
        .collect()
}

pub fn require_platform_admin(actor: &Actor) -> Result<(), ApiError> {
    if actor.platform_admin {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "platform administrator access is required",
        ))
    }
}

pub async fn require_tenant(
    pool: &PgPool,
    actor: &Actor,
    tenant_id: Uuid,
    permission: Permission,
) -> Result<(), ApiError> {
    if tenant_allows(pool, actor, tenant_id, permission).await? {
        Ok(())
    } else {
        Err(ApiError::forbidden(
            "the actor does not have the required tenant permission",
        ))
    }
}

/// Whether the actor holds `permission` on the tenant, without refusing:
/// for responses that show more to actors allowed more.
pub async fn tenant_allows(
    pool: &PgPool,
    actor: &Actor,
    tenant_id: Uuid,
    permission: Permission,
) -> Result<bool, sqlx::Error> {
    if actor.platform_admin {
        return Ok(true);
    }
    let roles = sqlx::query_scalar::<_, String>(
        "SELECT role FROM effective_role_bindings WHERE actor_id = $1 AND tenant_id = $2",
    )
    .bind(&actor.id)
    .bind(tenant_id)
    .fetch_all(pool)
    .await?;
    Ok(roles.iter().any(|role| role_allows(role, permission)))
}

fn role_allows(role: &str, permission: Permission) -> bool {
    match role {
        "tenant_admin" => true,
        "tenant_operator" => matches!(
            permission,
            Permission::ReadTenant
                | Permission::ManageDomains
                | Permission::ManageMailboxes
                | Permission::ViewJobs
                | Permission::ViewUsage
        ),
        "tenant_auditor" => matches!(
            permission,
            Permission::ReadTenant
                | Permission::ViewJobs
                | Permission::ViewAudit
                | Permission::ViewUsage
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_names_follow_the_matrix() {
        assert_eq!(
            permissions_for(["tenant_auditor"]),
            ["read_tenant", "view_jobs", "view_audit", "view_usage"]
        );
        assert_eq!(
            permissions_for(["tenant_admin"]).len(),
            Permission::ALL.len()
        );
        assert!(permissions_for(["unknown"]).is_empty());
        assert_eq!(
            permissions_for(["tenant_auditor", "tenant_operator"]),
            [
                "read_tenant",
                "manage_domains",
                "view_jobs",
                "view_audit",
                "manage_mailboxes",
                "view_usage"
            ]
        );
    }

    #[test]
    fn role_matrix_is_deny_by_default() {
        assert!(role_allows("tenant_admin", Permission::ManageAccess));
        assert!(role_allows("tenant_operator", Permission::ManageDomains));
        assert!(!role_allows("tenant_operator", Permission::ViewAudit));
        assert!(role_allows("tenant_auditor", Permission::ViewAudit));
        assert!(!role_allows("unknown", Permission::ReadTenant));
    }

    /// Exhaustive permission matrix: any change to a role's grants must be
    /// reflected here deliberately.
    #[test]
    fn permission_matrix_is_exact() {
        use Permission::*;
        let all = Permission::ALL;
        let expected: [(&str, &[Permission]); 4] = [
            ("tenant_admin", &all),
            (
                "tenant_operator",
                &[
                    ReadTenant,
                    ManageDomains,
                    ManageMailboxes,
                    ViewJobs,
                    ViewUsage,
                ],
            ),
            (
                "tenant_auditor",
                &[ReadTenant, ViewJobs, ViewAudit, ViewUsage],
            ),
            ("platform_admin", &[]),
        ];
        for (role, granted) in expected {
            for permission in all {
                let should = granted.iter().any(|candidate| {
                    std::mem::discriminant(candidate) == std::mem::discriminant(&permission)
                });
                assert_eq!(
                    role_allows(role, permission),
                    should,
                    "{role} / {permission:?}"
                );
            }
        }
    }
}
