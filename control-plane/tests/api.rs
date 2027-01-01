//! PostgreSQL-backed integration tests.
//!
//! Run with:
//! `TEST_DATABASE_URL=postgres://starmail:starmail@localhost:54329/starmail_test cargo test --test api -- --ignored`
//!
//! The tests truncate every table, so point them at a dedicated database.

use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use starmail_control_plane::{
    api::{self, AppState},
    auth::Authenticator,
    config::{CellPublicUrl, MailConfig},
    crypto::{SealedBy, SecretBox},
    dns::DomainVerifier,
    keys,
    provisioner::Provisioner,
    worker::Worker,
};
use tower::ServiceExt;

#[path = "support/spec.rs"]
mod spec;
use uuid::Uuid;

/// Cell images upgrades may target; mock cells refuse the failing one.
const UPGRADE_IMAGE: &str = "starmail/stalwart-oss:1.3.3";
const FAILING_IMAGE: &str = "starmail/stalwart-oss:1.3.3-mock-fail";
const ADMIN: &str = "integration-platform-admin-token-0000000000000000";
const ACME_OPERATOR: &str = "integration-acme-operator-token-000000000000000";
const BETA_AUDITOR: &str = "integration-beta-auditor-token-0000000000000000";
const ACME_ADMIN: &str = "integration-acme-tenant-admin-token-00000000000";
const SUPPORT: &str = "integration-platform-support-token-000000000000";
const METRICS_TOKEN: &str = "integration-metrics-token-00000000000000000000";
const EDGE_TOKEN: &str = "integration-edge-token-000000000000000000000000";
const ALERTMANAGER_TOKEN: &str = "integration-alertmanager-token-000000000000000";
const MASTER_KEY: &str = "4f1c2a9e7b3d5f6a8c0e1d2b3a4c5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f";

/// Tests share one database, so they run one at a time.
fn serial() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct Harness {
    pool: PgPool,
    app: Router,
    secrets: SecretBox,
}

impl Harness {
    async fn new() -> Self {
        let database_url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL is required for this ignored integration test");
        let pool = PgPoolOptions::new()
            .max_connections(20)
            .connect(&database_url)
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        sqlx::query(
            r#"TRUNCATE idempotency_keys, audit_events, role_bindings, cells, jobs,
               mailboxes, domains, tenant_secrets, tenant_quotas, usage_samples,
               webhook_deliveries, webhook_endpoints, scim_tokens, alerts, mail_migrations,
               platform_secrets, audit_signing_keys, legal_holds, backups, audit_archive_segments,
               cell_upgrade_cells, cell_upgrades, worker_task_runs, rate_limit_buckets,
               rate_limit_known_good, tenants, cell_hosts
               RESTART IDENTITY CASCADE"#,
        )
        .execute(&pool)
        .await
        .unwrap();
        let secrets = SecretBox::from_hex(MASTER_KEY).unwrap();
        let auth = Authenticator::Dev {
            admin_token: Arc::from(ADMIN),
            actor_tokens: Arc::from(vec![
                (ACME_OPERATOR.to_owned(), "oidc|acme-operator".to_owned()),
                (BETA_AUDITOR.to_owned(), "oidc|beta-auditor".to_owned()),
                (ACME_ADMIN.to_owned(), "oidc|acme-admin".to_owned()),
                (SUPPORT.to_owned(), "oidc|support".to_owned()),
            ]),
        };
        // Webhook receivers in these tests listen on loopback.
        let app = api::router(
            AppState::with_auth(pool.clone(), auth, secrets.clone())
                .with_private_webhooks(true)
                .with_cell_public_url(
                    CellPublicUrl::parse("https://{slug}.mail.example.test", false).unwrap(),
                )
                .with_metrics_token(Some(METRICS_TOKEN.to_owned()))
                .with_alertmanager_token(Some(ALERTMANAGER_TOKEN.to_owned()))
                // Migration sources in these tests listen on loopback.
                .with_insecure_migrations(true)
                .with_cell_images(vec![
                    "starmail/stalwart-oss:1.3.2".to_owned(),
                    UPGRADE_IMAGE.to_owned(),
                    FAILING_IMAGE.to_owned(),
                ])
                .with_mail(
                    MailConfig {
                        hostname: Some("mx.starmail.test".to_owned()),
                        ..MailConfig::default()
                    },
                    Some(EDGE_TOKEN.to_owned()),
                    DomainVerifier::AcceptAll,
                ),
        );
        Self { pool, app, secrets }
    }

    fn worker(&self, id: &str) -> Worker {
        Worker::new(
            self.pool.clone(),
            id.to_owned(),
            Duration::from_millis(10),
            3,
            Provisioner::Mock,
            self.secrets.clone(),
            DomainVerifier::AcceptAll,
        )
    }

    fn spawn_worker(&self, id: &str) -> tokio::task::JoinHandle<()> {
        let worker = self
            .worker(id)
            .with_usage_interval(Duration::from_millis(200))
            .with_private_webhooks(true);
        tokio::spawn(async move {
            let _ = worker.run().await;
        })
    }

    async fn call(
        &self,
        token: Option<&str>,
        method: &str,
        uri: &str,
        key: Option<&str>,
        if_match: Option<i64>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut builder = Request::builder().method(method).uri(uri);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        if let Some(key) = key {
            builder = builder.header("idempotency-key", key);
        }
        if let Some(version) = if_match {
            builder = builder.header("if-match", format!("\"{version}\""));
        }
        let body = match body {
            Some(value) => {
                builder = builder.header("content-type", "application/json");
                Body::from(serde_json::to_vec(&value).unwrap())
            }
            None => Body::empty(),
        };
        let response = self
            .app
            .clone()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    /// Like `call`, for responses that are not JSON.
    async fn call_raw(
        &self,
        token: &str,
        uri: &str,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let request = Request::builder()
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 16 * 1024 * 1024)
            .await
            .unwrap();
        (status, headers, bytes.to_vec())
    }

    async fn admin(
        &self,
        method: &str,
        uri: &str,
        key: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.call(Some(ADMIN), method, uri, key, None, body).await
    }

    async fn admin_with_version(
        &self,
        method: &str,
        uri: &str,
        key: &str,
        version: i64,
    ) -> (StatusCode, Value) {
        self.call(Some(ADMIN), method, uri, Some(key), Some(version), None)
            .await
    }

    async fn create_tenant(&self, key: &str, slug: &str) -> String {
        let (status, body) = self
            .admin(
                "POST",
                "/v1/tenants",
                Some(key),
                Some(json!({"slug": slug, "displayName": slug, "plan": "business"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["data"]["id"].as_str().unwrap().to_owned()
    }

    async fn create_domain(&self, tenant: &str, name: &str) -> String {
        let (status, body) = self
            .admin(
                "POST",
                &format!("/v1/tenants/{tenant}/domains"),
                Some(&format!("domain-{name}")),
                Some(json!({"name": name})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["meta"]["dnsRecord"]["name"], "_starmail-verification");
        body["data"]["id"].as_str().unwrap().to_owned()
    }

    async fn create_mailbox(&self, tenant: &str, domain: &str, local: &str) -> (StatusCode, Value) {
        self.admin(
            "POST",
            &format!("/v1/tenants/{tenant}/mailboxes"),
            Some(&format!("mailbox-{tenant}-{local}")),
            Some(json!({
                "domainId": domain,
                "localPart": local,
                "displayName": local,
                "password": format!("Sup3r-Secret-{local}-Passw0rd"),
                "quotaBytes": 1073741824_i64
            })),
        )
        .await
    }

    async fn bind(&self, actor: &str, tenant: &str, role: &str) {
        let (status, body) = self
            .admin(
                "POST",
                "/v1/role-bindings",
                Some(&format!("bind-{}-{tenant}-{role}", actor.replace('|', "-"))),
                Some(json!({"actorId": actor, "tenantId": tenant, "role": role})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    async fn version(&self, uri: &str) -> i64 {
        let (status, body) = self.admin("GET", uri, None, None).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        body["data"]["version"].as_i64().unwrap()
    }

    async fn wait_for(&self, description: &str, sql: &str, bind: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            let done = sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(sql.to_owned()))
                .bind(bind)
                .fetch_one(&self.pool)
                .await
                .unwrap();
            if done {
                return;
            }
            if tokio::time::Instant::now() > deadline {
                let jobs: Vec<(String, String, Option<String>)> =
                    sqlx::query_as("SELECT kind, status, last_error FROM jobs ORDER BY created_at")
                        .fetch_all(&self.pool)
                        .await
                        .unwrap();
                panic!("timed out waiting for {description}; jobs: {jobs:?}");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn wait_mailbox(&self, id: &str, status: &str) {
        self.wait_for(
            &format!("mailbox {id} to become {status}"),
            &format!("SELECT EXISTS (SELECT 1 FROM mailboxes WHERE id = $1::uuid AND status = '{status}')"),
            id,
        )
        .await;
    }

    async fn wait_tenant(&self, id: &str, status: &str) {
        self.wait_for(
            &format!("tenant {id} to become {status}"),
            &format!(
                "SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1::uuid AND status = '{status}')"
            ),
            id,
        )
        .await;
    }

    async fn wait_idle(&self, tenant: &str) {
        self.wait_for(
            "tenant jobs to drain",
            r#"SELECT NOT EXISTS (
                SELECT 1 FROM jobs WHERE tenant_id = $1::uuid
                  AND status IN ('pending', 'running') AND kind <> 'collect_usage')"#,
            tenant,
        )
        .await;
    }
}

/// Phase 1 exit criterion: two tenants, one domain and two users each, and
/// no credential or API request from one tenant reaches the other.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn two_tenants_are_provisioned_and_fully_isolated() {
    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let worker_a = h.spawn_worker("integration-a");
    let worker_b = h.spawn_worker("integration-b");

    let (status, _) = h.call(None, "GET", "/v1/tenants", None, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = h
        .call(
            Some("not-a-valid-token-but-long-enough-000000"),
            "GET",
            "/v1/tenants",
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let acme = h.create_tenant("tenant-acme", "acme-test").await;
    // Idempotent replay and key reuse with a different payload.
    let (status, replay) = h
        .admin(
            "POST",
            "/v1/tenants",
            Some("tenant-acme"),
            Some(json!({"slug": "acme-test", "displayName": "acme-test", "plan": "business"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(replay["data"]["id"], acme.as_str());
    let (status, reused) = h
        .admin(
            "POST",
            "/v1/tenants",
            Some("tenant-acme"),
            Some(json!({"slug": "changed", "displayName": "Changed"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(reused["error"]["code"], "idempotency_key_reused");
    let beta = h.create_tenant("tenant-beta", "beta-test").await;

    let acme_domain = h.create_domain(&acme, "mail.acme-test.example").await;
    let beta_domain = h.create_domain(&beta, "mail.beta-test.example").await;
    let (status, duplicate) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{beta}/domains"),
            Some("steal-acme-domain"),
            Some(json!({"name": "MAIL.acme-test.example."})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{duplicate}");

    h.wait_for(
        "both domains to be provisioned",
        "SELECT count(*) = 2 FROM domains WHERE status = 'active' AND $1 = $1",
        "",
    )
    .await;

    let mut mailboxes = Vec::new();
    for (tenant, domain) in [(&acme, &acme_domain), (&beta, &beta_domain)] {
        for local in ["alice", "bob"] {
            let (status, body) = h.create_mailbox(tenant, domain, local).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            mailboxes.push((
                tenant.clone(),
                body["data"]["id"].as_str().unwrap().to_owned(),
            ));
        }
    }
    for (_, id) in &mailboxes {
        h.wait_mailbox(id, "active").await;
    }
    let beta_mailbox = &mailboxes[2].1;

    // Passwords never persist in plaintext anywhere, and sealed payloads are
    // wiped once applied.
    let leaked = sqlx::query_scalar::<_, i64>(
        r#"
        SELECT (SELECT count(*) FROM jobs WHERE payload::text LIKE '%Sup3r-Secret%')
             + (SELECT count(*) FROM idempotency_keys WHERE response_body::text LIKE '%Sup3r-Secret%')
             + (SELECT count(*) FROM audit_events WHERE metadata::text LIKE '%Sup3r-Secret%')
        "#,
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(leaked, 0);
    let unwiped = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM jobs WHERE status = 'succeeded' AND payload <> '{}'::jsonb",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(unwiped, 0);
    let secrets = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM tenant_secrets WHERE purpose = 'cell_admin' AND sealed LIKE 't2.1.%'",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(
        secrets, 2,
        "each tenant has its own cell credential, sealed under its data key"
    );

    h.bind("oidc|acme-operator", &acme, "tenant_operator").await;
    h.bind("oidc|beta-auditor", &beta, "tenant_auditor").await;

    // /v1/me reports each actor's own bindings and nothing else.
    let (status, me) = h.call(Some(ADMIN), "GET", "/v1/me", None, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["data"]["platformAdmin"], true);
    let (status, me) = h
        .call(Some(BETA_AUDITOR), "GET", "/v1/me", None, None, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["data"]["actorId"], "oidc|beta-auditor");
    assert_eq!(me["data"]["platformAdmin"], false);
    assert_eq!(
        me["data"]["tenants"],
        json!([{
            "tenantId": beta,
            "roles": ["tenant_auditor"],
            "permissions": ["read_tenant", "view_jobs", "view_audit", "view_usage"],
            "breakGlass": null,
        }])
    );
    let (status, _) = h.call(None, "GET", "/v1/me", None, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let op = Some(ACME_OPERATOR);

    // Own tenant works.
    let (status, own) = h
        .call(
            op,
            "GET",
            &format!("/v1/tenants/{acme}/mailboxes"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(own["data"].as_array().unwrap().len(), 2);
    let (status, listed) = h.call(op, "GET", "/v1/tenants", None, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["data"].as_array().unwrap().len(), 1);
    assert_eq!(listed["data"][0]["id"], acme.as_str());

    // Other tenant: denied at the route layer.
    for uri in [
        format!("/v1/tenants/{beta}"),
        format!("/v1/tenants/{beta}/mailboxes"),
        format!("/v1/tenants/{beta}/domains"),
        format!("/v1/tenants/{beta}/usage"),
        format!("/v1/jobs?tenantId={beta}"),
        format!("/v1/audit-events?tenantId={beta}"),
        "/v1/audit-events".to_owned(),
        "/v1/jobs".to_owned(),
    ] {
        let (status, _) = h.call(op, "GET", &uri, None, None, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}");
    }
    let (status, _) = h
        .call(
            op,
            "POST",
            &format!("/v1/tenants/{beta}/mailboxes"),
            Some("op-into-beta"),
            None,
            Some(json!({"domainId": beta_domain, "localPart": "mallory", "password": "Mallory-Password-123"})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Other tenant's object ids through an authorised tenant path: denied at
    // the repository layer and indistinguishable from a missing object.
    let (status, _) = h
        .call(
            op,
            "GET",
            &format!("/v1/tenants/{acme}/mailboxes/{beta_mailbox}"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = h
        .call(
            op,
            "GET",
            &format!("/v1/tenants/{acme}/domains/{beta_domain}"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = h
        .call(
            op,
            "POST",
            &format!("/v1/tenants/{acme}/mailboxes"),
            Some("cross-domain"),
            None,
            Some(json!({"domainId": beta_domain, "localPart": "mallory", "password": "Mallory-Password-123"})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = h
        .call(
            op,
            "POST",
            &format!("/v1/tenants/{acme}/mailboxes/{beta_mailbox}/disable"),
            Some("cross-disable"),
            Some(1),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Role limits inside the own tenant.
    let (status, _) = h
        .call(
            op,
            "GET",
            &format!("/v1/audit-events?tenantId={acme}"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "operators cannot read audit");
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .call(
            op,
            "POST",
            &format!("/v1/tenants/{acme}/suspend"),
            Some("op-suspend"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "operators cannot change lifecycle"
    );
    let (status, _) = h
        .call(
            op,
            "POST",
            "/v1/role-bindings",
            Some("op-escalate"),
            None,
            Some(
                json!({"actorId": "oidc|acme-operator", "tenantId": acme, "role": "tenant_admin"}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no self-escalation");

    let auditor = Some(BETA_AUDITOR);
    let (status, audit) = h
        .call(
            auditor,
            "GET",
            &format!("/v1/audit-events?tenantId={beta}"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        audit["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|event| event["tenantId"] == beta.as_str())
    );
    let (status, _) = h
        .call(
            auditor,
            "POST",
            &format!("/v1/tenants/{beta}/mailboxes"),
            Some("auditor-write"),
            None,
            Some(json!({"domainId": beta_domain, "localPart": "eve", "password": "Auditor-Password-123"})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "auditors are read-only");

    // Stale session: a revoked binding takes effect on the next request.
    sqlx::query("DELETE FROM role_bindings WHERE actor_id = 'oidc|acme-operator'")
        .execute(&h.pool)
        .await
        .unwrap();
    let (status, _) = h
        .call(
            op,
            "GET",
            &format!("/v1/tenants/{acme}/mailboxes"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    worker_a.abort();
    worker_b.abort();
}

/// Lifecycle, optimistic concurrency, quotas under concurrency, metering and
/// destruction.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn lifecycle_concurrency_quotas_and_deletion() {
    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let worker = h.spawn_worker("integration-lifecycle");

    let acme = h.create_tenant("tenant-acme-life", "acme-life").await;
    let domain = h.create_domain(&acme, "acme-life.example").await;
    h.wait_for(
        "domain to be active",
        "SELECT EXISTS (SELECT 1 FROM domains WHERE id = $1::uuid AND status = 'active')",
        &domain,
    )
    .await;
    let (_, created) = h.create_mailbox(&acme, &domain, "carol").await;
    let carol = created["data"]["id"].as_str().unwrap().to_owned();
    h.wait_mailbox(&carol, "active").await;
    let carol_uri = format!("/v1/tenants/{acme}/mailboxes/{carol}");

    // Optimistic concurrency.
    let (status, _) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("{carol_uri}/disable"),
            Some("disable-no-if-match"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    let version = h.version(&carol_uri).await;
    let (status, stale) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("{carol_uri}/disable"),
            Some("disable-stale"),
            Some(version - 1),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(stale["error"]["details"]["currentVersion"], version);
    let (status, disabled) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("{carol_uri}/disable"),
            Some("disable-ok"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{disabled}");
    assert_eq!(disabled["data"]["status"], "disabled");
    // Replay with the same key returns the original response even though the
    // version has moved on.
    let (status, replayed) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("{carol_uri}/disable"),
            Some("disable-ok"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(replayed, disabled);
    let version = h.version(&carol_uri).await;
    let (status, _) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("{carol_uri}/enable"),
            Some("enable"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let version = h.version(&carol_uri).await;
    let (status, _) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("{carol_uri}/rotate-credentials"),
            Some("rotate-carol"),
            Some(version),
            Some(json!({"password": "Brand-New-Passw0rd-2026"})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    h.wait_idle(&acme).await;
    let applied: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_events WHERE resource_type = 'job' AND action LIKE 'mailbox.%_applied' ORDER BY created_at",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap();
    assert_eq!(
        applied,
        [
            "mailbox.disable_applied",
            "mailbox.enable_applied",
            "mailbox.credentials_applied"
        ],
        "per-tenant job ordering is preserved"
    );

    // Quotas hold under concurrent provisioning.
    let quota_version = h.version(&format!("/v1/tenants/{acme}/quota")).await;
    let (status, quota) = h
        .call(
            Some(ADMIN),
            "PUT",
            &format!("/v1/tenants/{acme}/quota"),
            Some("quota-3"),
            Some(quota_version),
            Some(json!({
                "maxDomains": 2, "maxMailboxes": 3,
                "maxStorageBytes": 10_i64 * 1073741824, "defaultMailboxQuotaBytes": 1073741824_i64
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{quota}");
    let attempts = (0..8).map(|index| {
        let h = &h;
        let acme = &acme;
        let domain = &domain;
        async move {
            h.create_mailbox(acme, domain, &format!("burst{index}"))
                .await
        }
    });
    let results = futures_util::future::join_all(attempts).await;
    let created = results
        .iter()
        .filter(|(status, _)| *status == StatusCode::CREATED)
        .count();
    let rejected = results
        .iter()
        .filter(|(status, body)| {
            *status == StatusCode::UNPROCESSABLE_ENTITY && body["error"]["code"] == "quota_exceeded"
        })
        .count();
    assert_eq!(
        created, 2,
        "exactly the remaining quota is allocated: {results:?}"
    );
    assert_eq!(rejected, 6);
    let (_, usage) = h
        .admin("GET", &format!("/v1/tenants/{acme}/usage"), None, None)
        .await;
    assert_eq!(usage["data"]["mailboxes"]["used"], 3);
    assert_eq!(usage["data"]["mailboxes"]["max"], 3);
    h.wait_idle(&acme).await;

    // Delete a mailbox; its address becomes reusable and quota is released.
    let version = h.version(&carol_uri).await;
    let (status, _) = h
        .call(
            Some(ADMIN),
            "DELETE",
            &carol_uri,
            Some("delete-carol"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    h.wait_mailbox(&carol, "deleted").await;
    let (status, _) = h.admin("GET", &carol_uri, None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, again) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{acme}/mailboxes"),
            Some("carol-again"),
            Some(json!({"domainId": domain, "localPart": "carol", "password": "Carol-Returns-Passw0rd"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{again}");
    h.wait_idle(&acme).await;

    // Metering: usage is collected without touching content, samples are
    // append-only, and so is the audit log.
    h.wait_for(
        "usage samples",
        "SELECT EXISTS (SELECT 1 FROM usage_samples WHERE tenant_id = $1::uuid AND metric = 'tenant_storage_bytes')",
        &acme,
    )
    .await;
    let mutate_samples = sqlx::query("UPDATE usage_samples SET value = 0")
        .execute(&h.pool)
        .await;
    assert!(mutate_samples.is_err(), "usage samples are append-only");
    let mutate_audit = sqlx::query("DELETE FROM audit_events")
        .execute(&h.pool)
        .await;
    assert!(mutate_audit.is_err(), "audit events are append-only");

    // Suspended tenants reject changes.
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("/v1/tenants/{acme}/suspend"),
            Some("suspend-acme"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let (status, body) = h.create_mailbox(&acme, &domain, "late").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "tenant_not_active");
    h.wait_idle(&acme).await;
    let cell_status =
        sqlx::query_scalar::<_, String>("SELECT status FROM cells WHERE tenant_id = $1::uuid")
            .bind(&acme)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(cell_status, "suspended");

    // Resume and rotate the cell credential.
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("/v1/tenants/{acme}/resume"),
            Some("resume-acme"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    h.wait_tenant(&acme, "active").await;
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("/v1/tenants/{acme}/rotate-credentials"),
            Some("rotate-cell"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    h.wait_idle(&acme).await;
    let generation = sqlx::query_scalar::<_, i32>(
        "SELECT generation FROM tenant_secrets WHERE tenant_id = $1::uuid",
    )
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(generation, 2);

    let other_life = h.create_tenant("tenant-other", "other-life").await;
    // Tenant admins cannot destroy tenants; platform admins can.
    h.bind("oidc|acme-admin", &acme, "tenant_admin").await;

    // Tenant admins manage their own tenant's roles, and only those.
    let tenant_admin = Some(ACME_ADMIN);
    let (status, granted) = h
        .call(
            tenant_admin,
            "POST",
            "/v1/role-bindings",
            Some("acme-admin-grant"),
            None,
            Some(
                json!({"actorId": "oidc|acme-helper", "tenantId": acme, "role": "tenant_operator"}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{granted}");
    let granted_id = granted["data"]["id"].as_str().unwrap().to_owned();
    let (status, _) = h
        .call(
            tenant_admin,
            "POST",
            "/v1/role-bindings",
            Some("acme-admin-grant-platform"),
            None,
            Some(json!({"actorId": "oidc|acme-helper", "role": "platform_admin"})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no platform escalation");
    let (status, _) = h
        .call(
            tenant_admin,
            "POST",
            "/v1/role-bindings",
            Some("acme-admin-grant-other"),
            None,
            Some(json!({"actorId": "oidc|acme-helper", "tenantId": other_life, "role": "tenant_admin"})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "no cross-tenant grants");
    let foreign = sqlx::query_scalar::<_, String>(
        r#"
        INSERT INTO role_bindings (id, actor_id, tenant_id, role, created_by)
        VALUES (gen_random_uuid(), 'oidc|foreign', $1::uuid, 'tenant_auditor', 'test')
        RETURNING id::text
        "#,
    )
    .bind(&other_life)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    let (status, _) = h
        .call(
            tenant_admin,
            "DELETE",
            &format!("/v1/role-bindings/{foreign}"),
            Some("acme-admin-remove-foreign"),
            None,
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "foreign bindings are invisible"
    );
    let own = sqlx::query_scalar::<_, String>(
        "SELECT id::text FROM role_bindings WHERE actor_id = 'oidc|acme-admin'",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    let (status, body) = h
        .call(
            tenant_admin,
            "DELETE",
            &format!("/v1/role-bindings/{own}"),
            Some("acme-admin-remove-self"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "cannot_remove_own_role");
    let (status, _) = h
        .call(
            tenant_admin,
            "DELETE",
            &format!("/v1/role-bindings/{granted_id}"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "deletes need an idempotency key"
    );
    for _ in 0..2 {
        let (status, body) = h
            .call(
                tenant_admin,
                "DELETE",
                &format!("/v1/role-bindings/{granted_id}"),
                Some("acme-admin-remove"),
                None,
                None,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "replays return the first answer: {body}"
        );
    }
    let remaining = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM role_bindings WHERE actor_id = 'oidc|acme-helper'",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(remaining, 0);
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "DELETE",
            &format!("/v1/tenants/{acme}"),
            Some("tenant-admin-delete"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h
        .call(
            Some(ADMIN),
            "DELETE",
            &format!("/v1/tenants/{acme}"),
            Some("delete-acme"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    h.wait_tenant(&acme, "deleted").await;
    let leftovers = sqlx::query_scalar::<_, i64>(
        r#"
        SELECT (SELECT count(*) FROM domains WHERE tenant_id = $1::uuid)
             + (SELECT count(*) FROM mailboxes WHERE tenant_id = $1::uuid)
             + (SELECT count(*) FROM tenant_secrets WHERE tenant_id = $1::uuid)
             + (SELECT count(*) FROM role_bindings WHERE tenant_id = $1::uuid)
             + (SELECT count(*) FROM cells WHERE tenant_id = $1::uuid)
        "#,
    )
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(leftovers, 0);
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "GET",
            &format!("/v1/tenants/{acme}/mailboxes"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "access is revoked with the tenant"
    );

    // The released domain can be claimed by another tenant.
    h.create_domain(&other_life, "acme-life.example").await;

    worker.abort();
}

/// Phase 2 exit criterion: provisioning survives worker restarts and a
/// failed step resumes without duplicating resources.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn crashed_worker_jobs_are_recovered_without_duplicates() {
    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let tenant = h.create_tenant("tenant-crash", "crash-test").await;
    // Simulate a worker that claimed the job and died mid-flight.
    sqlx::query(
        r#"
        UPDATE jobs SET status = 'running', attempts = 1, locked_by = 'dead-worker',
            locked_at = now() - interval '10 minutes'
        WHERE tenant_id = $1::uuid
        "#,
    )
    .bind(&tenant)
    .execute(&h.pool)
    .await
    .unwrap();
    let domain = h.create_domain(&tenant, "crash-test.example").await;

    let worker = h.spawn_worker("integration-recovery");
    h.wait_tenant(&tenant, "active").await;
    h.wait_for(
        "domain to be active",
        "SELECT EXISTS (SELECT 1 FROM domains WHERE id = $1::uuid AND status = 'active')",
        &domain,
    )
    .await;
    // A stale lease holder cannot complete the job behind the new owner.
    let stolen = sqlx::query(
        "UPDATE jobs SET status = 'succeeded' WHERE locked_by = 'dead-worker' AND status = 'running'",
    )
    .execute(&h.pool)
    .await
    .unwrap()
    .rows_affected();
    assert_eq!(stolen, 0);
    let (cells, provisioned): (i64, i64) = sqlx::query_as(
        r#"
        SELECT (SELECT count(*) FROM cells WHERE tenant_id = $1::uuid),
               (SELECT count(*) FROM audit_events
                WHERE tenant_id = $1::uuid AND action = 'tenant.provisioned')
        "#,
    )
    .bind(&tenant)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!((cells, provisioned), (1, 1));
    worker.abort();
}

/// Phase 3: support staff reach a tenant only through a time-bound,
/// audited break-glass binding; tenant admins brand their own tenant.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn break_glass_access_is_time_bound_and_audited() {
    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let acme = h.create_tenant("tenant-bg-acme", "bg-acme").await;
    let beta = h.create_tenant("tenant-bg-beta", "bg-beta").await;
    h.bind("oidc|acme-admin", &acme, "tenant_admin").await;
    h.bind("oidc|acme-operator", &acme, "tenant_operator").await;

    // Only platform administrators grant platform roles.
    let grant = json!({"actorId": "oidc|support", "role": "platform_support"});
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            "/v1/role-bindings",
            Some("bg-grant-by-tenant-admin"),
            None,
            Some(grant.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h
        .admin(
            "POST",
            "/v1/role-bindings",
            Some("bg-grant-scoped"),
            Some(json!({"actorId": "oidc|support", "tenantId": acme, "role": "platform_support"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = h
        .admin("POST", "/v1/role-bindings", Some("bg-grant"), Some(grant))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // Support staff see the directory but nothing inside a tenant.
    let support = |method: &'static str, uri: String, key: Option<&'static str>, body| {
        let h = &h;
        async move { h.call(Some(SUPPORT), method, &uri, key, None, body).await }
    };
    let (status, me) = support("GET", "/v1/me".into(), None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["data"]["platformSupport"], true);
    assert_eq!(me["data"]["platformAdmin"], false);
    assert_eq!(me["data"]["tenants"], json!([]));
    let (status, list) = support("GET", "/v1/tenants".into(), None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(list["data"].as_array().unwrap().len(), 2);
    let (status, _) = support("GET", format!("/v1/tenants/{acme}"), None, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let open_uri = format!("/v1/tenants/{acme}/break-glass");
    let open =
        |role: &str, reason: &str| json!({"role": role, "durationMinutes": 30, "reason": reason});
    // Only support staff may open one, with a key, a role and a real reason.
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &open_uri,
            Some("bg-open-by-admin"),
            None,
            Some(open("tenant_auditor", "ticket #1 mail not arriving")),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = support(
        "POST",
        open_uri.clone(),
        None,
        Some(open("tenant_operator", "ticket #1 mail not arriving")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = support(
        "POST",
        open_uri.clone(),
        Some("bg-open-short"),
        Some(open("tenant_operator", "help")),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_reason");

    let (status, opened) = support(
        "POST",
        open_uri.clone(),
        Some("bg-open-1"),
        Some(open("tenant_operator", "ticket #1 mail not arriving")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{opened}");
    let binding = opened["data"]["id"].as_str().unwrap().to_owned();
    assert_eq!(opened["data"]["kind"], "break_glass");
    assert_eq!(opened["data"]["reason"], "ticket #1 mail not arriving");
    assert!(opened["data"]["expiresAt"].is_string());
    let (status, replay) = support(
        "POST",
        open_uri.clone(),
        Some("bg-open-1"),
        Some(open("tenant_operator", "ticket #1 mail not arriving")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(replay["data"]["id"], binding.as_str());
    let (status, body) = support(
        "POST",
        open_uri.clone(),
        Some("bg-open-2"),
        Some(open("tenant_auditor", "ticket #1 second session")),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "break_glass_active");

    // The binding grants exactly its role on exactly its tenant.
    let (status, me) = support("GET", "/v1/me".into(), None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["data"]["tenants"][0]["tenantId"], acme.as_str());
    assert_eq!(
        me["data"]["tenants"][0]["breakGlass"]["bindingId"],
        binding.as_str()
    );
    let (status, _) = support("GET", format!("/v1/tenants/{acme}"), None, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = support("GET", format!("/v1/tenants/{beta}"), None, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = support(
        "GET",
        format!("/v1/audit-events?tenantId={acme}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "operators cannot read audit");

    // Actions taken under break-glass name the binding in the audit log.
    let (status, body) = support(
        "POST",
        format!("/v1/tenants/{acme}/domains"),
        Some("bg-domain"),
        Some(json!({"name": "bg-acme.example"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let tagged: Option<String> = sqlx::query_scalar(
        r#"
        SELECT metadata->>'breakGlassBindingId' FROM audit_events
        WHERE tenant_id = $1::uuid AND action = 'domain.created'
        "#,
    )
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(tagged.as_deref(), Some(binding.as_str()));

    // The tenant sees the session, with its reason, in its access list.
    let (status, bindings) = h
        .call(
            Some(ACME_ADMIN),
            "GET",
            &format!("/v1/role-bindings?tenantId={acme}"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let session = bindings["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == binding.as_str())
        .expect("break-glass binding listed");
    assert_eq!(session["reason"], "ticket #1 mail not arriving");

    // Its holder may end it early, unlike a standard binding.
    let (status, _) = support(
        "DELETE",
        format!("/v1/role-bindings/{binding}"),
        Some("bg-close-1"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = support("GET", format!("/v1/tenants/{acme}"), None, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A tenant admin may revoke a session on their tenant.
    let (status, reopened) = support(
        "POST",
        open_uri.clone(),
        Some("bg-open-3"),
        Some(open("tenant_auditor", "ticket #2 audit review")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reopened}");
    let reopened = reopened["data"]["id"].as_str().unwrap().to_owned();
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "DELETE",
            &format!("/v1/role-bindings/{reopened}"),
            Some("bg-revoke-3"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // Expiry: the binding stops granting at once, and the sweep removes it
    // and records the expiry.
    let (status, expiring) = support(
        "POST",
        open_uri.clone(),
        Some("bg-open-4"),
        Some(open("tenant_auditor", "ticket #3 expiry check")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{expiring}");
    let expiring = expiring["data"]["id"].as_str().unwrap().to_owned();
    let (status, _) = support("GET", format!("/v1/tenants/{acme}"), None, None).await;
    assert_eq!(status, StatusCode::OK);
    sqlx::query(
        "UPDATE role_bindings SET expires_at = now() - interval '1 second' WHERE id = $1::uuid",
    )
    .bind(&expiring)
    .execute(&h.pool)
    .await
    .unwrap();
    let (status, _) = support("GET", format!("/v1/tenants/{acme}"), None, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, me) = support("GET", "/v1/me".into(), None, None).await;
    assert_eq!(me["data"]["tenants"], json!([]));
    assert_eq!(
        h.worker("integration-expiry")
            .expire_access()
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        h.worker("integration-expiry")
            .expire_access()
            .await
            .unwrap(),
        0
    );

    let actions: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT action FROM audit_events
        WHERE tenant_id = $1::uuid AND action LIKE 'break_glass.%'
        ORDER BY created_at, id
        "#,
    )
    .bind(&acme)
    .fetch_all(&h.pool)
    .await
    .unwrap();
    assert_eq!(
        actions,
        [
            "break_glass.opened",
            "break_glass.closed",
            "break_glass.opened",
            "break_glass.closed",
            "break_glass.opened",
            "break_glass.expired",
        ]
    );
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM role_bindings WHERE kind = 'break_glass'")
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);

    // Branding: tenant admins brand their own tenant, with If-Match.
    let branding_uri = format!("/v1/tenants/{acme}/branding");
    let brand = json!({
        "primaryColor": "#0A7CFF",
        "logoUrl": "https://cdn.example.com/acme.svg",
        "supportEmail": "help@acme.example"
    });
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &branding_uri,
            Some("brand-no-match"),
            None,
            Some(brand.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &branding_uri,
            Some("brand-bad"),
            Some(version),
            Some(json!({"logoUrl": "http://cdn.example.com/acme.svg"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["code"], "invalid_logo_url");
    let (status, _) = h
        .call(
            Some(ACME_OPERATOR),
            "PUT",
            &branding_uri,
            Some("brand-operator"),
            Some(version),
            Some(brand.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &format!("/v1/tenants/{beta}/branding"),
            Some("brand-cross"),
            Some(1),
            Some(brand.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, branded) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &branding_uri,
            Some("brand-ok"),
            Some(version),
            Some(brand.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{branded}");
    assert_eq!(branded["data"]["branding"]["primaryColor"], "#0a7cff");
    assert_eq!(branded["data"]["version"], version + 1);
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &branding_uri,
            Some("brand-stale"),
            Some(version),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(body["error"]["details"]["currentVersion"], version + 1);
    let (status, cleared) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &branding_uri,
            Some("brand-clear"),
            Some(version + 1),
            Some(json!({"primaryColor": "", "logoUrl": null})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert_eq!(cleared["data"]["branding"], json!({}));
    let branding_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid AND action = 'tenant.branding_updated'",
    )
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(branding_events, 2);
}

/// What a local webhook receiver saw.
#[derive(Clone, Debug)]
struct Received {
    path: String,
    headers: axum::http::HeaderMap,
    body: Vec<u8>,
}

#[derive(Clone, Default)]
struct Receiver {
    seen: Arc<std::sync::Mutex<Vec<Received>>>,
    /// While set, `/flaky` answers 500.
    failing: Arc<std::sync::atomic::AtomicBool>,
}

impl Receiver {
    async fn start() -> (Self, String) {
        use axum::{extract::State, http::HeaderMap, routing::post};
        let receiver = Receiver::default();
        receiver
            .failing
            .store(true, std::sync::atomic::Ordering::SeqCst);
        async fn record(
            State(receiver): State<Receiver>,
            uri: axum::http::Uri,
            headers: HeaderMap,
            body: axum::body::Bytes,
        ) -> StatusCode {
            let path = uri.path().to_owned();
            receiver.seen.lock().unwrap().push(Received {
                path: path.clone(),
                headers,
                body: body.to_vec(),
            });
            if path == "/flaky" && receiver.failing.load(std::sync::atomic::Ordering::SeqCst) {
                StatusCode::INTERNAL_SERVER_ERROR
            } else {
                StatusCode::NO_CONTENT
            }
        }
        let app = Router::new()
            .route("/hook", post(record))
            .route("/flaky", post(record))
            .with_state(receiver.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (receiver, base)
    }

    fn events(&self, path: &str) -> Vec<(Received, Value)> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| seen.path == path)
            .map(|seen| (seen.clone(), serde_json::from_slice(&seen.body).unwrap()))
            .collect()
    }

    async fn wait_event(&self, path: &str, event_type: &str) -> (Received, Value) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(found) = self
                .events(path)
                .into_iter()
                .find(|(_, body)| body["type"] == event_type)
            {
                return found;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no {event_type} delivery reached {path}"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

fn verify_signature(received: &Received, secret: &str) -> bool {
    let header = |name: &str| received.headers.get(name).unwrap().to_str().unwrap();
    let timestamp: u64 = header("starmail-timestamp").parse().unwrap();
    starmail_control_plane::webhooks::signature(secret, timestamp, &received.body)
        == header("starmail-signature")
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn webhooks_deliver_signed_events_and_audit_exports_verify() {
    use starmail_control_plane::audit_export;

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let (receiver, base) = Receiver::start().await;
    let acme = h.create_tenant("tenant-wh-acme", "wh-acme").await;
    let beta = h.create_tenant("tenant-wh-beta", "wh-beta").await;
    h.bind("oidc|acme-admin", &acme, "tenant_admin").await;
    h.bind("oidc|acme-operator", &acme, "tenant_operator").await;
    h.bind("oidc|beta-auditor", &beta, "tenant_auditor").await;
    let hooks = format!("/v1/tenants/{acme}/webhooks");
    let request = json!({
        "url": format!("{base}/hook?token=abc"),
        "description": "SIEM",
        "eventTypes": ["tenant.*", "webhook.test"],
    });

    // Without the development flag, loopback and plain http are refused.
    let strict = api::router(AppState::new(
        h.pool.clone(),
        ADMIN.to_owned(),
        h.secrets.clone(),
    ));
    let response = strict
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(&hooks)
                .header("authorization", format!("Bearer {ADMIN}"))
                .header("idempotency-key", "wh-strict")
                .header("content-type", "application/json")
                .body(Body::from(request.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Only tenant administrators manage webhooks.
    let (status, _) = h
        .call(
            Some(ACME_OPERATOR),
            "POST",
            &hooks,
            Some("wh-op"),
            None,
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &hooks,
            Some("wh-bad-pattern"),
            None,
            Some(json!({"url": format!("{base}/hook"), "eventTypes": ["Tenant.*"]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "invalid_event_types");

    let (status, created) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &hooks,
            Some("wh-create"),
            None,
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let hook_id = created["data"]["id"].as_str().unwrap().to_owned();
    let secret = created["secret"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("whsec_"));
    assert_eq!(
        created["data"]["eventTypes"],
        json!(["tenant.*", "webhook.test"])
    );
    // A replay returns the same secret; it is never stored.
    let (status, replay) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &hooks,
            Some("wh-create"),
            None,
            Some(request.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(replay["secret"], secret.as_str());
    let leaked: i64 = sqlx::query_scalar(
        r#"SELECT (SELECT count(*) FROM idempotency_keys WHERE response_body::text LIKE '%whsec_%')
                + (SELECT count(*) FROM audit_events WHERE metadata::text LIKE '%whsec_%'
                                                        OR metadata::text LIKE '%token=abc%')"#,
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(
        leaked, 0,
        "secrets or URL tokens leaked into stored records"
    );

    // Isolation: other tenants' actors see nothing, cross-tenant ids are 404.
    let (status, _) = h
        .call(Some(BETA_AUDITOR), "GET", &hooks, None, None, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h
        .admin(
            "GET",
            &format!("/v1/tenants/{beta}/webhooks/{hook_id}"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, listed) = h
        .call(Some(ACME_ADMIN), "GET", &hooks, None, None, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["data"].as_array().unwrap().len(), 1);

    // Matching audit events are delivered, signed; others are not.
    let worker = h.spawn_worker("webhook-worker");
    let tenant_uri = format!("/v1/tenants/{acme}");
    let version = h.version(&tenant_uri).await;
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &format!("{tenant_uri}/branding"),
            Some("wh-brand-1"),
            Some(version),
            Some(json!({"primaryColor": "#112233"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    h.bind("oidc|someone", &acme, "tenant_auditor").await; // role_binding.created
    let (received, event) = receiver
        .wait_event("/hook", "tenant.branding_updated")
        .await;
    assert!(verify_signature(&received, &secret));
    assert!(!verify_signature(&received, "whsec_wrong"));
    assert_eq!(event["tenantId"], acme.as_str());
    assert_eq!(event["actorId"], "oidc|acme-admin");
    assert_eq!(event["data"]["branding"]["primaryColor"], "#112233");
    assert_eq!(
        received.headers["starmail-event-id"].to_str().unwrap(),
        event["id"].as_str().unwrap()
    );
    let (_, test) = {
        let (status, body) = h
            .call(
                Some(ACME_ADMIN),
                "POST",
                &format!("{hooks}/{hook_id}/test"),
                Some("wh-test"),
                None,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        receiver.wait_event("/hook", "webhook.test").await
    };
    assert_eq!(test["resource"]["id"], hook_id.as_str());
    assert!(
        receiver
            .events("/hook")
            .iter()
            .all(|(_, body)| body["type"] != "role_binding.created"),
        "an unsubscribed event was delivered"
    );

    // A failing endpoint is retried and finally marked failed; a manual
    // retry sends it again.
    let (status, flaky) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &hooks,
            Some("wh-flaky"),
            None,
            Some(json!({"url": format!("{base}/flaky"), "eventTypes": ["*"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let flaky_id = flaky["data"]["id"].as_str().unwrap().to_owned();
    let version = h.version(&tenant_uri).await;
    h.call(
        Some(ACME_ADMIN),
        "PUT",
        &format!("{tenant_uri}/branding"),
        Some("wh-brand-2"),
        Some(version),
        Some(json!({"primaryColor": "#445566"})),
    )
    .await;
    receiver
        .wait_event("/flaky", "tenant.branding_updated")
        .await;
    // Skip the backoff: the next attempt is the last one.
    sqlx::query(
        "UPDATE webhook_deliveries SET attempts = $2 - 1, next_attempt_at = now() WHERE endpoint_id = $1::uuid AND status = 'pending'",
    )
    .bind(&flaky_id)
    .bind(starmail_control_plane::webhooks::MAX_ATTEMPTS)
    .execute(&h.pool)
    .await
    .unwrap();
    h.wait_for(
        "the flaky delivery to fail",
        "SELECT EXISTS (SELECT 1 FROM webhook_deliveries WHERE endpoint_id = $1::uuid AND status = 'failed' AND last_status_code = 500)",
        &flaky_id,
    )
    .await;
    let (status, history) = h
        .call(
            Some(ACME_ADMIN),
            "GET",
            &format!("{hooks}/{flaky_id}/deliveries"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let failed = history["data"]
        .as_array()
        .unwrap()
        .iter()
        .find(|delivery| delivery["status"] == "failed")
        .unwrap()
        .clone();
    assert_eq!(failed["lastError"], "endpoint answered HTTP 500");
    let retry_uri = format!(
        "{hooks}/{flaky_id}/deliveries/{}/retry",
        failed["id"].as_str().unwrap()
    );
    receiver
        .failing
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &retry_uri,
            Some("wh-retry"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    h.wait_for(
        "the retried delivery",
        "SELECT EXISTS (SELECT 1 FROM webhook_deliveries WHERE endpoint_id = $1::uuid AND status = 'delivered')",
        &flaky_id,
    )
    .await;
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &retry_uri,
            Some("wh-retry-2"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // Rotation: later deliveries are signed with the new secret only.
    let hook_uri = format!("{hooks}/{hook_id}");
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &format!("{hook_uri}/rotate-secret"),
            Some("wh-rot"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    let hook_version = created["data"]["version"].as_i64().unwrap();
    let (status, rotated) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &format!("{hook_uri}/rotate-secret"),
            Some("wh-rot"),
            Some(hook_version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let new_secret = rotated["secret"].as_str().unwrap().to_owned();
    assert_ne!(new_secret, secret);
    // The create replay no longer reveals a secret: it was rotated.
    let (_, replay) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &hooks,
            Some("wh-create"),
            None,
            Some(request.clone()),
        )
        .await;
    assert!(replay.get("secret").is_none());
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &format!("{hook_uri}/test"),
            Some("wh-test-2"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let second_test = loop {
        let tests: Vec<_> = receiver
            .events("/hook")
            .into_iter()
            .filter(|(_, body)| body["type"] == "webhook.test")
            .collect();
        if tests.len() == 2 {
            break tests[1].0.clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "second test not delivered"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(verify_signature(&second_test, &new_secret));
    assert!(!verify_signature(&second_test, &secret));

    // Disabling (If-Match) stops new deliveries to the endpoint.
    let (status, disabled) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &hook_uri,
            Some("wh-disable"),
            Some(hook_version + 1),
            Some(json!({"url": format!("{base}/hook"), "eventTypes": ["tenant.*"], "enabled": false})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{disabled}");
    let before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM webhook_deliveries WHERE endpoint_id = $1::uuid")
            .bind(&hook_id)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    let version = h.version(&tenant_uri).await;
    h.call(
        Some(ACME_ADMIN),
        "PUT",
        &format!("{tenant_uri}/branding"),
        Some("wh-brand-3"),
        Some(version),
        Some(json!({})),
    )
    .await;
    let after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM webhook_deliveries WHERE endpoint_id = $1::uuid")
            .bind(&hook_id)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(before, after);
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &format!("{hook_uri}/test"),
            Some("wh-test-3"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Delete removes the endpoint and its delivery history.
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "DELETE",
            &hook_uri,
            Some("wh-del"),
            Some(hook_version + 1),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "DELETE",
            &hook_uri,
            Some("wh-del-2"),
            Some(hook_version + 2),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = h
        .call(Some(ACME_ADMIN), "GET", &hook_uri, None, None, None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // At most ten endpoints per tenant.
    for index in 0..10 {
        let (status, body) = h
            .admin(
                "POST",
                &format!("/v1/tenants/{beta}/webhooks"),
                Some(&format!("wh-limit-{index}")),
                Some(json!({"url": format!("{base}/hook"), "eventTypes": ["*"], "enabled": false})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }
    let (status, body) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{beta}/webhooks"),
            Some("wh-limit-10"),
            Some(json!({"url": format!("{base}/hook"), "eventTypes": ["*"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    worker.abort();

    // A deleted tenant's endpoints are removed once nothing is pending.
    sqlx::query("UPDATE tenants SET status = 'deleted' WHERE id = $1::uuid")
        .bind(&beta)
        .execute(&h.pool)
        .await
        .unwrap();
    let dispatcher =
        starmail_control_plane::webhooks::Dispatcher::new(h.pool.clone(), h.secrets.clone(), true)
            .unwrap();
    dispatcher.prune().await.unwrap();
    let remaining: (i64, i64) = sqlx::query_as(
        r#"SELECT (SELECT count(*) FROM webhook_endpoints WHERE tenant_id = $1::uuid),
                  (SELECT count(*) FROM webhook_endpoints WHERE tenant_id = $2::uuid)"#,
    )
    .bind(&beta)
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(
        remaining,
        (0, 1),
        "deleted tenant endpoints pruned, others kept"
    );

    // Signed audit export, verified with the published key.
    let (status, keys) = h
        .call(None, "GET", "/v1/audit-export/keys", None, None, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let public = audit_export::parse_public_key(keys["keys"][0]["x"].as_str().unwrap()).unwrap();
    let export_uri = format!("/v1/tenants/{acme}/audit-export");
    for token in [ACME_OPERATOR, BETA_AUDITOR] {
        let (status, _, _) = h.call_raw(token, &export_uri).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let total: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid")
            .bind(&acme)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    let (status, headers, bytes) = h.call_raw(ACME_ADMIN, &export_uri).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/x-ndjson")
    );
    assert!(
        headers["content-disposition"]
            .to_str()
            .unwrap()
            .contains("wh-acme")
    );
    let verified = audit_export::verify(&bytes, &public).unwrap();
    assert_eq!(verified.event_count as i64, total);
    assert!(verified.complete && verified.next.is_none());
    assert_eq!(verified.tenant_id, acme);
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert!(
        !text.contains(&beta),
        "another tenant's events were exported"
    );
    let tampered = text.replacen("tenant.branding_updated", "tenant.branding_updatex", 1);
    assert!(audit_export::verify(tampered.as_bytes(), &public).is_err());

    // Pages chain through `next`; the export itself is audited.
    let (_, _, first) = h
        .call_raw(ACME_ADMIN, &format!("{export_uri}?limit=2"))
        .await;
    let first = audit_export::verify(&first, &public).unwrap();
    assert_eq!(first.event_count, 2);
    assert!(!first.complete);
    let next = first.next.unwrap();
    let (status, _, second) = h
        .call_raw(ACME_ADMIN, &format!("{export_uri}?limit=2&after={next}"))
        .await;
    assert_eq!(status, StatusCode::OK);
    let second_text = String::from_utf8(second.clone()).unwrap();
    assert!(!second_text.contains(&format!("\"id\":\"{next}\"")));
    audit_export::verify(&second, &public).unwrap();
    let beta_event: Uuid =
        sqlx::query_scalar("SELECT id FROM audit_events WHERE tenant_id = $1::uuid LIMIT 1")
            .bind(&beta)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    let (status, _, _) = h
        .call_raw(ACME_ADMIN, &format!("{export_uri}?after={beta_event}"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let exports: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid AND action = 'audit.exported'",
    )
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(exports, 3);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn mail_policy_follows_the_plan_and_reaches_the_cell() {
    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let worker = h.spawn_worker("policy-worker");
    let acme = h.create_tenant("tenant-policy-acme", "policy-acme").await; // business plan
    h.bind("oidc|acme-admin", &acme, "tenant_admin").await;
    h.bind("oidc|acme-operator", &acme, "tenant_operator").await;
    h.wait_tenant(&acme, "active").await;
    let uri = format!("/v1/tenants/{acme}/mail-policy");
    let applied = |sql_generation: i64| {
        let h = &h;
        let acme = acme.clone();
        async move {
            h.wait_for(
                "the mail policy to be applied",
                &format!(
                    "SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1::uuid AND mail_policy_applied_generation >= {sql_generation})"
                ),
                &acme,
            )
            .await;
        }
    };

    // Provisioning applies the plan defaults.
    applied(1).await;
    let (status, body) = h
        .call(Some(ACME_OPERATOR), "GET", &uri, None, None, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let policy = &body["data"];
    assert_eq!(policy["effective"]["maxRecipients"], 100);
    assert_eq!(policy["effective"]["maxMessageBytes"], 50 * 1024 * 1024);
    assert_eq!(policy["limits"]["sendRatePerHour"], 2000);
    assert_eq!(policy["overrides"], json!({}));
    assert_eq!(policy["applied"], true);

    // Only tenant administrators change it, within the plan, with If-Match.
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let change = json!({"maxRecipients": 20, "sendRatePerHour": 60, "trashRetentionDays": 7});
    let (status, _) = h
        .call(
            Some(ACME_OPERATOR),
            "PUT",
            &uri,
            Some("pol-op"),
            Some(version),
            Some(change.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &uri,
            Some("pol-nover"),
            None,
            Some(change.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &uri,
            Some("pol-big"),
            Some(version),
            Some(json!({"sendRatePerHour": 5000})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "mail_policy_out_of_range");
    assert_eq!(body["error"]["details"]["max"], 2000);
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &uri,
            Some("pol-unknown"),
            Some(version),
            Some(json!({"maxRecipient": 5})),
        )
        .await;
    assert!(status.is_client_error(), "{status} {body}");
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &uri,
            Some("pol-ok"),
            Some(version),
            Some(change.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["effective"]["maxRecipients"], 20);
    assert_eq!(
        body["data"]["effective"]["maxMessageBytes"],
        50 * 1024 * 1024
    );
    assert_eq!(body["data"]["generation"], 2);
    assert!(body["meta"]["jobId"].is_string());
    let (status, replay) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &uri,
            Some("pol-ok"),
            Some(version),
            Some(change.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay["meta"], body["meta"]);
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &uri,
            Some("pol-stale"),
            Some(version),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    applied(2).await;
    let (_, body) = h
        .call(Some(ACME_ADMIN), "GET", &uri, None, None, None)
        .await;
    assert_eq!(body["data"]["applied"], true);
    let event: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_events WHERE tenant_id = $1::uuid AND action = 'tenant.mail_policy_applied' ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(event["policy"]["sendRatePerHour"], 60);
    assert_eq!(event["generation"], 2);

    // A suspended tenant keeps the change until it is resumed.
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .admin_with_version(
            "POST",
            &format!("/v1/tenants/{acme}/suspend"),
            "pol-suspend",
            version,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    h.wait_idle(&acme).await;
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &uri,
            Some("pol-susp"),
            Some(version),
            Some(json!({})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["meta"]["jobId"].is_null());
    assert_eq!(body["data"]["applied"], false);
    assert_eq!(body["data"]["effective"]["maxRecipients"], 100);
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .admin_with_version(
            "POST",
            &format!("/v1/tenants/{acme}/resume"),
            "pol-resume",
            version,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    applied(3).await;
    worker.abort();
}

/// Unauthenticated GET, as a sign-in page sends it.
async fn discover(h: &Harness, query: &str) -> (StatusCode, Option<String>, Value) {
    let request = Request::builder()
        .uri(format!("/v1/login-discovery?{query}"))
        .body(Body::empty())
        .unwrap();
    let response = h.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cache = response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        cache,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn login_discovery_finds_the_cell_of_verified_domains_only() {
    let h = Harness::new().await;
    let worker = h.spawn_worker("discovery");
    let acme = h
        .create_tenant("tenant-discovery-acme", "discovery-acme")
        .await;
    h.wait_tenant(&acme, "active").await;
    let domain = h.create_domain(&acme, "acme-discovery.example").await;
    h.wait_for(
        "the domain to be set up in the cell",
        "SELECT EXISTS (SELECT 1 FROM domains WHERE id = $1::uuid AND status = 'active')",
        &domain,
    )
    .await;
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .call(
            Some(ADMIN),
            "PUT",
            &format!("/v1/tenants/{acme}/branding"),
            Some("discovery-branding"),
            Some(version),
            Some(json!({"primaryColor": "#0a7cff"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // By address or by domain, in any case, without credentials.
    for query in [
        "email=alice%40Acme-Discovery.example",
        "domain=acme-discovery.example.",
    ] {
        let (status, cache, body) = discover(&h, query).await;
        assert_eq!(status, StatusCode::OK, "{query}: {body}");
        assert_eq!(cache.as_deref(), Some("public, max-age=60"));
        let data = &body["data"];
        assert_eq!(data["domain"], "acme-discovery.example");
        assert_eq!(
            data["serverUrl"],
            "https://discovery-acme.mail.example.test"
        );
        assert_eq!(
            data["sessionUrl"],
            "https://discovery-acme.mail.example.test/.well-known/jmap"
        );
        assert_eq!(data["tenant"]["displayName"], "discovery-acme");
        assert_eq!(data["branding"]["primaryColor"], "#0a7cff");
        assert!(data.get("tenantId").is_none() && data.get("status").is_none());
    }

    // A domain verified but not yet in the cell, an unknown one and a
    // suspended tenant all get the same answer.
    h.create_domain(&acme, "pending-discovery.example").await;
    h.wait_idle(&acme).await;
    sqlx::query("UPDATE domains SET status = 'verified' WHERE name = 'pending-discovery.example'")
        .execute(&h.pool)
        .await
        .unwrap();
    let (status, _, pending) = discover(&h, "domain=pending-discovery.example").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, cache, unknown) = discover(&h, "domain=nobody.example").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(cache.as_deref(), Some("public, max-age=60"));
    assert_eq!(pending, unknown);

    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("/v1/tenants/{acme}/suspend"),
            Some("discovery-suspend"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    h.wait_tenant(&acme, "suspended").await;
    let (status, _, suspended) = discover(&h, "domain=acme-discovery.example").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(suspended, unknown);

    // Malformed queries.
    for query in [
        "",
        "domain=a.example&email=b%40b.example",
        "email=no-at-sign",
        "domain=not_a_domain",
        "domain=a.example&tenant=x",
    ] {
        let (status, _, _) = discover(&h, query).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }
    worker.abort();
}

/// A SCIM request with a bearer token, as an identity provider sends it.
async fn scim(
    h: &Harness,
    token: Option<&str>,
    method: &str,
    uri: &str,
    if_match: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header("authorization", format!("Bearer {token}"));
    }
    if let Some(tag) = if_match {
        builder = builder.header("if-match", tag);
    }
    let body = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/scim+json");
            Body::from(serde_json::to_vec(&value).unwrap())
        }
        None => Body::empty(),
    };
    let response = h
        .app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        headers,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn mailbox_status(h: &Harness, id: &str) -> String {
    sqlx::query_scalar("SELECT status FROM mailboxes WHERE id = $1::uuid")
        .bind(id)
        .fetch_one(&h.pool)
        .await
        .unwrap()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn scim_provisions_mailboxes_from_an_identity_provider() {
    let h = Harness::new().await;
    let worker = h.spawn_worker("scim");
    let acme = h.create_tenant("tenant-scim-acme", "scim-acme").await;
    let beta = h.create_tenant("tenant-scim-beta", "scim-beta").await;
    h.wait_tenant(&acme, "active").await;
    h.wait_tenant(&beta, "active").await;
    let domain = h.create_domain(&acme, "acme-scim.example").await;
    h.wait_for(
        "the domain to be set up",
        "SELECT EXISTS (SELECT 1 FROM domains WHERE id = $1::uuid AND status = 'active')",
        &domain,
    )
    .await;

    // Tokens: tenant administrators only; shown once, again on a replay.
    let tokens = format!("/v1/tenants/{acme}/scim-tokens");
    let (status, _) = h
        .call(Some(BETA_AUDITOR), "GET", &tokens, None, None, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let request = json!({"description": "Okta", "expiresInDays": 30});
    let (status, created) = h
        .admin("POST", &tokens, Some("scim-token-1"), Some(request.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let token = created["token"].as_str().unwrap().to_owned();
    let token_id = created["data"]["id"].as_str().unwrap().to_owned();
    assert!(token.starts_with("scim_"));
    assert_eq!(
        created["meta"]["scimBaseUrl"],
        format!("/scim/v2/tenants/{acme}")
    );
    let (_, replay) = h
        .admin("POST", &tokens, Some("scim-token-1"), Some(request))
        .await;
    assert_eq!(replay["token"], created["token"]);
    let (_, listed) = h.admin("GET", &tokens, None, None).await;
    assert_eq!(listed["data"].as_array().unwrap().len(), 1);
    assert!(listed["data"][0].get("token").is_none());
    assert!(
        !listed.to_string().contains(&token),
        "the list never shows tokens"
    );
    let (status, _) = h
        .admin(
            "POST",
            &tokens,
            Some("scim-token-bad"),
            Some(json!({"description": "x", "expiresInDays": 0})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let base = format!("/scim/v2/tenants/{acme}");
    let t = Some(token.as_str());

    // Authentication: one 401 for every failure.
    for (bearer, uri) in [
        (None, format!("{base}/Users")),
        (Some("scim_nope"), format!("{base}/Users")),
        (t, format!("/scim/v2/tenants/{beta}/Users")),
        (t, "/scim/v2/tenants/not-a-uuid/Users".to_owned()),
    ] {
        let (status, headers, body) = scim(&h, bearer, "GET", &uri, None, None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri}");
        assert!(headers.get("www-authenticate").is_some());
        assert_eq!(
            body["schemas"][0],
            "urn:ietf:params:scim:api:messages:2.0:Error"
        );
        assert_eq!(body["status"], "401");
    }
    let mut tampered = token.clone();
    tampered.pop();
    tampered.push(if token.ends_with('0') { '1' } else { '0' });
    let (status, _, _) = scim(
        &h,
        Some(&tampered),
        "GET",
        &format!("{base}/Users"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Discovery.
    let (status, headers, config) = scim(
        &h,
        t,
        "GET",
        &format!("{base}/ServiceProviderConfig"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "application/scim+json");
    assert_eq!(config["patch"]["supported"], true);
    assert_eq!(config["bulk"]["supported"], false);
    let (_, _, types) = scim(&h, t, "GET", &format!("{base}/ResourceTypes"), None, None).await;
    assert_eq!(types["Resources"][0]["endpoint"], "/Users");
    let (status, _, _) = scim(
        &h,
        t,
        "GET",
        &format!("{base}/Schemas/urn:ietf:params:scim:schemas:core:2.0:User"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Create.
    let alice = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": "Alice@Acme-Scim.example",
        "externalId": "ext-alice",
        "name": {"givenName": "Alice", "familyName": "Liddell"},
        "active": true,
        "title": "ignored",
        "emails": [{"value": "Alice@Acme-Scim.example", "primary": true}]
    });
    let (status, headers, user) = scim(
        &h,
        t,
        "POST",
        &format!("{base}/Users"),
        None,
        Some(alice.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{user}");
    let alice_id = user["id"].as_str().unwrap().to_owned();
    assert_eq!(user["userName"], "alice@acme-scim.example");
    assert_eq!(user["displayName"], "Alice Liddell");
    assert_eq!(user["active"], true);
    assert_eq!(user["externalId"], "ext-alice");
    assert!(user.get("password").is_none());
    assert_eq!(
        headers["location"],
        format!("{base}/Users/{alice_id}").as_str()
    );
    assert_eq!(headers["etag"], user["meta"]["version"].as_str().unwrap());
    h.wait_mailbox(&alice_id, "active").await;
    let actor: String = sqlx::query_scalar(
        "SELECT actor_id FROM audit_events WHERE action = 'mailbox.created' AND resource_id = $1",
    )
    .bind(&alice_id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(actor, format!("scim:{token_id}"));

    for (body, expected, scim_type) in [
        (alice.clone(), StatusCode::CONFLICT, "uniqueness"),
        (
            json!({"userName": "other@acme-scim.example", "externalId": "ext-alice"}),
            StatusCode::CONFLICT,
            "uniqueness",
        ),
        (
            json!({"userName": "x@elsewhere.example"}),
            StatusCode::BAD_REQUEST,
            "invalidValue",
        ),
        (
            json!({"userName": "no-at-sign"}),
            StatusCode::BAD_REQUEST,
            "invalidValue",
        ),
        (
            json!({"userName": "weak@acme-scim.example", "password": "short"}),
            StatusCode::BAD_REQUEST,
            "invalidValue",
        ),
        (
            json!({"externalId": "x"}),
            StatusCode::BAD_REQUEST,
            "invalidValue",
        ),
    ] {
        let (status, _, error) = scim(
            &h,
            t,
            "POST",
            &format!("{base}/Users"),
            None,
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, expected, "{body}: {error}");
        assert_eq!(error["scimType"], scim_type, "{body}");
    }

    // Lookups and paging.
    let (status, _, bob) = scim(
        &h,
        t,
        "POST",
        &format!("{base}/Users"),
        None,
        Some(json!({"userName": "bob@acme-scim.example", "displayName": "Bob"})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let bob_id = bob["id"].as_str().unwrap().to_owned();
    h.wait_idle(&acme).await;
    for (filter, total) in [
        ("userName eq \"ALICE@acme-scim.example\"", 1),
        ("externalId eq \"ext-alice\"", 1),
        (
            "emails[type eq \"work\"].value eq \"bob@acme-scim.example\"",
            1,
        ),
        ("active eq true", 2),
        ("userName eq \"nobody@acme-scim.example\"", 0),
        ("id eq \"not-a-uuid\"", 0),
    ] {
        let uri = format!("{base}/Users?filter={}", urlencode(filter));
        let (status, _, list) = scim(&h, t, "GET", &uri, None, None).await;
        assert_eq!(status, StatusCode::OK, "{filter}");
        assert_eq!(list["totalResults"], total, "{filter}: {list}");
        assert_eq!(
            list["schemas"][0],
            "urn:ietf:params:scim:api:messages:2.0:ListResponse"
        );
    }
    let (_, _, page) = scim(
        &h,
        t,
        "GET",
        &format!("{base}/Users?startIndex=2&count=1"),
        None,
        None,
    )
    .await;
    assert_eq!(page["totalResults"], 2);
    assert_eq!(page["startIndex"], 2);
    assert_eq!(page["Resources"].as_array().unwrap().len(), 1);
    assert_eq!(page["Resources"][0]["id"], bob_id.as_str());
    let (status, _, error) = scim(
        &h,
        t,
        "GET",
        &format!("{base}/Users?filter={}", urlencode("title co \"x\"")),
        None,
        None,
    )
    .await;
    assert_eq!(
        (status, error["scimType"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalidFilter"))
    );
    // Another tenant's mailbox is not reachable by id.
    let (status, _, _) = scim(
        &h,
        t,
        "GET",
        &format!("{base}/Users/{}", Uuid::now_v7()),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // PATCH, as Entra ID sends it: disable and rename.
    let alice_uri = format!("{base}/Users/{alice_id}");
    let (status, _, patched) = scim(
        &h,
        t,
        "PATCH",
        &alice_uri,
        None,
        Some(json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "Replace", "path": "active", "value": "False"},
                {"op": "Replace", "path": "displayName", "value": "Alice L."},
                {"op": "Add", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", "value": "R&D"}
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{patched}");
    assert_eq!(patched["active"], false);
    assert_eq!(patched["displayName"], "Alice L.");
    assert_eq!(mailbox_status(&h, &alice_id).await, "disabled");
    h.wait_idle(&acme).await;
    let audited: Vec<String> =
        sqlx::query_scalar("SELECT action FROM audit_events WHERE resource_id = $1")
            .bind(&alice_id)
            .fetch_all(&h.pool)
            .await
            .unwrap();
    for action in ["mailbox.updated", "mailbox.disabled"] {
        assert!(
            audited.iter().any(|a| a == action),
            "{action} in {audited:?}"
        );
    }
    // Display name and disable both reached the cell (payloads are cleared
    // once a job is done).
    let applied: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE resource_id = $1::uuid
         AND kind = 'update_mailbox' AND status = 'succeeded'",
    )
    .bind(&alice_id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(applied, 2);

    // PUT replaces: the externalId goes, active comes back; a stale ETag or
    // a new userName is refused.
    let (_, _, current) = scim(&h, t, "GET", &alice_uri, None, None).await;
    let tag = current["meta"]["version"].as_str().unwrap().to_owned();
    let (status, _, _) = scim(
        &h,
        t,
        "PUT",
        &alice_uri,
        Some("W/\"1\""),
        Some(json!({"userName": "alice@acme-scim.example", "active": true})),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, _, error) = scim(
        &h,
        t,
        "PUT",
        &alice_uri,
        Some(&tag),
        Some(json!({"userName": "alicia@acme-scim.example", "active": true})),
    )
    .await;
    assert_eq!(
        (status, error["scimType"].as_str()),
        (StatusCode::BAD_REQUEST, Some("mutability"))
    );
    let (status, _, replaced) = scim(
        &h,
        t,
        "PUT",
        &alice_uri,
        Some(&tag),
        Some(json!({"userName": "alice@acme-scim.example", "displayName": "Alice", "active": true, "password": "N3w-Secret-Passw0rd!"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    assert_eq!(replaced["active"], true);
    assert!(replaced.get("externalId").is_none() && replaced.get("name").is_none());
    assert_eq!(mailbox_status(&h, &alice_id).await, "active");

    // Created inactive, and changed while still being provisioned: the last
    // change wins once the jobs ran.
    let (status, _, carol) = scim(
        &h,
        t,
        "POST",
        &format!("{base}/Users"),
        None,
        Some(json!({"userName": "carol@acme-scim.example", "active": false})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(carol["active"], false, "reads back as made");
    let carol_id = carol["id"].as_str().unwrap().to_owned();
    let (_, _, dave) = scim(
        &h,
        t,
        "POST",
        &format!("{base}/Users"),
        None,
        Some(json!({"userName": "dave@acme-scim.example"})),
    )
    .await;
    let dave_id = dave["id"].as_str().unwrap().to_owned();
    for value in [false, true, false] {
        let (status, _, body) = scim(
            &h,
            t,
            "PATCH",
            &format!("{base}/Users/{dave_id}"),
            None,
            Some(json!({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{"op": "replace", "value": {"active": value}}]})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["active"], value);
    }
    // Deleted before it reached the cell.
    let (_, _, erin) = scim(
        &h,
        t,
        "POST",
        &format!("{base}/Users"),
        None,
        Some(json!({"userName": "erin@acme-scim.example"})),
    )
    .await;
    let erin_id = erin["id"].as_str().unwrap().to_owned();
    let (status, _, _) = scim(
        &h,
        t,
        "DELETE",
        &format!("{base}/Users/{erin_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    h.wait_idle(&acme).await;
    assert_eq!(mailbox_status(&h, &carol_id).await, "disabled");
    assert_eq!(mailbox_status(&h, &dave_id).await, "disabled");
    assert_eq!(mailbox_status(&h, &erin_id).await, "deleted");
    let failed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE tenant_id = $1::uuid AND status = 'failed'",
    )
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(failed, 0);

    // Delete.
    let (status, _, _) = scim(
        &h,
        t,
        "DELETE",
        &format!("{base}/Users/{bob_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = scim(&h, t, "GET", &format!("{base}/Users/{bob_id}"), None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    h.wait_mailbox(&bob_id, "deleted").await;

    // Revoking ends the token at once, and a replay no longer shows it.
    let version = listed["data"][0]["version"].as_i64().unwrap();
    let (status, _) = h
        .admin_with_version(
            "DELETE",
            &format!("{tokens}/{token_id}"),
            "scim-revoke",
            version,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = scim(&h, t, "GET", &format!("{base}/Users"), None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (_, replay) = h
        .admin(
            "POST",
            &tokens,
            Some("scim-token-1"),
            Some(json!({"description": "Okta", "expiresInDays": 30})),
        )
        .await;
    assert!(replay.get("token").is_none());
    worker.abort();
}

fn urlencode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn tenant_sso_reaches_the_cell_and_login_discovery() {
    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let worker = h.spawn_worker("sso-worker");
    let acme = h.create_tenant("tenant-sso-acme", "sso-acme").await;
    h.bind("oidc|acme-admin", &acme, "tenant_admin").await;
    h.bind("oidc|acme-operator", &acme, "tenant_operator").await;
    h.wait_tenant(&acme, "active").await;
    let domain = h.create_domain(&acme, "acme-sso.example").await;
    h.wait_for(
        "the domain to be set up in the cell",
        "SELECT EXISTS (SELECT 1 FROM domains WHERE id = $1::uuid AND status = 'active')",
        &domain,
    )
    .await;
    let uri = format!("/v1/tenants/{acme}/sso");
    let applied = |generation: i64| {
        let h = &h;
        let acme = acme.clone();
        async move {
            h.wait_for(
                "the SSO configuration to be applied",
                &format!(
                    "SELECT EXISTS (SELECT 1 FROM tenants WHERE id = $1::uuid AND sso_applied_generation >= {generation})"
                ),
                &acme,
            )
            .await;
        }
    };

    // Off by default; readable by operators, changed by administrators.
    let (status, body) = h
        .call(Some(ACME_OPERATOR), "GET", &uri, None, None, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["config"]["enabled"], false);
    assert_eq!(body["data"]["config"]["usernameClaim"], "email");
    assert_eq!(body["data"]["generation"], 0);
    assert_eq!(body["data"]["applied"], true);
    let (_, _, found) = discover(&h, "domain=acme-sso.example").await;
    assert_eq!(found["data"]["sso"], Value::Null);

    let enable = json!({
        "enabled": true,
        "issuerUrl": "https://login.acme.example/tenant/v2.0",
        "clientId": "starmail-mail",
        "audiences": ["api://starmail"],
    });
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .call(
            Some(ACME_OPERATOR),
            "PUT",
            &uri,
            Some("sso-op"),
            Some(version),
            Some(enable.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &uri,
            Some("sso-nover"),
            None,
            Some(enable.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    for (key, bad) in [
        (
            "sso-http",
            json!({"enabled": true, "issuerUrl": "http://login.acme.example", "clientId": "c"}),
        ),
        (
            "sso-noclient",
            json!({"enabled": true, "issuerUrl": "https://login.acme.example"}),
        ),
        (
            "sso-unknown",
            json!({"enabled": false, "issuer": "https://login.acme.example"}),
        ),
    ] {
        let (status, body) = h
            .call(
                Some(ACME_ADMIN),
                "PUT",
                &uri,
                Some(key),
                Some(version),
                Some(bad),
            )
            .await;
        assert!(status.is_client_error(), "{key}: {status} {body}");
    }

    // A disabled draft never reaches the cell.
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &uri,
            Some("sso-draft"),
            Some(version),
            Some(json!({"enabled": false, "issuerUrl": "https://login.acme.example/tenant/v2.0"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["meta"]["jobId"].is_null());
    assert_eq!(body["data"]["generation"], 0);
    assert_eq!(
        body["data"]["config"]["issuerUrl"],
        "https://login.acme.example/tenant/v2.0"
    );

    // Enabling it queues apply_sso; discovery names the provider once the
    // cell runs it.
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &uri,
            Some("sso-on"),
            Some(version),
            Some(enable.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["generation"], 1);
    assert!(body["meta"]["jobId"].is_string());
    let (status, replay) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &uri,
            Some("sso-on"),
            Some(version),
            Some(enable.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(replay["meta"], body["meta"]);
    applied(1).await;
    let (_, body) = h
        .call(Some(ACME_ADMIN), "GET", &uri, None, None, None)
        .await;
    assert_eq!(body["data"]["applied"], true);
    assert_eq!(body["data"]["applyStatus"], "applied");
    assert_eq!(
        body["data"]["config"]["audiences"],
        json!(["api://starmail"])
    );
    let (status, _, found) = discover(&h, "email=alice%40acme-sso.example").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        found["data"]["sso"],
        json!({"issuer": "https://login.acme.example/tenant/v2.0", "clientId": "starmail-mail"})
    );
    let event: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_events WHERE tenant_id = $1::uuid AND action = 'tenant.sso_applied' ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(event["generation"], 1);
    assert_eq!(event["enabled"], true);
    let updated: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid AND action = 'tenant.sso_updated'",
    )
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(updated, 2);

    // Mailbox passwords are not used under SSO.
    let (status, mailbox) = h.create_mailbox(&acme, &domain, "alice").await;
    assert_eq!(status, StatusCode::CREATED, "{mailbox}");
    let alice = mailbox["data"]["id"].as_str().unwrap().to_owned();
    h.wait_for(
        "alice to be provisioned",
        "SELECT EXISTS (SELECT 1 FROM mailboxes WHERE id = $1::uuid AND status = 'active')",
        &alice,
    )
    .await;
    let alice_uri = format!("/v1/tenants/{acme}/mailboxes/{alice}");
    let version = h.version(&alice_uri).await;
    let (status, body) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("{alice_uri}/rotate-credentials"),
            Some("sso-rotate"),
            Some(version),
            Some(json!({"password": "An0ther-Secret-Passw0rd!"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "sso_enabled");

    // Reconciliation runs for cells with SSO; a run that finds nothing
    // unknown leaves no job behind.
    assert_eq!(
        h.worker("sso-scheduler")
            .schedule_reconciliation()
            .await
            .unwrap(),
        1
    );
    h.wait_idle(&acme).await;
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE tenant_id = $1::uuid AND kind = 'reconcile_accounts'",
    )
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(left, 0);

    // A suspended tenant gets a change when it is resumed.
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .admin_with_version(
            "POST",
            &format!("/v1/tenants/{acme}/suspend"),
            "sso-suspend",
            version,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    h.wait_tenant(&acme, "suspended").await;
    h.wait_idle(&acme).await;
    assert_eq!(
        h.worker("sso-scheduler")
            .schedule_reconciliation()
            .await
            .unwrap(),
        0
    );
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &uri,
            Some("sso-off"),
            Some(version),
            Some(json!({"enabled": false})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["meta"]["jobId"].is_null());
    assert_eq!(body["data"]["generation"], 2);
    assert_eq!(body["data"]["applied"], false);
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .admin_with_version(
            "POST",
            &format!("/v1/tenants/{acme}/resume"),
            "sso-resume",
            version,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    applied(2).await;
    h.wait_tenant(&acme, "active").await;
    let (_, _, found) = discover(&h, "domain=acme-sso.example").await;
    assert_eq!(found["data"]["sso"], Value::Null);
    worker.abort();
}

/// The audit actions recorded for a tenant, oldest first.
async fn audit_actions(h: &Harness, tenant: &str) -> Vec<(String, Value)> {
    sqlx::query_as(
        "SELECT action, metadata FROM audit_events WHERE tenant_id = $1::uuid ORDER BY id",
    )
    .bind(tenant)
    .fetch_all(&h.pool)
    .await
    .unwrap()
}

/// Phase 5: encrypted backups with retention, restores with a safety
/// backup, and legal holds that stop every destructive path.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn backups_restores_and_legal_holds() {
    use starmail_control_plane::backup::BackupStore;

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let root =
        std::env::temp_dir().join(format!("starmail-it-backups-{}", Uuid::now_v7().simple()));
    let store = BackupStore::new(&root);
    let sweeper = h
        .worker("backup-sweeper")
        .with_backup_store(Some(store.clone()));
    let worker = {
        let worker = h
            .worker("backup-worker")
            .with_backup_store(Some(store.clone()));
        tokio::spawn(async move {
            let _ = worker.run().await;
        })
    };
    let acme = h.create_tenant("tenant-backup-acme", "backup-acme").await;
    h.bind("oidc|acme-admin", &acme, "tenant_admin").await;
    h.bind("oidc|acme-operator", &acme, "tenant_operator").await;
    h.bind("oidc|beta-auditor", &acme, "tenant_auditor").await;
    h.wait_tenant(&acme, "active").await;
    let domain = h.create_domain(&acme, "backup-acme.example").await;
    h.wait_for(
        "the domain to be active",
        "SELECT EXISTS (SELECT 1 FROM domains WHERE id = $1::uuid AND status = 'active')",
        &domain,
    )
    .await;
    let (status, body) = h.create_mailbox(&acme, &domain, "alice").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let alice = body["data"]["id"].as_str().unwrap().to_owned();
    h.wait_mailbox(&alice, "active").await;
    h.wait_idle(&acme).await;

    // Policy: defaults, bounds, If-Match, tenant administrators only.
    let policy_uri = format!("/v1/tenants/{acme}/backup-policy");
    let (status, body) = h
        .call(Some(BETA_AUDITOR), "GET", &policy_uri, None, None, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["policy"],
        json!({"enabled": false, "intervalHours": 24, "retentionDays": 30})
    );
    assert_eq!(body["data"]["legalHold"], false);
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .call(
            Some(ACME_OPERATOR),
            "PUT",
            &policy_uri,
            Some("policy-operator"),
            Some(version),
            Some(json!({"retentionDays": 7})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &policy_uri,
            Some("policy-bad"),
            Some(version),
            Some(json!({"intervalHours": 0})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &policy_uri,
            Some("policy-no-version"),
            None,
            Some(json!({"retentionDays": 7})),
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &policy_uri,
            Some("policy-7-days"),
            Some(version),
            Some(json!({"retentionDays": 7})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["policy"]["retentionDays"], 7);

    // A manual backup: encrypted on disk, digest recorded, 7-day retention.
    let backups_uri = format!("/v1/tenants/{acme}/backups");
    let (status, _) = h
        .call(
            Some(ACME_OPERATOR),
            "POST",
            &backups_uri,
            Some("backup-op"),
            None,
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "operators cannot take backups"
    );
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &backups_uri,
            Some("backup-1"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["data"]["status"], "pending");
    assert_eq!(body["data"]["trigger"], "manual");
    assert!(body["data"].get("sealedKey").is_none());
    let first = body["data"]["id"].as_str().unwrap().to_owned();
    let (status, replay) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &backups_uri,
            Some("backup-1"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(replay["data"]["id"], first.as_str(), "idempotent replay");
    let completed =
        "SELECT EXISTS (SELECT 1 FROM backups WHERE id = $1::uuid AND status = 'completed')";
    h.wait_for("the backup to complete", completed, &first)
        .await;
    let (status, body) = h
        .call(
            Some(BETA_AUDITOR),
            "GET",
            &format!("{backups_uri}/{first}"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let backup = &body["data"];
    assert_eq!(backup["status"], "completed");
    assert_eq!(backup["sha256"].as_str().unwrap().len(), 64);
    let completed_at: chrono::DateTime<chrono::Utc> =
        serde_json::from_value(backup["completedAt"].clone()).unwrap();
    let expires_at: chrono::DateTime<chrono::Utc> =
        serde_json::from_value(backup["expiresAt"].clone()).unwrap();
    assert_eq!((expires_at - completed_at).num_days(), 7);
    let (storage_key, sealed): (String, String) =
        sqlx::query_as("SELECT storage_key, sealed_key FROM backups WHERE id = $1::uuid")
            .bind(&first)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    let file = std::fs::read(root.join(&storage_key)).unwrap();
    assert!(file.starts_with(b"STARMAIL-BACKUP\x01"));
    assert!(
        !String::from_utf8_lossy(&file).contains("mock cell data"),
        "the archive is encrypted"
    );
    assert!(sealed.starts_with("t2.1."), "under the tenant's data key");
    assert_eq!(backup["location"], "local");
    assert_eq!(backup["online"], false, "a stopped-cell copy");
    assert!(
        store
            .stage(
                starmail_control_plane::backup::Location::Local,
                &storage_key,
                backup["sha256"].as_str().unwrap()
            )
            .await
            .unwrap()
            .is_some(),
        "the recorded digest matches the file"
    );

    // Legal holds: auditors see them, operators cannot place them.
    let holds_uri = format!("/v1/tenants/{acme}/legal-holds");
    let (status, _) = h
        .call(
            Some(ACME_OPERATOR),
            "POST",
            &holds_uri,
            Some("hold-op"),
            None,
            Some(json!({"reason": "Litigation"})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &holds_uri,
            Some("hold-tenant"),
            None,
            Some(json!({"reason": "  Litigation with Initech  ", "caseReference": "CASE-42"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let tenant_hold = body["data"]["id"].as_str().unwrap().to_owned();
    assert_eq!(body["data"]["reason"], "Litigation with Initech");
    assert_eq!(body["data"]["placedByPlatform"], false);
    assert!(
        body["meta"]["jobId"].is_string(),
        "the cell stops purging Trash"
    );
    h.wait_idle(&acme).await;
    let purge: Vec<Value> = audit_actions(&h, &acme)
        .await
        .into_iter()
        .filter(|(action, _)| action == "tenant.mail_policy_applied")
        .map(|(_, metadata)| metadata["trashPurge"].clone())
        .collect();
    assert_eq!(purge.last(), Some(&json!(false)), "{purge:?}");
    let (status, body) = h
        .call(Some(BETA_AUDITOR), "GET", &holds_uri, None, None, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["meta"]["active"], true);
    let (status, _) = h
        .call(Some(ACME_OPERATOR), "GET", &holds_uri, None, None, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "holds may be confidential");

    // Every destructive path is refused while the hold is active.
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "DELETE",
            &format!("{backups_uri}/{first}"),
            Some("delete-held"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "legal_hold_active", "{body}");
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &format!("{backups_uri}/{first}/restore"),
            Some("restore-held"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = h
        .admin_with_version(
            "DELETE",
            &format!("/v1/tenants/{acme}"),
            "delete-tenant-held",
            version,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "legal_hold_active");
    let alice_version = h
        .version(&format!("/v1/tenants/{acme}/mailboxes/{alice}"))
        .await;
    let (status, body) = h
        .admin_with_version(
            "DELETE",
            &format!("/v1/tenants/{acme}/mailboxes/{alice}"),
            "delete-alice-held",
            alice_version,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    // Nor does the backup expire.
    sqlx::query("UPDATE backups SET expires_at = now() - interval '1 minute' WHERE id = $1::uuid")
        .bind(&first)
        .execute(&h.pool)
        .await
        .unwrap();
    assert_eq!(sweeper.sweep_backups().await.unwrap(), 0);

    // A platform administrator's hold only a platform administrator releases.
    let (status, body) = h
        .admin(
            "POST",
            &holds_uri,
            Some("hold-alice"),
            Some(json!({"reason": "Regulator inquiry", "mailboxId": alice})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(
        body["meta"]["jobId"].is_null(),
        "already held: nothing to apply"
    );
    let alice_hold = body["data"]["id"].as_str().unwrap().to_owned();
    let release = json!({"reason": "Inquiry closed"});
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &format!("{holds_uri}/{alice_hold}/release"),
            Some("release-alice-tenant"),
            None,
            Some(release.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = h
        .admin(
            "POST",
            &format!("{holds_uri}/{alice_hold}/release"),
            Some("release-alice"),
            Some(release.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["data"]["releasedAt"].is_string());
    let (status, body) = h
        .admin(
            "POST",
            &format!("{holds_uri}/{alice_hold}/release"),
            Some("release-alice-again"),
            Some(release.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // Releasing the last hold lets Trash be purged and backups expire.
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &format!("{holds_uri}/{tenant_hold}/release"),
            Some("release-tenant"),
            None,
            Some(json!({"reason": "Case settled"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["meta"]["jobId"].is_string());
    h.wait_idle(&acme).await;
    let purge: Vec<Value> = audit_actions(&h, &acme)
        .await
        .into_iter()
        .filter(|(action, _)| action == "tenant.mail_policy_applied")
        .map(|(_, metadata)| metadata["trashPurge"].clone())
        .collect();
    assert_eq!(purge.last(), Some(&json!(true)), "{purge:?}");
    assert_eq!(sweeper.sweep_backups().await.unwrap(), 1);
    let (status, key, path): (String, Option<String>, Option<String>) =
        sqlx::query_as("SELECT status, sealed_key, storage_key FROM backups WHERE id = $1::uuid")
            .bind(&first)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(status, "deleted");
    assert_eq!(key, None, "the key is erased");
    assert_eq!(path, None, "the file is removed");
    assert!(!root.join(&storage_key).exists());

    // Restore: needs If-Match, takes a safety backup, converges the cell.
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &backups_uri,
            Some("backup-2"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let second = body["data"]["id"].as_str().unwrap().to_owned();
    h.wait_for("the second backup", completed, &second).await;
    let restore_uri = format!("{backups_uri}/{second}/restore");
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &restore_uri,
            Some("restore-nv"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            &restore_uri,
            Some("restore-2"),
            Some(version),
            Some(json!({"safetyBackup": true})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["meta"]["version"], version + 1);
    h.wait_idle(&acme).await;
    let restored = audit_actions(&h, &acme)
        .await
        .into_iter()
        .find(|(action, _)| action == "tenant.restored")
        .map(|(_, metadata)| metadata)
        .expect("the restore is audited");
    assert_eq!(restored["backupId"], second.as_str());
    let safety = restored["safetyBackupId"].as_str().unwrap().to_owned();
    assert!(restored["restoredBytes"].as_u64().unwrap() > 0);
    let (trigger, safety_status): (String, String) =
        sqlx::query_as("SELECT trigger, status FROM backups WHERE id = $1::uuid")
            .bind(&safety)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(
        (trigger.as_str(), safety_status.as_str()),
        ("pre_restore", "completed")
    );
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "GET",
            &format!("{backups_uri}/{second}"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["data"]["restoredAt"].is_string(), "{body}");
    assert_eq!(h.version(&format!("/v1/tenants/{acme}")).await, version + 1);

    // Deleting a backup erases its key at once; the sweep removes the file.
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "DELETE",
            &format!("{backups_uri}/{safety}"),
            Some("delete-safety"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["status"], "deleted");
    assert_eq!(body["data"]["deletedBy"], "oidc|acme-admin");
    let erased: Option<String> =
        sqlx::query_scalar("SELECT sealed_key FROM backups WHERE id = $1::uuid")
            .bind(&safety)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(erased, None);
    sweeper.sweep_backups().await.unwrap();
    let (status, body) = h
        .call(Some(BETA_AUDITOR), "GET", &backups_uri, None, None, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let listed: Vec<&str> = body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|backup| backup["id"].as_str().unwrap())
        .collect();
    assert_eq!(listed, [second.as_str()], "deleted backups are hidden");
    let (_, body) = h
        .call(
            Some(BETA_AUDITOR),
            "GET",
            &format!("{backups_uri}?includeDeleted=true"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(body["data"].as_array().unwrap().len(), 3);

    // Schedule: due once the interval since the last backup has passed.
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &policy_uri,
            Some("policy-scheduled"),
            Some(version),
            Some(json!({"enabled": true, "intervalHours": 1, "retentionDays": 7})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        sweeper.schedule_backups().await.unwrap(),
        0,
        "a backup is recent"
    );
    sqlx::query(
        "UPDATE backups SET created_at = now() - interval '2 hours' WHERE tenant_id = $1::uuid",
    )
    .bind(&acme)
    .execute(&h.pool)
    .await
    .unwrap();
    assert_eq!(sweeper.schedule_backups().await.unwrap(), 1);
    assert_eq!(
        sweeper.schedule_backups().await.unwrap(),
        0,
        "one at a time"
    );
    h.wait_for(
        "the scheduled backup",
        "SELECT EXISTS (SELECT 1 FROM backups WHERE tenant_id = $1::uuid AND trigger = 'scheduled' AND status = 'completed')",
        &acme,
    )
    .await;

    // Deleting the tenant erases every backup.
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, body) = h
        .admin_with_version(
            "DELETE",
            &format!("/v1/tenants/{acme}"),
            "delete-acme",
            version,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    h.wait_tenant(&acme, "deleted").await;
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM backups WHERE tenant_id = $1::uuid AND (status <> 'deleted' OR sealed_key IS NOT NULL)",
    )
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(live, 0);
    sweeper.sweep_backups().await.unwrap();
    let files = std::fs::read_dir(&root)
        .unwrap()
        .flatten()
        .filter(|entry| entry.path().is_dir())
        .flat_map(|dir| std::fs::read_dir(dir.path()).unwrap().flatten())
        .count();
    assert_eq!(files, 0, "every backup file is removed");

    worker.abort();
    let _ = std::fs::remove_dir_all(&root);
}

/// Send a request to any router and return status, headers and body.
async fn raw(
    app: &Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let body = match body {
        Some(value) => {
            builder = builder.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&value).unwrap())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn notification(alerts: Vec<Value>) -> Value {
    json!({
        "version": "4", "groupKey": "{}:{}", "truncatedAlerts": 0, "status": "firing",
        "receiver": "starmail-control-plane", "groupLabels": {}, "commonLabels": {},
        "commonAnnotations": {}, "externalURL": "http://alertmanager:9093",
        "alerts": alerts
    })
}

fn am_alert(status: &str, fingerprint: &str, labels: Value, ends_at: &str) -> Value {
    json!({
        "status": status,
        "labels": labels,
        "annotations": {"summary": format!("{fingerprint} summary"), "description": "details"},
        "startsAt": "2026-12-27T10:00:00Z",
        "endsAt": ends_at,
        "generatorURL": "http://prometheus:9090/graph",
        "fingerprint": fingerprint
    })
}

/// Phase 5: Prometheus metrics of the API, the worker and its cells, and
/// alert routing from Alertmanager to platform operators and tenants.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn metrics_and_alert_routing() {
    use starmail_control_plane::cell_metrics::MetricsServer;

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let worker = h.worker("metrics-worker").with_private_webhooks(true);
    let worker_metrics = worker.metrics();
    let worker_task = tokio::spawn(async move {
        let _ = worker.run().await;
    });
    let acme = h.create_tenant("tenant-metrics-acme", "metrics-acme").await;
    let beta = h.create_tenant("tenant-metrics-beta", "metrics-beta").await;
    h.bind("oidc|acme-operator", &acme, "tenant_operator").await;
    h.bind("oidc|beta-auditor", &beta, "tenant_auditor").await;
    h.wait_tenant(&acme, "active").await;
    h.wait_tenant(&beta, "active").await;
    let (status, body) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{acme}/webhooks"),
            Some("metrics-acme-hook"),
            Some(json!({"url": "http://127.0.0.1:9/hook", "eventTypes": ["alert.*"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, _) = h
        .admin("GET", &format!("/v1/tenants/{acme}"), None, None)
        .await;
    assert_eq!(status, StatusCode::OK);

    // API metrics: bearer token, text format, route templates, tenant gauges.
    let bearer = format!("Bearer {METRICS_TOKEN}");
    let (status, headers, _) = raw(&h.app, "GET", "/metrics", &[], None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers["www-authenticate"], "Bearer");
    let (status, _, _) = raw(
        &h.app,
        "GET",
        "/metrics",
        &[("authorization", &format!("Bearer {ADMIN}"))],
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the admin token is not the metrics token"
    );
    let (status, headers, text) = raw(
        &h.app,
        "GET",
        "/metrics",
        &[("authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        headers["content-type"],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    for expected in [
        "starmail_build_info{version=\"",
        "starmail_tenants{status=\"active\"} 2\n",
        "starmail_tenants{status=\"failed\"} 0\n",
        "starmail_http_requests_total{method=\"POST\",route=\"/v1/tenants\",status=\"201\"} 2\n",
        "starmail_http_requests_total{method=\"GET\",route=\"/v1/tenants/{tenant_id}\",status=\"200\"} 1\n",
        "starmail_http_request_duration_seconds_bucket{method=\"POST\",route=\"/v1/tenants\",le=\"+Inf\"} 2\n",
        "starmail_jobs_oldest_pending_age_seconds ",
        "starmail_webhook_deliveries_pending 0\n",
        "starmail_metrics_scrape_error 0\n",
        &format!(
            "starmail_tenant_info{{tenant=\"metrics-acme\",tenant_id=\"{acme}\",status=\"active\",plan=\"business\"}} 1\n"
        ),
        &format!("starmail_tenant_cell_ready{{tenant=\"metrics-acme\",tenant_id=\"{acme}\"}} 1\n"),
        &format!(
            "starmail_tenant_storage_limit_bytes{{tenant=\"metrics-acme\",tenant_id=\"{acme}\"}} 1099511627776\n"
        ),
        &format!(
            "starmail_tenant_backup_enabled{{tenant=\"metrics-beta\",tenant_id=\"{beta}\"}} 0\n"
        ),
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }
    assert!(
        !text.contains(&format!("/v1/tenants/{acme}")),
        "no identifiers in route labels"
    );

    // Without tokens the endpoints do not exist.
    let bare = api::router(AppState::new(
        h.pool.clone(),
        ADMIN.to_owned(),
        h.secrets.clone(),
    ));
    let (status, _, _) = raw(
        &bare,
        "GET",
        "/metrics",
        &[("authorization", &bearer)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = raw(
        &bare,
        "POST",
        "/v1/alerts/alertmanager",
        &[],
        Some(notification(vec![])),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Worker metrics, cell target discovery and the cell proxy.
    assert!(worker_metrics.jobs.get(&["provision_tenant", "succeeded"]) >= 2);
    let server = MetricsServer::new(
        h.pool.clone(),
        h.secrets.clone(),
        Provisioner::Mock,
        METRICS_TOKEN,
        worker_metrics.clone(),
        "metrics-worker",
        "default",
    )
    .unwrap()
    .router();
    let auth = [
        ("authorization", bearer.as_str()),
        ("host", "control-plane-worker:9187"),
    ];
    let (status, _, _) = raw(&server, "GET", "/metrics/targets", &[("host", "x:1")], None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, text) = raw(&server, "GET", "/metrics", &auth, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        text.contains("starmail_worker_info{worker_id=\"metrics-worker\""),
        "{text}"
    );
    assert!(
        text.contains(
            "starmail_worker_jobs_total{kind=\"provision_tenant\",outcome=\"succeeded\"}"
        ),
        "{text}"
    );
    assert!(
        text.contains("starmail_worker_job_duration_seconds_count{kind=\"provision_tenant\"}"),
        "{text}"
    );
    let (status, _, text) = raw(&server, "GET", "/metrics/targets", &auth, None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let targets: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(targets.as_array().unwrap().len(), 2, "{targets}");
    assert_eq!(targets[0]["targets"], json!(["control-plane-worker:9187"]));
    assert_eq!(targets[0]["labels"]["tenant"], "metrics-acme");
    assert_eq!(targets[0]["labels"]["tenant_id"], acme.as_str());
    assert_eq!(
        targets[0]["labels"]["__metrics_path__"],
        format!("/metrics/cells/{acme}")
    );
    let (status, _, _) = raw(
        &server,
        "GET",
        "/metrics/targets",
        &[("authorization", &bearer), ("host", "evil\"host")],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, headers, text) = raw(
        &server,
        "GET",
        &format!("/metrics/cells/{acme}"),
        &auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        headers["content-type"],
        "text/plain; version=0.0.4; charset=utf-8"
    );
    assert!(text.contains("starmail_mock_cell_up"), "{text}");
    let (status, _, _) = raw(
        &server,
        "GET",
        &format!("/metrics/cells/{}", Uuid::now_v7()),
        &auth,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(worker_metrics.cell_scrapes.get(&["ok"]), 1);
    assert_eq!(worker_metrics.cell_scrapes.get(&["unknown"]), 1);

    // Alertmanager notifications: tenant-facing, platform, invalid.
    let am = format!("Bearer {ALERTMANAGER_TOKEN}");
    let tenant_alert = |status: &str, ends_at: &str| {
        am_alert(
            status,
            "aa01",
            json!({"alertname": "StarMailTenantStorageSoftLimit", "severity": "warning",
                   "audience": "tenant", "tenant_id": acme, "tenant": "metrics-acme",
                   "instance": "control-plane-api:8088"}),
            ends_at,
        )
    };
    let platform_alert = am_alert(
        "firing",
        "bb02",
        json!({"alertname": "StarMailCellScrapeFailing", "severity": "critical", "tenant_id": acme}),
        "0001-01-01T00:00:00Z",
    );
    let invalid = am_alert(
        "firing",
        "cc03",
        json!({"severity": "critical"}),
        "0001-01-01T00:00:00Z",
    );
    let first = notification(vec![
        tenant_alert("firing", "0001-01-01T00:00:00Z"),
        platform_alert.clone(),
        invalid,
    ]);
    let (status, _, _) = raw(
        &h.app,
        "POST",
        "/v1/alerts/alertmanager",
        &[("authorization", &bearer)],
        Some(first.clone()),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "the metrics token is not the Alertmanager token"
    );
    let (status, _, text) = raw(
        &h.app,
        "POST",
        "/v1/alerts/alertmanager",
        &[("authorization", &am)],
        Some(first.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap(),
        json!({"received": 2, "rejected": 1, "transitions": 2})
    );
    // Alertmanager repeats (and HA pairs) change nothing but the count.
    let (status, _, text) = raw(
        &h.app,
        "POST",
        "/v1/alerts/alertmanager",
        &[("authorization", &am)],
        Some(first),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap()["transitions"],
        0
    );
    let (status, _, _) = raw(
        &h.app,
        "POST",
        "/v1/alerts/alertmanager",
        &[("authorization", &am)],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let firing: Vec<String> = audit_actions(&h, &acme)
        .await
        .into_iter()
        .map(|(action, _)| action)
        .filter(|action| action.starts_with("alert."))
        .collect();
    assert_eq!(
        firing,
        vec!["alert.firing"],
        "only the tenant-facing alert, once"
    );
    let platform: Vec<(String, String)> = sqlx::query_as(
        "SELECT action, actor_id FROM audit_events WHERE tenant_id IS NULL AND action LIKE 'alert.%'",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap();
    assert_eq!(
        platform,
        vec![("alert.firing".to_owned(), "alertmanager".to_owned())]
    );
    let queued: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM webhook_deliveries WHERE tenant_id = $1::uuid AND event_type = 'alert.firing'",
    )
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(queued, 1, "the tenant's webhook gets the alert");

    // Tenants see their tenant-facing alerts only, without labels.
    let tenant_alerts = format!("/v1/tenants/{acme}/alerts");
    let (status, body) = h
        .call(Some(ACME_OPERATOR), "GET", &tenant_alerts, None, None, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["meta"]["firing"], 1);
    let data = body["data"].as_array().unwrap();
    assert_eq!(data.len(), 1);
    assert_eq!(data[0]["name"], "StarMailTenantStorageSoftLimit");
    assert_eq!(data[0]["summary"], "aa01 summary");
    assert_eq!(data[0]["status"], "firing");
    assert!(
        data[0].get("labels").is_none() && data[0].get("fingerprint").is_none(),
        "{body}"
    );
    let (status, _) = h
        .call(Some(BETA_AUDITOR), "GET", &tenant_alerts, None, None, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = h
        .call(
            Some(BETA_AUDITOR),
            "GET",
            &format!("/v1/tenants/{beta}/alerts"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"], json!([]));
    let (status, _) = h
        .call(
            Some(ACME_OPERATOR),
            "GET",
            &format!("{tenant_alerts}?audience=platform"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Platform administrators see everything, labels included.
    let (status, _) = h
        .call(Some(ACME_OPERATOR), "GET", "/v1/alerts", None, None, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = h.admin("GET", "/v1/alerts?status=firing", None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["meta"]["firing"], 2);
    let all = body["data"].as_array().unwrap();
    let platform_row = all.iter().find(|a| a["fingerprint"] == "bb02").unwrap();
    assert_eq!(platform_row["audience"], "platform");
    // The tenant is named (platform administrators filter by it), but the
    // audience keeps it out of the tenant's view, audit log and webhooks.
    assert_eq!(platform_row["tenantId"], acme.as_str());
    assert_eq!(platform_row["severity"], "critical");
    assert_eq!(platform_row["labels"]["tenant_id"], acme.as_str());
    let tenant_row = all.iter().find(|a| a["fingerprint"] == "aa01").unwrap();
    assert_eq!(tenant_row["notifications"], 2);
    assert_eq!(tenant_row["tenantId"], acme.as_str());
    let (status, body) = h
        .admin("GET", "/v1/alerts?audience=tenant", None, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"].as_array().unwrap().len(), 1);
    let (status, _) = h
        .admin("GET", "/v1/alerts?status=pending", None, None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, _, text) = raw(
        &h.app,
        "GET",
        "/metrics",
        &[("authorization", &bearer)],
        None,
    )
    .await;
    assert!(
        text.contains("starmail_alerts_firing{audience=\"platform\",severity=\"critical\"} 1\n"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "starmail_tenant_alerts_firing{{tenant=\"metrics-acme\",tenant_id=\"{acme}\"}} 1\n"
        )),
        "{text}"
    );

    // Resolution is audited once; a late firing repeat cannot reopen it.
    let resolved = notification(vec![tenant_alert("resolved", "2026-12-27T10:30:00Z")]);
    let (_, _, text) = raw(
        &h.app,
        "POST",
        "/v1/alerts/alertmanager",
        &[("authorization", &am)],
        Some(resolved.clone()),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap()["transitions"],
        1,
        "{text}"
    );
    let (_, _, text) = raw(
        &h.app,
        "POST",
        "/v1/alerts/alertmanager",
        &[("authorization", &am)],
        Some(resolved),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap()["transitions"],
        0,
        "{text}"
    );
    let late = notification(vec![tenant_alert("firing", "0001-01-01T00:00:00Z")]);
    let (_, _, text) = raw(
        &h.app,
        "POST",
        "/v1/alerts/alertmanager",
        &[("authorization", &am)],
        Some(late),
    )
    .await;
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap()["transitions"],
        0,
        "{text}"
    );
    let (_, body) = h
        .call(
            Some(ACME_OPERATOR),
            "GET",
            &format!("{tenant_alerts}?status=all"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(body["meta"]["firing"], 0, "{body}");
    assert_eq!(body["data"][0]["status"], "resolved");
    assert_eq!(body["data"][0]["resolvedAt"], "2026-12-27T10:30:00Z");
    let actions: Vec<String> = audit_actions(&h, &acme)
        .await
        .into_iter()
        .map(|(action, _)| action)
        .filter(|action| action.starts_with("alert."))
        .collect();
    assert_eq!(actions, vec!["alert.firing", "alert.resolved"]);
    let (status, body) = h
        .call(
            Some(ACME_OPERATOR),
            "GET",
            &format!("{tenant_alerts}?status=firing"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"], json!([]));

    // An alert naming an unknown tenant stays a platform alert.
    let ghost = notification(vec![am_alert(
        "firing",
        "dd04",
        json!({"alertname": "X", "audience": "tenant", "tenant_id": Uuid::now_v7().to_string()}),
        "0001-01-01T00:00:00Z",
    )]);
    let (status, _, _) = raw(
        &h.app,
        "POST",
        "/v1/alerts/alertmanager",
        &[("authorization", &am)],
        Some(ghost),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (audience, tenant): (String, Option<Uuid>) =
        sqlx::query_as("SELECT audience, tenant_id FROM alerts WHERE fingerprint = 'dd04'")
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!((audience.as_str(), tenant), ("platform", None));

    // Resolved alerts are pruned after the retention period.
    sqlx::query(
        "UPDATE alerts SET resolved_at = now() - interval '91 days' WHERE fingerprint = 'aa01'",
    )
    .execute(&h.pool)
    .await
    .unwrap();
    assert_eq!(api::prune_alerts(&h.pool).await.unwrap(), 1);
    assert_eq!(api::prune_alerts(&h.pool).await.unwrap(), 0);
    worker_task.abort();
}

// ------------------------------------------------- bulk import and migration

/// A message in the fake IMAP source.
#[derive(Clone)]
struct FakeMessage {
    uid: u32,
    flags: &'static str,
}

struct FakeFolder {
    name: &'static str,
    attributes: &'static str,
    uid_validity: u32,
    messages: Vec<FakeMessage>,
}

fn fake_body(folder: &str, uid: u32) -> String {
    format!(
        "From: old@legacy.example\r\nTo: ann@import.acme.example\r\nSubject: {folder} {uid}\r\n\r\nbody of {uid}\r\n"
    )
}

/// An in-process IMAP server (no TLS): enough of RFC 3501 for the
/// migration client, recording every body it serves.
struct FakeImap {
    port: u16,
    fetched: Arc<std::sync::Mutex<Vec<(String, u32)>>>,
    logins: Arc<std::sync::atomic::AtomicUsize>,
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(TABLE[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

impl FakeImap {
    async fn start(username: &'static str, password: &'static str) -> Self {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let folders = Arc::new(vec![
            FakeFolder {
                name: "INBOX",
                attributes: "\\HasNoChildren",
                uid_validity: 11,
                messages: vec![
                    FakeMessage {
                        uid: 1,
                        flags: "\\Seen",
                    },
                    FakeMessage {
                        uid: 2,
                        flags: "\\Deleted",
                    },
                    FakeMessage {
                        uid: 3,
                        flags: "\\Flagged $Forwarded",
                    },
                ],
            },
            FakeFolder {
                name: "Sent",
                attributes: "\\HasNoChildren \\Sent",
                uid_validity: 12,
                messages: vec![FakeMessage {
                    uid: 5,
                    flags: "\\Seen",
                }],
            },
            FakeFolder {
                name: "Archive",
                attributes: "\\Noselect \\HasChildren",
                uid_validity: 13,
                messages: vec![],
            },
            FakeFolder {
                name: "Archive/2019",
                attributes: "\\HasNoChildren",
                uid_validity: 14,
                messages: vec![
                    FakeMessage { uid: 7, flags: "" },
                    FakeMessage {
                        uid: 8,
                        flags: "\\Answered",
                    },
                ],
            },
            FakeFolder {
                name: "Caf&AOk-",
                attributes: "\\HasNoChildren",
                uid_validity: 15,
                messages: vec![FakeMessage { uid: 2, flags: "" }],
            },
            FakeFolder {
                name: "Spam",
                attributes: "\\HasNoChildren \\Junk",
                uid_validity: 16,
                messages: vec![FakeMessage { uid: 1, flags: "" }],
            },
            FakeFolder {
                name: "Empty",
                attributes: "\\HasNoChildren",
                uid_validity: 17,
                messages: vec![],
            },
        ]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let fetched: Arc<std::sync::Mutex<Vec<(String, u32)>>> = Arc::default();
        let logins: Arc<std::sync::atomic::AtomicUsize> = Arc::default();
        let expected = base64_encode(format!("\0{username}\0{password}").as_bytes());
        let (fetched_log, login_count) = (fetched.clone(), logins.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let folders = folders.clone();
                let expected = expected.clone();
                let fetched = fetched_log.clone();
                let logins = login_count.clone();
                tokio::spawn(async move {
                    let (read, mut write) = stream.into_split();
                    let mut lines = BufReader::new(read);
                    let mut selected: Option<usize> = None;
                    let mut authenticated = false;
                    let _ = write.write_all(b"* OK fake IMAP ready\r\n").await;
                    loop {
                        let mut line = String::new();
                        if lines.read_line(&mut line).await.unwrap_or(0) == 0 {
                            return;
                        }
                        let line = line.trim_end();
                        let (tag, rest) = line.split_once(' ').unwrap_or((line, ""));
                        let upper = rest.to_ascii_uppercase();
                        let mut out = String::new();
                        if upper == "CAPABILITY" {
                            out.push_str("* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n");
                            out.push_str(&format!("{tag} OK done\r\n"));
                        } else if upper == "AUTHENTICATE PLAIN" {
                            let _ = write.write_all(b"+ \r\n").await;
                            let mut credentials = String::new();
                            let _ = lines.read_line(&mut credentials).await;
                            if credentials.trim_end() == expected {
                                authenticated = true;
                                logins.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                out.push_str(&format!("{tag} OK signed in\r\n"));
                            } else {
                                out.push_str(&format!(
                                    "{tag} NO [AUTHENTICATIONFAILED] invalid credentials\r\n"
                                ));
                            }
                        } else if !authenticated && upper != "LOGOUT" {
                            out.push_str(&format!("{tag} BAD sign in first\r\n"));
                        } else if upper.starts_with("LIST ") {
                            for folder in folders.iter() {
                                out.push_str(&format!(
                                    "* LIST ({}) \"/\" \"{}\"\r\n",
                                    folder.attributes, folder.name
                                ));
                            }
                            out.push_str(&format!("{tag} OK listed\r\n"));
                        } else if upper.starts_with("EXAMINE ") {
                            let name = rest[8..].trim_matches('"');
                            match folders.iter().position(|folder| folder.name == name) {
                                Some(index) => {
                                    selected = Some(index);
                                    let folder = &folders[index];
                                    out.push_str(&format!(
                                        "* {} EXISTS\r\n",
                                        folder.messages.len()
                                    ));
                                    out.push_str(&format!(
                                        "* OK [UIDVALIDITY {}] UIDs valid\r\n",
                                        folder.uid_validity
                                    ));
                                    out.push_str(&format!("{tag} OK [READ-ONLY] examined\r\n"));
                                }
                                None => out.push_str(&format!("{tag} NO no such folder\r\n")),
                            }
                        } else if upper.starts_with("UID FETCH ") {
                            let folder = &folders[selected.expect("a selected folder")];
                            let arguments = &rest[10..];
                            let (set, items) = arguments.split_once(' ').unwrap();
                            let wanted: Vec<u32> = if let Some(from) = set.strip_suffix(":*") {
                                let from: u32 = from.parse().unwrap();
                                let mut uids: Vec<u32> = folder
                                    .messages
                                    .iter()
                                    .map(|message| message.uid)
                                    .filter(|uid| *uid >= from)
                                    .collect();
                                // RFC 3501: n:* includes the last message.
                                if uids.is_empty()
                                    && let Some(last) = folder.messages.last()
                                {
                                    uids.push(last.uid);
                                }
                                uids
                            } else {
                                set.split(',')
                                    .flat_map(|part| match part.split_once(':') {
                                        Some((a, b)) => (a.parse::<u32>().unwrap()
                                            ..=b.parse::<u32>().unwrap())
                                            .collect::<Vec<_>>(),
                                        None => vec![part.parse().unwrap()],
                                    })
                                    .collect()
                            };
                            let bodies = items.to_ascii_uppercase().contains("BODY.PEEK[]");
                            for (sequence, message) in folder.messages.iter().enumerate() {
                                if !wanted.contains(&message.uid) {
                                    continue;
                                }
                                let body = fake_body(folder.name, message.uid);
                                if bodies {
                                    fetched
                                        .lock()
                                        .unwrap()
                                        .push((folder.name.to_owned(), message.uid));
                                    out.push_str(&format!(
                                        "* {} FETCH (UID {} FLAGS ({}) INTERNALDATE \"17-Jul-1996 02:44:25 -0700\" BODY[] {{{}}}\r\n{})\r\n",
                                        sequence + 1, message.uid, message.flags, body.len(), body
                                    ));
                                } else {
                                    out.push_str(&format!(
                                        "* {} FETCH (UID {} FLAGS ({}) RFC822.SIZE {})\r\n",
                                        sequence + 1,
                                        message.uid,
                                        message.flags,
                                        body.len()
                                    ));
                                }
                            }
                            // An unsolicited update from another session.
                            out.push_str("* 1 FETCH (FLAGS (\\Seen))\r\n");
                            out.push_str(&format!("{tag} OK fetched\r\n"));
                        } else if upper == "LOGOUT" {
                            let _ = write
                                .write_all(format!("* BYE\r\n{tag} OK bye\r\n").as_bytes())
                                .await;
                            return;
                        } else {
                            out.push_str(&format!("{tag} BAD unknown command\r\n"));
                        }
                        if write.write_all(out.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Self {
            port,
            fetched,
            logins,
        }
    }
}

async fn send_csv(
    h: &Harness,
    token: &str,
    uri: &str,
    key: Option<&str>,
    body: &str,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "text/csv; charset=utf-8");
    if let Some(key) = key {
        builder = builder.header("idempotency-key", key);
    }
    let response = h
        .app
        .clone()
        .oneshot(builder.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn migration(h: &Harness, tenant: &str, id: &str) -> Value {
    let (status, body) = h
        .admin(
            "GET",
            &format!("/v1/tenants/{tenant}/migrations/{id}"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["data"].clone()
}

/// Phase 5: bulk mailbox import and export, and mail migration from an
/// external IMAP server in resumable slices.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn bulk_import_export_and_mail_migration() {
    let _guard = serial().lock().await;
    let h = Harness::new().await;
    // A zero slice: every migration job copies one batch, then yields.
    let spawn = |h: &Harness| {
        let worker = h
            .worker("integration-bulk")
            .with_migrations(true, Duration::ZERO);
        tokio::spawn(async move {
            let _ = worker.run().await;
        })
    };
    let worker = spawn(&h);
    let acme = h.create_tenant("tenant-bulk", "bulk-test").await;
    h.create_domain(&acme, "import.acme.example").await;
    h.wait_for(
        "the domain to be provisioned",
        "SELECT EXISTS (SELECT 1 FROM domains WHERE tenant_id = $1::uuid AND status = 'active')",
        &acme,
    )
    .await;
    h.bind("oidc|beta-auditor", &acme, "tenant_auditor").await;
    let imports = format!("/v1/tenants/{acme}/mailbox-imports");
    let password = "Imported-Passw0rd-1234";

    // A JSON import with problems: every row is reported, nothing written.
    let (status, body) = h
        .admin(
            "POST",
            &imports,
            Some("import-invalid"),
            Some(json!({"mailboxes": [
                {"address": "ann@import.acme.example", "password": password},
                {"address": "ANN@import.acme.example", "password": password},
                {"address": "bob@elsewhere.example", "password": password},
                {"address": "carl@import.acme.example", "password": "short"},
                {"address": "dora@import.acme.example"},
                {"address": "not-an-address", "password": password},
                {"address": "eve@import.acme.example", "password": password, "quotaBytes": 1024}
            ]})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"]["code"], "import_invalid");
    let codes: Vec<(i64, String)> = body["error"]["details"]["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|error| {
            (
                error["row"].as_i64().unwrap(),
                error["code"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        codes,
        vec![
            (2, "duplicate_address".to_owned()),
            (3, "unknown_domain".to_owned()),
            (4, "invalid_password".to_owned()),
            (5, "password_required".to_owned()),
            (6, "invalid_address".to_owned()),
            (7, "invalid_quota".to_owned()),
        ]
    );
    let count = |h: &Harness| {
        let pool = h.pool.clone();
        let tenant = acme.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM mailboxes WHERE tenant_id = $1::uuid AND status <> 'deleted'",
            )
            .bind(tenant)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(count(&h).await, 0);

    // CSV: a dry run first, then the import itself.
    let csv = format!(
        "address,displayName,quotaBytes,password\r\nann@import.acme.example,Ann,33554432,{password}\r\nbob@import.acme.example,\"Bob, B.\",,{password}\r\ncarl@import.acme.example,'=cmd(),,{password}\r\n"
    );
    let (status, dry) = send_csv(&h, ADMIN, &format!("{imports}?dryRun=true"), None, &csv).await;
    assert_eq!(status, StatusCode::OK, "{dry}");
    assert_eq!(dry["data"]["dryRun"], true);
    assert_eq!(dry["data"]["create"].as_array().unwrap().len(), 3);
    assert_eq!(dry["data"]["create"][0]["row"], 2);
    assert_eq!(count(&h).await, 0);
    let (status, missing_key) = send_csv(&h, ADMIN, &imports, None, &csv).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{missing_key}");
    let (status, auditor) =
        send_csv(&h, BETA_AUDITOR, &imports, Some("import-auditor"), &csv).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{auditor}");
    let (status, imported) = send_csv(&h, ADMIN, &imports, Some("import-csv"), &csv).await;
    assert_eq!(status, StatusCode::CREATED, "{imported}");
    assert_eq!(imported["data"]["created"].as_array().unwrap().len(), 3);
    let (status, replay) = send_csv(&h, ADMIN, &imports, Some("import-csv"), &csv).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(replay, imported);
    assert_eq!(count(&h).await, 3);
    let import_id = imported["data"]["importId"].as_str().unwrap().to_owned();
    let actions = audit_actions(&h, &acme).await;
    assert_eq!(
        actions
            .iter()
            .filter(|(action, metadata)| action == "mailbox.created"
                && metadata["importId"] == import_id.as_str())
            .count(),
        3
    );
    assert!(
        actions
            .iter()
            .any(|(action, metadata)| action == "mailbox.import_completed"
                && metadata["created"] == 3)
    );
    // No password reaches the audit log or the idempotency record.
    let stored: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM audit_events WHERE metadata::text LIKE $1) + (SELECT count(*) FROM idempotency_keys WHERE response_body::text LIKE $1)",
    )
    .bind(format!("%{password}%"))
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(stored, 0);

    // Existing addresses fail the import, or are skipped on request.
    let again = format!(
        "address,password\nann@import.acme.example,{password}\ndora@import.acme.example,{password}\n"
    );
    let (status, exists) = send_csv(&h, ADMIN, &imports, Some("import-again-fail"), &again).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{exists}");
    assert_eq!(
        exists["error"]["details"]["errors"][0]["code"],
        "mailbox_exists"
    );
    let (status, skipped) = send_csv(
        &h,
        ADMIN,
        &format!("{imports}?onExisting=skip"),
        Some("import-again-skip"),
        &again,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{skipped}");
    assert_eq!(skipped["data"]["created"].as_array().unwrap().len(), 1);
    assert_eq!(skipped["data"]["skipped"][0]["reason"], "exists");

    // The whole batch must fit the quota.
    let (status, quota) = h
        .admin(
            "POST",
            &imports,
            Some("import-quota"),
            Some(json!({"mailboxes": [
                {"address": "huge@import.acme.example", "password": password, "quotaBytes": 1_000_000_000_000_000_i64}
            ]})),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{quota}");
    assert_eq!(quota["error"]["code"], "quota_exceeded");

    // Export: CSV (formula-safe, importable again) and JSON.
    let (status, headers, bytes) = h
        .call_raw(BETA_AUDITOR, &format!("/v1/tenants/{acme}/mailbox-export"))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/csv")
    );
    assert!(
        headers["content-disposition"]
            .to_str()
            .unwrap()
            .contains("bulk-test-mailboxes-")
    );
    let exported = String::from_utf8(bytes).unwrap();
    let lines: Vec<&str> = exported.lines().collect();
    assert_eq!(
        lines[0],
        "address,displayName,quotaBytes,status,usedBytes,createdAt"
    );
    assert_eq!(lines.len(), 5, "{exported}");
    assert!(lines[1].starts_with("ann@import.acme.example,Ann,33554432,"));
    assert!(lines[2].starts_with("bob@import.acme.example,\"Bob, B.\","));
    assert!(lines[3].starts_with("carl@import.acme.example,'=cmd(),"));
    assert!(!exported.contains(password));
    let (status, round_trip) = send_csv(
        &h,
        ADMIN,
        &format!("{imports}?dryRun=true&onExisting=skip"),
        None,
        &exported,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{round_trip}");
    assert_eq!(round_trip["data"]["skipped"].as_array().unwrap().len(), 4);
    assert_eq!(
        round_trip["meta"]["ignoredColumns"],
        json!(["status", "usedbytes", "createdat"])
    );
    let (status, json_export) = h
        .admin(
            "GET",
            &format!("/v1/tenants/{acme}/mailbox-export?format=json"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json_export["meta"]["count"], 4);
    assert_eq!(json_export["data"][2]["displayName"], "=cmd()");
    assert!(
        audit_actions(&h, &acme)
            .await
            .iter()
            .any(|(action, _)| action == "mailbox.exported")
    );

    // Mail migration from the fake IMAP source.
    h.wait_idle(&acme).await;
    let ann = imported["data"]["created"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let bob = imported["data"]["created"][1]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let source = FakeImap::start("legacy-ann", "legacy-secret").await;
    let migrations = format!("/v1/tenants/{acme}/migrations");
    let request = |mailbox: &str, secret: &str| {
        json!({
            "mailboxId": mailbox,
            "source": {"host": "127.0.0.1", "port": source.port, "security": "none",
                       "username": "legacy-ann", "password": secret},
            "excludeFolders": ["Spam"]
        })
    };
    let (status, denied) = h
        .call(
            Some(BETA_AUDITOR),
            "POST",
            &migrations,
            Some("migrate-auditor"),
            None,
            Some(request(&ann, "legacy-secret")),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
    let (status, created) = h
        .admin(
            "POST",
            &migrations,
            Some("migrate-ann"),
            Some(request(&ann, "legacy-secret")),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{created}");
    let ann_migration = created["data"]["id"].as_str().unwrap().to_owned();
    assert_eq!(created["data"]["status"], "queued");
    assert_eq!(created["data"]["sourcePort"], source.port);
    assert!(created["data"].get("sealedPassword").is_none());
    assert!(created["data"].get("checkpoint").is_none());
    assert!(!created.to_string().contains("legacy-secret"));
    h.wait_for(
        "the migration to succeed",
        "SELECT EXISTS (SELECT 1 FROM mail_migrations WHERE id = $1::uuid AND status = 'succeeded')",
        &ann_migration,
    )
    .await;
    let done = migration(&h, &acme, &ann_migration).await;
    // INBOX 2 (one deleted message skipped), Sent 1, Archive/2019 2, Café 1;
    // Spam excluded, Archive not selectable, Empty empty.
    assert_eq!(done["messagesImported"], 6, "{done}");
    assert_eq!(done["messagesSkipped"], 1, "{done}");
    assert_eq!(
        (done["foldersTotal"].clone(), done["foldersDone"].clone()),
        (json!(5), json!(5))
    );
    let expected_bytes: usize = [
        ("INBOX", 1),
        ("INBOX", 3),
        ("Sent", 5),
        ("Archive/2019", 7),
        ("Archive/2019", 8),
        ("Caf&AOk-", 2),
    ]
    .iter()
    .map(|(folder, uid)| fake_body(folder, *uid).len())
    .sum();
    assert_eq!(done["bytesImported"], expected_bytes);
    assert!(done["finishedAt"].is_string() && done["error"].is_null());
    let mut fetched = source.fetched.lock().unwrap().clone();
    let fetched_count = fetched.len();
    fetched.sort();
    fetched.dedup();
    assert_eq!(
        fetched.len(),
        fetched_count,
        "a message was fetched twice: {fetched:?}"
    );
    assert_eq!(fetched_count, 6);
    assert!(!fetched.iter().any(|(folder, _)| folder == "Spam"));
    // One batch per slice: the copy took several resumed jobs.
    let slices: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM jobs WHERE kind = 'migrate_mailbox' AND resource_id = $1::uuid AND status = 'succeeded'",
    )
    .bind(&ann_migration)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert!(slices >= 5, "{slices} slices");
    assert!(source.logins.load(std::sync::atomic::Ordering::SeqCst) >= 5);
    let (password_left, checkpoint): (Option<String>, Value) = sqlx::query_as(
        "SELECT sealed_password, checkpoint FROM mail_migrations WHERE id = $1::uuid",
    )
    .bind(&ann_migration)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert!(password_left.is_none());
    assert_eq!(checkpoint["folders"]["INBOX"]["lastUid"], 3);
    assert_eq!(checkpoint["folders"]["Caf&AOk-"]["done"], true);
    let actions = audit_actions(&h, &acme).await;
    assert!(
        actions
            .iter()
            .any(|(action, _)| action == "mailbox.migration_requested")
    );
    assert!(
        actions
            .iter()
            .any(|(action, metadata)| action == "mailbox.migration_completed"
                && metadata["messagesImported"] == 6)
    );

    // While no worker runs: one migration per mailbox, and cancellation.
    worker.abort();
    let _ = worker.await;
    let (status, queued) = h
        .admin(
            "POST",
            &migrations,
            Some("migrate-bob-1"),
            Some(request(&bob, "legacy-secret")),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{queued}");
    let queued_id = queued["data"]["id"].as_str().unwrap().to_owned();
    let (status, conflict) = h
        .admin(
            "POST",
            &migrations,
            Some("migrate-bob-2"),
            Some(request(&bob, "legacy-secret")),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(conflict["error"]["code"], "migration_in_progress");
    let (status, _) = h
        .admin_with_version(
            "POST",
            &format!("{migrations}/{queued_id}/cancel"),
            "cancel-bob-stale",
            9,
        )
        .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);
    let (status, cancelled) = h
        .admin_with_version(
            "POST",
            &format!("{migrations}/{queued_id}/cancel"),
            "cancel-bob",
            1,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{cancelled}");
    assert_eq!(cancelled["data"]["status"], "cancelled");

    // Wrong credentials fail at once; a retry with the right password
    // resumes the same migration.
    let (status, wrong) = h
        .admin(
            "POST",
            &migrations,
            Some("migrate-bob-3"),
            Some(request(&bob, "not-the-password")),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{wrong}");
    let wrong_id = wrong["data"]["id"].as_str().unwrap().to_owned();
    let worker = spawn(&h);
    h.wait_for(
        "the migration to fail",
        "SELECT EXISTS (SELECT 1 FROM mail_migrations WHERE id = $1::uuid AND status = 'failed')",
        &wrong_id,
    )
    .await;
    let failed = migration(&h, &acme, &wrong_id).await;
    assert!(
        failed["error"]
            .as_str()
            .unwrap()
            .contains("refused the credentials"),
        "{failed}"
    );
    assert_eq!(
        migration(&h, &acme, &queued_id).await["status"],
        "cancelled"
    );
    let failed_attempts: i32 = sqlx::query_scalar(
        "SELECT max(attempts) FROM jobs WHERE kind = 'migrate_mailbox' AND resource_id = $1::uuid",
    )
    .bind(&wrong_id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(failed_attempts, 1, "a refused password is not retried");
    let (status, _, metrics) = raw(
        &h.app,
        "GET",
        "/metrics",
        &[("authorization", &format!("Bearer {METRICS_TOKEN}"))],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        metrics.contains("starmail_mail_migrations{status=\"failed_last_day\"} 1\n"),
        "{metrics}"
    );
    assert!(metrics.contains("starmail_mail_migrations{status=\"queued\"} 0\n"));
    let version = failed["version"].as_i64().unwrap();
    let (status, not_failed) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("{migrations}/{ann_migration}/retry"),
            Some("retry-ann"),
            Some(done["version"].as_i64().unwrap()),
            Some(json!({"password": "legacy-secret"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{not_failed}");
    let (status, retried) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("{migrations}/{wrong_id}/retry"),
            Some("retry-bob"),
            Some(version),
            Some(json!({"password": "legacy-secret"})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{retried}");
    assert_eq!(retried["data"]["status"], "queued");
    h.wait_for(
        "the retried migration to succeed",
        "SELECT EXISTS (SELECT 1 FROM mail_migrations WHERE id = $1::uuid AND status = 'succeeded')",
        &wrong_id,
    )
    .await;
    assert_eq!(migration(&h, &acme, &wrong_id).await["messagesImported"], 6);
    let actions = audit_actions(&h, &acme).await;
    for action in [
        "mailbox.migration_cancelled",
        "mailbox.migration_failed",
        "mailbox.migration_retried",
    ] {
        assert!(actions.iter().any(|(name, _)| name == action), "{action}");
    }

    // Lists, filters and tenant isolation.
    let (status, listed) = h
        .admin("GET", &format!("{migrations}?mailboxId={bob}"), None, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(listed["data"].as_array().unwrap().len(), 2);
    assert_eq!(
        listed["data"][0]["mailboxAddress"],
        "bob@import.acme.example"
    );
    let other = h.create_tenant("tenant-bulk-other", "bulk-other").await;
    let (status, _) = h
        .admin(
            "GET",
            &format!("/v1/tenants/{other}/migrations/{ann_migration}"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, foreign) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{other}/migrations"),
            Some("migrate-foreign"),
            Some(request(&ann, "legacy-secret")),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{foreign}");
    worker.abort();
}

/// An in-memory S3 bucket: objects, multipart uploads and failure
/// injection. It checks every request is signed (SigV4 header shape) and
/// that the declared payload hash is the body's.
#[derive(Default)]
struct FakeS3 {
    objects: std::collections::HashMap<String, Vec<u8>>,
    uploads: std::collections::HashMap<String, (String, std::collections::BTreeMap<u32, Vec<u8>>)>,
    next_upload: u32,
    /// Answer the next requests with 503.
    fail_next: u32,
    /// Requests received, as `METHOD key query`.
    log: Vec<String>,
    /// S3 Object Lock: the bucket has it enabled, and honours it.
    lock_enabled: bool,
    /// Accept lock headers but keep no lock (a store without Object Lock).
    ignore_locks: bool,
    /// Locked objects: mode and retain-until date.
    locks: std::collections::HashMap<String, (String, String)>,
    /// Versions of locked objects, by version id, and each key's latest.
    /// `objects` holds what a plain GET returns (the latest version).
    versions: std::collections::HashMap<String, Vec<u8>>,
    latest_version: std::collections::HashMap<String, String>,
}

const FAKE_S3_BUCKET: &str = "starmail-it";
const FAKE_S3_ACCESS_KEY: &str = "it-access-key";

async fn fake_s3(
    axum::extract::State(state): axum::extract::State<Arc<std::sync::Mutex<FakeS3>>>,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: axum::http::HeaderMap,
    body: bytes::Bytes,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    use sha2::Digest;

    let xml_error = |status: StatusCode, code: &str| {
        (
            status,
            format!("<?xml version=\"1.0\"?><Error><Code>{code}</Code></Error>"),
        )
            .into_response()
    };
    let mut fake = state.lock().unwrap();
    let query: Vec<(String, String)> =
        url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes())
            .into_owned()
            .collect();
    let param = |name: &str| {
        query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
    };
    let Some(key) = uri
        .path()
        .strip_prefix(&format!("/{FAKE_S3_BUCKET}/"))
        .map(str::to_owned)
    else {
        return xml_error(StatusCode::NOT_FOUND, "NoSuchBucket");
    };
    fake.log
        .push(format!("{method} {key} {}", uri.query().unwrap_or("")));
    let authorization = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let declared = headers
        .get("x-amz-content-sha256")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let signed = authorization.starts_with(&format!(
        "AWS4-HMAC-SHA256 Credential={FAKE_S3_ACCESS_KEY}/"
    )) && authorization.contains("/us-east-1/s3/aws4_request, SignedHeaders=")
        && authorization.contains("host;x-amz-content-sha256;x-amz-date")
        && headers.contains_key("x-amz-date");
    if !signed {
        return xml_error(StatusCode::FORBIDDEN, "SignatureDoesNotMatch");
    }
    if declared != hex::encode(sha2::Sha256::digest(&body)) {
        return xml_error(StatusCode::BAD_REQUEST, "XAmzContentSHA256Mismatch");
    }
    if fake.fail_next > 0 {
        fake.fail_next -= 1;
        return xml_error(StatusCode::SERVICE_UNAVAILABLE, "SlowDown");
    }
    if method == "GET" && key.is_empty() && param("object-lock").is_some() {
        return if fake.lock_enabled {
            "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"
                .into_response()
        } else {
            xml_error(
                StatusCode::NOT_FOUND,
                "ObjectLockConfigurationNotFoundError",
            )
        };
    }
    // Write once: a locked object can be neither replaced nor deleted.
    let locked = fake.locks.contains_key(&key);
    if locked && matches!(method.as_str(), "PUT" | "DELETE") {
        return xml_error(StatusCode::FORBIDDEN, "AccessDenied");
    }
    if method == "HEAD" {
        return match (fake.objects.contains_key(&key), fake.locks.get(&key)) {
            (false, _) => StatusCode::NOT_FOUND.into_response(),
            (true, Some((mode, until))) => (
                [
                    ("x-amz-object-lock-mode", mode.clone()),
                    ("x-amz-object-lock-retain-until-date", until.clone()),
                    (
                        "x-amz-version-id",
                        param("versionId")
                            .or_else(|| fake.latest_version.get(&key).cloned())
                            .unwrap_or_default(),
                    ),
                ],
                "",
            )
                .into_response(),
            (true, None) => StatusCode::OK.into_response(),
        };
    }
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    if method == "PUT"
        && let (Some(mode), Some(until)) = (
            header("x-amz-object-lock-mode"),
            header("x-amz-object-lock-retain-until-date"),
        )
    {
        use base64::Engine as _;
        let md5 = base64::engine::general_purpose::STANDARD.encode(md5::Md5::digest(&body));
        if header("content-md5").as_deref() != Some(md5.as_str()) {
            return xml_error(StatusCode::BAD_REQUEST, "BadDigest");
        }
        if !fake.lock_enabled && !fake.ignore_locks {
            return xml_error(StatusCode::BAD_REQUEST, "InvalidRequest");
        }
        if !fake.ignore_locks {
            fake.locks.insert(key.clone(), (mode, until));
            let version = format!("v{}", fake.versions.len() + 1);
            fake.versions.insert(version.clone(), body.to_vec());
            fake.latest_version.insert(key.clone(), version.clone());
            fake.objects.insert(key, body.to_vec());
            return (
                [
                    ("etag", "\"object\"".to_owned()),
                    ("x-amz-version-id", version),
                ],
                "",
            )
                .into_response();
        }
    }
    match (method.as_str(), param("uploads"), param("uploadId")) {
        ("POST", Some(_), _) => {
            fake.next_upload += 1;
            // Characters that must be encoded in the query.
            let id = format!("up/{}+x", fake.next_upload);
            fake.uploads.insert(id.clone(), (key, Default::default()));
            format!(
                "<?xml version=\"1.0\"?><InitiateMultipartUploadResult><Bucket>{FAKE_S3_BUCKET}</Bucket>\
                 <UploadId>{id}</UploadId></InitiateMultipartUploadResult>"
            )
            .into_response()
        }
        ("PUT", _, Some(id)) => {
            let number: u32 = param("partNumber").unwrap().parse().unwrap();
            let Some((_, parts)) = fake.uploads.get_mut(&id) else {
                return xml_error(StatusCode::NOT_FOUND, "NoSuchUpload");
            };
            parts.insert(number, body.to_vec());
            ([("etag", format!("\"part-{number}\""))], "").into_response()
        }
        ("POST", _, Some(id)) => {
            let Some((target, parts)) = fake.uploads.remove(&id) else {
                return xml_error(StatusCode::NOT_FOUND, "NoSuchUpload");
            };
            let listed = String::from_utf8_lossy(&body).matches("<Part>").count();
            if listed != parts.len() || target != key {
                return xml_error(StatusCode::BAD_REQUEST, "InvalidPart");
            }
            let object: Vec<u8> = parts.into_values().flatten().collect();
            fake.objects.insert(key, object);
            "<CompleteMultipartUploadResult/>".into_response()
        }
        ("DELETE", _, Some(id)) => {
            fake.uploads.remove(&id);
            StatusCode::NO_CONTENT.into_response()
        }
        ("PUT", None, None) => {
            fake.objects.insert(key, body.to_vec());
            ([("etag", "\"object\"")], "").into_response()
        }
        ("GET", None, None) if param("versionId").is_some() => {
            match fake.versions.get(&param("versionId").unwrap()) {
                Some(object) => object.clone().into_response(),
                None => xml_error(StatusCode::NOT_FOUND, "NoSuchVersion"),
            }
        }
        ("GET", None, None) => match fake.objects.get(&key) {
            Some(object) => object.clone().into_response(),
            None => xml_error(StatusCode::NOT_FOUND, "NoSuchKey"),
        },
        ("DELETE", None, None) => {
            fake.objects.remove(&key);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => xml_error(StatusCode::BAD_REQUEST, "InvalidRequest"),
    }
}

async fn start_fake_s3() -> (Arc<std::sync::Mutex<FakeS3>>, String) {
    let state = Arc::new(std::sync::Mutex::new(FakeS3::default()));
    let app = Router::new().fallback(fake_s3).with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (state, endpoint)
}

fn fake_s3_client(endpoint: &str, access_key: &str) -> starmail_control_plane::s3::S3Client {
    starmail_control_plane::s3::S3Client::new(starmail_control_plane::s3::S3Config {
        endpoint: url::Url::parse(endpoint).unwrap(),
        region: "us-east-1".to_owned(),
        bucket: FAKE_S3_BUCKET.to_owned(),
        prefix: "it/".to_owned(),
        path_style: true,
        access_key_id: access_key.to_owned(),
        secret_access_key: "it-secret".to_owned(),
        session_token: None,
        // Small parts, so a small backup needs several.
        part_bytes: 64 * 1024,
    })
    .unwrap()
}

fn staging_files(root: &std::path::Path) -> usize {
    std::fs::read_dir(root)
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().starts_with(".restore-"))
                .count()
        })
        .unwrap_or(0)
}

/// Off-site backups: the store writes to an S3 bucket (single and
/// multipart uploads, retries, aborts), restores download and verify
/// before touching the cell, and backups written locally before the
/// bucket was configured stay restorable.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn off_site_backups_in_s3() {
    use starmail_control_plane::backup::{BackupStore, DataKey, Location};

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let (fake, endpoint) = start_fake_s3().await;
    let root = std::env::temp_dir().join(format!("starmail-it-s3-{}", Uuid::now_v7().simple()));
    let s3 = fake_s3_client(&endpoint, FAKE_S3_ACCESS_KEY);

    // A bucket that refuses the credentials is reported at start.
    let refused =
        BackupStore::configure(None, Some(fake_s3_client(&endpoint, "wrong-key"))).unwrap();
    assert!(refused.check_writable().await.is_err());
    let store = BackupStore::configure(Some(root.clone()), Some(s3.clone())).unwrap();
    store.check_writable().await.unwrap();
    assert_eq!(store.primary(), Location::S3);
    assert!(
        fake.lock().unwrap().objects.is_empty(),
        "the probe is removed"
    );

    // A backup larger than a part goes up in parts, surviving a throttled
    // request, and appears only when complete.
    let tenant = Uuid::now_v7();
    let backup = Uuid::now_v7();
    let key = DataKey::generate(&h.secrets, tenant, backup).unwrap();
    // More than one encryption chunk (1 MiB), so parts go out before the
    // commit.
    let data: Vec<u8> = (0..1_100_000_u32).map(|i| (i % 251) as u8).collect();
    fake.lock().unwrap().fail_next = 1;
    let mut writer = store.create(&key, tenant, backup).await.unwrap();
    for piece in data.chunks(100_000) {
        writer.write(piece).await.unwrap();
    }
    {
        let fake = fake.lock().unwrap();
        assert!(fake.objects.is_empty(), "nothing visible before the commit");
        assert_eq!(fake.uploads.len(), 1);
    }
    let stored = writer.commit().await.unwrap();
    assert_eq!(stored.location, Location::S3);
    let object_key = format!("it/{}", stored.storage_key);
    {
        let fake = fake.lock().unwrap();
        let object = fake.objects.get(&object_key).expect("the object exists");
        assert!(object.starts_with(b"STARMAIL-BACKUP\x01"));
        assert_eq!(object.len() as i64, stored.size_bytes);
        assert!(fake.uploads.is_empty());
        let parts = fake
            .log
            .iter()
            .filter(|line| line.contains("partNumber="))
            .count();
        assert_eq!(
            parts,
            (stored.size_bytes as usize).div_ceil(64 * 1024),
            "{:?}",
            fake.log
        );
    }

    // Restores download into staging and check the digest first.
    assert!(
        store
            .stage(Location::S3, &stored.storage_key, &"0".repeat(64))
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(staging_files(&root), 0, "a mismatching download is removed");
    fake.lock().unwrap().fail_next = 1;
    let staged = store
        .stage(Location::S3, &stored.storage_key, &stored.sha256)
        .await
        .unwrap()
        .expect("the digest matches");
    assert_eq!(staging_files(&root), 1);
    let mut reader = store.open(&staged, &key, tenant, backup).await.unwrap();
    let mut read = Vec::new();
    while let Some(block) = reader.next_block().await.unwrap() {
        read.extend(block);
    }
    assert_eq!(read, data);
    staged.discard().await;
    assert_eq!(staging_files(&root), 0);
    // A bucket that stays unavailable fails the download.
    fake.lock().unwrap().fail_next = 100;
    assert!(
        store
            .stage(Location::S3, &stored.storage_key, &stored.sha256)
            .await
            .is_err()
    );
    fake.lock().unwrap().fail_next = 0;
    assert_eq!(staging_files(&root), 0);

    // An abandoned backup aborts its upload; a small one is one request.
    let abandoned = Uuid::now_v7();
    let abandoned_key = DataKey::generate(&h.secrets, tenant, abandoned).unwrap();
    let mut writer = store
        .create(&abandoned_key, tenant, abandoned)
        .await
        .unwrap();
    writer.write(&data).await.unwrap();
    assert_eq!(fake.lock().unwrap().uploads.len(), 1);
    writer.abandon().await;
    assert!(
        fake.lock().unwrap().uploads.is_empty(),
        "the upload is aborted"
    );
    let small = Uuid::now_v7();
    let small_key = DataKey::generate(&h.secrets, tenant, small).unwrap();
    let mut writer = store.create(&small_key, tenant, small).await.unwrap();
    writer.write(b"small").await.unwrap();
    let small_stored = writer.commit().await.unwrap();
    assert!(
        fake.lock()
            .unwrap()
            .objects
            .contains_key(&format!("it/{}", small_stored.storage_key))
    );
    store
        .remove(Location::S3, &small_stored.storage_key)
        .await
        .unwrap();
    store
        .remove(Location::S3, &small_stored.storage_key)
        .await
        .unwrap();
    store
        .remove(Location::S3, &stored.storage_key)
        .await
        .unwrap();
    assert!(fake.lock().unwrap().objects.is_empty());

    // Through the API and worker: a backup taken before the bucket was
    // configured stays local and restorable; new ones go to the bucket.
    let acme = h.create_tenant("tenant-s3-acme", "s3-acme").await;
    let local_only = {
        let worker = h
            .worker("local-worker")
            .with_backup_store(BackupStore::configure(Some(root.clone()), None));
        tokio::spawn(async move {
            let _ = worker.run().await;
        })
    };
    h.wait_tenant(&acme, "active").await;
    let backups_uri = format!("/v1/tenants/{acme}/backups");
    let completed =
        "SELECT EXISTS (SELECT 1 FROM backups WHERE id = $1::uuid AND status = 'completed')";
    let (status, body) = h.admin("POST", &backups_uri, Some("s3-local"), None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert!(body["data"]["location"].is_null(), "no file yet");
    assert!(body["data"]["online"].is_null());
    let local = body["data"]["id"].as_str().unwrap().to_owned();
    h.wait_for("the local backup", completed, &local).await;
    h.wait_idle(&acme).await;
    local_only.abort();

    let both = BackupStore::configure(Some(root.clone()), Some(s3.clone()));
    let sweeper = h.worker("s3-sweeper").with_backup_store(both.clone());
    let worker = {
        let worker = h.worker("s3-worker").with_backup_store(both);
        tokio::spawn(async move {
            let _ = worker.run().await;
        })
    };
    let (status, body) = h.admin("POST", &backups_uri, Some("s3-remote"), None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let remote = body["data"]["id"].as_str().unwrap().to_owned();
    h.wait_for("the S3 backup", completed, &remote).await;
    let (status, body) = h.admin("GET", &backups_uri, None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let location = |id: &str| {
        body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|backup| backup["id"] == id)
            .map(|backup| backup["location"].clone())
            .unwrap()
    };
    assert_eq!(location(&local), "local");
    assert_eq!(location(&remote), "s3");
    let (remote_key,): (String,) =
        sqlx::query_as("SELECT storage_key FROM backups WHERE id = $1::uuid")
            .bind(&remote)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert!(
        fake.lock()
            .unwrap()
            .objects
            .contains_key(&format!("it/{remote_key}"))
    );
    assert!(!root.join(&remote_key).exists(), "not written locally");

    // Restore from each; the safety backups go to the bucket.
    for (id, label) in [(&local, "local"), (&remote, "s3")] {
        let version = h.version(&format!("/v1/tenants/{acme}")).await;
        let (status, body) = h
            .admin_with_version(
                "POST",
                &format!("{backups_uri}/{id}/restore"),
                &format!("s3-restore-{label}"),
                version,
            )
            .await;
        assert_eq!(status, StatusCode::ACCEPTED, "{body}");
        h.wait_idle(&acme).await;
        let restored = audit_actions(&h, &acme)
            .await
            .into_iter()
            .rev()
            .find(|(action, metadata)| {
                action == "tenant.restored" && metadata["backupId"] == id.as_str()
            })
            .map(|(_, metadata)| metadata)
            .unwrap_or_else(|| panic!("the {label} restore is audited"));
        assert!(restored["restoredBytes"].as_u64().unwrap() > 0);
        let safety = restored["safetyBackupId"].as_str().unwrap().to_owned();
        let (location,): (Option<String>,) =
            sqlx::query_as("SELECT location FROM backups WHERE id = $1::uuid")
                .bind(&safety)
                .fetch_one(&h.pool)
                .await
                .unwrap();
        assert_eq!(location.as_deref(), Some("s3"));
    }
    assert_eq!(staging_files(&root), 0, "staged downloads are removed");

    // A damaged object is refused before the cell is touched.
    let (sha,): (String,) = sqlx::query_as("SELECT sha256 FROM backups WHERE id = $1::uuid")
        .bind(&remote)
        .fetch_one(&h.pool)
        .await
        .unwrap();
    let damaged = {
        let mut fake = fake.lock().unwrap();
        let object = fake.objects.get_mut(&format!("it/{remote_key}")).unwrap();
        let last = object.len() - 1;
        object[last] ^= 1;
        object.clone()
    };
    assert_ne!(
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&damaged)),
        sha
    );
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, body) = h
        .admin_with_version(
            "POST",
            &format!("{backups_uri}/{remote}/restore"),
            "s3-restore-damaged",
            version,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    h.wait_for(
        "the damaged restore to fail",
        "SELECT EXISTS (SELECT 1 FROM jobs WHERE tenant_id = $1::uuid AND kind = 'restore_tenant' AND status = 'failed')",
        &acme,
    )
    .await;
    assert_eq!(staging_files(&root), 0);

    // Deleting erases the key; the sweep deletes the object.
    let (status, body) = h
        .admin(
            "DELETE",
            &format!("{backups_uri}/{remote}"),
            Some("s3-delete"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    sweeper.sweep_backups().await.unwrap();
    assert!(
        !fake
            .lock()
            .unwrap()
            .objects
            .contains_key(&format!("it/{remote_key}"))
    );
    let (path,): (Option<String>,) =
        sqlx::query_as("SELECT storage_key FROM backups WHERE id = $1::uuid")
            .bind(&remote)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(path, None);

    worker.abort();
    let _ = std::fs::remove_dir_all(&root);
}

/// Inbound mail: the route table the mail edge reads, and the DNS records a
/// tenant publishes so its domains reach it (with the cell's DKIM keys).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn mail_routes_and_dns_records() {
    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let worker = h.spawn_worker("mail-routing");
    let acme = h.create_tenant("tenant-routing-acme", "routing-acme").await;
    let beta = h.create_tenant("tenant-routing-beta", "routing-beta").await;
    h.wait_tenant(&acme, "active").await;
    h.wait_tenant(&beta, "active").await;
    let domain = h.create_domain(&acme, "acme-routing.example").await;
    let beta_domain = h.create_domain(&beta, "beta-routing.example").await;
    for id in [&domain, &beta_domain] {
        h.wait_for(
            "the domain to be set up in the cell",
            "SELECT EXISTS (SELECT 1 FROM domains WHERE id = $1::uuid AND status = 'active')",
            id,
        )
        .await;
    }

    // The records: verification, MX and SPF towards the mail host, the
    // cell's DKIM key, DMARC.
    let uri = format!("/v1/tenants/{acme}/domains/{domain}/dns-records");
    let (status, body) = h.admin("GET", &uri, None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let records = body["data"].as_array().unwrap();
    let purposes: Vec<&str> = records
        .iter()
        .map(|r| r["purpose"].as_str().unwrap())
        .collect();
    assert_eq!(purposes, ["verification", "mx", "spf", "dkim", "dmarc"]);
    assert_eq!(records[1]["type"], "MX");
    assert_eq!(records[1]["name"], "acme-routing.example");
    assert_eq!(records[1]["value"], "mx.starmail.test");
    assert_eq!(records[1]["priority"], 10);
    assert_eq!(records[2]["value"], "v=spf1 mx -all");
    assert_eq!(records[3]["name"], "mock._domainkey.acme-routing.example");
    assert!(records[3]["value"].as_str().unwrap().starts_with("v=DKIM1"));
    assert_eq!(records[4]["name"], "_dmarc.acme-routing.example");
    assert!(records.iter().all(|r| r.get("status").is_none()));
    assert_eq!(body["meta"]["mailHostname"], "mx.starmail.test");
    assert!(body["meta"]["dkimObservedAt"].is_string());
    assert!(body["meta"]["checkedAt"].is_null());
    // Development accepts every domain: nothing is looked up.
    let (status, body) = h
        .admin("GET", &format!("{uri}?check=true"), None, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body["data"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["status"] == "unchecked")
    );
    assert!(body["meta"]["checkedAt"].is_string());
    let (status, _) = h
        .admin("GET", &format!("{uri}?check=maybe"), None, None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Another tenant's domain id, and an actor without a role in the tenant.
    let (status, _) = h
        .admin(
            "GET",
            &format!("/v1/tenants/{acme}/domains/{beta_domain}/dns-records"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = h
        .call(Some(ACME_ADMIN), "GET", &uri, None, None, None)
        .await;
    assert!(
        matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
        "{status}"
    );
    h.bind("oidc|beta-auditor", &beta, "tenant_auditor").await;
    let (status, _) = h
        .call(Some(BETA_AUDITOR), "GET", &uri, None, None, None)
        .await;
    assert!(
        matches!(status, StatusCode::FORBIDDEN | StatusCode::NOT_FOUND),
        "{status}"
    );
    let (status, _) = h
        .call(
            Some(BETA_AUDITOR),
            "GET",
            &format!("/v1/tenants/{beta}/domains/{beta_domain}/dns-records"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // The route table needs the edge token.
    let routes_uri = "/internal/v1/mail-routes";
    let (status, _, _) = raw(&h.app, "GET", routes_uri, &[], None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = raw(
        &h.app,
        "GET",
        routes_uri,
        &[("authorization", &format!("Bearer {ADMIN}"))],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let edge = format!("Bearer {EDGE_TOKEN}");
    let routes =
        |body: &str| -> Value { serde_json::from_str::<Value>(body).unwrap()["data"].clone() };
    let (status, _, body) = raw(&h.app, "GET", routes_uri, &[("authorization", &edge)], None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let table = routes(&body);
    let acme_cell = Uuid::parse_str(&acme).unwrap().simple().to_string();
    assert_eq!(
        table,
        json!([
            {"domain": "acme-routing.example", "action": "deliver", "upstream": format!("stalwart-{acme_cell}:25")},
            {"domain": "beta-routing.example", "action": "deliver",
             "upstream": format!("stalwart-{}:25", Uuid::parse_str(&beta).unwrap().simple())},
        ])
    );

    // The pin of each cell's certificate goes with its route; a malformed
    // value is not passed on.
    let pin = "ab".repeat(32);
    for (tenant, value) in [(&acme, pin.as_str()), (&beta, "not-a-fingerprint")] {
        sqlx::query(
            "UPDATE cells SET metadata = metadata || jsonb_build_object('tlsFingerprint', $2::text)
             WHERE tenant_id = $1::uuid",
        )
        .bind(tenant)
        .bind(value)
        .execute(&h.pool)
        .await
        .unwrap();
    }
    let (_, _, body) = raw(&h.app, "GET", routes_uri, &[("authorization", &edge)], None).await;
    let table = routes(&body);
    assert_eq!(table[0]["tlsFingerprint"], pin.as_str(), "{table}");
    assert!(table[1].get("tlsFingerprint").is_none(), "{table}");

    // A domain not yet in the cell is not routed; a suspended tenant's
    // domains are deferred, so senders retry.
    h.create_domain(&acme, "pending-routing.example").await;
    h.wait_idle(&acme).await;
    sqlx::query("UPDATE domains SET status = 'verified' WHERE name = 'pending-routing.example'")
        .execute(&h.pool)
        .await
        .unwrap();
    let version = h.version(&format!("/v1/tenants/{acme}")).await;
    let (status, _) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("/v1/tenants/{acme}/suspend"),
            Some("routing-suspend"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    h.wait_tenant(&acme, "suspended").await;
    let (_, _, body) = raw(&h.app, "GET", routes_uri, &[("authorization", &edge)], None).await;
    let table = routes(&body);
    assert_eq!(table.as_array().unwrap().len(), 2, "{table}");
    assert_eq!(
        table[0],
        json!({"domain": "acme-routing.example", "action": "defer"})
    );
    assert_eq!(table[1]["action"], "deliver");
    worker.abort();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn derivation_root_rotation_keeps_issued_secrets_until_retired() {
    use starmail_control_plane::audit_export;

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let (receiver, base) = Receiver::start().await;
    let worker = h.spawn_worker("root-worker");
    let acme = h.create_tenant("tenant-root", "root").await;
    h.wait_tenant(&acme, "active").await;
    h.wait_idle(&acme).await;
    keys::load_root(&h.pool, h.secrets.clone()).await.unwrap();
    let r0 = h.secrets.root_id();

    let (status, hook) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{acme}/webhooks"),
            Some("root-hook-a"),
            Some(
                json!({"url": format!("{base}/hook"), "eventTypes": ["webhook.*", "scim_token.*"]}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hook}");
    let secret_a = hook["secret"].as_str().unwrap().to_owned();
    let hook_a = hook["data"]["id"].as_str().unwrap().to_owned();
    let (status, scim) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{acme}/scim-tokens"),
            Some("root-scim-1"),
            Some(json!({"description": "IdP", "expiresInDays": 30})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{scim}");
    let token_1 = scim["token"].as_str().unwrap().to_owned();
    let token_1_id = scim["data"]["id"].as_str().unwrap().to_owned();
    let (received, _) = receiver.wait_event("/hook", "scim_token.created").await;
    assert!(verify_signature(&received, &secret_a));
    let export_uri = format!("/v1/tenants/{acme}/audit-export");
    let (status, _, export_r0) = h.call_raw(ADMIN, &export_uri).await;
    assert_eq!(status, StatusCode::OK);
    let scim_users = format!("/scim/v2/tenants/{acme}/Users");
    let scim_ok = |token: String| {
        let uri = scim_users.clone();
        let app = h.app.clone();
        async move {
            let request = Request::builder()
                .uri(uri)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            app.oneshot(request).await.unwrap().status()
        }
    };
    assert_eq!(scim_ok(token_1.clone()).await, StatusCode::OK);

    // Status, and who may rotate.
    let (status, body) = h.admin("GET", "/v1/platform/keys", None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["root"]["currentRootId"], r0.as_str());
    assert!(body["data"]["root"]["previousRootId"].is_null());
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "POST",
            "/v1/platform/keys/root/rotate",
            Some("root-rotate-acme"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Rotate: a new root, the old one kept as previous.
    let (status, rotated) = h
        .admin(
            "POST",
            "/v1/platform/keys/root/rotate",
            Some("root-rotate-1"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    let r1 = rotated["data"]["currentRootId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(r1, r0);
    assert_eq!(rotated["data"]["previousRootId"], r0.as_str());
    assert_eq!(h.secrets.root_id(), r1, "this process at once");
    let (_, replay) = h
        .admin(
            "POST",
            "/v1/platform/keys/root/rotate",
            Some("root-rotate-1"),
            None,
        )
        .await;
    assert_eq!(replay, rotated, "idempotent");
    let (status, body) = h
        .admin(
            "POST",
            "/v1/platform/keys/root/rotate",
            Some("root-rotate-2"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "root_rotation_in_progress");
    // Another process picks the roots up.
    let other = SecretBox::from_hex(MASTER_KEY).unwrap();
    assert!(keys::refresh_roots(&h.pool, &other).await.unwrap());
    assert_eq!(
        (other.root_id(), other.previous_root_id()),
        (r1.clone(), Some(r0.clone()))
    );
    assert!(!keys::refresh_roots(&h.pool, &other).await.unwrap());

    // What was issued under the old root keeps working; new secrets differ.
    assert_eq!(scim_ok(token_1.clone()).await, StatusCode::OK);
    let (status, scim) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{acme}/scim-tokens"),
            Some("root-scim-2"),
            Some(json!({"description": "IdP 2", "expiresInDays": 30})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{scim}");
    let token_2 = scim["token"].as_str().unwrap().to_owned();
    assert_eq!(h.secrets.scim_token_id(&token_2).unwrap().1, r1);
    assert_eq!(scim_ok(token_2.clone()).await, StatusCode::OK);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while receiver.events("/hook").len() < 2 {
        assert!(tokio::time::Instant::now() < deadline, "no second delivery");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let deliveries = receiver.events("/hook");
    let (latest, _) = deliveries.last().unwrap();
    assert!(
        verify_signature(latest, &secret_a),
        "endpoint A still signs with the old root"
    );
    let (_, idp) = h
        .admin(
            "GET",
            &format!("/v1/tenants/{acme}/scim-tokens"),
            None,
            None,
        )
        .await;
    assert_eq!(idp["data"].as_array().unwrap().len(), 2);

    // Audit exports: signed by the new root, the old export still verifies.
    let (status, published) = h
        .call(None, "GET", "/v1/audit-export/keys", None, None, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    let published: Vec<_> = published["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| audit_export::parse_public_key(key["x"].as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(published.len(), 2);
    let (_, _, export_r1) = h.call_raw(ADMIN, &export_uri).await;
    assert!(audit_export::verify(&export_r1, &published[0]).is_ok());
    assert!(audit_export::verify(&export_r0, &published[0]).is_err());
    assert!(audit_export::verify(&export_r0, &published[1]).is_ok());

    // Retirement waits for every process, then for the dependents.
    let retire = "/v1/platform/keys/root/retire";
    let (status, body) = h
        .admin("POST", retire, Some("root-retire-early"), None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "root_rotation_settling");
    let settle = || async {
        sqlx::query(
            "UPDATE platform_secrets SET created_at = now() - interval '1 hour'
             WHERE purpose = 'derivation_root'",
        )
        .execute(&h.pool)
        .await
        .unwrap();
    };
    settle().await;
    // A deleted tenant's leftovers do not hold the root back.
    let gone = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO tenants (id, slug, display_name, plan, status)
         VALUES ($1, 'root-gone', 'Gone', 'standard', 'deleted')",
    )
    .bind(gone)
    .execute(&h.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO scim_tokens (id, tenant_id, description, created_by, expires_at, root_id)
         VALUES ($1, $2, 'left over', 'test', now() + interval '1 day', $3)",
    )
    .bind(Uuid::now_v7())
    .bind(gone)
    .bind(&r0)
    .execute(&h.pool)
    .await
    .unwrap();
    let (status, body) = h.admin("POST", retire, Some("root-retire-1"), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "root_has_dependents");
    let dependents = &body["error"]["details"]["dependents"];
    assert_eq!(dependents["webhookEndpoints"], 1, "{body}");
    assert_eq!(dependents["scimTokens"], 1);
    assert_eq!(dependents["tenants"][0]["tenantId"], acme.as_str());
    assert_eq!(dependents["tenants"].as_array().unwrap().len(), 1);
    let (_, status_body) = h.admin("GET", "/v1/platform/keys", None, None).await;
    assert_eq!(status_body["data"]["root"]["previousRootRetirable"], false);

    // The tenant moves: a new webhook secret, the old token revoked.
    let version = h
        .version(&format!("/v1/tenants/{acme}/webhooks/{hook_a}"))
        .await;
    let (status, moved) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("/v1/tenants/{acme}/webhooks/{hook_a}/rotate-secret"),
            Some("root-hook-rotate"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    let secret_a2 = moved["secret"].as_str().unwrap().to_owned();
    assert_ne!(secret_a2, secret_a);
    let (received, _) = receiver.wait_event("/hook", "webhook.secret_rotated").await;
    assert!(verify_signature(&received, &secret_a2));
    let (status, _) = h
        .call(
            Some(ADMIN),
            "DELETE",
            &format!("/v1/tenants/{acme}/scim-tokens/{token_1_id}"),
            Some("root-scim-revoke"),
            Some(1),
            None,
        )
        .await;
    assert!(status.is_success(), "{status}");
    let (_, status_body) = h.admin("GET", "/v1/platform/keys", None, None).await;
    assert_eq!(
        status_body["data"]["root"]["previousRootRetirable"], true,
        "{status_body}"
    );
    let (status, retired) = h.admin("POST", retire, Some("root-retire-2"), None).await;
    assert_eq!(status, StatusCode::OK, "{retired}");
    assert_eq!(retired["data"]["retiredRootId"], r0.as_str());
    assert!(h.secrets.previous_root_id().is_none());
    assert_eq!(scim_ok(token_1.clone()).await, StatusCode::UNAUTHORIZED);
    assert_eq!(scim_ok(token_2.clone()).await, StatusCode::OK);
    let (status, body) = h.admin("POST", retire, Some("root-retire-3"), None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "no_previous_root");

    // A forced retirement ends what still depended on the root.
    let (status, _) = h
        .admin(
            "POST",
            "/v1/platform/keys/root/rotate",
            Some("root-rotate-3"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    settle().await;
    let (status, retired) = h
        .admin(
            "POST",
            retire,
            Some("root-retire-force"),
            Some(json!({"force": true})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{retired}");
    assert_eq!(retired["data"]["retiredRootId"], r1.as_str());
    assert_eq!(retired["data"]["dependents"]["webhookEndpoints"], 1);
    assert_eq!(retired["data"]["dependents"]["scimTokens"], 1);
    assert_eq!(scim_ok(token_2.clone()).await, StatusCode::UNAUTHORIZED);
    // Endpoint A's secret came from the retired root: deliveries fail with
    // a reason until the tenant rotates it.
    let (status, _) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{acme}/scim-tokens"),
            Some("root-scim-3"),
            Some(json!({"description": "IdP 3", "expiresInDays": 30})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let error: Option<String> = sqlx::query_scalar(
            "SELECT last_error FROM webhook_deliveries
             WHERE endpoint_id = $1::uuid AND last_error IS NOT NULL
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(&hook_a)
        .fetch_optional(&h.pool)
        .await
        .unwrap()
        .flatten();
        if let Some(error) = error {
            assert!(error.contains("retired"), "{error}");
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "no failed delivery");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let version = h
        .version(&format!("/v1/tenants/{acme}/webhooks/{hook_a}"))
        .await;
    let (status, moved) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("/v1/tenants/{acme}/webhooks/{hook_a}/rotate-secret"),
            Some("root-hook-rotate-2"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    let secret_a3 = moved["secret"].as_str().unwrap().to_owned();
    let before = receiver.events("/hook").len();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let fresh = loop {
        let events = receiver.events("/hook");
        if let Some(found) = events[before..]
            .iter()
            .find(|(_, body)| body["type"] == "webhook.secret_rotated")
        {
            break found.0.clone();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "no delivery after the rotation"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(verify_signature(&fresh, &secret_a3));

    // Every key that ever signed is still published; the old exports verify.
    let (_, published) = h
        .call(None, "GET", "/v1/audit-export/keys", None, None, None)
        .await;
    let published: Vec<_> = published["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| audit_export::parse_public_key(key["x"].as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(published.len(), 3);
    for export in [&export_r0, &export_r1] {
        assert!(
            published
                .iter()
                .any(|key| audit_export::verify(export, key).is_ok())
        );
    }
    // Audited, without key material.
    let actions: Vec<(String, Value)> = sqlx::query_as(
        "SELECT action, metadata FROM audit_events
         WHERE action LIKE 'platform.root_%' ORDER BY created_at",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap();
    let names: Vec<&str> = actions.iter().map(|(action, _)| action.as_str()).collect();
    assert_eq!(
        names,
        [
            "platform.root_rotated",
            "platform.root_retired",
            "platform.root_rotated",
            "platform.root_retired"
        ]
    );
    assert_eq!(actions[3].1["force"], true);
    // The store holds the current root only, sealed.
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM platform_secrets")
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);
    worker.abort();
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn master_key_rotation_reseals_and_keeps_integrations() {
    const NEW_KEY: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f1";
    const STRANGER: &str = "77665544332211009988776655443322aabbccddeeff00112233445566778899";

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let worker = h.spawn_worker("rotation-worker");
    let acme = h.create_tenant("tenant-rotation", "rotation").await;
    h.wait_tenant(&acme, "active").await;
    h.wait_idle(&acme).await;
    let (status, hook) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{acme}/webhooks"),
            Some("rotation-hook"),
            Some(json!({"url": "http://127.0.0.1:9/hook", "eventTypes": ["tenant.*"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hook}");
    let hook_secret = hook["secret"].as_str().unwrap().to_owned();
    let hook_id: Uuid = hook["data"]["id"].as_str().unwrap().parse().unwrap();
    let (status, scim) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{acme}/scim-tokens"),
            Some("rotation-scim"),
            Some(json!({"description": "IdP", "expiresInDays": 30})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{scim}");
    let scim_token = scim["token"].as_str().unwrap().to_owned();
    let scim_id: Uuid = scim["data"]["id"].as_str().unwrap().parse().unwrap();
    worker.abort();
    let _ = worker.await;

    // The first start stores the derivation root: derived secrets keep
    // their values.
    let old = keys::load_root(&h.pool, h.secrets.clone()).await.unwrap();
    assert_eq!(old.webhook_secret(hook_id, 1), hook_secret);
    let tenant: Uuid = acme.parse().unwrap();
    // A queued job still holding a sealed mailbox password, and a value
    // sealed before key ids existed.
    let job = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO jobs (id, tenant_id, kind, status, available_at, payload)
         VALUES ($1, $2, 'mailbox.provision', 'pending', now() + interval '1 day',
                 jsonb_build_object('sealedPassword', $3::text))",
    )
    .bind(job)
    .bind(tenant)
    .bind(old.seal(tenant, "mailbox_password", b"queued-pw").unwrap())
    .execute(&h.pool)
    .await
    .unwrap();
    let cell_admin: String = sqlx::query_scalar(
        "SELECT sealed FROM tenant_secrets WHERE tenant_id = $1 AND purpose = 'cell_admin'",
    )
    .bind(tenant)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(old.sealed_by(&cell_admin), SealedBy::TenantKey);
    let admin_password = old.open(tenant, "cell_admin", &cell_admin).unwrap();
    // Sealed under the master key itself, as before data keys and key ids.
    let legacy = format!(
        "v1.{}",
        SecretBox::from_hex(MASTER_KEY)
            .unwrap()
            .seal(tenant, "cell_admin", &admin_password)
            .unwrap()
            .rsplit_once('.')
            .unwrap()
            .1
    );
    sqlx::query("UPDATE tenant_secrets SET sealed = $2 WHERE tenant_id = $1")
        .bind(tenant)
        .bind(&legacy)
        .execute(&h.pool)
        .await
        .unwrap();

    // Status before rotation, through the API: platform administrators only.
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "GET",
            "/v1/platform/keys",
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = h.admin("GET", "/v1/platform/keys", None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The root and the tenant's data key under the master key, the queued
    // password under the data key, the legacy value.
    assert_eq!(body["data"]["currentKeyId"], old.key_id());
    assert_eq!(body["data"]["total"], 4, "{body}");
    assert_eq!(body["data"]["current"], 3);
    assert_eq!(body["data"]["tenantKeyed"], 1);
    assert_eq!(body["data"]["legacy"], 1);
    assert_eq!(body["data"]["previousKeysRetirable"], false);
    assert!(!body.to_string().contains(MASTER_KEY));

    // Rotate: new key current, old key previous.
    let rotated = SecretBox::from_keys(NEW_KEY, &[MASTER_KEY.to_owned()]).unwrap();
    assert!(
        keys::load_root(&h.pool, SecretBox::from_hex(NEW_KEY).unwrap())
            .await
            .is_err(),
        "the new key alone cannot open the root yet"
    );
    let rotated = keys::load_root(&h.pool, rotated).await.unwrap();
    let status = keys::status(&h.pool, &rotated).await.unwrap();
    // Values under the data key need no re-sealing.
    assert_eq!((status.total, status.current, status.legacy), (4, 1, 1));
    assert_eq!(status.previous.len(), 1);
    assert_eq!(status.previous[0].key_id, old.key_id());
    assert_eq!(status.previous[0].count, 2);
    assert!(!status.previous_keys_retirable);

    // The root and the data key re-sealed; the legacy value moved to the
    // data key.
    let report = keys::reseal_all(&h.pool, &rotated).await.unwrap();
    assert_eq!((report.resealed, report.unreadable), (3, 0));
    assert_eq!(
        keys::reseal_all(&h.pool, &rotated).await.unwrap(),
        keys::ResealReport::default(),
        "nothing left to do"
    );
    let status = keys::status(&h.pool, &rotated).await.unwrap();
    assert_eq!(
        (status.total, status.current, status.tenant_keyed),
        (4, 4, 2)
    );
    assert!(status.previous_keys_retirable);

    // The old key can go: the new one alone opens everything, and every
    // derived secret is unchanged.
    let new_only = keys::load_root(&h.pool, SecretBox::from_hex(NEW_KEY).unwrap())
        .await
        .unwrap();
    let cell_admin: String = sqlx::query_scalar(
        "SELECT sealed FROM tenant_secrets WHERE tenant_id = $1 AND purpose = 'cell_admin'",
    )
    .bind(tenant)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(new_only.sealed_by(&cell_admin), SealedBy::TenantKey);
    assert!(
        keys::ensure_tenant_key(&h.pool, &new_only, tenant)
            .await
            .unwrap()
    );
    assert_eq!(
        new_only.open(tenant, "cell_admin", &cell_admin).unwrap(),
        admin_password
    );
    let queued: String =
        sqlx::query_scalar("SELECT payload->>'sealedPassword' FROM jobs WHERE id = $1")
            .bind(job)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(
        new_only.open(tenant, "mailbox_password", &queued).unwrap(),
        b"queued-pw"
    );
    assert_eq!(new_only.webhook_secret(hook_id, 1), hook_secret);
    assert_eq!(
        new_only.scim_token_id(&scim_token).map(|found| found.0),
        Some(scim_id)
    );
    assert_eq!(
        new_only.fingerprint("idempotency/mailbox-password", b"pw"),
        old.fingerprint("idempotency/mailbox-password", b"pw")
    );
    assert_eq!(
        new_only.audit_signing_key().verifying_key(),
        old.audit_signing_key().verifying_key()
    );
    assert_eq!(
        new_only.cell_metrics_credential(tenant),
        old.cell_metrics_credential(tenant)
    );
    // The retired key alone, or a stranger's, no longer starts.
    for key in [MASTER_KEY, STRANGER] {
        let error = keys::load_root(&h.pool, SecretBox::from_hex(key).unwrap())
            .await
            .unwrap_err();
        assert!(
            matches!(error, keys::KeyError::RootUnreadable(_)),
            "{error}"
        );
    }
    // A value under a key nobody configured is reported, never rewritten.
    sqlx::query(
        "UPDATE jobs SET payload = jsonb_build_object('sealedPassword', $2::text) WHERE id = $1",
    )
    .bind(job)
    .bind(
        SecretBox::from_hex(STRANGER)
            .unwrap()
            .seal(tenant, "mailbox_password", b"x")
            .unwrap(),
    )
    .execute(&h.pool)
    .await
    .unwrap();
    let report = keys::reseal_all(&h.pool, &new_only).await.unwrap();
    assert_eq!((report.resealed, report.unreadable), (0, 1));
    let status = keys::status(&h.pool, &new_only).await.unwrap();
    assert_eq!(status.unknown, 1);
    assert!(!status.previous_keys_retirable);
}

// ---------------------------------------------------------------- isolation

/// Every resource one tenant owns, by the path parameter that names it.
struct Seeded {
    tenant: String,
    slug: String,
    domain_name: String,
    scim_token: String,
    ids: std::collections::BTreeMap<&'static str, String>,
}

impl Seeded {
    /// Strings that must never appear in another tenant's successful answers.
    fn identifiers(&self) -> Vec<String> {
        let mut values: Vec<String> = self.ids.values().cloned().collect();
        values.push(self.slug.clone());
        values.push(self.domain_name.clone());
        values
    }
}

async fn seed_tenant(h: &Harness, slug: &str, actor: &str, role: &str) -> Seeded {
    let tenant = h.create_tenant(&format!("iso-tenant-{slug}"), slug).await;
    let (status, binding) = h
        .admin(
            "POST",
            "/v1/role-bindings",
            Some(&format!("iso-bind-{slug}")),
            Some(json!({"actorId": actor, "tenantId": tenant, "role": role})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{binding}");
    h.wait_tenant(&tenant, "active").await;
    let domain_name = format!("{slug}.example");
    let domain = h.create_domain(&tenant, &domain_name).await;
    h.wait_for(
        "the domain to be active",
        "SELECT EXISTS (SELECT 1 FROM domains WHERE id = $1::uuid AND status = 'active')",
        &domain,
    )
    .await;
    let (status, body) = h.create_mailbox(&tenant, &domain, "alice").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let mailbox = body["data"]["id"].as_str().unwrap().to_owned();
    h.wait_mailbox(&mailbox, "active").await;
    let (status, hook) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{tenant}/webhooks"),
            Some(&format!("iso-hook-{slug}")),
            Some(json!({"url": "http://127.0.0.1:9/hook", "eventTypes": ["tenant.*"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hook}");
    let webhook = hook["data"]["id"].as_str().unwrap().to_owned();
    let (status, body) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{tenant}/webhooks/{webhook}/test"),
            Some(&format!("iso-hook-test-{slug}")),
            None,
        )
        .await;
    assert!(status.is_success(), "{status} {body}");
    let (_, deliveries) = h
        .admin(
            "GET",
            &format!("/v1/tenants/{tenant}/webhooks/{webhook}/deliveries"),
            None,
            None,
        )
        .await;
    let delivery = deliveries["data"][0]["id"].as_str().unwrap().to_owned();
    let (status, scim) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{tenant}/scim-tokens"),
            Some(&format!("iso-scim-{slug}")),
            Some(json!({"description": "IdP", "expiresInDays": 30})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{scim}");
    let (status, backup) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{tenant}/backups"),
            Some(&format!("iso-backup-{slug}")),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{backup}");
    let backup = backup["data"]["id"].as_str().unwrap().to_owned();
    h.wait_for(
        "the backup to complete",
        "SELECT EXISTS (SELECT 1 FROM backups WHERE id = $1::uuid AND status = 'completed')",
        &backup,
    )
    .await;
    let (status, hold) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{tenant}/legal-holds"),
            Some(&format!("iso-hold-{slug}")),
            Some(json!({"reason": "Litigation"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hold}");
    let migration = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO mail_migrations (id, tenant_id, mailbox_id, status, source_host, source_port,
             source_security, source_username, requested_by, finished_at, error)
         VALUES ($1, $2::uuid, $3::uuid, 'failed', 'imap.legacy.example', 993, 'tls', 'legacy',
                 'oidc|seed', now(), 'seeded')",
    )
    .bind(migration)
    .bind(&tenant)
    .bind(&mailbox)
    .execute(&h.pool)
    .await
    .unwrap();
    let ids = std::collections::BTreeMap::from([
        ("tenantId", tenant.clone()),
        ("domainId", domain),
        ("mailboxId", mailbox.clone()),
        ("userId", mailbox),
        ("webhookId", webhook),
        ("deliveryId", delivery),
        ("tokenId", scim["data"]["id"].as_str().unwrap().to_owned()),
        ("backupId", backup),
        ("holdId", hold["data"]["id"].as_str().unwrap().to_owned()),
        ("migrationId", migration.to_string()),
        (
            "bindingId",
            binding["data"]["id"].as_str().unwrap().to_owned(),
        ),
    ]);
    Seeded {
        tenant,
        slug: slug.to_owned(),
        domain_name,
        scim_token: scim["token"].as_str().unwrap().to_owned(),
        ids,
    }
}

/// Path parameters that name fixed, public things, not tenant resources.
fn constant_param(name: &str) -> Option<&'static str> {
    match name {
        "name" => Some("User"),
        "schemaId" => Some("urn:ietf:params:scim:schemas:core:2.0:User"),
        _ => None,
    }
}

fn fill(path: &str, value: impl Fn(&str) -> String) -> String {
    path.split('/')
        .map(
            |segment| match segment.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
                Some(name) => constant_param(name).map_or_else(|| value(name), str::to_owned),
                None => segment.to_owned(),
            },
        )
        .collect::<Vec<_>>()
        .join("/")
}

/// A valid query for each operation that needs one, for the same reason.
fn query_for(method: &str, shape: &str) -> Option<&'static str> {
    match (method, shape) {
        ("GET", "/v1/tenants/{}/personal-data") => Some("address=someone%40iso.example"),
        _ => None,
    }
}

/// A valid body for each operation that takes one, so requests reach the
/// authorization and lookup they are meant to test, not body validation.
fn body_for(method: &str, shape: &str) -> Option<Value> {
    let scim_user = json!({
        "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
        "userName": "zed@iso.example", "active": true
    });
    Some(match (method, shape) {
        ("POST", "/v1/tenants") => {
            json!({"slug": "iso-evil", "displayName": "x", "plan": "business"})
        }
        ("POST", "/v1/role-bindings") => {
            json!({"actorId": "oidc|acme-admin", "tenantId": Uuid::now_v7(), "role": "tenant_admin"})
        }
        ("PUT", "/v1/tenants/{}/quota") => json!({
            "maxDomains": 2, "maxMailboxes": 3,
            "maxStorageBytes": 10_i64 * 1073741824, "defaultMailboxQuotaBytes": 1073741824_i64
        }),
        ("PUT", "/v1/tenants/{}/branding") => json!({"primaryColor": "#112233"}),
        ("PUT", "/v1/tenants/{}/security-contacts") => json!({"emails": ["sec@iso.example"]}),
        ("PUT", "/v1/tenants/{}/mail-policy") => json!({"maxRecipients": 20}),
        ("PUT", "/v1/tenants/{}/backup-policy") => json!({"retentionDays": 7}),
        ("POST", "/v1/tenants/{}/backups/{}/restore") => json!({}),
        ("POST", "/v1/tenants/{}/legal-holds") => json!({"reason": "Litigation"}),
        ("POST", "/v1/tenants/{}/legal-holds/{}/release") => json!({"reason": "Closed"}),
        ("PUT", "/v1/tenants/{}/sso") => json!({
            "enabled": true, "issuerUrl": "https://login.iso.example/v2.0",
            "clientId": "starmail-mail", "audiences": ["api://starmail"]
        }),
        ("POST", "/v1/tenants/{}/break-glass") => {
            json!({"role": "tenant_auditor", "durationMinutes": 30, "reason": "Support ticket 4242"})
        }
        ("POST", "/v1/tenants/{}/webhooks") | ("PUT", "/v1/tenants/{}/webhooks/{}") => {
            json!({"url": "http://127.0.0.1:9/hook", "eventTypes": ["tenant.*"]})
        }
        ("POST", "/v1/tenants/{}/scim-tokens") => json!({"description": "x", "expiresInDays": 30}),
        ("POST", "/v1/tenants/{}/domains") => json!({"name": "iso-new.example"}),
        ("POST", "/v1/tenants/{}/mailboxes") => json!({
            "domainId": Uuid::now_v7(), "localPart": "zed", "password": "Brand-New-Passw0rd-2026"
        }),
        ("POST", "/v1/tenants/{}/mailboxes/{}/rotate-credentials") => {
            json!({"password": "Brand-New-Passw0rd-2026"})
        }
        ("POST", "/v1/tenants/{}/mailbox-imports") => json!({"mailboxes": [
            {"address": "zed@iso.example", "password": "Imported-Passw0rd-1234"}
        ]}),
        ("POST", "/v1/tenants/{}/migrations") => json!({
            "mailboxId": Uuid::now_v7(),
            "source": {"host": "imap.legacy.example", "port": 993, "security": "tls",
                       "username": "legacy", "password": "legacy-secret"}
        }),
        ("POST", "/v1/tenants/{}/migrations/{}/retry") => json!({"password": "legacy-secret"}),
        ("POST", "/scim/v2/tenants/{}/Users") | ("PUT", "/scim/v2/tenants/{}/Users/{}") => {
            scim_user
        }
        ("PATCH", "/scim/v2/tenants/{}/Users/{}") => json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": false}]
        }),
        _ => return None,
    })
}

/// One request as an attacker sends it: a valid body, a fresh idempotency
/// key, and `If-Match: "1"` on mutations, so the answer depends only on
/// authorization and lookup.
async fn probe(
    h: &Harness,
    token: &str,
    method: &str,
    uri: &str,
    shape: &str,
) -> (StatusCode, String) {
    let scim = uri.starts_with("/scim/");
    let uri = match query_for(method, shape) {
        Some(query) => format!("{uri}?{query}"),
        None => uri.to_owned(),
    };
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    if method != "GET" {
        builder = builder.header("idempotency-key", Uuid::now_v7().to_string());
        if !scim {
            builder = builder.header("if-match", "\"1\"");
        }
    }
    let body = match body_for(method, shape) {
        Some(value) => {
            let kind = if scim {
                "application/scim+json"
            } else {
                "application/json"
            };
            builder = builder.header("content-type", kind);
            Body::from(serde_json::to_vec(&value).unwrap())
        }
        None => Body::empty(),
    };
    let response = h
        .app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

/// The body with every UUID (and simple UUID) replaced, so answers about
/// different ids can be compared.
fn without_ids(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    let is_hex = |b: u8| b.is_ascii_hexdigit();
    while index < bytes.len() {
        let dashed = bytes.len() - index >= 36
            && bytes[index..index + 36].iter().enumerate().all(|(i, b)| {
                if [8, 13, 18, 23].contains(&i) {
                    *b == b'-'
                } else {
                    is_hex(*b)
                }
            });
        let simple = !dashed
            && bytes.len() - index >= 32
            && bytes[index..index + 32].iter().all(|b| is_hex(*b))
            && (index == 0 || !is_hex(bytes[index - 1]));
        if dashed || simple {
            out.push_str("<id>");
            index += if dashed { 36 } else { 32 };
        } else {
            let ch = text[index..].chars().next().unwrap();
            out.push(ch);
            index += ch.len_utf8();
        }
    }
    out
}

/// The rows a tenant owns, for checking that nothing changed.
async fn tenant_state(h: &Harness, tenant: &str) -> Vec<String> {
    let mut state = Vec::new();
    for table in [
        "tenants",
        "domains",
        "mailboxes",
        "webhook_endpoints",
        "scim_tokens",
        "backups",
        "legal_holds",
        "mail_migrations",
        "role_bindings",
        "tenant_secrets",
        "tenant_quotas",
    ] {
        let column = if table == "tenants" {
            "id"
        } else {
            "tenant_id"
        };
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT row_to_json(t)::text FROM {table} t WHERE {column} = $1::uuid ORDER BY 1"
        )))
        .bind(tenant)
        .fetch_all(&h.pool)
        .await
        .unwrap();
        state.extend(rows.into_iter().map(|row| format!("{table}: {row}")));
    }
    for (name, sql) in [
        (
            "audit events",
            "SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid",
        ),
        (
            "jobs",
            "SELECT count(*) FROM jobs WHERE tenant_id = $1::uuid",
        ),
        (
            "deliveries",
            "SELECT count(*) FROM webhook_deliveries d JOIN webhook_endpoints e ON e.id = d.endpoint_id WHERE e.tenant_id = $1::uuid",
        ),
    ] {
        let count: i64 = sqlx::query_scalar(sql)
            .bind(tenant)
            .fetch_one(&h.pool)
            .await
            .unwrap();
        state.push(format!("{name}: {count}"));
    }
    state
}

/// Phase 6: every operation of the API, generated from `openapi.yaml`, is
/// probed across tenants. An answer about another tenant's resource must be
/// exactly the answer about a resource that does not exist (same status,
/// same body once ids are masked), never a success or a server error, and
/// must leave the other tenant unchanged. Malformed ids never cause a
/// server error.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn every_operation_is_isolated_between_tenants() {
    use starmail_control_plane::backup::BackupStore;

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let root = std::env::temp_dir().join(format!("starmail-it-iso-{}", Uuid::now_v7().simple()));
    let worker = {
        let worker = h
            .worker("iso-worker")
            .with_private_webhooks(true)
            .with_backup_store(Some(BackupStore::new(&root)));
        tokio::spawn(async move {
            let _ = worker.run().await;
        })
    };
    let acme = seed_tenant(&h, "iso-acme", "oidc|acme-admin", "tenant_admin").await;
    let beta = seed_tenant(&h, "iso-beta", "oidc|beta-auditor", "tenant_auditor").await;
    // Nothing may still be changing either tenant when the matrix starts.
    h.wait_idle(&acme.tenant).await;
    h.wait_idle(&beta.tenant).await;
    worker.abort();
    let _ = worker.await;
    let before = tenant_state(&h, &beta.tenant).await;
    let forbidden_text = beta.identifiers();
    let mut leaks = Vec::new();
    let mut failures = Vec::new();
    let mut probes = 0_usize;
    let mut record = |what: String, ok: bool| {
        if !ok {
            failures.push(what);
        }
    };

    let operations = spec::operations();
    for operation in operations
        .iter()
        .filter(|op| op.params().contains(&"tenantId".to_owned()))
    {
        let shape = operation.shape();
        let scim = operation.path.starts_with("/scim/");
        let token = if scim {
            acme.scim_token.as_str()
        } else {
            ACME_ADMIN
        };
        let method = operation.method.as_str();
        let label = format!("{method} {}", operation.path);

        // Sanity: reads of the actor's own resources succeed, so the
        // matrix reaches real handlers with real ids. Some reads under a
        // tenant are the platform's alone (they answer 403 to anyone else,
        // checked below with every other probe).
        const PLATFORM_ONLY_READS: [&str; 1] = ["/v1/tenants/{tenantId}/data-key"];
        if method == "GET" && !PLATFORM_ONLY_READS.contains(&operation.path.as_str()) {
            let uri = fill(&operation.path, |name| acme.ids[name].clone());
            let (status, body) = probe(&h, token, method, &uri, &shape).await;
            probes += 1;
            record(
                format!("{label}: own read answered {status}: {body}"),
                status.is_success(),
            );
            if status.is_success() {
                for value in &forbidden_text {
                    if body.contains(value.as_str()) {
                        leaks.push(format!("{label} (own read) contains {value}"));
                    }
                }
            }
        }

        // Another tenant: its id versus an id that exists nowhere.
        let foreign = fill(&operation.path, |name| {
            if name == "tenantId" {
                beta.tenant.clone()
            } else {
                beta.ids[name].clone()
            }
        });
        let nowhere = fill(&operation.path, |_| Uuid::now_v7().to_string());
        let (status_foreign, body_foreign) = probe(&h, token, method, &foreign, &shape).await;
        let (status_nowhere, body_nowhere) = probe(&h, token, method, &nowhere, &shape).await;
        probes += 2;
        record(
            format!(
                "{label}: another tenant answered {status_foreign} {body_foreign} but nowhere {status_nowhere} {body_nowhere}"
            ),
            status_foreign == status_nowhere
                && without_ids(&body_foreign) == without_ids(&body_nowhere),
        );
        record(
            format!("{label}: another tenant answered {status_foreign}"),
            status_foreign.is_client_error(),
        );

        // The actor's own tenant, one resource id at a time taken from the
        // other tenant, versus that id from nowhere.
        for param in operation
            .params()
            .iter()
            .filter(|p| *p != "tenantId" && constant_param(p).is_none())
        {
            let crossed = fill(&operation.path, |name| {
                if name == param {
                    beta.ids[name].clone()
                } else {
                    acme.ids[name].clone()
                }
            });
            let missing = fill(&operation.path, |name| {
                if name == param {
                    Uuid::now_v7().to_string()
                } else {
                    acme.ids[name].clone()
                }
            });
            let (status_crossed, body_crossed) = probe(&h, token, method, &crossed, &shape).await;
            let (status_missing, body_missing) = probe(&h, token, method, &missing, &shape).await;
            probes += 2;
            record(
                format!(
                    "{label} [{param} of the other tenant]: {status_crossed} {body_crossed} vs missing {status_missing} {body_missing}"
                ),
                status_crossed == status_missing
                    && without_ids(&body_crossed) == without_ids(&body_missing),
            );
            record(
                format!("{label} [{param} of the other tenant]: answered {status_crossed}"),
                status_crossed.is_client_error(),
            );
        }

        // Malformed ids in every position: refused, never a server error.
        for param in operation
            .params()
            .iter()
            .filter(|p| constant_param(p).is_none())
        {
            for bad in [
                "x",
                "0",
                "00000000-0000-0000-0000-000000000000",
                "%2e%2e",
                "..%2f..%2fv1%2ftenants",
                "%00",
                "1'%20OR%20'1'%3D'1",
                "%F0%9F%92%A5",
                &"a".repeat(300),
            ] {
                let uri = fill(&operation.path, |name| {
                    if name == param {
                        bad.to_owned()
                    } else {
                        acme.ids[name].clone()
                    }
                });
                let (status, body) = probe(&h, token, method, &uri, &shape).await;
                probes += 1;
                record(
                    format!("{label} [{param} = {bad}]: answered {status} {body}"),
                    status.is_client_error(),
                );
            }
        }
    }

    // Operations outside a tenant's path: each one is classified here, so a
    // new one must be.
    let global: Vec<&spec::Operation> = operations
        .iter()
        .filter(|op| !op.params().contains(&"tenantId".to_owned()))
        .collect();
    let classified = [
        ("GET", "/health/live"),
        ("GET", "/health/ready"),
        ("GET", "/source"),
        ("GET", "/privacy"),
        ("GET", "/metrics"),
        ("GET", "/internal/v1/mail-routes"),
        ("GET", "/v1/alerts"),
        ("POST", "/v1/alerts/alertmanager"),
        ("GET", "/v1/tenants"),
        ("POST", "/v1/tenants"),
        ("GET", "/v1/login-discovery"),
        ("GET", "/v1/audit-export/keys"),
        ("GET", "/v1/platform/keys"),
        ("POST", "/v1/platform/keys/root/rotate"),
        ("POST", "/v1/platform/keys/root/retire"),
        ("GET", "/v1/platform/cell-images"),
        ("GET", "/v1/platform/cell-upgrades"),
        ("POST", "/v1/platform/cell-upgrades"),
        ("GET", "/v1/platform/cell-upgrades/{upgradeId}"),
        ("POST", "/v1/platform/cell-upgrades/{upgradeId}/promote"),
        ("POST", "/v1/platform/cell-upgrades/{upgradeId}/rollback"),
        ("GET", "/v1/platform/cell-hosts"),
        ("GET", "/v1/platform/cell-hosts/{host}"),
        ("PATCH", "/v1/platform/cell-hosts/{host}"),
        ("DELETE", "/v1/platform/cell-hosts/{host}"),
        ("POST", "/v1/platform/cell-hosts/{host}/drain"),
        ("POST", "/v1/platform/cell-hosts/{host}/sealing-key"),
        ("DELETE", "/v1/platform/cell-hosts/{host}/sealing-key"),
        ("GET", "/v1/jobs"),
        ("GET", "/v1/me"),
        ("GET", "/v1/audit-events"),
        ("GET", "/v1/role-bindings"),
        ("POST", "/v1/role-bindings"),
        ("DELETE", "/v1/role-bindings/{bindingId}"),
    ];
    for operation in &global {
        assert!(
            classified.contains(&(operation.method.as_str(), operation.path.as_str())),
            "{} {} is not classified in the isolation matrix",
            operation.method,
            operation.path
        );
    }
    // Platform-only and machine-only operations refuse a tenant administrator.
    let upgrade = format!("/v1/platform/cell-upgrades/{}", Uuid::now_v7());
    let promote = format!("{upgrade}/promote");
    let rollback = format!("{upgrade}/rollback");
    for (method, uri) in [
        ("GET", "/v1/platform/cell-images"),
        ("GET", "/v1/platform/cell-upgrades"),
        ("POST", "/v1/platform/cell-upgrades"),
        ("GET", upgrade.as_str()),
        ("POST", promote.as_str()),
        ("POST", rollback.as_str()),
        ("GET", "/metrics"),
        ("GET", "/internal/v1/mail-routes"),
        ("GET", "/v1/alerts"),
        ("POST", "/v1/alerts/alertmanager"),
        ("POST", "/v1/tenants"),
        ("GET", "/v1/platform/keys"),
        ("POST", "/v1/platform/keys/root/rotate"),
        ("POST", "/v1/platform/keys/root/retire"),
        ("GET", "/v1/platform/cell-hosts"),
        ("GET", "/v1/platform/cell-hosts/default"),
        ("PATCH", "/v1/platform/cell-hosts/default"),
        ("DELETE", "/v1/platform/cell-hosts/default"),
        ("POST", "/v1/platform/cell-hosts/default/drain"),
    ] {
        let (status, body) = probe(&h, ACME_ADMIN, method, uri, &spec::shape(uri)).await;
        probes += 1;
        record(
            format!("{method} {uri}: a tenant administrator got {status} {body}"),
            status.is_client_error(),
        );
    }
    // Lists: the actor's own data only, and a filter on another tenant
    // answers like a filter on no tenant.
    let login = format!("/v1/login-discovery?domain={}", acme.domain_name);
    for uri in [
        "/health/live",
        "/health/ready",
        "/source",
        "/privacy",
        "/v1/tenants",
        "/v1/audit-export/keys",
        "/v1/jobs",
        "/v1/me",
        "/v1/audit-events",
        "/v1/role-bindings",
        login.as_str(),
    ] {
        let (status, body) = probe(&h, ACME_ADMIN, "GET", uri, &spec::shape(uri)).await;
        probes += 1;
        if status.is_success() {
            for value in &forbidden_text {
                if body.contains(value.as_str()) {
                    leaks.push(format!("GET {uri} contains {value}"));
                }
            }
        }
    }
    let (status, body) = probe(&h, ACME_ADMIN, "GET", "/v1/tenants", "/v1/tenants").await;
    record(
        format!("GET /v1/tenants lists the own tenant: {status} {body}"),
        body.contains(&acme.tenant),
    );
    for path in ["/v1/jobs", "/v1/audit-events", "/v1/role-bindings"] {
        let (status_foreign, body_foreign) = probe(
            &h,
            ACME_ADMIN,
            "GET",
            &format!("{path}?tenantId={}", beta.tenant),
            path,
        )
        .await;
        let (status_nowhere, body_nowhere) = probe(
            &h,
            ACME_ADMIN,
            "GET",
            &format!("{path}?tenantId={}", Uuid::now_v7()),
            path,
        )
        .await;
        probes += 2;
        record(
            format!(
                "GET {path}?tenantId=<other>: {status_foreign} {body_foreign} vs nowhere {status_nowhere} {body_nowhere}"
            ),
            status_foreign == status_nowhere
                && without_ids(&body_foreign) == without_ids(&body_nowhere),
        );
        record(
            format!("GET {path}?tenantId=<other> answered {status_foreign}"),
            !status_foreign.is_success(),
        );
    }
    // Granting oneself a role in another tenant, or removing its bindings.
    let bind = |tenant: String| json!({"actorId": "oidc|acme-admin", "tenantId": tenant, "role": "tenant_admin"});
    let mut answers = Vec::new();
    for tenant in [beta.tenant.clone(), Uuid::now_v7().to_string()] {
        let (status, body) = h
            .call(
                Some(ACME_ADMIN),
                "POST",
                "/v1/role-bindings",
                Some(&Uuid::now_v7().to_string()),
                None,
                Some(bind(tenant)),
            )
            .await;
        answers.push((status, without_ids(&body.to_string())));
    }
    record(
        format!("POST /v1/role-bindings into another tenant: {answers:?}"),
        answers[0] == answers[1] && answers[0].0.is_client_error(),
    );
    let foreign = format!("/v1/role-bindings/{}", beta.ids["bindingId"]);
    let nowhere = format!("/v1/role-bindings/{}", Uuid::now_v7());
    let a = probe(&h, ACME_ADMIN, "DELETE", &foreign, "/v1/role-bindings/{}").await;
    let b = probe(&h, ACME_ADMIN, "DELETE", &nowhere, "/v1/role-bindings/{}").await;
    probes += 4;
    record(
        format!("DELETE another tenant's role binding: {a:?} vs {b:?}"),
        a.0 == b.0 && without_ids(&a.1) == without_ids(&b.1) && a.0.is_client_error(),
    );

    let after = tenant_state(&h, &beta.tenant).await;
    let changed: Vec<_> = after.iter().filter(|row| !before.contains(row)).collect();
    let gone: Vec<_> = before.iter().filter(|row| !after.contains(row)).collect();
    assert!(
        changed.is_empty(),
        "the other tenant changed: {gone:#?} became {changed:#?}"
    );
    assert!(
        leaks.is_empty(),
        "another tenant's identifiers leaked: {leaks:#?}"
    );
    assert!(
        failures.is_empty(),
        "{} of {probes} probes failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(probes > 1000, "only {probes} probes");
    eprintln!(
        "isolation matrix: {probes} probes over {} operations",
        operations.len()
    );
    let _ = std::fs::remove_dir_all(root);
}

/// R4: request rate limits, through the whole router.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn requests_are_rate_limited_per_token_address_and_failure() {
    use starmail_control_plane::rate_limit::{Rate, RateLimitConfig};

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let auth = Authenticator::Dev {
        admin_token: Arc::from(ADMIN),
        actor_tokens: Arc::from(vec![(ACME_ADMIN.to_owned(), "oidc|acme-admin".to_owned())]),
    };
    let app = api::router(
        AppState::with_auth(h.pool.clone(), auth, h.secrets.clone())
            .with_metrics_token(Some(METRICS_TOKEN.to_owned()))
            .with_rate_limits(Some(RateLimitConfig {
                per_ip: Rate::parse("40/m").unwrap(),
                per_token: Rate::parse("5/m").unwrap(),
                expensive: Rate::parse("2/m").unwrap(),
                auth_failures: Rate::parse("3/m").unwrap(),
                trusted_proxies: Vec::new(),
                shared: true,
            })),
    );
    let send = |token: &str, uri: &str| {
        let app = app.clone();
        let request = Request::builder()
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        async move {
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let retry = response
                .headers()
                .get("retry-after")
                .map(|value| value.to_str().unwrap().to_owned());
            let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
            (
                status,
                retry,
                serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
            )
        }
    };

    // Per token: five, then 429 with Retry-After; another token is unaffected.
    for _ in 0..5 {
        assert_eq!(send(ADMIN, "/v1/me").await.0, StatusCode::OK);
    }
    let (status, retry, body) = send(ADMIN, "/v1/me").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["error"]["code"], "rate_limited");
    assert_eq!(body["error"]["details"]["scope"], "token");
    let retry: u64 = retry.expect("Retry-After").parse().unwrap();
    assert!((1..=12).contains(&retry), "{retry}");
    assert_eq!(send(ACME_ADMIN, "/v1/me").await.0, StatusCode::OK);
    // Health checks are never limited.
    for _ in 0..50 {
        assert_eq!(send(ADMIN, "/health/live").await.0, StatusCode::OK);
    }

    // Expensive operations have their own, smaller allowance.
    let export = format!("/v1/tenants/{}/audit-export", Uuid::now_v7());
    for _ in 0..2 {
        assert_ne!(
            send(ACME_ADMIN, &export).await.0,
            StatusCode::TOO_MANY_REQUESTS
        );
    }
    let (status, _, body) = send(ACME_ADMIN, &export).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["details"]["scope"], "expensive");

    // Failed authentications: three, then the address is refused, except
    // for a token that recently authenticated.
    for index in 0..3 {
        let guess = format!("guess-{index}-000000000000000000000000000000");
        assert_eq!(send(&guess, "/v1/me").await.0, StatusCode::UNAUTHORIZED);
    }
    let (status, retry, body) = send("guess-x-000000000000000000000000000000", "/v1/me").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body["error"]["details"]["scope"], "auth_failures");
    assert!(retry.is_some());
    let (status, _, body) = send(ACME_ADMIN, "/v1/tenants").await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a known-good token still works: {body}"
    );
    // A public endpoint or an unknown route does not make a guessed token good.
    assert_eq!(
        send(
            "probe-0000000000000000000000000000000000",
            "/v1/audit-export/keys"
        )
        .await
        .0,
        StatusCode::TOO_MANY_REQUESTS
    );

    // Refusals are counted by limit.
    let (status, _, _) = send(METRICS_TOKEN, "/metrics").await;
    assert!(status == StatusCode::OK || status == StatusCode::TOO_MANY_REQUESTS);
    let metrics = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header("authorization", format!("Bearer {METRICS_TOKEN}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let text = String::from_utf8(
        to_bytes(metrics.into_body(), 1 << 20)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    for scope in ["token", "expensive", "auth_failures"] {
        assert!(
            text.contains(&format!(
                "starmail_http_rate_limited_total{{scope=\"{scope}\"}}"
            )),
            "{scope}: {text}"
        );
    }
    assert!(
        text.contains("status=\"429\""),
        "429s are counted by route too"
    );
}

async fn audit_event(executor: impl sqlx::PgExecutor<'_>, action: &str) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO audit_events (id, actor_id, action, resource_type, resource_id)
         VALUES ($1, 'it', $2, 'test', 'r')",
    )
    .bind(id)
    .bind(action)
    .execute(executor)
    .await
    .unwrap();
    id
}

/// Event ids of every segment in the fake bucket, in order, after checking
/// the archive's signatures and chain.
fn archived_events(fake: &Arc<std::sync::Mutex<FakeS3>>, secrets: &SecretBox) -> Vec<String> {
    let fake = fake.lock().unwrap();
    let mut segments: Vec<(String, Vec<u8>)> = fake
        .objects
        .iter()
        .filter(|(key, _)| key.starts_with("it/audit/"))
        .map(|(key, bytes)| (key.clone(), bytes.clone()))
        .collect();
    segments.sort();
    starmail_control_plane::audit_archive::verify_archive(
        &segments,
        &secrets.audit_verifying_keys(),
    )
    .unwrap();
    segments
        .iter()
        .flat_map(|(_, bytes)| {
            String::from_utf8(bytes.clone())
                .unwrap()
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .filter(|line| line["type"] == "event")
                .map(|line| line["id"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// The audit archive (R8): every event reaches the locked bucket once, in
/// signed and chained segments; an event whose transaction commits late is
/// not skipped; a bucket that does not lock what it stores is refused.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn audit_archive_ships_every_event_write_once() {
    use starmail_control_plane::{
        audit_archive::{ArchiveError, AuditArchiver},
        config::AuditArchiveConfig,
        s3::LockMode,
    };

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let (fake, endpoint) = start_fake_s3().await;
    fake.lock().unwrap().lock_enabled = true;
    let s3 = fake_s3_client(&endpoint, FAKE_S3_ACCESS_KEY);
    let config = AuditArchiveConfig {
        interval_secs: 60,
        ..AuditArchiveConfig::new(s3.config().clone(), LockMode::Compliance, 30)
    };
    let archiver = AuditArchiver::new(h.pool.clone(), h.secrets.clone(), &config).unwrap();
    assert!(s3.bucket_lock_enabled().await.unwrap());

    // Events from the API and written directly.
    h.create_tenant("archive-tenant", "archive").await;
    let first = audit_event(&h.pool, "test.first").await;
    let shipped = archiver.ship().await.unwrap();
    assert_eq!(shipped.segments, 1);
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events")
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(shipped.events as i64, total);
    let archived = archived_events(&fake, &h.secrets);
    assert!(archived.contains(&first.to_string()));
    assert_eq!(archiver.ship().await.unwrap().segments, 0, "nothing new");
    {
        let fake = fake.lock().unwrap();
        let (mode, until) = &fake.locks["it/audit/000000000001.ndjson"];
        assert_eq!(mode, "COMPLIANCE");
        let until = chrono::DateTime::parse_from_rfc3339(until).unwrap();
        assert!(until > chrono::Utc::now() + chrono::Duration::days(29));
    }
    // Written once: the object cannot be replaced or removed.
    assert!(
        s3.put(
            "it/audit/000000000001.ndjson",
            bytes::Bytes::from_static(b"x")
        )
        .await
        .is_err()
    );
    assert!(s3.delete("it/audit/000000000001.ndjson").await.is_err());

    // A transaction still open holds back every event written after it
    // began, so its own event is not skipped when it commits.
    let mut open = h.pool.begin().await.unwrap();
    let late = audit_event(&mut *open, "test.late").await;
    let after = audit_event(&h.pool, "test.after").await;
    assert_eq!(archiver.ship().await.unwrap().segments, 0, "held back");
    open.commit().await.unwrap();
    let shipped = archiver.ship().await.unwrap();
    assert_eq!((shipped.segments, shipped.events), (1, 2));
    let archived = archived_events(&fake, &h.secrets);
    assert_eq!(
        &archived[archived.len() - 2..],
        &[late.to_string(), after.to_string()]
    );

    // A store that accepts lock headers but keeps no lock: nothing is
    // recorded, and the events go out once a lock holds.
    fake.lock().unwrap().ignore_locks = true;
    let unlocked = audit_event(&h.pool, "test.unlocked").await;
    assert!(matches!(
        archiver.ship().await,
        Err(ArchiveError::NotLocked)
    ));
    let segments: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_archive_segments")
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(segments, 2);
    fake.lock().unwrap().ignore_locks = false;
    assert_eq!(archiver.ship().await.unwrap().segments, 1);
    let archived = archived_events(&fake, &h.secrets);
    assert_eq!(archived.last(), Some(&unlocked.to_string()));
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events")
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(archived.len() as i64, total, "every event exactly once");

    // The head recorded in the database is the archive's.
    let head: String =
        sqlx::query_scalar("SELECT sha256 FROM audit_archive_segments ORDER BY seq DESC LIMIT 1")
            .fetch_one(&h.pool)
            .await
            .unwrap();
    let object = fake.lock().unwrap().objects["it/audit/000000000003.ndjson"].clone();
    assert_eq!(
        head,
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&object))
    );

    // Metrics report the backlog when the archive is configured.
    let app = api::router(
        AppState::with_auth(
            h.pool.clone(),
            Authenticator::Dev {
                admin_token: Arc::from(ADMIN),
                actor_tokens: Arc::from(Vec::new()),
            },
            h.secrets.clone(),
        )
        .with_metrics_token(Some(METRICS_TOKEN.to_owned()))
        .with_audit_archive(true),
    );
    audit_event(&h.pool, "test.pending").await;
    let bearer = format!("Bearer {METRICS_TOKEN}");
    let (status, _, text) = raw(&app, "GET", "/metrics", &[("authorization", &bearer)], None).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(
        text.contains("starmail_audit_archive_pending_events 1\n"),
        "{text}"
    );
    assert!(
        text.contains("starmail_audit_archive_segments 3\n"),
        "{text}"
    );
    let (_, _, text) = raw(
        &h.app,
        "GET",
        "/metrics",
        &[("authorization", &bearer)],
        None,
    )
    .await;
    assert!(
        !text.contains("starmail_audit_archive"),
        "not configured, not reported"
    );

    // A run that uploaded segment 3 but stopped before recording it: the
    // next run adopts the locked object instead of writing the key again.
    sqlx::query("DELETE FROM audit_archive_segments WHERE seq = 3")
        .execute(&h.pool)
        .await
        .unwrap();
    let puts = |fake: &Arc<std::sync::Mutex<FakeS3>>| {
        fake.lock()
            .unwrap()
            .log
            .iter()
            .filter(|line| line.starts_with("PUT "))
            .count()
    };
    let before = puts(&fake);
    let shipped = archiver.ship().await.unwrap();
    assert_eq!(
        shipped.segments, 2,
        "segment 3 adopted, then the pending event"
    );
    assert_eq!(puts(&fake), before + 1, "only the new segment is uploaded");
    let adopted: String =
        sqlx::query_scalar("SELECT sha256 FROM audit_archive_segments WHERE seq = 3")
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(adopted, head);
    archived_events(&fake, &h.secrets);

    // Something else locked at the next key is not taken for a segment.
    s3.put_locked(
        "it/audit/000000000005.ndjson",
        bytes::Bytes::from_static(b"{}\n"),
        LockMode::Compliance,
        chrono::Utc::now() + chrono::Duration::days(1),
    )
    .await
    .unwrap();
    audit_event(&h.pool, "test.blocked").await;
    assert!(matches!(
        archiver.ship().await,
        Err(ArchiveError::Foreign(5))
    ));

    // A bucket without Object Lock is reported as such.
    fake.lock().unwrap().lock_enabled = false;
    assert!(!s3.bucket_lock_enabled().await.unwrap());
}

/// The audit archive ships on commit (no interval wait) and checks itself:
/// each segment is read back at the version uploaded and compared with the
/// database, so an event rewritten or removed after shipping is found, and
/// a newer object version placed over a segment changes nothing.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn audit_archive_ships_on_commit_and_checks_itself() {
    use starmail_control_plane::{
        audit_archive::{AuditArchiver, Checked},
        config::AuditArchiveConfig,
        s3::LockMode,
    };

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let (fake, endpoint) = start_fake_s3().await;
    fake.lock().unwrap().lock_enabled = true;
    let s3 = fake_s3_client(&endpoint, FAKE_S3_ACCESS_KEY);
    // The interval alone would wait an hour.
    let config = AuditArchiveConfig {
        interval_secs: 3600,
        batch_ms: 200,
        verify_secs: 0,
        ..AuditArchiveConfig::new(s3.config().clone(), LockMode::Compliance, 30)
    };
    let archiver = AuditArchiver::new(h.pool.clone(), h.secrets.clone(), &config).unwrap();
    // The first interval tick ships what is there at start.
    let running = tokio::spawn(archiver.clone().run());
    let segments = |pool: PgPool| async move {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM audit_archive_segments")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    let at_start = segments(h.pool.clone()).await;

    // Committed events are shipped within moments.
    let started = std::time::Instant::now();
    let first = audit_event(&h.pool, "test.on_commit").await;
    let mut tx = h.pool.begin().await.unwrap();
    let second = audit_event(&mut *tx, "test.on_commit.burst").await;
    audit_event(&mut *tx, "test.on_commit.burst").await;
    tx.commit().await.unwrap();
    h.wait_for(
        "the committed events to be archived",
        "SELECT EXISTS (SELECT 1 FROM audit_archive_segments)
           AND NOT EXISTS (SELECT 1 FROM audit_events e WHERE (e.txid, e.id) >
             (SELECT last_txid, last_event_id FROM audit_archive_segments ORDER BY seq DESC LIMIT 1))
           AND $1 = $1",
        "x",
    )
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    let archived = archived_events(&fake, &h.secrets);
    assert!(archived.contains(&first.to_string()) && archived.contains(&second.to_string()));
    assert!(
        segments(h.pool.clone()).await <= at_start + 2,
        "a burst ships in few segments"
    );
    // An event held back by an older open transaction goes out once it
    // commits, without waiting for the interval.
    let mut open = h.pool.begin().await.unwrap();
    let held = audit_event(&mut *open, "test.held").await;
    let after = audit_event(&h.pool, "test.after_held").await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    open.commit().await.unwrap();
    h.wait_for(
        "the held-back events to be archived",
        "SELECT EXISTS (SELECT 1 FROM audit_archive_segments)
           AND NOT EXISTS (SELECT 1 FROM audit_events e WHERE (e.txid, e.id) >
             (SELECT last_txid, last_event_id FROM audit_archive_segments ORDER BY seq DESC LIMIT 1))
           AND $1 = $1",
        "x",
    )
    .await;
    let archived = archived_events(&fake, &h.secrets);
    assert!(archived.contains(&held.to_string()) && archived.contains(&after.to_string()));
    running.abort();

    // Every segment records the version it was uploaded as.
    let unversioned: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_archive_segments WHERE version_id IS NULL")
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(unversioned, 0);
    let total = segments(h.pool.clone()).await as usize;

    // A clean archive checks out, and each segment is marked checked.
    let checked = archiver.verify().await.unwrap();
    assert_eq!(
        checked,
        Checked {
            checked: total,
            failed: 0
        }
    );
    let unchecked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_archive_segments WHERE verified_at IS NULL OR verify_error IS NOT NULL",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(unchecked, 0);

    // A newer version placed over a segment is not what is read back.
    let first_key = "it/audit/000000000001.ndjson".to_owned();
    fake.lock()
        .unwrap()
        .objects
        .insert(first_key.clone(), b"forged".to_vec());
    assert_eq!(archiver.verify().await.unwrap().failed, 0);

    // A superuser rewrites a shipped event: the next check finds it.
    let errors = |pool: PgPool| async move {
        sqlx::query_scalar::<_, String>(
            "SELECT verify_error FROM audit_archive_segments WHERE verify_error IS NOT NULL ORDER BY seq",
        )
        .fetch_all(&pool)
        .await
        .unwrap()
    };
    let tamper = |sql: String| {
        let pool = h.pool.clone();
        async move {
            let mut tx = pool.begin().await.unwrap();
            sqlx::query("ALTER TABLE audit_events DISABLE TRIGGER audit_events_append_only")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("ALTER TABLE audit_events ENABLE TRIGGER audit_events_append_only")
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
    };
    tamper(format!(
        "UPDATE audit_events SET action = 'test.innocent' WHERE id = '{first}'"
    ))
    .await;
    let checked = archiver.verify().await.unwrap();
    assert_eq!(checked.failed, 1, "{checked:?}");
    assert_eq!(
        errors(h.pool.clone()).await,
        [format!("event {first} was changed in the database")]
    );
    // Put back, it checks out again (the error is cleared).
    tamper(format!(
        "UPDATE audit_events SET action = 'test.on_commit' WHERE id = '{first}'"
    ))
    .await;
    for _ in 0..total {
        archiver.verify().await.unwrap();
    }
    assert!(errors(h.pool.clone()).await.is_empty());

    // An event deleted after shipping is found too.
    tamper(format!("DELETE FROM audit_events WHERE id = '{after}'")).await;
    let mut found = Vec::new();
    for _ in 0..total {
        archiver.verify().await.unwrap();
        found = errors(h.pool.clone()).await;
        if !found.is_empty() {
            break;
        }
    }
    assert_eq!(
        found,
        [format!("event {after} is no longer in the database")]
    );

    // The bucket's own copy altered (a store that does not honour its
    // locks): the object no longer matches the segment recorded.
    {
        let mut fake = fake.lock().unwrap();
        let version = fake.latest_version[&first_key].clone();
        fake.versions.get_mut(&version).unwrap()[0] = b' ';
    }
    let mut first_error = None;
    for _ in 0..total {
        archiver.verify().await.unwrap();
        first_error = sqlx::query_scalar::<_, Option<String>>(
            "SELECT verify_error FROM audit_archive_segments WHERE seq = 1",
        )
        .fetch_one(&h.pool)
        .await
        .unwrap();
        if first_error.is_some() {
            break;
        }
    }
    assert!(
        first_error
            .as_deref()
            .is_some_and(|e| e.contains("is not the segment recorded")),
        "{first_error:?}"
    );

    // Metrics report the failures and what waits to be checked.
    let app = api::router(
        AppState::with_auth(
            h.pool.clone(),
            Authenticator::Dev {
                admin_token: Arc::from(ADMIN),
                actor_tokens: Arc::from(Vec::new()),
            },
            h.secrets.clone(),
        )
        .with_metrics_token(Some(METRICS_TOKEN.to_owned()))
        .with_audit_archive(true),
    );
    let bearer = format!("Bearer {METRICS_TOKEN}");
    let (_, _, text) = raw(&app, "GET", "/metrics", &[("authorization", &bearer)], None).await;
    assert!(
        text.contains("starmail_audit_archive_verify_failures 2\n"),
        "{text}"
    );
    assert!(text.contains("starmail_audit_archive_oldest_unverified_age_seconds 0\n"));
    assert!(text.contains("starmail_audit_archive_last_verified_timestamp_seconds "));
}

async fn cell_images(h: &Harness) -> Vec<(String, Option<String>)> {
    sqlx::query_as("SELECT slug, cell_image FROM tenants WHERE status = 'active' ORDER BY slug")
        .fetch_all(&h.pool)
        .await
        .unwrap()
}

async fn wait_upgrade(h: &Harness, upgrade: &str, status: &str) -> Value {
    h.wait_for(
        &format!("cell upgrade to become {status}"),
        &format!("SELECT EXISTS (SELECT 1 FROM cell_upgrades WHERE id = $1::uuid AND status = '{status}')"),
        upgrade,
    )
    .await;
    let (code, body) = h
        .admin(
            "GET",
            &format!("/v1/platform/cell-upgrades/{upgrade}"),
            None,
            None,
        )
        .await;
    assert_eq!(code, StatusCode::OK, "{body}");
    body["data"].clone()
}

/// Upgrade canaries: cells keep the image they are pinned to; an upgrade
/// moves its canaries first, promotion (after the soak, without critical
/// alerts) the rest; a failing cell goes back to its image and halts the
/// upgrade; a rollback returns every upgraded cell.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn cell_upgrades_canary_promote_halt_and_rollback() {
    use starmail_control_plane::backup::BackupStore;

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let root =
        std::env::temp_dir().join(format!("starmail-it-upgrades-{}", Uuid::now_v7().simple()));
    let worker = {
        let worker = h
            .worker("upgrade-worker")
            .with_backup_store(Some(BackupStore::new(&root)));
        tokio::spawn(async move {
            let _ = worker.run().await;
        })
    };
    let mut tenants = Vec::new();
    for slug in ["upg-a", "upg-b", "upg-c"] {
        tenants.push(h.create_tenant(&format!("tenant-{slug}"), slug).await);
    }
    for tenant in &tenants {
        h.wait_tenant(tenant, "active").await;
    }
    let (a, b, c) = (&tenants[0], &tenants[1], &tenants[2]);
    // Started cells are pinned to the provisioner's image.
    assert!(
        cell_images(&h)
            .await
            .iter()
            .all(|(_, image)| image.as_deref() == Some("mock"))
    );
    let (status, images) = h.admin("GET", "/v1/platform/cell-images", None, None).await;
    assert_eq!(status, StatusCode::OK, "{images}");
    assert_eq!(images["data"]["cells"]["mock"]["active"], 3);
    assert_eq!(
        images["data"]["defaultImage"],
        "starmail/stalwart-oss:1.3.2"
    );
    assert_eq!(images["data"]["allowedImages"].as_array().unwrap().len(), 3);

    // Platform administrators only; configured images only; real canaries.
    let create = |image: &str, canaries: Vec<&String>, safety: bool, soak: i64| {
        json!({"targetImage": image, "canaryTenantIds": canaries,
               "safetyBackup": safety, "soakSeconds": soak})
    };
    let (status, _) = h
        .call(
            Some(ACME_OPERATOR),
            "POST",
            "/v1/platform/cell-upgrades",
            Some("upg-forbidden"),
            None,
            Some(create(UPGRADE_IMAGE, vec![a], true, 0)),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = h
        .admin(
            "POST",
            "/v1/platform/cell-upgrades",
            Some("upg-unknown-image"),
            Some(create("evil/stalwart:6.6.6", vec![a], true, 0)),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(body["error"]["code"], "image_not_allowed");
    let stranger = Uuid::now_v7().to_string();
    let (status, body) = h
        .admin(
            "POST",
            "/v1/platform/cell-upgrades",
            Some("upg-unknown-tenant"),
            Some(create(UPGRADE_IMAGE, vec![&stranger], true, 0)),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        body["error"]["details"]["canaries"][0]["reason"],
        "not_found"
    );

    // The canary, with its safety backup, soaking for an hour.
    let (status, body) = h
        .admin(
            "POST",
            "/v1/platform/cell-upgrades",
            Some("upg-1"),
            Some(create(UPGRADE_IMAGE, vec![a], true, 3600)),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let upgrade = body["data"]["id"].as_str().unwrap().to_owned();
    assert_eq!(body["data"]["status"], "canary");
    let (status, body) = h
        .admin(
            "POST",
            "/v1/platform/cell-upgrades",
            Some("upg-second"),
            Some(create(UPGRADE_IMAGE, vec![b], true, 0)),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "upgrade_in_progress");
    let data = wait_upgrade(&h, &upgrade, "awaiting_promotion").await;
    assert_eq!(data["counts"]["upgraded"], 1, "{data}");
    let canary = &data["cells"][0];
    assert_eq!(canary["tenantId"], a.as_str());
    assert_eq!(canary["fromImage"], "mock");
    let backup = canary["backupId"]
        .as_str()
        .expect("a safety backup")
        .to_owned();
    let (trigger, backup_status): (String, String) =
        sqlx::query_as("SELECT trigger, status FROM backups WHERE id = $1::uuid")
            .bind(&backup)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(
        (trigger.as_str(), backup_status.as_str()),
        ("pre_upgrade", "completed")
    );
    let images = cell_images(&h).await;
    assert_eq!(images[0].1.as_deref(), Some(UPGRADE_IMAGE), "{images:?}");
    assert_eq!(
        images[1].1.as_deref(),
        Some("mock"),
        "only the canary moved"
    );

    // Promotion waits for the soak, then for critical alerts to resolve.
    let promote = format!("/v1/platform/cell-upgrades/{upgrade}/promote");
    let (status, body) = h.admin("POST", &promote, Some("upg-promote-1"), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "canary_soaking");
    assert!(
        body["error"]["details"]["retryAfterSeconds"]
            .as_i64()
            .unwrap()
            > 3000
    );
    sqlx::query("UPDATE cell_upgrades SET soak_seconds = 0 WHERE id = $1::uuid")
        .bind(&upgrade)
        .execute(&h.pool)
        .await
        .unwrap();
    sqlx::query(
        r#"INSERT INTO alerts (id, fingerprint, starts_at, tenant_id, audience, name, severity, status)
           VALUES ($1, 'abc123', now(), $2::uuid, 'platform', 'StarMailCellDown', 'critical', 'firing')"#,
    )
    .bind(Uuid::now_v7())
    .bind(a)
    .execute(&h.pool)
    .await
    .unwrap();
    let (status, body) = h.admin("POST", &promote, Some("upg-promote-2"), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "alerts_firing");
    assert_eq!(
        body["error"]["details"]["alerts"][0]["name"],
        "StarMailCellDown"
    );
    sqlx::query("UPDATE alerts SET status = 'resolved', resolved_at = now()")
        .execute(&h.pool)
        .await
        .unwrap();
    let (status, body) = h.admin("POST", &promote, Some("upg-promote-3"), None).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["data"]["status"], "rolling");
    let data = wait_upgrade(&h, &upgrade, "completed").await;
    assert_eq!(data["counts"]["upgraded"], 3, "{data}");
    assert!(
        cell_images(&h)
            .await
            .iter()
            .all(|(_, image)| image.as_deref() == Some(UPGRADE_IMAGE))
    );
    let (status, body) = h.admin("POST", &promote, Some("upg-promote-4"), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    // Rolled back after completion: every cell returns to its image.
    let rollback = format!("/v1/platform/cell-upgrades/{upgrade}/rollback");
    let (status, body) = h
        .admin("POST", &rollback, Some("upg-rollback-1"), None)
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let data = wait_upgrade(&h, &upgrade, "rolled_back").await;
    assert_eq!(data["counts"]["rolled_back"], 3, "{data}");
    assert!(
        cell_images(&h)
            .await
            .iter()
            .all(|(_, image)| image.as_deref() == Some("mock"))
    );

    // A cell that fails its check goes back to its image and halts the
    // upgrade; nothing is promoted and nothing new starts until rollback.
    let (status, body) = h
        .admin(
            "POST",
            "/v1/platform/cell-upgrades",
            Some("upg-2"),
            Some(create(FAILING_IMAGE, vec![b, c], false, 0)),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    let failing = body["data"]["id"].as_str().unwrap().to_owned();
    let data = wait_upgrade(&h, &failing, "halted").await;
    h.wait_idle(b).await;
    h.wait_idle(c).await;
    let data = {
        let (_, body) = h
            .admin(
                "GET",
                &format!("/v1/platform/cell-upgrades/{failing}"),
                None,
                None,
            )
            .await;
        assert!(
            data["error"].as_str().unwrap().contains("refuses"),
            "{data}"
        );
        body["data"].clone()
    };
    for cell in data["cells"].as_array().unwrap() {
        assert!(
            ["rolled_back", "skipped"].contains(&cell["status"].as_str().unwrap()),
            "{data}"
        );
        assert!(cell["backupId"].is_null(), "no safety backup was asked for");
    }
    assert!(
        cell_images(&h)
            .await
            .iter()
            .all(|(_, image)| image.as_deref() == Some("mock"))
    );
    let (status, body) = h
        .admin(
            "POST",
            &format!("/v1/platform/cell-upgrades/{failing}/promote"),
            Some("upg-2-promote"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = h
        .admin(
            "POST",
            "/v1/platform/cell-upgrades",
            Some("upg-3"),
            Some(create(UPGRADE_IMAGE, vec![a], false, 0)),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "upgrade_in_progress");
    let (status, body) = h
        .admin(
            "POST",
            &format!("/v1/platform/cell-upgrades/{failing}/rollback"),
            Some("upg-2-rollback"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(
        body["data"]["status"], "rolled_back",
        "nothing was upgraded"
    );

    // Audited, under the platform and under each tenant.
    let platform: Vec<String> = sqlx::query_scalar(
        "SELECT action FROM audit_events WHERE resource_type = 'cell_upgrade' ORDER BY created_at, id",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap();
    for action in [
        "cell_upgrade.created",
        "cell_upgrade.canary_completed",
        "cell_upgrade.promoted",
        "cell_upgrade.completed",
        "cell_upgrade.rollback_requested",
        "cell_upgrade.rolled_back",
        "cell_upgrade.halted",
    ] {
        assert!(
            platform.iter().any(|a| a == action),
            "{action}: {platform:?}"
        );
    }
    let actions: Vec<String> = audit_actions(&h, a)
        .await
        .into_iter()
        .map(|(a, _)| a)
        .collect();
    for action in [
        "tenant.backup_completed",
        "tenant.cell_upgraded",
        "tenant.cell_upgrade_rolled_back",
    ] {
        assert!(actions.iter().any(|a| a == action), "{action}: {actions:?}");
    }
    let failed: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action = 'tenant.cell_upgrade_failed' AND tenant_id = ANY($1::uuid[])",
    )
    .bind(vec![b.parse::<Uuid>().unwrap(), c.parse::<Uuid>().unwrap()])
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert!(failed >= 1);

    let (status, _, metrics) = h.call_raw(METRICS_TOKEN, "/metrics").await;
    assert_eq!(status, StatusCode::OK);
    let metrics = String::from_utf8(metrics).unwrap();
    assert!(
        metrics.contains("starmail_cells_by_image{image=\"mock\"} 3"),
        "{metrics}"
    );
    assert!(metrics.contains("starmail_cell_upgrades{status=\"rolled_back\"} 2"));
    assert!(metrics.contains("starmail_cell_upgrades{status=\"halted\"} 0"));
    assert!(metrics.contains("starmail_cell_upgrade_rollback_failed_cells 0"));

    worker.abort();
    let _ = std::fs::remove_dir_all(&root);
}

/// Every purpose the worker stores a tenant secret under is allowed by
/// the database (the mock provisioner never stores some of them).
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn every_tenant_secret_purpose_is_storable() {
    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let tenant = h
        .create_tenant("tenant-secret-purposes", "secret-purposes")
        .await;
    for purpose in [
        "cell_admin",
        starmail_control_plane::cell_tls::PURPOSE,
        starmail_control_plane::cellcrypt::KEY_PURPOSE,
    ] {
        let sealed = h
            .secrets
            .seal(tenant.parse().unwrap(), purpose, b"x")
            .unwrap();
        sqlx::query(
            "INSERT INTO tenant_secrets (tenant_id, purpose, sealed) VALUES ($1::uuid, $2, $3)
             ON CONFLICT (tenant_id, purpose) DO UPDATE SET sealed = EXCLUDED.sealed",
        )
        .bind(&tenant)
        .bind(purpose)
        .bind(&sealed)
        .execute(&h.pool)
        .await
        .unwrap_or_else(|error| panic!("{purpose}: {error}"));
    }
}

/// LGPD: `/privacy` publishes the DPO's contact and the retention; a
/// tenant administrator gets what the control plane holds about one
/// address, audited by hash; records past their retention are pruned, and
/// audit events only through the retention sweep.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn personal_data_is_published_reported_and_pruned() {
    use starmail_control_plane::privacy::{self, Notice, Retention};

    let _guard = serial().lock().await;
    let h = Harness::new().await;

    // The public notice, with and without a DPO contact.
    let auth = Authenticator::Dev {
        admin_token: Arc::from(ADMIN),
        actor_tokens: Arc::from(Vec::new()),
    };
    let notice = Notice {
        controller: Some("Acme <Ltda>".to_owned()),
        dpo_name: Some("Maria".to_owned()),
        dpo_email: Some("dpo@acme.example".to_owned()),
        policy_url: Some("https://acme.example/privacidade".to_owned()),
    };
    let retention = Retention {
        idempotency_days: 7,
        notice_days: 30,
        audit_days: Some(400),
    };
    let get = |notice: Notice, accept: &'static str| {
        let app = api::router(
            AppState::with_auth(h.pool.clone(), auth.clone(), h.secrets.clone())
                .with_privacy(notice, retention),
        );
        async move {
            let request = Request::builder()
                .uri("/privacy")
                .header("accept", accept)
                .body(Body::empty())
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        }
    };
    let (status, page) = get(notice.clone(), "text/html").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Acme &lt;Ltda&gt;"), "{page}");
    assert!(page.contains("mailto:dpo@acme.example"), "{page}");
    assert!(page.contains("https://acme.example/privacidade"), "{page}");
    let (status, body) = get(notice, "application/json").await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["data"]["dpo"]["email"], "dpo@acme.example");
    assert_eq!(body["data"]["retention"]["idempotencyDays"], 7);
    assert_eq!(body["data"]["retention"]["auditDays"], 400);
    let (_, page) = get(Notice::default(), "text/html").await;
    assert!(page.contains("ainda não publicou"), "{page}");

    // The report: administrators only, one address, audited by hash.
    let acme = h.create_tenant("tenant-lgpd-acme", "lgpd-acme").await;
    h.wait_tenant(&acme, "active").await;
    h.bind("oidc|acme-admin", &acme, "tenant_admin").await;
    h.bind("oidc|acme-operator", &acme, "tenant_operator").await;
    let domain = h.create_domain(&acme, "lgpd-acme.example").await;
    let (status, mailbox) = h.create_mailbox(&acme, &domain, "ana").await;
    assert_eq!(status, StatusCode::CREATED, "{mailbox}");
    let mailbox_id = mailbox["data"]["id"].as_str().unwrap().to_owned();
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &format!("/v1/tenants/{acme}/security-contacts"),
            None,
            None,
            Some(json!({"emails": ["ana@lgpd-acme.example"]})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let report = format!("/v1/tenants/{acme}/personal-data?address=Ana%40LGPD-acme.example");
    let (status, _) = h
        .call(Some(ACME_OPERATOR), "GET", &report, None, None, None)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "GET",
            &format!("/v1/tenants/{acme}/personal-data?address=nope"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, body) = h
        .call(Some(ACME_ADMIN), "GET", &report, None, None, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let data = &body["data"];
    assert_eq!(data["address"], "ana@lgpd-acme.example");
    assert_eq!(data["mailbox"]["id"], mailbox_id.as_str());
    assert_eq!(data["mailbox"]["displayName"], "ana");
    assert_eq!(data["securityContact"], true);
    assert!(
        data["auditEvents"]["total"].as_i64().unwrap() >= 1,
        "{body}"
    );
    assert!(
        data["auditEvents"]["listed"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["action"] == "mailbox.created"),
        "{body}"
    );
    assert!(data["mail"]["erase"].is_string());
    assert!(!body.to_string().contains("Sup3r-Secret"), "no password");
    let (actor, resource, metadata): (String, String, Value) = sqlx::query_as(
        "SELECT actor_id, resource_id, metadata FROM audit_events
         WHERE action = 'tenant.personal_data_reported' AND tenant_id = $1::uuid
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(actor, "oidc|acme-admin");
    assert!(
        resource.starts_with("sha256:") && !resource.contains("ana"),
        "{resource}"
    );
    assert_eq!(metadata["mailboxFound"], true);
    // Another tenant's administrator learns nothing.
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "GET",
            &format!(
                "/v1/tenants/{}/personal-data?address=ana%40lgpd-acme.example",
                Uuid::now_v7()
            ),
            None,
            None,
            None,
        )
        .await;
    assert!(status.is_client_error());

    // Audit events stay append-only outside the retention sweep.
    let refused = sqlx::query("DELETE FROM audit_events WHERE tenant_id = $1::uuid")
        .bind(&acme)
        .execute(&h.pool)
        .await;
    assert!(refused.is_err(), "append-only");
    let refused = sqlx::query("UPDATE audit_events SET action = action WHERE tenant_id = $1::uuid")
        .bind(&acme)
        .execute(&h.pool)
        .await;
    assert!(refused.is_err(), "never updated");

    // Retention: old idempotency records and finished notices go; recent
    // ones and pending notices stay.
    sqlx::query(
        "INSERT INTO idempotency_keys (actor_id, method, route, key, request_hash, created_at)
         VALUES ('lgpd', 'POST', '/old', 'k1', 'h', now() - interval '8 days'),
                ('lgpd', 'POST', '/new', 'k2', 'h', now() - interval '1 day')",
    )
    .execute(&h.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO notification_emails
             (id, tenant_id, kind, dedupe_key, recipients, subject, body, status, updated_at)
         VALUES (gen_random_uuid(), $1::uuid, 'test', 'lgpd-sent', ARRAY['a@lgpd-acme.example'],
                 's', 'b', 'sent', now() - interval '31 days'),
                (gen_random_uuid(), $1::uuid, 'test', 'lgpd-pending', ARRAY['a@lgpd-acme.example'],
                 's', 'b', 'pending', now() - interval '31 days')",
    )
    .bind(&acme)
    .execute(&h.pool)
    .await
    .unwrap();
    let pruned = privacy::prune(&h.pool, &Retention::default(), false)
        .await
        .unwrap();
    assert!(
        pruned.idempotency_keys >= 1 && pruned.notices >= 1,
        "{pruned:?}"
    );
    assert_eq!(pruned.audit_events, 0, "audit kept without a retention");
    let left: Vec<String> = sqlx::query_scalar(
        "SELECT route FROM idempotency_keys WHERE actor_id = 'lgpd' ORDER BY route",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap();
    assert_eq!(left, ["/new"]);
    let left: Vec<String> = sqlx::query_scalar(
        "SELECT dedupe_key FROM notification_emails WHERE dedupe_key LIKE 'lgpd-%'",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap();
    assert_eq!(left, ["lgpd-pending"]);

    // Audit retention without an archive: by age, through the guard.
    let before: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid")
            .bind(&acme)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert!(before > 0);
    let pruned = privacy::prune(
        &h.pool,
        &Retention {
            audit_days: Some(36_500),
            ..Retention::default()
        },
        false,
    )
    .await
    .unwrap();
    assert_eq!(pruned.audit_events, 0, "nothing that old");
    // With the archive on, nothing goes until a verified segment holds it.
    let pruned = privacy::prune(
        &h.pool,
        &Retention {
            audit_days: Some(1),
            ..Retention::default()
        },
        true,
    )
    .await
    .unwrap();
    assert_eq!(pruned.audit_segments, 0);
    let after: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid")
            .bind(&acme)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(after, before, "recent events kept either way");
}

/// `/source`: the AGPL source offer, public, naming where the source is.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn the_source_offer_is_public() {
    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let auth = Authenticator::Dev {
        admin_token: Arc::from(ADMIN),
        actor_tokens: Arc::from(Vec::new()),
    };
    let get = |source: Option<&str>, accept: &'static str| {
        let app = api::router(
            AppState::with_auth(h.pool.clone(), auth.clone(), h.secrets.clone())
                .with_cell_images(vec!["starmail/stalwart-oss:1.3.2".to_owned()])
                .with_source_url(source.map(str::to_owned)),
        );
        async move {
            let request = Request::builder()
                .uri("/source")
                .header("accept", accept)
                .body(Body::empty())
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
            (status, String::from_utf8(body.to_vec()).unwrap())
        }
    };
    let url = "https://source.example/starmail?v=1&x=<y>";
    let (status, page) = get(Some(url), "text/html").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("Affero General Public License"), "{page}");
    assert!(
        page.contains("https://source.example/starmail?v=1&amp;x=&lt;y&gt;"),
        "{page}"
    );
    assert!(page.contains("Stalwart Mail Server") && page.contains("Bulwark Webmail"));
    assert!(page.contains("starmail/stalwart-oss:1.3.2"));
    let (status, body) = get(Some("https://source.example/s"), "application/json").await;
    assert_eq!(status, StatusCode::OK);
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["data"]["sourceUrl"], "https://source.example/s");
    assert_eq!(body["data"]["components"][0]["licence"], "AGPL-3.0-only");
    assert_eq!(
        body["data"]["cellImages"],
        json!(["starmail/stalwart-oss:1.3.2"])
    );
    let (status, page) = get(None, "text/html").await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("STARMAIL_SOURCE_URL"), "{page}");
}

/// HA: two API replicas on one database spend the same budgets; with the
/// per-process store they do not.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn rate_limit_budgets_are_shared_by_api_replicas() {
    use starmail_control_plane::rate_limit::{Rate, RateLimitConfig};

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let replica = |shared: bool| {
        let auth = Authenticator::Dev {
            admin_token: Arc::from(ADMIN),
            actor_tokens: Arc::from(vec![(ACME_ADMIN.to_owned(), "oidc|acme-admin".to_owned())]),
        };
        api::router(
            AppState::with_auth(h.pool.clone(), auth, h.secrets.clone()).with_rate_limits(Some(
                RateLimitConfig {
                    per_ip: Rate::parse("100/m").unwrap(),
                    per_token: Rate::parse("6/m").unwrap(),
                    expensive: Rate::parse("2/m").unwrap(),
                    auth_failures: Rate::parse("4/m").unwrap(),
                    trusted_proxies: Vec::new(),
                    shared,
                },
            )),
        )
    };
    let send = |app: &axum::Router, token: &str| {
        let app = app.clone();
        let request = Request::builder()
            .uri("/v1/me")
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .unwrap();
        async move {
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
            let body = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
            (
                status,
                body["error"]["details"]["scope"]
                    .as_str()
                    .map(str::to_owned),
            )
        }
    };
    let (a, b) = (replica(true), replica(true));

    // Per token: six requests between the two replicas, then both refuse.
    for index in 0..6 {
        let app = if index % 2 == 0 { &a } else { &b };
        assert_eq!(send(app, ADMIN).await.0, StatusCode::OK, "request {index}");
    }
    for app in [&a, &b] {
        assert_eq!(
            send(app, ADMIN).await,
            (StatusCode::TOO_MANY_REQUESTS, Some("token".to_owned()))
        );
    }
    // Concurrent requests on both replicas never overspend: of 12 at once
    // with a fresh token, exactly six are admitted.
    let mut racing = Vec::new();
    for index in 0..12 {
        let app = if index % 2 == 0 { a.clone() } else { b.clone() };
        racing.push(tokio::spawn(async move {
            let request = Request::builder()
                .uri("/v1/me")
                .header("authorization", format!("Bearer {ACME_ADMIN}"))
                .body(Body::empty())
                .unwrap();
            app.oneshot(request).await.unwrap().status()
        }));
    }
    let mut admitted = 0;
    for handle in racing {
        if handle.await.unwrap() == StatusCode::OK {
            admitted += 1;
        }
    }
    assert_eq!(
        admitted, 6,
        "one budget across replicas, even under contention"
    );

    // Failed authentications on one replica block the address on the other,
    // but not a token known good on either.
    sqlx::query("DELETE FROM rate_limit_buckets WHERE scope = 'token'")
        .execute(&h.pool)
        .await
        .unwrap();
    for index in 0..4 {
        let guess = format!("guess-{index}-000000000000000000000000000000");
        let app = if index % 2 == 0 { &a } else { &b };
        assert_eq!(send(app, &guess).await.0, StatusCode::UNAUTHORIZED);
    }
    for app in [&a, &b] {
        assert_eq!(
            send(app, "guess-x-000000000000000000000000000000").await,
            (
                StatusCode::TOO_MANY_REQUESTS,
                Some("auth_failures".to_owned())
            )
        );
    }
    assert_eq!(
        send(&b, ADMIN).await.0,
        StatusCode::OK,
        "known good via replica a"
    );

    // Expired buckets are pruned; a replica without the store keeps its own.
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM rate_limit_buckets")
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert!(rows >= 2, "{rows}");
    sqlx::query("TRUNCATE rate_limit_buckets, rate_limit_known_good")
        .execute(&h.pool)
        .await
        .unwrap();
    let (c, d) = (replica(false), replica(false));
    for app in [&c, &d] {
        for _ in 0..6 {
            assert_eq!(send(app, ADMIN).await.0, StatusCode::OK);
        }
        assert_eq!(send(app, ADMIN).await.0, StatusCode::TOO_MANY_REQUESTS);
    }
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM rate_limit_buckets")
        .fetch_one(&h.pool)
        .await
        .unwrap();
    assert_eq!(rows, 0, "the per-process store writes nothing shared");
}

/// HA: several workers on one queue process every job once, and run each
/// periodic task once per interval between them.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn several_workers_share_the_queue_and_the_periodic_tasks() {
    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let spawn = |id: &str| {
        let worker = h
            .worker(id)
            .with_usage_interval(Duration::from_secs(3600))
            .with_private_webhooks(true);
        tokio::spawn(async move {
            let _ = worker.run().await;
        })
    };
    let workers: Vec<_> = ["ha-worker-a", "ha-worker-b", "ha-worker-c"]
        .into_iter()
        .map(spawn)
        .collect();

    let tenant = h.create_tenant("tenant-ha", "ha-test").await;
    h.wait_tenant(&tenant, "active").await;
    let domain = h.create_domain(&tenant, "ha-test.example").await;
    h.wait_for(
        "the domain to be active",
        "SELECT EXISTS (SELECT 1 FROM domains WHERE id = $1::uuid AND status = 'active')",
        &domain,
    )
    .await;
    let mut mailboxes = Vec::new();
    for local in ["ann", "bob", "cid", "dee", "eve", "fay"] {
        let (status, body) = h.create_mailbox(&tenant, &domain, local).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        mailboxes.push(body["data"]["id"].as_str().unwrap().to_owned());
    }
    for mailbox in &mailboxes {
        h.wait_mailbox(mailbox, "active").await;
    }
    for handle in &workers {
        handle.abort();
    }
    // Every job ran once, in order per tenant, whichever worker took it.
    let (provisioned, retried): (i64, i64) = sqlx::query_as(
        r#"
        SELECT (SELECT count(*) FROM audit_events
                WHERE tenant_id = $1::uuid AND action = 'tenant.provisioned'),
               (SELECT count(*) FROM jobs WHERE tenant_id = $1::uuid AND attempts > 1)
        "#,
    )
    .bind(&tenant)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!((provisioned, retried), (1, 0));

    // Three workers start at once with the tenant active: one schedules
    // usage collection, once per interval, not once per worker.
    sqlx::query("TRUNCATE worker_task_runs")
        .execute(&h.pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM jobs WHERE kind = 'collect_usage'")
        .execute(&h.pool)
        .await
        .unwrap();
    let workers: Vec<_> = ["ha-worker-d", "ha-worker-e", "ha-worker-f"]
        .into_iter()
        .map(spawn)
        .collect();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let usage_jobs: i64 =
        sqlx::query_scalar("SELECT count(*) FROM jobs WHERE kind = 'collect_usage'")
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(usage_jobs, 1, "usage scheduled once across three workers");
    let runs: Vec<(String, String)> =
        sqlx::query_as("SELECT task, last_worker FROM worker_task_runs ORDER BY task")
            .fetch_all(&h.pool)
            .await
            .unwrap();
    let tasks: Vec<&str> = runs.iter().map(|(task, _)| task.as_str()).collect();
    // The per-host task runs once for the host the three workers share.
    assert_eq!(
        tasks,
        ["expiry", "host:default", "reconcile", "recovery", "usage"]
    );
    // One worker held the maintenance lock for that pass.
    let leaders: std::collections::BTreeSet<&str> = runs
        .iter()
        .filter(|(task, _)| !task.starts_with("host:"))
        .map(|(_, worker)| worker.as_str())
        .collect();
    assert_eq!(leaders.len(), 1, "{runs:?}");
    for handle in &workers {
        handle.abort();
    }
}

/// The actor of the first audit event `action` of the tenant.
async fn audit_actor(h: &Harness, tenant: &str, action: &str) -> Option<String> {
    sqlx::query_scalar(
        r#"
        SELECT actor_id FROM audit_events
        WHERE tenant_id = $1::uuid AND action = $2 ORDER BY created_at LIMIT 1
        "#,
    )
    .bind(tenant)
    .bind(action)
    .fetch_optional(&h.pool)
    .await
    .unwrap()
}

/// Cells across hosts: placement by capacity and state, jobs claimed only
/// by the workers of the tenant's host, routes through the relay of
/// another host, moves (with work queued meanwhile), draining a host, a
/// move rolled back when the target cannot finish it, and removing hosts.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn cells_are_placed_on_hosts_and_move_between_them() {
    use starmail_control_plane::backup::BackupStore;

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let root = std::env::temp_dir().join(format!("starmail-it-hosts-{}", Uuid::now_v7().simple()));
    // One directory both hosts see.
    let store = BackupStore::new(&root);
    let spawn = |id: &str, host: &str, store: Option<BackupStore>| {
        let worker = h
            .worker(id)
            .with_cell_host(host)
            .with_backup_store(store)
            .with_shared_backups(true)
            .with_usage_interval(Duration::from_secs(3600));
        tokio::spawn(async move {
            let _ = worker.run().await;
        })
    };
    let worker_a = spawn("host-a-worker", "host-a", Some(store.clone()));
    let worker_b = spawn("host-b-worker", "host-b", Some(store.clone()));
    h.wait_for(
        "both hosts to check in",
        "SELECT count(*) = 2 FROM cell_hosts WHERE last_seen_at IS NOT NULL AND $1 = $1",
        "x",
    )
    .await;
    let (status, body) = h.admin("GET", "/v1/platform/cell-hosts", None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"].as_array().unwrap().len(), 2);
    assert_eq!(body["data"][0]["id"], "host-a");
    assert_eq!(body["data"][0]["online"], true);
    assert_eq!(body["data"][0]["state"], "active");

    // Only platform administrators see or change hosts.
    let (status, _) = h
        .call(
            Some(ACME_OPERATOR),
            "GET",
            "/v1/platform/cell-hosts",
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let patch = |host: &'static str, body: Value| {
        let h = &h;
        async move {
            let version = h.version(&format!("/v1/platform/cell-hosts/{host}")).await;
            h.call(
                Some(ADMIN),
                "PATCH",
                &format!("/v1/platform/cell-hosts/{host}"),
                None,
                Some(version),
                Some(body),
            )
            .await
        }
    };
    let (status, body) = patch("host-a", json!({"capacity": 1, "zone": "eu-1"})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["capacity"], 1);
    let (status, _) = patch("host-a", json!({"state": "gone"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = patch("host-a", json!({"relayAddress": "no-port"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = patch("host-a", json!({"relayFingerprint": "abc"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The fewest cells first, within capacity.
    let one = h.create_tenant("tenant-host-one", "host-one").await;
    let two = h.create_tenant("tenant-host-two", "host-two").await;
    let host_of = |tenant: String| {
        let pool = h.pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<String>>(
                "SELECT cell_host FROM tenants WHERE id = $1::uuid",
            )
            .bind(tenant)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(host_of(one.clone()).await.as_deref(), Some("host-a"));
    assert_eq!(host_of(two.clone()).await.as_deref(), Some("host-b"));
    // A host, or a zone, that cannot take one more.
    let (status, body) = h
        .admin(
            "POST",
            "/v1/tenants",
            Some("tenant-host-full"),
            Some(json!({"slug": "host-full", "displayName": "Full", "cellHost": "host-a"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "no_cell_host_available");
    let (status, _) = h
        .admin(
            "POST",
            "/v1/tenants",
            Some("tenant-host-zone"),
            Some(json!({"slug": "host-zone", "displayName": "Zone", "zone": "eu-1"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = patch("host-a", json!({"capacity": null})).await;
    assert_eq!(status, StatusCode::OK);
    // A cordoned host gets no new cells.
    let (status, _) = patch("host-b", json!({"state": "cordoned"})).await;
    assert_eq!(status, StatusCode::OK);
    let three = h.create_tenant("tenant-host-three", "host-three").await;
    assert_eq!(host_of(three.clone()).await.as_deref(), Some("host-a"));

    // Each tenant's jobs ran on its own host.
    for tenant in [&one, &two, &three] {
        h.wait_tenant(tenant, "active").await;
    }
    assert_eq!(
        audit_actor(&h, &one, "tenant.provisioned").await.as_deref(),
        Some("system:host-a-worker")
    );
    assert_eq!(
        audit_actor(&h, &two, "tenant.provisioned").await.as_deref(),
        Some("system:host-b-worker")
    );
    let domain = h.create_domain(&one, "host-one.example").await;
    h.wait_for(
        "the domain to be active",
        "SELECT EXISTS (SELECT 1 FROM domains WHERE id = $1::uuid AND status = 'active')",
        &domain,
    )
    .await;

    // Routes: the edge of the cell's host delivers; another host's edge
    // goes through the relay, or defers without one registered.
    let routes = |host: &'static str| {
        let h = &h;
        async move {
            let (status, body) = h
                .call(
                    Some(EDGE_TOKEN),
                    "GET",
                    &format!("/internal/v1/mail-routes?host={host}"),
                    None,
                    None,
                    None,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body["data"]
                .as_array()
                .unwrap()
                .iter()
                .find(|route| route["domain"] == "host-one.example")
                .cloned()
                .unwrap()
        }
    };
    let local = routes("host-a").await;
    assert_eq!(local["action"], "deliver");
    assert!(local.get("via").is_none());
    assert_eq!(routes("host-b").await["action"], "defer");
    let pin = "ab".repeat(32);
    let (status, body) = patch(
        "host-a",
        json!({"relayAddress": "edge-a.internal:7443", "relayFingerprint": pin.to_uppercase()}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["relayFingerprint"], pin);
    let remote = routes("host-b").await;
    assert_eq!(remote["action"], "deliver");
    assert_eq!(remote["upstream"], local["upstream"]);
    assert_eq!(
        remote["via"],
        json!({"host": "host-a", "address": "edge-a.internal:7443", "fingerprint": pin})
    );
    let (status, _) = h
        .call(
            Some(EDGE_TOKEN),
            "GET",
            "/internal/v1/mail-routes?host=Bad_Host",
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A move: refused to a cordoned host, then made.
    let move_to = |tenant: String, body: Value, key: &'static str| {
        let h = &h;
        async move {
            let version = h.version(&format!("/v1/tenants/{tenant}")).await;
            h.call(
                Some(ADMIN),
                "POST",
                &format!("/v1/tenants/{tenant}/move"),
                Some(key),
                Some(version),
                Some(body),
            )
            .await
        }
    };
    let (status, body) = move_to(
        one.clone(),
        json!({"cellHost": "host-b"}),
        "move-1-cordoned",
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"]["code"], "no_cell_host_available");
    let (status, body) = move_to(one.clone(), json!({"cellHost": "host-a"}), "move-1-same").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "same_cell_host");
    let (status, _) = patch("host-b", json!({"state": "active"})).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = move_to(one.clone(), json!({"cellHost": "host-b"}), "move-1").await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["data"]["from"], "host-a");
    assert_eq!(body["data"]["to"], "host-b");
    // While it moves: mail is deferred, another move is refused, and work
    // queued meanwhile waits for the cell on its new host.
    let (status, body) = move_to(one.clone(), json!({}), "move-1-again").await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "cell_busy");
    let (status, mailbox) = h.create_mailbox(&one, &domain, "moved").await;
    assert_eq!(status, StatusCode::CREATED, "{mailbox}");
    let mailbox = mailbox["data"]["id"].as_str().unwrap().to_owned();
    h.wait_for(
        "the cell to run on host-b",
        r#"SELECT EXISTS (SELECT 1 FROM tenants t JOIN cells c ON c.tenant_id = t.id
           WHERE t.id = $1::uuid AND t.cell_host = 'host-b' AND t.cell_host_previous IS NULL
             AND c.status = 'ready')"#,
        &one,
    )
    .await;
    h.wait_mailbox(&mailbox, "active").await;
    h.wait_for(
        "the old cell to be released",
        "SELECT EXISTS (SELECT 1 FROM audit_events WHERE tenant_id = $1::uuid AND action = 'tenant.cell_released')",
        &one,
    )
    .await;
    assert_eq!(
        audit_actor(&h, &one, "tenant.move_exported")
            .await
            .as_deref(),
        Some("system:host-a-worker")
    );
    assert_eq!(
        audit_actor(&h, &one, "tenant.moved").await.as_deref(),
        Some("system:host-b-worker")
    );
    assert_eq!(
        audit_actor(&h, &one, "tenant.cell_released")
            .await
            .as_deref(),
        Some("system:host-a-worker")
    );
    // The new host replaced what the old one knew: the admin credential,
    // the token key and the TLS identity.
    h.wait_for(
        "the moved cell's credentials to be rotated",
        "SELECT EXISTS (SELECT 1 FROM audit_events WHERE tenant_id = $1::uuid AND action = 'tenant.credentials_rotated')",
        &one,
    )
    .await;
    assert_eq!(
        audit_actor(&h, &one, "tenant.credentials_rotated")
            .await
            .as_deref(),
        Some("system:host-b-worker")
    );
    let (metadata,): (Value,) = sqlx::query_as(
        "SELECT metadata FROM audit_events WHERE tenant_id = $1::uuid AND action = 'tenant.credentials_rotated'",
    )
    .bind(&one)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(metadata["reason"], "moved", "{metadata}");
    assert_eq!(metadata["tlsRotated"], true, "{metadata}");
    let rotated: Vec<(String,)> = sqlx::query_as(
        "SELECT purpose FROM tenant_secrets WHERE tenant_id = $1::uuid AND rotated_at IS NOT NULL ORDER BY purpose",
    )
    .bind(&one)
    .fetch_all(&h.pool)
    .await
    .unwrap();
    assert_eq!(rotated.len(), 2, "{rotated:?}");
    assert_eq!(
        audit_actor(&h, &one, "mailbox.provisioned")
            .await
            .as_deref(),
        Some("system:host-b-worker")
    );
    let (trigger, written_on): (String, Option<String>) = sqlx::query_as(
        "SELECT trigger, cell_host FROM backups WHERE tenant_id = $1::uuid AND status = 'completed'",
    )
    .bind(&one)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(
        (trigger.as_str(), written_on.as_deref()),
        ("pre_move", Some("host-a"))
    );
    let (status, body) = h
        .admin("GET", &format!("/v1/tenants/{one}/cell"), None, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["data"]["cellHost"], "host-b");
    assert_eq!(body["data"]["status"], "ready");
    assert!(routes("host-b").await.get("via").is_none());
    assert_eq!(routes("host-a").await["action"], "defer");

    // Draining host-b moves its cells to host-a and cordons it.
    h.wait_idle(&one).await;
    let (status, body) = h
        .admin("POST", "/v1/platform/cell-hosts/host-b/drain", None, None)
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    assert_eq!(body["data"]["moved"].as_array().unwrap().len(), 2, "{body}");
    for tenant in [&one, &two] {
        h.wait_for(
            "the drained cell to run on host-a",
            r#"SELECT EXISTS (SELECT 1 FROM tenants t JOIN cells c ON c.tenant_id = t.id
               WHERE t.id = $1::uuid AND t.cell_host = 'host-a' AND t.cell_host_previous IS NULL
                 AND c.status = 'ready')"#,
            tenant,
        )
        .await;
        h.wait_idle(tenant).await;
    }
    let (_, body) = h
        .admin("GET", "/v1/platform/cell-hosts/host-b", None, None)
        .await;
    assert_eq!(body["data"]["state"], "cordoned");
    assert_eq!(body["data"]["cells"], 0);

    // A target host that cannot finish the move (no backup store): after
    // its attempts the tenant is back on host-a, started again there.
    worker_b.abort();
    let broken_b = spawn("host-b-broken", "host-b", None);
    let (status, _) = patch("host-b", json!({"state": "active"})).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = move_to(two.clone(), json!({"cellHost": "host-b"}), "move-2").await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if audit_actor(&h, &two, "tenant.move_rolled_back")
                .await
                .is_some()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the failed move to roll back");
    h.wait_for(
        "the cell to run on host-a again",
        r#"SELECT EXISTS (SELECT 1 FROM tenants t JOIN cells c ON c.tenant_id = t.id
           WHERE t.id = $1::uuid AND t.cell_host = 'host-a' AND t.cell_host_previous IS NULL
             AND c.status = 'ready')"#,
        &two,
    )
    .await;
    let failed: String = sqlx::query_scalar(
        "SELECT last_error FROM jobs WHERE tenant_id = $1::uuid AND kind = 'move_tenant_in' AND status = 'failed'",
    )
    .bind(&two)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert!(failed.contains("backups are not configured"), "{failed}");
    h.wait_idle(&two).await;

    // A host with cells cannot be removed; an empty one can.
    let (status, body) = h
        .admin("DELETE", "/v1/platform/cell-hosts/host-a", None, None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    broken_b.abort();
    worker_a.abort();
    let (status, _) = h
        .admin("DELETE", "/v1/platform/cell-hosts/host-b", None, None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = h
        .admin("GET", "/v1/platform/cell-hosts/host-b", None, None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action IN ('cell_host.updated', 'cell_host.drained', 'cell_host.removed')",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert!(audited >= 8, "{audited}");
    let _ = std::fs::remove_dir_all(&root);
}

/// Each cell host reports its tenant network guard with its check-ins: when
/// the guard last applied its rules (from the status file it writes) and
/// whether cells send DNS only to the resolvers it allows. The API and the
/// metrics show it per host, so a host without a running guard is seen.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn cell_hosts_report_their_network_guard() {
    use starmail_control_plane::{
        netguard::{self, GuardStatus},
        placement::{self, HostReport},
    };

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let root = std::env::temp_dir().join(format!("starmail-it-guard-{}", Uuid::now_v7().simple()));
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("status.json");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let status = |age: u64, resolvers: &[&str]| GuardStatus {
        applied_at: now - age,
        pool: "10.240.0.0/12".to_owned(),
        resolvers: resolvers.iter().map(|r| (*r).to_owned()).collect(),
    };
    netguard::write_status(&path, &status(2, &["1.1.1.1"])).unwrap();

    // A worker reads the guard's file on its host.
    let worker = h
        .worker("guarded-worker")
        .with_cell_host("host-g")
        .with_netguard_status(Some(path.clone()))
        .with_usage_interval(Duration::from_secs(3600));
    let worker = tokio::spawn(async move {
        let _ = worker.run().await;
    });
    h.wait_for(
        "the host to check in",
        "SELECT count(*) = 1 FROM cell_hosts WHERE id = $1 AND guard_applied_at IS NOT NULL",
        "host-g",
    )
    .await;
    let (status_code, body) = h
        .admin("GET", "/v1/platform/cell-hosts/host-g", None, None)
        .await;
    assert_eq!(status_code, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["guarded"], true, "{body}");
    assert_eq!(body["data"]["guardResolvers"], json!(["1.1.1.1"]));
    assert_eq!(body["data"]["cellResolvers"], Value::Null, "no Docker");
    assert_eq!(body["data"]["dnsRestricted"], false);

    // Other hosts' reports: a stale guard whose resolvers match the cells',
    // no guard at all, and a fresh guard the cells' resolvers disagree with.
    let report = |guard: Option<GuardStatus>, cells: Option<&[&str]>| HostReport {
        guard,
        cell_resolvers: cells.map(|cells| cells.iter().map(|c| (*c).to_owned()).collect()),
        holds_master_key: true,
    };
    for (host, report) in [
        (
            "host-h",
            report(
                Some(status(600, &["1.1.1.1", "9.9.9.9"])),
                Some(&["9.9.9.9"]),
            ),
        ),
        ("host-i", report(None, Some(&["1.1.1.1"]))),
        (
            "host-j",
            report(Some(status(1, &["1.1.1.1"])), Some(&["9.9.9.9"])),
        ),
        ("host-k", report(Some(status(1, &[])), Some(&[]))),
    ] {
        placement::check_in(&h.pool, host, "test", true, &report)
            .await
            .unwrap();
    }
    let (_, body) = h.admin("GET", "/v1/platform/cell-hosts", None, None).await;
    let hosts: std::collections::HashMap<&str, &Value> = body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|host| (host["id"].as_str().unwrap(), host))
        .collect();
    assert_eq!(hosts["host-h"]["guarded"], false, "stale");
    assert_eq!(hosts["host-h"]["dnsRestricted"], true);
    assert_eq!(hosts["host-i"]["guarded"], false);
    assert_eq!(hosts["host-i"]["guardAppliedAt"], Value::Null);
    assert_eq!(hosts["host-i"]["dnsRestricted"], false);
    assert_eq!(hosts["host-j"]["guarded"], true);
    assert_eq!(
        hosts["host-j"]["dnsRestricted"], false,
        "resolvers disagree"
    );
    assert_eq!(hosts["host-k"]["guarded"], true);
    assert_eq!(hosts["host-k"]["dnsRestricted"], false, "DNS unrestricted");

    let (status_code, _, metrics) = h.call_raw(METRICS_TOKEN, "/metrics").await;
    assert_eq!(status_code, StatusCode::OK);
    let metrics = String::from_utf8(metrics).unwrap();
    for line in [
        "starmail_cell_host_guarded{host=\"host-g\"} 1",
        "starmail_cell_host_guarded{host=\"host-h\"} 0",
        "starmail_cell_host_guarded{host=\"host-i\"} 0",
        "starmail_cell_host_guard_dns_restricted{host=\"host-h\"} 1",
        "starmail_cell_host_guard_dns_restricted{host=\"host-j\"} 0",
    ] {
        assert!(metrics.contains(line), "{line}\n{metrics}");
    }
    let age = metrics
        .lines()
        .find_map(|line| {
            line.strip_prefix("starmail_cell_host_guard_age_seconds{host=\"host-h\"} ")
        })
        .and_then(|value| value.parse::<f64>().ok())
        .expect("age of host-h's guard");
    assert!((600.0..700.0).contains(&age), "{age}");
    assert!(
        !metrics.contains("starmail_cell_host_guard_age_seconds{host=\"host-i\"}"),
        "no age without a guard"
    );
    worker.abort();
    let _ = std::fs::remove_dir_all(&root);
}

async fn secret_notices(h: &Harness, token: &str, tenant: &str) -> (StatusCode, Value) {
    h.call(
        Some(token),
        "GET",
        &format!("/v1/tenants/{tenant}/secret-notices"),
        None,
        None,
        None,
    )
    .await
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn tenants_are_told_which_secrets_to_rotate() {
    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let (receiver, base) = Receiver::start().await;
    let worker = h.spawn_worker("notice-worker");
    let acme = h.create_tenant("tenant-notice-acme", "notice-acme").await;
    let beta = h.create_tenant("tenant-notice-beta", "notice-beta").await;
    h.wait_tenant(&acme, "active").await;
    h.wait_tenant(&beta, "active").await;
    h.wait_idle(&acme).await;
    keys::load_root(&h.pool, h.secrets.clone()).await.unwrap();
    h.bind("oidc|acme-admin", &acme, "tenant_admin").await;
    h.bind("oidc|acme-operator", &acme, "tenant_operator").await;

    let (status, hook) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{acme}/webhooks"),
            Some("notice-hook"),
            Some(json!({"url": format!("{base}/hook"), "eventTypes": ["secrets.*"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{hook}");
    let secret = hook["secret"].as_str().unwrap().to_owned();
    let hook_id = hook["data"]["id"].as_str().unwrap().to_owned();
    let (status, scim) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{acme}/scim-tokens"),
            Some("notice-scim"),
            Some(json!({"description": "IdP", "expiresInDays": 30})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{scim}");
    let token_id = scim["data"]["id"].as_str().unwrap().to_owned();

    // Nothing to do before a rotation.
    let (status, body) = secret_notices(&h, ACME_ADMIN, &acme).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["actionRequired"], false, "{body}");
    assert!(body["data"]["rotation"].is_null());
    assert_eq!(body["data"]["webhookEndpoints"], json!([]));
    assert_eq!(body["data"]["scimTokens"], json!([]));

    // A rotation tells the tenants that depend on the old root, and no other.
    let (status, rotated) = h
        .admin(
            "POST",
            "/v1/platform/keys/root/rotate",
            Some("notice-rotate"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    assert_eq!(rotated["data"]["tenantsNotified"], 1, "{rotated}");
    let r0 = rotated["data"]["previousRootId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (received, event) = receiver
        .wait_event("/hook", "secrets.rotation_required")
        .await;
    assert!(
        verify_signature(&received, &secret),
        "signed with the secret the tenant still holds"
    );
    assert_eq!(event["tenantId"], acme.as_str());
    assert_eq!(event["resource"]["id"], r0.as_str());
    assert_eq!(event["data"]["webhookEndpointIds"], json!([hook_id]));
    assert_eq!(event["data"]["scimTokenIds"], json!([token_id]));
    assert_eq!(event["data"]["webhookEndpoints"], 1);
    assert_eq!(
        event["data"]["notice"],
        format!("/v1/tenants/{acme}/secret-notices")
    );
    let beta_told: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid AND action LIKE 'secrets.%'",
    )
    .bind(&beta)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(beta_told, 0);

    // The console's notice: everything to a tenant administrator, counts
    // only to an operator, nothing to another tenant's actor.
    let (status, body) = secret_notices(&h, ACME_ADMIN, &acme).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let data = &body["data"];
    assert_eq!(data["actionRequired"], true, "{body}");
    assert!(data["rotation"]["rotatedAt"].is_string());
    assert_eq!(data["webhookEndpoints"][0]["id"], hook_id.as_str());
    assert_eq!(data["webhookEndpoints"][0]["reason"], "previous_root");
    assert_eq!(data["scimTokens"][0]["id"], token_id.as_str());
    assert_eq!(data["scimTokens"][0]["reason"], "previous_root");
    let (status, body) = secret_notices(&h, ACME_OPERATOR, &acme).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["counts"],
        json!({"webhookEndpoints": 1, "scimTokens": 1})
    );
    assert!(body["data"]["webhookEndpoints"].is_null(), "{body}");
    assert!(body["data"]["scimTokens"].is_null());
    let (status, _) = secret_notices(&h, BETA_AUDITOR, &acme).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (_, body) = secret_notices(&h, ADMIN, &beta).await;
    assert_eq!(body["data"]["actionRequired"], false, "{body}");

    // Rotating the webhook secret clears it from the notice.
    let version = h
        .version(&format!("/v1/tenants/{acme}/webhooks/{hook_id}"))
        .await;
    let (status, moved) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("/v1/tenants/{acme}/webhooks/{hook_id}/rotate-secret"),
            Some("notice-hook-rotate"),
            Some(version),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    let secret_2 = moved["secret"].as_str().unwrap().to_owned();
    let (_, body) = secret_notices(&h, ACME_ADMIN, &acme).await;
    assert_eq!(body["data"]["webhookEndpoints"], json!([]), "{body}");
    assert_eq!(body["data"]["counts"]["scimTokens"], 1);

    // A forced retirement tells the tenant what stopped working.
    sqlx::query(
        "UPDATE platform_secrets SET created_at = now() - interval '1 hour'
         WHERE purpose = 'derivation_root'",
    )
    .execute(&h.pool)
    .await
    .unwrap();
    let (status, retired) = h
        .admin(
            "POST",
            "/v1/platform/keys/root/retire",
            Some("notice-retire"),
            Some(json!({"force": true})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{retired}");
    assert_eq!(retired["data"]["tenantsNotified"], 1, "{retired}");
    let (received, event) = receiver.wait_event("/hook", "secrets.invalidated").await;
    assert!(verify_signature(&received, &secret_2));
    assert_eq!(event["data"]["scimTokenIds"], json!([token_id]));
    assert_eq!(event["data"]["webhookEndpointIds"], json!([]));
    let (_, body) = secret_notices(&h, ACME_ADMIN, &acme).await;
    assert_eq!(body["data"]["actionRequired"], true, "{body}");
    assert!(body["data"]["rotation"].is_null());
    assert_eq!(body["data"]["scimTokens"][0]["reason"], "retired_root");

    // Revoking the token leaves nothing to do.
    let (status, _) = h
        .call(
            Some(ADMIN),
            "DELETE",
            &format!("/v1/tenants/{acme}/scim-tokens/{token_id}"),
            Some("notice-scim-revoke"),
            Some(1),
            None,
        )
        .await;
    assert!(status.is_success(), "{status}");
    let (_, body) = secret_notices(&h, ACME_ADMIN, &acme).await;
    assert_eq!(body["data"]["actionRequired"], false, "{body}");

    // The platform audit counts the tenants told.
    let told: Vec<Value> = sqlx::query_scalar(
        "SELECT metadata->'tenantsNotified' FROM audit_events
         WHERE action LIKE 'platform.root_%' ORDER BY created_at",
    )
    .fetch_all(&h.pool)
    .await
    .unwrap();
    assert_eq!(told, [json!(1), json!(1)]);
    worker.abort();
}

/// R3: a rotation has a deadline after which the worker retires the
/// previous root with force, and tenants' security contacts are e-mailed
/// (queued in the outbox) at rotation, a day before, and after.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn a_rotation_deadline_retires_the_root_and_emails_contacts() {
    use starmail_control_plane::api::{queue_root_reminders, retire_overdue_root};

    let _guard = serial().lock().await;
    let h = Harness::new().await;
    let worker = h.spawn_worker("deadline-worker");
    let acme = h
        .create_tenant("tenant-deadline-acme", "deadline-acme")
        .await;
    let quiet = h
        .create_tenant("tenant-deadline-quiet", "deadline-quiet")
        .await;
    h.wait_tenant(&acme, "active").await;
    h.wait_tenant(&quiet, "active").await;
    h.wait_idle(&acme).await;
    h.wait_idle(&quiet).await;
    // The deadline is enforced below by hand, not by this worker's sweep.
    worker.abort();
    let _ = worker.await;
    keys::load_root(&h.pool, h.secrets.clone()).await.unwrap();
    h.bind("oidc|acme-admin", &acme, "tenant_admin").await;
    h.bind("oidc|acme-operator", &acme, "tenant_operator").await;

    // Contacts: administrators set them; operators may not.
    let contacts = format!("/v1/tenants/{acme}/security-contacts");
    let (status, _) = h
        .call(
            Some(ACME_OPERATOR),
            "PUT",
            &contacts,
            None,
            None,
            Some(json!({"emails": ["x@acme.example"]})),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &contacts,
            None,
            None,
            Some(json!({"emails": ["Sec@Acme.example", "ops@acme.example"]})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["data"]["emails"],
        json!(["ops@acme.example", "sec@acme.example"])
    );
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "PUT",
            &contacts,
            None,
            None,
            Some(json!({"emails": ["not an address"]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Both tenants hold a SCIM token; only acme has contacts.
    for (tenant, key) in [(&acme, "deadline-scim-a"), (&quiet, "deadline-scim-q")] {
        let (status, body) = h
            .admin(
                "POST",
                &format!("/v1/tenants/{tenant}/scim-tokens"),
                Some(key),
                Some(json!({"description": "IdP", "expiresInDays": 30})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    // The deadline's bounds.
    let soon = (chrono::Utc::now() + chrono::Duration::seconds(30)).to_rfc3339();
    let (status, body) = h
        .admin(
            "POST",
            "/v1/platform/keys/root/rotate",
            Some("deadline-too-soon"),
            Some(json!({"retireBy": soon})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "invalid_retire_by");

    // Without a body: 30 days.
    let (status, rotated) = h
        .admin(
            "POST",
            "/v1/platform/keys/root/rotate",
            Some("deadline-rotate"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    assert_eq!(rotated["data"]["tenantsNotified"], 2, "{rotated}");
    assert_eq!(rotated["data"]["tenantsEmailed"], 1, "{rotated}");
    let retire_by: chrono::DateTime<chrono::Utc> =
        serde_json::from_value(rotated["data"]["retireBy"].clone()).unwrap();
    let days = (retire_by - chrono::Utc::now()).num_hours();
    assert!((29 * 24..=30 * 24).contains(&days), "{days}");
    let r0 = rotated["data"]["previousRootId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (_, body) = secret_notices(&h, ACME_ADMIN, &acme).await;
    assert!(body["data"]["rotation"]["retireBy"].is_string(), "{body}");

    let outbox = |tenant: String| {
        let pool = h.pool.clone();
        async move {
            sqlx::query_as::<_, (String, String, Vec<String>, String, String)>(
                "SELECT kind, dedupe_key, recipients, subject, body FROM notification_emails
                 WHERE tenant_id = $1::uuid ORDER BY created_at",
            )
            .bind(tenant)
            .fetch_all(&pool)
            .await
            .unwrap()
        }
    };
    let mails = outbox(acme.clone()).await;
    assert_eq!(mails.len(), 1, "{mails:?}");
    assert_eq!(mails[0].0, "secrets.rotation_required");
    assert_eq!(mails[0].1, format!("root:{r0}:{acme}:rotated"));
    assert_eq!(mails[0].2, ["ops@acme.example", "sec@acme.example"]);
    assert!(mails[0].3.contains("deadline-acme"), "{}", mails[0].3);
    assert!(mails[0].4.contains("SCIM tokens: 1"), "{}", mails[0].4);
    assert!(
        outbox(quiet.clone()).await.is_empty(),
        "no contacts, no e-mail"
    );

    // Nothing due yet: no reminder, no retirement.
    assert_eq!(
        queue_root_reminders(&h.pool, &h.secrets, None)
            .await
            .unwrap(),
        0
    );
    assert!(
        retire_overdue_root(&h.pool, &h.secrets, "it", None)
            .await
            .unwrap()
            .is_none()
    );

    // Half a day left of a rotation two days old: the day-before
    // reminder, once. (A rotation that left less than a day gets none.)
    sqlx::query(
        "UPDATE platform_secrets SET retire_by = now() + interval '12 hours'
         WHERE purpose = 'derivation_root_previous'",
    )
    .execute(&h.pool)
    .await
    .unwrap();
    assert_eq!(
        queue_root_reminders(&h.pool, &h.secrets, None)
            .await
            .unwrap(),
        0
    );
    sqlx::query(
        "UPDATE platform_secrets SET created_at = now() - interval '2 days'
         WHERE purpose = 'derivation_root'",
    )
    .execute(&h.pool)
    .await
    .unwrap();
    assert_eq!(
        queue_root_reminders(&h.pool, &h.secrets, None)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        queue_root_reminders(&h.pool, &h.secrets, None)
            .await
            .unwrap(),
        0
    );
    let mails = outbox(acme.clone()).await;
    assert_eq!(mails[1].1, format!("root:{r0}:{acme}:day_left"));
    assert!(mails[1].4.contains("Reminder"), "{}", mails[1].4);

    // The deadline passes: retired with force, by the worker.
    sqlx::query(
        "UPDATE platform_secrets SET retire_by = now() - interval '1 second'
         WHERE purpose = 'derivation_root_previous'",
    )
    .execute(&h.pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE platform_secrets SET created_at = now() - interval '1 hour'
         WHERE purpose = 'derivation_root'",
    )
    .execute(&h.pool)
    .await
    .unwrap();
    let retired = retire_overdue_root(&h.pool, &h.secrets, "it", None)
        .await
        .unwrap()
        .expect("retired");
    assert_eq!(retired["data"]["retiredRootId"], r0.as_str());
    assert_eq!(retired["data"]["tenantsNotified"], 2);
    assert_eq!(retired["data"]["tenantsEmailed"], 1);
    assert!(
        retire_overdue_root(&h.pool, &h.secrets, "it", None)
            .await
            .unwrap()
            .is_none(),
        "only once"
    );
    let (actor, metadata): (String, Value) = sqlx::query_as(
        "SELECT actor_id, metadata FROM audit_events
         WHERE action = 'platform.root_retired' ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(actor, "system:it");
    assert_eq!(metadata["deadline"], true);
    assert_eq!(metadata["force"], true);
    let mails = outbox(acme.clone()).await;
    assert_eq!(mails.len(), 3, "{mails:?}");
    assert_eq!(mails[2].0, "secrets.invalidated");
    let (_, keys_body) = h.admin("GET", "/v1/platform/keys", None, None).await;
    assert!(keys_body["data"]["root"]["previousRootId"].is_null());
    assert!(keys_body["data"]["root"]["retireBy"].is_null());

    // The outbox is reported until delivered.
    let (_, _, metrics) = h.call_raw(METRICS_TOKEN, "/metrics").await;
    let metrics = String::from_utf8(metrics).unwrap();
    assert!(
        metrics.contains("starmail_notification_emails_pending 3"),
        "{metrics}"
    );

    // A root that may have leaked: rotated with `reason: compromise`, a day
    // to act, and the notices say so.
    let (status, body) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{acme}/scim-tokens"),
            Some("deadline-scim-a2"),
            Some(json!({"description": "IdP", "expiresInDays": 30})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, _) = h
        .admin(
            "POST",
            "/v1/platform/keys/root/rotate",
            Some("deadline-bad-reason"),
            Some(json!({"reason": "boredom"})),
        )
        .await;
    assert!(status.is_client_error(), "{status}");
    let (status, rotated) = h
        .admin(
            "POST",
            "/v1/platform/keys/root/rotate",
            Some("deadline-compromise"),
            Some(json!({"reason": "compromise"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{rotated}");
    assert_eq!(rotated["data"]["reason"], "compromise");
    assert_eq!(rotated["data"]["tenantsEmailed"], 1, "{rotated}");
    let retire_by: chrono::DateTime<chrono::Utc> =
        serde_json::from_value(rotated["data"]["retireBy"].clone()).unwrap();
    let minutes = (retire_by - chrono::Utc::now()).num_minutes();
    assert!((23 * 60..=24 * 60).contains(&minutes), "{minutes}");
    let mails = outbox(acme.clone()).await;
    let urgent = mails.last().unwrap();
    assert_eq!(urgent.0, "secrets.rotation_required");
    assert!(
        urgent.3.starts_with("[StarMail] URGENT deadline-acme:"),
        "{}",
        urgent.3
    );
    assert!(urgent.4.contains("may have been exposed"), "{}", urgent.4);
    let (_, body) = secret_notices(&h, ACME_ADMIN, &acme).await;
    assert_eq!(body["data"]["rotation"]["reason"], "compromise", "{body}");
    let (_, keys_body) = h.admin("GET", "/v1/platform/keys", None, None).await;
    assert_eq!(keys_body["data"]["root"]["reason"], "compromise");
    let event: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_events WHERE tenant_id = $1::uuid
         AND action = 'secrets.rotation_required' ORDER BY created_at DESC LIMIT 1",
    )
    .bind(&acme)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(event["reason"], "compromise", "{event}");
    // A day's window: no weekly or day-before reminder.
    assert_eq!(
        queue_root_reminders(&h.pool, &h.secrets, None)
            .await
            .unwrap(),
        0
    );
}

/// R10: a host-scoped worker connects with its host's own database role.
/// Row-level security shows it only the tenants on its host (and one moving
/// off it); platform secrets and other tenants' integrations are out of its
/// reach; and it still does its host's work, a move included.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn host_scoped_workers_see_only_their_hosts_tenants() {
    use sqlx::postgres::PgConnectOptions;
    use starmail_control_plane::backup::BackupStore;
    use std::str::FromStr;

    const ROLE: &str = "starmail_it_host_b";
    const PASSWORD: &str = "it-host-b-password-0000";
    let _guard = serial().lock().await;
    let h = Harness::new().await;
    keys::load_root(&h.pool, h.secrets.clone()).await.unwrap();
    // Roles belong to the cluster: made once, the password set each run.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DO $$ BEGIN
           IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{ROLE}') THEN
             CREATE ROLE {ROLE} LOGIN IN ROLE starmail_cell_host;
           END IF;
         END $$"
    )))
    .execute(&h.pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER ROLE {ROLE} PASSWORD '{PASSWORD}'"
    )))
    .execute(&h.pool)
    .await
    .unwrap();
    let database = sqlx::query_scalar::<_, String>("SELECT current_database()")
        .fetch_one(&h.pool)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "GRANT CONNECT ON DATABASE {database} TO {ROLE}"
    )))
    .execute(&h.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO cell_hosts (id) VALUES ('host-a'), ('host-b')")
        .execute(&h.pool)
        .await
        .unwrap();
    let options = PgConnectOptions::from_str(&std::env::var("TEST_DATABASE_URL").unwrap())
        .unwrap()
        .username(ROLE)
        .password(PASSWORD);
    let scoped = PgPoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await
        .unwrap();

    // Not mapped to a host yet: a scoped worker refuses to start.
    let host_b_worker = |pool: PgPool, host: &str| {
        Worker::new(
            pool,
            "host-b-scoped".to_owned(),
            Duration::from_millis(10),
            3,
            Provisioner::Mock,
            h.secrets.clone().with_root(&[7; 32]),
            DomainVerifier::AcceptAll,
        )
        .with_cell_host(host)
        .with_host_scope(true)
        .with_usage_interval(Duration::from_secs(3600))
    };
    let refused = host_b_worker(scoped.clone(), "host-b").run().await;
    assert!(
        matches!(
            refused,
            Err(starmail_control_plane::worker::WorkerRunError::HostScope { .. })
        ),
        "{refused:?}"
    );
    // The owner's pool is not scoped either.
    let refused = host_b_worker(h.pool.clone(), "host-b").run().await;
    assert!(refused.is_err());
    sqlx::query("INSERT INTO cell_host_roles (role, host) VALUES ($1, 'host-b')")
        .bind(ROLE)
        .execute(&h.pool)
        .await
        .unwrap();
    // Mapped to host-b, so not usable as host-a.
    let refused = host_b_worker(scoped.clone(), "host-a").run().await;
    assert!(refused.is_err());

    let root = std::env::temp_dir().join(format!("starmail-it-scoped-{}", Uuid::now_v7().simple()));
    let store = BackupStore::new(&root);
    let fleet = {
        let worker = h
            .worker("host-a-fleet")
            .with_cell_host("host-a")
            .with_backup_store(Some(store.clone()))
            .with_shared_backups(true)
            .with_usage_interval(Duration::from_secs(3600));
        tokio::spawn(async move {
            let _ = worker.run().await;
        })
    };
    let scoped_worker = {
        let worker = host_b_worker(scoped.clone(), "host-b")
            .with_backup_store(Some(store.clone()))
            .with_shared_backups(true);
        tokio::spawn(async move {
            let _ = worker.run().await;
        })
    };
    h.wait_for(
        "both hosts to check in",
        "SELECT count(*) = 2 FROM cell_hosts WHERE last_seen_at IS NOT NULL AND $1 = $1",
        "x",
    )
    .await;

    let place = |key: &'static str, slug: &'static str, host: &'static str| {
        let h = &h;
        async move {
            let (status, body) = h
                .admin(
                    "POST",
                    "/v1/tenants",
                    Some(key),
                    Some(json!({"slug": slug, "displayName": slug, "cellHost": host})),
                )
                .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            body["data"]["id"].as_str().unwrap().to_owned()
        }
    };
    let on_a = place("scoped-a", "scoped-a", "host-a").await;
    let on_b = place("scoped-b", "scoped-b", "host-b").await;
    h.wait_tenant(&on_a, "active").await;
    h.wait_tenant(&on_b, "active").await;
    let domain_b = h.create_domain(&on_b, "scoped-b.example").await;
    h.wait_for(
        "host-b's domain to be active",
        "SELECT EXISTS (SELECT 1 FROM domains WHERE id = $1::uuid AND status = 'active')",
        &domain_b,
    )
    .await;
    let (status, body) = h.create_mailbox(&on_b, &domain_b, "alice").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    h.wait_mailbox(body["data"]["id"].as_str().unwrap(), "active")
        .await;
    assert_eq!(
        audit_actor(&h, &on_b, "tenant.provisioned")
            .await
            .as_deref(),
        Some("system:host-b-scoped"),
        "the scoped worker provisioned its tenant"
    );
    // A webhook endpoint and a SCIM token of the host-b tenant: its worker
    // still cannot read them.
    let (status, _) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{on_b}/scim-tokens"),
            Some("scoped-scim"),
            Some(json!({"description": "IdP", "expiresInDays": 30})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    // What the host role sees.
    let count = |sql: &'static str| {
        let scoped = scoped.clone();
        async move { sqlx::query_scalar::<_, i64>(sql).fetch_one(&scoped).await }
    };
    assert_eq!(count("SELECT count(*) FROM tenants").await.unwrap(), 1);
    let visible: Uuid = sqlx::query_scalar("SELECT id FROM tenants")
        .fetch_one(&scoped)
        .await
        .unwrap();
    assert_eq!(visible.to_string(), on_b);
    for table in ["cells", "tenant_secrets", "jobs", "domains", "mailboxes"] {
        let other: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {table} WHERE tenant_id = $1::uuid"
        )))
        .bind(&on_a)
        .fetch_one(&scoped)
        .await
        .unwrap();
        assert_eq!(other, 0, "{table}: host-a's rows are hidden");
        let own: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {table} WHERE tenant_id = $1::uuid"
        )))
        .bind(&on_b)
        .fetch_one(&scoped)
        .await
        .unwrap();
        assert!(own > 0, "{table}: its own rows are visible");
    }
    for table in [
        "platform_secrets",
        "audit_signing_keys",
        "webhook_endpoints",
        "scim_tokens",
        "idempotency_keys",
        "audit_events",
        "audit_archive_segments",
        "rate_limit_buckets",
        "alerts",
        "cell_host_roles",
    ] {
        let error = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT 1 FROM {table} LIMIT 1"
        )))
        .fetch_optional(&scoped)
        .await
        .expect_err(table);
        assert!(
            error.to_string().contains("permission denied"),
            "{table}: {error}"
        );
    }
    // Writes outside its host are refused or reach nothing.
    let error = sqlx::query(
        "INSERT INTO audit_events (id, tenant_id, actor_id, action, resource_type, resource_id, metadata)
         VALUES (gen_random_uuid(), $1::uuid, 'forged', 'tenant.forged', 'tenant', 'x', '{}')",
    )
    .bind(&on_a)
    .execute(&scoped)
    .await
    .expect_err("an event for another host's tenant");
    assert!(error.to_string().contains("row-level security"), "{error}");
    let updated = sqlx::query("UPDATE tenants SET display_name = 'taken' WHERE id = $1::uuid")
        .bind(&on_a)
        .execute(&scoped)
        .await
        .unwrap()
        .rows_affected();
    assert_eq!(updated, 0);
    let error = sqlx::query(
        "INSERT INTO jobs (id, tenant_id, kind, payload) VALUES (gen_random_uuid(), $1::uuid, 'suspend_tenant', '{}')",
    )
    .bind(&on_a)
    .execute(&scoped)
    .await
    .expect_err("a job for another host's tenant");
    assert!(error.to_string().contains("row-level security"), "{error}");
    // A host's state is the platform's to set, on any host row.
    let error = sqlx::query("UPDATE cell_hosts SET state = 'cordoned' WHERE id = 'host-a'")
        .execute(&scoped)
        .await
        .expect_err("another host's state");
    assert!(error.to_string().contains("permission denied"), "{error}");
    let error = sqlx::query(
        "INSERT INTO worker_task_runs (task, last_run_at, last_worker) VALUES ('expiry', now(), 'x')",
    )
    .execute(&scoped)
    .await
    .expect_err("a fleet task");
    assert!(error.to_string().contains("row-level security"), "{error}");
    // Its own platform events: only about cell upgrades.
    let error = sqlx::query(
        "INSERT INTO audit_events (id, tenant_id, actor_id, action, resource_type, resource_id, metadata)
         VALUES (gen_random_uuid(), NULL, 'forged', 'platform.root_rotated', 'derivation_root', 'x', '{}')",
    )
    .execute(&scoped)
    .await
    .expect_err("a forged platform event");
    assert!(error.to_string().contains("row-level security"), "{error}");

    // A move onto the scoped host: it restores and runs the cell; the
    // fleet worker on host-a exports and releases.
    let version = h.version(&format!("/v1/tenants/{on_a}")).await;
    let (status, body) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("/v1/tenants/{on_a}/move"),
            Some("scoped-move"),
            Some(version),
            Some(json!({"cellHost": "host-b"})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    h.wait_for(
        "the moved cell to run on host-b",
        r#"SELECT EXISTS (SELECT 1 FROM tenants t JOIN cells c ON c.tenant_id = t.id
           WHERE t.id = $1::uuid AND t.cell_host = 'host-b' AND t.cell_host_previous IS NULL
             AND c.status = 'ready')"#,
        &on_a,
    )
    .await;
    assert_eq!(
        audit_actor(&h, &on_a, "tenant.moved").await.as_deref(),
        Some("system:host-b-scoped")
    );
    assert_eq!(
        count("SELECT count(*) FROM tenants").await.unwrap(),
        2,
        "both on host-b now"
    );
    // Volume keys are per host: host-b's role sees and writes only its
    // own. (The mock cells have none; these stand in for them, with a
    // tenant-wide key of an earlier release.)
    let on_a_id: Uuid = on_a.parse().unwrap();
    for (host, sealed) in [("host-a", "volume-key-a"), ("host-b", "volume-key-b")] {
        sqlx::query("INSERT INTO cell_volume_keys (tenant_id, host, sealed) VALUES ($1, $2, $3)")
            .bind(on_a_id)
            .bind(host)
            .bind(sealed)
            .execute(&h.pool)
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO tenant_secrets (tenant_id, purpose, sealed) VALUES ($1, 'cell_volume_key', 'legacy')",
    )
    .bind(on_a_id)
    .execute(&h.pool)
    .await
    .unwrap();
    let seen: Vec<String> = sqlx::query_scalar("SELECT host FROM cell_volume_keys")
        .fetch_all(&scoped)
        .await
        .unwrap();
    assert_eq!(seen, ["host-b"], "only its own host's volume keys");
    let error = sqlx::query(
        "INSERT INTO cell_volume_keys (tenant_id, host, sealed) VALUES ($1::uuid, 'host-c', 'x')",
    )
    .bind(&on_b)
    .execute(&scoped)
    .await
    .expect_err("a volume key for another host");
    assert!(error.to_string().contains("row-level security"), "{error}");
    // And back: the scoped host exports and releases a cell it no longer
    // runs.
    h.wait_idle(&on_a).await;
    let version = h.version(&format!("/v1/tenants/{on_a}")).await;
    let (status, body) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("/v1/tenants/{on_a}/move"),
            Some("scoped-move-back"),
            Some(version),
            Some(json!({"cellHost": "host-a"})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    h.wait_for(
        "the cell back on host-a, released on host-b",
        r#"SELECT EXISTS (SELECT 1 FROM tenants t JOIN cells c ON c.tenant_id = t.id
           WHERE t.id = $1::uuid AND t.cell_host = 'host-a' AND t.cell_host_previous IS NULL
             AND c.status = 'ready')
           AND (SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid
                AND action = 'tenant.cell_released' AND actor_id = 'system:host-b-scoped') = 1"#,
        &on_a,
    )
    .await;
    // Releasing the cell deleted host-b's volume key; host-a restored it
    // under a new key of its own (its old one gone), and the tenant-wide
    // key went with the move.
    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM cell_volume_keys WHERE tenant_id = $1)
              + (SELECT count(*) FROM tenant_secrets WHERE tenant_id = $1 AND purpose = 'cell_volume_key')",
    )
    .bind(on_a_id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(left, 0, "no volume key of the hosts it left");
    let released: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_events WHERE tenant_id = $1 AND action = 'tenant.cell_released'
         AND actor_id = 'system:host-b-scoped'",
    )
    .bind(on_a_id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(released["volumeKeyDeleted"], true, "{released}");
    // Visible to host-b for ten minutes after its last work on it, then not.
    assert_eq!(count("SELECT count(*) FROM tenants").await.unwrap(), 2);
    sqlx::query(
        "UPDATE jobs SET updated_at = now() - interval '11 minutes'
         WHERE tenant_id = $1::uuid AND cell_host = 'host-b'",
    )
    .bind(&on_a)
    .execute(&h.pool)
    .await
    .unwrap();
    assert_eq!(
        count("SELECT count(*) FROM tenants").await.unwrap(),
        1,
        "host-a's again"
    );
    // The scoped host never ran a fleet task.
    let fleet_by_b: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM worker_task_runs WHERE last_worker = 'host-b-scoped' AND task NOT LIKE 'host:%'",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(fleet_by_b, 0);

    // The host listing names its role; the metrics show it scoped, and the
    // root was rotated (the harness's root is not the master key).
    let (_, body) = h
        .admin("GET", "/v1/platform/cell-hosts/host-b", None, None)
        .await;
    assert_eq!(body["data"]["databaseRoles"], json!([ROLE]), "{body}");
    let (_, _, metrics) = h.call_raw(METRICS_TOKEN, "/metrics").await;
    let metrics = String::from_utf8(metrics).unwrap();
    assert!(
        metrics.contains("starmail_cell_host_database_scoped{host=\"host-b\"} 1"),
        "{metrics}"
    );
    assert!(metrics.contains("starmail_cell_host_database_scoped{host=\"host-a\"} 0"));
    assert!(metrics.contains("starmail_derivation_root_is_master_key"));

    fleet.abort();
    scoped_worker.abort();
    scoped.close().await;
    let _ = std::fs::remove_dir_all(&root);
}

/// A host issued a sealing key runs its worker without the master key: the
/// tenant values it needs are sealed under their tenants' data keys, which
/// it opens through grants made only for the tenants it may see. Grants
/// follow moves, and revoking the key takes them away.
#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn sealed_hosts_hold_no_master_key() {
    use sqlx::postgres::PgConnectOptions;
    use starmail_control_plane::backup::BackupStore;
    use std::str::FromStr;

    const ROLE: &str = "starmail_it_host_b";
    const PASSWORD: &str = "it-host-b-password-0000";
    let _guard = serial().lock().await;
    let h = Harness::new().await;
    keys::load_root(&h.pool, h.secrets.clone()).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "DO $$ BEGIN
           IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{ROLE}') THEN
             CREATE ROLE {ROLE} LOGIN IN ROLE starmail_cell_host;
           END IF;
         END $$"
    )))
    .execute(&h.pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER ROLE {ROLE} PASSWORD '{PASSWORD}'"
    )))
    .execute(&h.pool)
    .await
    .unwrap();
    let database = sqlx::query_scalar::<_, String>("SELECT current_database()")
        .fetch_one(&h.pool)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "GRANT CONNECT ON DATABASE {database} TO {ROLE}"
    )))
    .execute(&h.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO cell_hosts (id) VALUES ('host-a'), ('host-b')")
        .execute(&h.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO cell_host_roles (role, host) VALUES ($1, 'host-b')")
        .bind(ROLE)
        .execute(&h.pool)
        .await
        .unwrap();
    let options = PgConnectOptions::from_str(&std::env::var("TEST_DATABASE_URL").unwrap())
        .unwrap()
        .username(ROLE)
        .password(PASSWORD);
    let scoped = PgPoolOptions::new()
        .max_connections(5)
        .connect_with(options)
        .await
        .unwrap();
    let host_b_worker = |secrets: SecretBox| {
        Worker::new(
            scoped.clone(),
            "host-b-sealed".to_owned(),
            Duration::from_millis(10),
            3,
            Provisioner::Mock,
            secrets.with_root(&[7; 32]),
            DomainVerifier::AcceptAll,
        )
        .with_cell_host("host-b")
        .with_host_scope(true)
        .with_usage_interval(Duration::from_secs(3600))
    };
    const STRANGER: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee";

    // No key issued yet: a worker with a sealing key refuses to start.
    let refused = host_b_worker(
        SecretBox::from_hex(STRANGER)
            .unwrap()
            .with_host_grants("host-b"),
    )
    .run()
    .await;
    assert!(
        matches!(
            refused,
            Err(
                starmail_control_plane::worker::WorkerRunError::HostSealingKey {
                    issued: false,
                    ..
                }
            )
        ),
        "{refused:?}"
    );

    // A tenant value sealed under the master key before data keys existed.
    // (host-b counts as online: its worker starts below.)
    sqlx::query("UPDATE cell_hosts SET last_seen_at = now() WHERE id = 'host-b'")
        .execute(&h.pool)
        .await
        .unwrap();
    let (status, body) = h
        .admin(
            "POST",
            "/v1/tenants",
            Some("sealed-b"),
            Some(json!({"slug": "sealed-b", "displayName": "B", "cellHost": "host-b"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let on_b = body["data"]["id"].as_str().unwrap().to_owned();
    let on_b_id = Uuid::parse_str(&on_b).unwrap();
    // (A queued job's mailbox password, the job not due for a day and
    // queued after the tenant's other work.)
    let legacy = SecretBox::from_hex(MASTER_KEY)
        .unwrap()
        .seal(on_b_id, "mailbox_password", b"from before")
        .unwrap();
    assert!(legacy.starts_with("v2."));
    let legacy_job = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO jobs (id, tenant_id, kind, status, available_at, created_at, payload)
         VALUES ($1, $2, 'mailbox.provision', 'pending', now() + interval '1 day',
                 now() + interval '1 day', jsonb_build_object('sealedPassword', $3::text))",
    )
    .bind(legacy_job)
    .bind(on_b_id)
    .bind(&legacy)
    .execute(&h.pool)
    .await
    .unwrap();

    // Issue host-b a key: shown once, never listed.
    let (status, body) = h
        .admin(
            "POST",
            "/v1/platform/cell-hosts/host-b/sealing-key",
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let first_key = body["data"]["key"].as_str().unwrap().to_owned();
    assert_eq!(body["data"]["generation"], 1);
    let (_, body) = h
        .admin(
            "POST",
            "/v1/platform/cell-hosts/host-b/sealing-key",
            None,
            None,
        )
        .await;
    assert_eq!(body["data"]["generation"], 2, "issued again: a new key");
    let host_key = body["data"]["key"].as_str().unwrap().to_owned();
    assert_ne!(first_key, host_key);
    let (_, listed) = h
        .admin("GET", "/v1/platform/cell-hosts/host-b", None, None)
        .await;
    assert_eq!(listed["data"]["sealingKeyGeneration"], 2, "{listed}");
    assert!(!listed.to_string().contains(&host_key));
    let refused = host_b_worker(
        SecretBox::from_hex(&first_key)
            .unwrap()
            .with_host_grants("host-b"),
    )
    .run()
    .await;
    assert!(
        matches!(
            refused,
            Err(
                starmail_control_plane::worker::WorkerRunError::HostSealingKey { issued: true, .. }
            )
        ),
        "the replaced key: {refused:?}"
    );

    let root = std::env::temp_dir().join(format!("starmail-it-sealed-{}", Uuid::now_v7().simple()));
    let store = BackupStore::new(&root);
    let fleet = {
        let worker = h
            .worker("host-a-fleet")
            .with_cell_host("host-a")
            .with_backup_store(Some(store.clone()))
            .with_shared_backups(true)
            .with_usage_interval(Duration::from_secs(3600));
        tokio::spawn(async move {
            let _ = worker.run().await;
        })
    };
    let host_box = SecretBox::from_hex(&host_key)
        .unwrap()
        .with_host_grants("host-b");
    assert!(!host_box.holds_master_key());
    let sealed_worker = {
        let worker = host_b_worker(host_box.clone())
            .with_backup_store(Some(store.clone()))
            .with_shared_backups(true);
        tokio::spawn(async move {
            let _ = worker.run().await;
        })
    };

    // The sealed host provisions its tenant: cell keys, admin password and
    // mailbox password all under the tenant's data key.
    h.wait_tenant(&on_b, "active").await;
    assert_eq!(
        audit_actor(&h, &on_b, "tenant.provisioned")
            .await
            .as_deref(),
        Some("system:host-b-sealed")
    );
    let domain_b = h.create_domain(&on_b, "sealed-b.example").await;
    h.wait_for(
        "host-b's domain to be active",
        "SELECT EXISTS (SELECT 1 FROM domains WHERE id = $1::uuid AND status = 'active')",
        &domain_b,
    )
    .await;
    let (status, body) = h.create_mailbox(&on_b, &domain_b, "alice").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    h.wait_mailbox(body["data"]["id"].as_str().unwrap(), "active")
        .await;
    let under_master: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM tenant_secrets WHERE tenant_id = $1 AND left(sealed, 3) <> 't2.'",
    )
    .bind(on_b_id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(under_master, 0);
    h.wait_for(
        "the earlier value moved to the data key",
        "SELECT left(payload->>'sealedPassword', 3) = 't2.' FROM jobs WHERE id = $1::uuid",
        &legacy_job.to_string(),
    )
    .await;
    assert!(
        keys::ensure_tenant_key(&scoped, &host_box, on_b_id)
            .await
            .unwrap()
    );
    let moved: String =
        sqlx::query_scalar("SELECT payload->>'sealedPassword' FROM jobs WHERE id = $1")
            .bind(legacy_job)
            .fetch_one(&scoped)
            .await
            .unwrap();
    assert_eq!(
        host_box.open(on_b_id, "mailbox_password", &moved).unwrap(),
        b"from before"
    );

    // A tenant on host-a: no grant for host-b, and its values do not open
    // there even if copied over.
    let (status, body) = h
        .admin(
            "POST",
            "/v1/tenants",
            Some("sealed-a"),
            Some(json!({"slug": "sealed-a", "displayName": "A", "cellHost": "host-a"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let on_a = body["data"]["id"].as_str().unwrap().to_owned();
    let on_a_id = Uuid::parse_str(&on_a).unwrap();
    h.wait_tenant(&on_a, "active").await;
    assert!(
        !keys::ensure_tenant_key(&scoped, &host_box, on_a_id)
            .await
            .unwrap()
    );
    let a_admin: String = sqlx::query_scalar(
        "SELECT sealed FROM tenant_secrets WHERE tenant_id = $1 AND purpose = 'cell_admin'",
    )
    .bind(on_a_id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert!(a_admin.starts_with("t2."));
    assert!(host_box.open(on_a_id, "cell_admin", &a_admin).is_err());
    assert!(host_box.open(on_b_id, "cell_admin", &a_admin).is_err());

    // What the host role may read: its own grants, its tenants' data keys
    // under the master key (which it cannot open), no host keys; its host
    // row's settings are not its own.
    let grants: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT tenant_id, host FROM tenant_key_grants")
            .fetch_all(&scoped)
            .await
            .unwrap();
    assert_eq!(grants, vec![(on_b_id, "host-b".to_owned())]);
    let (tenant_key_of, sealed_key): (Uuid, String) =
        sqlx::query_as("SELECT tenant_id, sealed FROM tenant_keys")
            .fetch_one(&scoped)
            .await
            .unwrap();
    assert_eq!(tenant_key_of, on_b_id, "only its own tenant's");
    assert!(
        host_box
            .open(
                on_b_id,
                starmail_control_plane::crypto::TENANT_KEY_PURPOSE,
                &sealed_key
            )
            .is_err(),
        "sealed under the master key"
    );
    let error = sqlx::query("SELECT 1 FROM cell_host_sealing_keys LIMIT 1")
        .fetch_optional(&scoped)
        .await
        .expect_err("the hosts' keys");
    assert!(error.to_string().contains("permission denied"), "{error}");
    let error = sqlx::query("UPDATE cell_hosts SET relay_fingerprint = NULL WHERE id = 'host-b'")
        .execute(&scoped)
        .await
        .expect_err("its relay credential is the platform's to set");
    assert!(error.to_string().contains("permission denied"), "{error}");
    let error = sqlx::query("SELECT * FROM starmail_tenants_of_host('host-a')")
        .fetch_all(&scoped)
        .await
        .expect_err("other hosts' tenants");
    assert!(error.to_string().contains("permission denied"), "{error}");

    // Moving host-a's tenant to host-b grants its key there; moving it back
    // and the work aging out takes the grant away again.
    let version = h.version(&format!("/v1/tenants/{on_a}")).await;
    let (status, body) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("/v1/tenants/{on_a}/move"),
            Some("sealed-move"),
            Some(version),
            Some(json!({"cellHost": "host-b"})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    h.wait_for(
        "the moved cell to run on host-b",
        r#"SELECT EXISTS (SELECT 1 FROM tenants t JOIN cells c ON c.tenant_id = t.id
           WHERE t.id = $1::uuid AND t.cell_host = 'host-b' AND t.cell_host_previous IS NULL
             AND c.status = 'ready')"#,
        &on_a,
    )
    .await;
    assert_eq!(
        audit_actor(&h, &on_a, "tenant.moved").await.as_deref(),
        Some("system:host-b-sealed")
    );
    h.wait_idle(&on_a).await;
    // A volume key of a host not in the move: data-key rotation re-seals it.
    let volume_key = h
        .secrets
        .seal(on_a_id, "cell_volume_key:host-z", &[9; 32])
        .unwrap();
    sqlx::query("INSERT INTO cell_volume_keys (tenant_id, host, sealed) VALUES ($1, 'host-z', $2)")
        .bind(on_a_id)
        .bind(&volume_key)
        .execute(&h.pool)
        .await
        .unwrap();
    let version = h.version(&format!("/v1/tenants/{on_a}")).await;
    let (status, body) = h
        .call(
            Some(ADMIN),
            "POST",
            &format!("/v1/tenants/{on_a}/move"),
            Some("sealed-move-back"),
            Some(version),
            Some(json!({"cellHost": "host-a"})),
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    h.wait_for(
        "the cell back on host-a, released on host-b",
        r#"SELECT EXISTS (SELECT 1 FROM tenants t JOIN cells c ON c.tenant_id = t.id
           WHERE t.id = $1::uuid AND t.cell_host = 'host-a' AND t.cell_host_previous IS NULL
             AND c.status = 'ready')
           AND (SELECT count(*) FROM audit_events WHERE tenant_id = $1::uuid
                AND action = 'tenant.cell_released' AND actor_id = 'system:host-b-sealed') = 1"#,
        &on_a,
    )
    .await;
    sqlx::query(
        "UPDATE jobs SET updated_at = now() - interval '11 minutes'
         WHERE tenant_id = $1::uuid AND cell_host = 'host-b'",
    )
    .bind(&on_a)
    .execute(&h.pool)
    .await
    .unwrap();
    h.wait_for(
        "host-b's grant for the tenant to go",
        "SELECT NOT EXISTS (SELECT 1 FROM tenant_key_grants WHERE tenant_id = $1::uuid AND host = 'host-b')",
        &on_a,
    )
    .await;

    // Losing the tenant rotated its data key: host-b, which held the old
    // one, is never given the new one, and cannot open what is sealed now.
    h.wait_for(
        "the tenant's data key to rotate",
        "SELECT EXISTS (SELECT 1 FROM tenant_keys WHERE tenant_id = $1::uuid
                        AND generation = 2 AND previous_generation = 1
                        AND rotation_reason = 'left_host')",
        &on_a,
    )
    .await;
    h.wait_for(
        "its values to move to the new key",
        "SELECT NOT EXISTS (SELECT 1 FROM starmail_tenant_sealed_values($1::uuid) AS v (sealed)
                            WHERE NOT starts_with(v.sealed, 't2.2.'))",
        &on_a,
    )
    .await;
    let a_admin_now: String = sqlx::query_scalar(
        "SELECT sealed FROM tenant_secrets WHERE tenant_id = $1::uuid AND purpose = 'cell_admin'",
    )
    .bind(&on_a)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert!(a_admin_now.starts_with("t2.2."));
    let volume_key_now: String = sqlx::query_scalar(
        "SELECT sealed FROM cell_volume_keys WHERE tenant_id = $1 AND host = 'host-z'",
    )
    .bind(on_a_id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert!(volume_key_now.starts_with("t2.2."), "{volume_key_now}");
    keys::ensure_tenant_key(&h.pool, &h.secrets, on_a_id)
        .await
        .unwrap();
    assert_eq!(
        h.secrets
            .open(on_a_id, "cell_volume_key:host-z", &volume_key_now)
            .unwrap(),
        vec![9; 32]
    );
    assert_eq!(
        host_box.tenant_key_generations(on_a_id),
        Some((1, None)),
        "host-b's old key"
    );
    assert!(matches!(
        host_box.open(on_a_id, "cell_admin", &a_admin_now),
        Err(starmail_control_plane::crypto::CryptoError::TenantKeyMissing)
    ));
    let held_by_b: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tenant_key_grants WHERE tenant_id = $1::uuid")
            .bind(&on_a)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(held_by_b, 0, "host-a is a fleet host: no grants at all");
    assert_eq!(
        audit_actor(&h, &on_a, "tenant.data_key_rotated")
            .await
            .as_deref(),
        Some("system:host-a-fleet")
    );
    // The previous key goes once its grace period is over.
    sqlx::query(
        "UPDATE tenant_keys SET rotated_at = now() - interval '2 hours' WHERE tenant_id = $1::uuid",
    )
    .bind(&on_a)
    .execute(&h.pool)
    .await
    .unwrap();
    h.wait_for(
        "the previous key to be dropped",
        "SELECT EXISTS (SELECT 1 FROM tenant_keys WHERE tenant_id = $1::uuid
                        AND generation = 2 AND previous_sealed IS NULL)",
        &on_a,
    )
    .await;

    // A rotation on request for a tenant still on host-b: host-b gets both
    // keys while values move, and keeps working.
    let (status, body) = h
        .admin(
            "POST",
            &format!("/v1/tenants/{on_b}/data-key/rotate"),
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{body}");
    h.wait_for(
        "host-b's grant of both generations",
        "SELECT EXISTS (SELECT 1 FROM tenant_key_grants WHERE tenant_id = $1::uuid
                        AND host = 'host-b' AND tenant_generation = 2
                        AND previous_generation = 1 AND previous_wrapped IS NOT NULL)",
        &on_b,
    )
    .await;
    let (status, body) = h.create_mailbox(&on_b, &domain_b, "carol").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    h.wait_mailbox(body["data"]["id"].as_str().unwrap(), "active")
        .await;
    assert_eq!(host_box.tenant_key_generations(on_b_id), Some((2, Some(1))));
    let (status, body) = h
        .admin("GET", &format!("/v1/tenants/{on_b}/data-key"), None, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["data"]["generation"], 2);
    assert_eq!(body["data"]["previousGeneration"], 1);
    assert_eq!(body["data"]["rotationReason"], "requested");
    assert_eq!(body["data"]["grantedHosts"], json!(["host-b"]));
    assert!(!body.to_string().contains("t2."), "no key material");
    let (status, _) = h
        .call(
            Some(ACME_ADMIN),
            "GET",
            &format!("/v1/tenants/{on_b}/data-key"),
            None,
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The listing, the key status and the metrics.
    let (_, body) = h
        .admin("GET", "/v1/platform/cell-hosts/host-b", None, None)
        .await;
    assert_eq!(body["data"]["holdsMasterKey"], false, "{body}");
    assert_eq!(body["data"]["tenantKeyGrants"], 1);
    let (_, body) = h
        .admin("GET", "/v1/platform/cell-hosts/host-a", None, None)
        .await;
    assert_eq!(body["data"]["holdsMasterKey"], true, "{body}");
    assert_eq!(body["data"]["sealingKeyGeneration"], Value::Null);
    let (_, body) = h.admin("GET", "/v1/platform/keys", None, None).await;
    assert!(body["data"]["tenantKeyed"].as_i64().unwrap() > 0, "{body}");
    assert_eq!(body["data"]["previousKeysRetirable"], true);
    let (_, _, metrics) = h.call_raw(METRICS_TOKEN, "/metrics").await;
    let metrics = String::from_utf8(metrics).unwrap();
    for line in [
        "starmail_cell_host_sealing_key{host=\"host-b\"} 1",
        "starmail_cell_host_sealing_key{host=\"host-a\"} 0",
        "starmail_cell_host_holds_master_key{host=\"host-b\"} 0",
        "starmail_cell_host_holds_master_key{host=\"host-a\"} 1",
        "starmail_cell_host_tenant_key_grants{host=\"host-b\"} 1",
        "starmail_tenant_data_key_rotations{state=\"finishing\"} 1",
    ] {
        assert!(metrics.contains(line), "{line}\n{metrics}");
    }

    // A deleted tenant keeps no grant, even on a host it still names.
    let version = h.version(&format!("/v1/tenants/{on_a}")).await;
    let (status, body) = h
        .call(
            Some(ADMIN),
            "DELETE",
            &format!("/v1/tenants/{on_a}"),
            Some("sealed-delete-a"),
            Some(version),
            None,
        )
        .await;
    assert!(status.is_success(), "{status} {body}");
    h.wait_tenant(&on_a, "deleted").await;
    sqlx::query("UPDATE tenants SET cell_host = 'host-b' WHERE id = $1::uuid")
        .bind(&on_a)
        .execute(&h.pool)
        .await
        .unwrap();
    keys::sync_grants(&h.pool, &h.secrets).await.unwrap();
    let deleted_grants: i64 =
        sqlx::query_scalar("SELECT count(*) FROM tenant_key_grants WHERE tenant_id = $1::uuid")
            .bind(&on_a)
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(deleted_grants, 0);

    // Revoked: no grants, nothing more opens there, and it is audited.
    let (status, _) = h
        .admin(
            "DELETE",
            "/v1/platform/cell-hosts/host-b/sealing-key",
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = h
        .admin(
            "DELETE",
            "/v1/platform/cell-hosts/host-b/sealing-key",
            None,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let visible: i64 = sqlx::query_scalar("SELECT count(*) FROM tenant_key_grants")
        .fetch_one(&scoped)
        .await
        .unwrap();
    assert_eq!(visible, 0);
    let reason: Option<String> = sqlx::query_scalar(
        "SELECT rotation_reason FROM tenant_keys WHERE tenant_id = $1 AND rotation_requested_at IS NOT NULL",
    )
    .bind(on_b_id)
    .fetch_optional(&h.pool)
    .await
    .unwrap()
    .flatten();
    assert_eq!(
        reason.as_deref(),
        Some("host_key_revoked"),
        "a revoked host's tenants get new keys (after the rotation in progress)"
    );
    let fresh = SecretBox::from_hex(&host_key)
        .unwrap()
        .with_host_grants("host-b");
    assert!(
        !keys::ensure_tenant_key(&scoped, &fresh, on_b_id)
            .await
            .unwrap()
    );
    let audited: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action IN
         ('cell_host.sealing_key_issued', 'cell_host.sealing_key_revoked')",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(audited, 3);

    fleet.abort();
    sealed_worker.abort();
    scoped.close().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn the_first_platform_admin_is_bootstrapped_once_and_audited() {
    use starmail_control_plane::bootstrap::{self, BOOTSTRAP_ACTOR, BootstrapError};

    let _guard = serial().lock().await;
    let h = Harness::new().await;

    assert!(matches!(
        bootstrap::platform_admin(&h.pool, " ").await,
        Err(BootstrapError::InvalidSubject)
    ));
    let binding = bootstrap::platform_admin(&h.pool, " oidc|first-admin ")
        .await
        .unwrap();
    let (actor, role, created_by): (String, String, String) = sqlx::query_as(
        "SELECT actor_id, role, created_by FROM role_bindings WHERE id = $1 AND tenant_id IS NULL",
    )
    .bind(binding)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(
        (actor.as_str(), role.as_str(), created_by.as_str()),
        ("oidc|first-admin", "platform_admin", BOOTSTRAP_ACTOR)
    );
    let metadata: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_events
         WHERE action = 'role_binding.created' AND resource_id = $1 AND actor_id = $2",
    )
    .bind(binding.to_string())
    .bind(BOOTSTRAP_ACTOR)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    assert_eq!(metadata["actorId"], "oidc|first-admin");
    assert_eq!(metadata["bootstrap"], true);

    // Once an administrator exists, the command changes nothing.
    assert!(matches!(
        bootstrap::platform_admin(&h.pool, "oidc|second-admin").await,
        Err(BootstrapError::AdminExists)
    ));
    let admins: i64 =
        sqlx::query_scalar("SELECT count(*) FROM role_bindings WHERE role = 'platform_admin'")
            .fetch_one(&h.pool)
            .await
            .unwrap();
    assert_eq!(admins, 1);
}
