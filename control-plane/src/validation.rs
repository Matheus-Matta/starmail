use crate::{
    error::ApiError,
    model::{
        BACKUP_INTERVAL_HOURS, BACKUP_RETENTION_DAYS, BackupPolicy, Branding, MAIL_POLICY_MINIMUM,
        MailPolicy, MailPolicyOverrides, OpenBreakGlassRequest, SsoConfig,
    },
};

pub fn slug(value: &str) -> Result<String, ApiError> {
    let value = value.trim().to_ascii_lowercase();
    let valid_length = (3..=63).contains(&value.len());
    let valid_edges = !value.starts_with('-') && !value.ends_with('-');
    let valid_chars = value
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');

    if !valid_length || !valid_edges || !valid_chars {
        return Err(ApiError::bad_request(
            "invalid_slug",
            "slug must contain 3-63 lowercase letters, digits or hyphens",
        ));
    }
    Ok(value)
}

pub fn display_name(value: &str) -> Result<String, ApiError> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > 120 {
        return Err(ApiError::bad_request(
            "invalid_display_name",
            "displayName must contain 1-120 characters",
        ));
    }
    Ok(value.to_owned())
}

/// Normalize tenant branding: blank fields are dropped, the colour is
/// lower-cased `#rrggbb`, the logo must be an https URL without
/// credentials, and the support address must look like a mailbox.
pub fn branding(value: Branding) -> Result<Branding, ApiError> {
    let blank_to_none = |field: Option<String>| {
        field
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty())
    };

    let primary_color = blank_to_none(value.primary_color)
        .map(|color| {
            let valid = color.len() == 7
                && color.starts_with('#')
                && color[1..].bytes().all(|byte| byte.is_ascii_hexdigit());
            if valid {
                Ok(color.to_ascii_lowercase())
            } else {
                Err(ApiError::bad_request(
                    "invalid_primary_color",
                    "primaryColor must be a #rrggbb colour",
                ))
            }
        })
        .transpose()?;

    let logo_url = blank_to_none(value.logo_url)
        .map(|text| {
            let parsed = url::Url::parse(&text).ok().filter(|url| {
                url.scheme() == "https"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
            });
            match parsed {
                Some(url) if text.len() <= 2048 => Ok(url.to_string()),
                _ => Err(ApiError::bad_request(
                    "invalid_logo_url",
                    "logoUrl must be an https URL of at most 2048 characters",
                )),
            }
        })
        .transpose()?;

    let support_email = blank_to_none(value.support_email)
        .map(|email| {
            let valid = email.len() <= 254
                && !email.chars().any(|c| c.is_whitespace() || c.is_control())
                && email.split_once('@').is_some_and(|(local, domain)| {
                    !local.is_empty()
                        && !domain.contains('@')
                        && domain.contains('.')
                        && !domain.starts_with('.')
                        && !domain.ends_with('.')
                });
            if valid {
                Ok(email)
            } else {
                Err(ApiError::bad_request(
                    "invalid_support_email",
                    "supportEmail must be an email address",
                ))
            }
        })
        .transpose()?;

    Ok(Branding {
        primary_color,
        logo_url,
        support_email,
    })
}

/// Break-glass request: a tenant role, 5-240 minutes and a 10-500 character
/// reason that the tenant can read in its audit log.
pub fn break_glass(request: &OpenBreakGlassRequest) -> Result<String, ApiError> {
    if !matches!(
        request.role.as_str(),
        "tenant_admin" | "tenant_operator" | "tenant_auditor"
    ) {
        return Err(ApiError::bad_request(
            "invalid_role",
            "role must be tenant_admin, tenant_operator or tenant_auditor",
        ));
    }
    if !(5..=240).contains(&request.duration_minutes) {
        return Err(ApiError::bad_request(
            "invalid_duration",
            "durationMinutes must be between 5 and 240",
        ));
    }
    let reason = request.reason.trim();
    let length = reason.chars().count();
    if !(10..=500).contains(&length) || reason.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_reason",
            "reason must contain 10-500 characters without control characters",
        ));
    }
    Ok(reason.to_owned())
}

pub fn plan(value: &str) -> Result<String, ApiError> {
    let value = value.trim().to_ascii_lowercase();
    if !matches!(value.as_str(), "standard" | "business" | "enterprise") {
        return Err(ApiError::bad_request(
            "invalid_plan",
            "plan must be standard, business or enterprise",
        ));
    }
    Ok(value)
}

pub fn domain(value: &str) -> Result<String, ApiError> {
    let value = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if value.is_empty() || value.len() > 253 || !value.contains('.') {
        return Err(invalid_domain());
    }

    let labels: Vec<_> = value.split('.').collect();
    if labels.iter().any(|label| {
        label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    }) {
        return Err(invalid_domain());
    }

    Ok(value)
}

pub fn local_part(value: &str) -> Result<String, ApiError> {
    let value = value.trim().to_ascii_lowercase();
    let valid = (1..=64).contains(&value.len())
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
        });
    if !valid {
        return Err(ApiError::bad_request(
            "invalid_local_part",
            "localPart must contain 1-64 lowercase letters, digits, dots, hyphens or underscores",
        ));
    }
    Ok(value)
}

pub fn mailbox_display_name(value: Option<&str>) -> Result<Option<String>, ApiError> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(value) if value.chars().count() <= 120 && !value.chars().any(char::is_control) => {
            Ok(Some(value.to_owned()))
        }
        Some(_) => Err(ApiError::bad_request(
            "invalid_display_name",
            "displayName must contain at most 120 printable characters",
        )),
    }
}

/// Mailbox passwords are only checked for length and character class here;
/// breach-corpus and complexity policies belong to the identity provider.
pub fn password(value: &str) -> Result<(), ApiError> {
    let length = value.chars().count();
    if !(12..=256).contains(&length) || value.chars().any(char::is_control) {
        return Err(ApiError::bad_request(
            "invalid_password",
            "password must contain 12-256 printable characters",
        ));
    }
    Ok(())
}

pub fn quota_bytes(value: i64) -> Result<i64, ApiError> {
    const MIN: i64 = 16 * 1024 * 1024;
    if value < MIN {
        return Err(ApiError::bad_request(
            "invalid_quota",
            "quotaBytes must be at least 16 MiB",
        ));
    }
    Ok(value)
}

fn invalid_domain() -> ApiError {
    ApiError::bad_request(
        "invalid_domain",
        "name must be a valid ASCII domain; convert international names to Punycode first",
    )
}

/// Each override must lie between the global minimum and the plan's limit.
pub fn mail_policy(overrides: &MailPolicyOverrides, limits: &MailPolicy) -> Result<(), ApiError> {
    let fields = [
        (
            "maxMessageBytes",
            overrides.max_message_bytes,
            MAIL_POLICY_MINIMUM.max_message_bytes,
            limits.max_message_bytes,
        ),
        (
            "maxRecipients",
            overrides.max_recipients,
            MAIL_POLICY_MINIMUM.max_recipients,
            limits.max_recipients,
        ),
        (
            "sendRatePerHour",
            overrides.send_rate_per_hour,
            MAIL_POLICY_MINIMUM.send_rate_per_hour,
            limits.send_rate_per_hour,
        ),
        (
            "trashRetentionDays",
            overrides.trash_retention_days,
            MAIL_POLICY_MINIMUM.trash_retention_days,
            limits.trash_retention_days,
        ),
    ];
    for (name, value, min, max) in fields {
        if let Some(value) = value
            && !(min..=max).contains(&value)
        {
            return Err(ApiError::bad_request_with(
                "mail_policy_out_of_range",
                format!("{name} must be between {min} and {max} on this plan"),
                serde_json::json!({"field": name, "min": min, "max": max}),
            ));
        }
    }
    Ok(())
}

const MAX_SSO_AUDIENCES: usize = 10;

/// Check an SSO configuration and return it trimmed. A disabled one may be
/// incomplete (a draft), but what it holds must still be well formed. The
/// issuer is kept as written: the cell compares it exactly with the
/// provider's metadata. `allow_http` (development only) admits http issuers.
pub fn sso(config: SsoConfig, allow_http: bool) -> Result<SsoConfig, ApiError> {
    let invalid = |field: &str, message: &str| {
        ApiError::bad_request_with(
            "invalid_sso",
            format!("{field} {message}"),
            serde_json::json!({"field": field}),
        )
    };
    let token_text = |value: &str| {
        (1..=255).contains(&value.len()) && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    };
    let blank_to_none = |value: Option<String>| {
        value
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
    };
    let issuer_url = blank_to_none(config.issuer_url);
    let client_id = blank_to_none(config.client_id);

    if let Some(issuer) = &issuer_url {
        let parsed = url::Url::parse(issuer).ok().filter(|url| {
            (url.scheme() == "https" || (allow_http && url.scheme() == "http"))
                && url.host_str().is_some_and(|host| !host.is_empty())
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
        });
        if issuer.len() > 512 || parsed.is_none() {
            return Err(invalid(
                "issuerUrl",
                if allow_http {
                    "must be an http(s) URL without credentials, query or fragment"
                } else {
                    "must be an https URL without credentials, query or fragment"
                },
            ));
        }
    }
    if let Some(client_id) = &client_id
        && !token_text(client_id)
    {
        return Err(invalid(
            "clientId",
            "must hold 1-255 visible ASCII characters",
        ));
    }
    let mut audiences: Vec<String> = Vec::new();
    for audience in config.audiences {
        let audience = audience.trim().to_owned();
        if !token_text(&audience) {
            return Err(invalid(
                "audiences",
                "must each hold 1-255 visible ASCII characters",
            ));
        }
        if !audiences.contains(&audience) {
            audiences.push(audience);
        }
    }
    if audiences.len() > MAX_SSO_AUDIENCES {
        return Err(invalid("audiences", "may hold at most 10 values"));
    }
    let username_claim = config.username_claim.trim().to_owned();
    let claim_ok = (1..=64).contains(&username_claim.len())
        && username_claim
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'));
    if !claim_ok {
        return Err(invalid(
            "usernameClaim",
            "must hold 1-64 letters, digits or _ - . :",
        ));
    }
    if config.enabled {
        if issuer_url.is_none() {
            return Err(invalid("issuerUrl", "is required to enable SSO"));
        }
        if client_id.is_none() {
            return Err(invalid("clientId", "is required to enable SSO"));
        }
    }
    Ok(SsoConfig {
        enabled: config.enabled,
        issuer_url,
        client_id,
        audiences,
        username_claim,
        require_scopes: config.require_scopes,
    })
}

pub fn backup_policy(policy: &BackupPolicy) -> Result<(), ApiError> {
    for (name, value, (min, max)) in [
        (
            "intervalHours",
            policy.interval_hours,
            BACKUP_INTERVAL_HOURS,
        ),
        (
            "retentionDays",
            policy.retention_days,
            BACKUP_RETENTION_DAYS,
        ),
    ] {
        if !(min..=max).contains(&value) {
            return Err(ApiError::bad_request_with(
                "backup_policy_out_of_range",
                format!("{name} must be between {min} and {max}"),
                serde_json::json!({"field": name, "min": min, "max": max}),
            ));
        }
    }
    Ok(())
}

/// A free-text reason or reference: trimmed, `min..=max` characters, no
/// control characters.
pub fn text(field: &str, value: &str, min: usize, max: usize) -> Result<String, ApiError> {
    let trimmed = value.trim();
    let length = trimmed.chars().count();
    if !(min..=max).contains(&length) || trimmed.chars().any(char::is_control) {
        return Err(ApiError::bad_request_with(
            "invalid_text",
            format!("{field} must contain {min}-{max} characters without control characters"),
            serde_json::json!({"field": field}),
        ));
    }
    Ok(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sso_needs_an_https_issuer_and_a_client_to_be_enabled() {
        let draft = SsoConfig {
            enabled: false,
            issuer_url: Some("  ".into()),
            ..SsoConfig::default()
        };
        let draft = sso(draft, false).unwrap();
        assert_eq!(draft.issuer_url, None);

        let good = SsoConfig {
            enabled: true,
            issuer_url: Some("https://login.example.com/tenant/v2.0".into()),
            client_id: Some(" starmail-mail ".into()),
            audiences: vec!["api://mail".into(), "api://mail".into()],
            ..SsoConfig::default()
        };
        let good = sso(good, false).unwrap();
        assert_eq!(good.client_id.as_deref(), Some("starmail-mail"));
        assert_eq!(good.audiences, vec!["api://mail".to_owned()]);
        assert_eq!(
            good.accepted_audiences(),
            vec!["starmail-mail", "api://mail"]
        );

        let enable = |issuer: &str, client: Option<&str>| SsoConfig {
            enabled: true,
            issuer_url: Some(issuer.into()),
            client_id: client.map(str::to_owned),
            ..SsoConfig::default()
        };
        for bad in [
            enable("http://idp.example.com", Some("c")),
            enable("https://user:pw@idp.example.com", Some("c")),
            enable("https://idp.example.com/?tenant=1", Some("c")),
            enable("https://idp.example.com/#x", Some("c")),
            enable("ftp://idp.example.com", Some("c")),
            enable("https://idp.example.com", None),
            enable("https://idp.example.com", Some("has space")),
        ] {
            assert!(sso(bad.clone(), false).is_err(), "{bad:?}");
        }
        assert!(sso(enable("http://host.docker.internal:9555", Some("c")), true).is_ok());
        let claim = SsoConfig {
            username_claim: "email address".into(),
            ..SsoConfig::default()
        };
        assert!(sso(claim, false).is_err());
        let many = SsoConfig {
            audiences: (0..11).map(|i| format!("a{i}")).collect(),
            ..SsoConfig::default()
        };
        assert!(sso(many, false).is_err());
    }

    #[test]
    fn normalizes_slug_and_domain() {
        assert_eq!(slug(" Acme-Mail ").unwrap(), "acme-mail");
        assert_eq!(domain("MAIL.Example.COM.").unwrap(), "mail.example.com");
    }

    #[test]
    fn rejects_ambiguous_or_unsafe_names() {
        assert!(slug("--bad").is_err());
        assert!(domain("localhost").is_err());
        assert!(domain("bad_.example.com").is_err());
        assert!(domain("-bad.example.com").is_err());
    }

    #[test]
    fn validates_mailbox_fields() {
        assert_eq!(local_part(" John.Doe ").unwrap(), "john.doe");
        assert!(local_part("a..b").is_err());
        assert!(local_part(".a").is_err());
        assert!(local_part("a@b").is_err());
        assert!(local_part(&"a".repeat(65)).is_err());
        assert!(password("short").is_err());
        assert!(password("long-enough-password").is_ok());
        assert!(password("line\nbreak-password").is_err());
        assert!(quota_bytes(1024).is_err());
        assert_eq!(mailbox_display_name(Some("  ")).unwrap(), None);
    }
    #[test]
    fn branding_is_normalized_and_checked() {
        let normalized = branding(Branding {
            primary_color: Some(" #0A7CFF ".into()),
            logo_url: Some("https://cdn.example.com/logo.svg".into()),
            support_email: Some("".into()),
        })
        .unwrap();
        assert_eq!(normalized.primary_color.as_deref(), Some("#0a7cff"));
        assert_eq!(
            normalized.logo_url.as_deref(),
            Some("https://cdn.example.com/logo.svg")
        );
        assert_eq!(normalized.support_email, None);

        for color in ["0a7cff", "#0a7cf", "#0a7cfg", "red"] {
            let error = branding(Branding {
                primary_color: Some(color.into()),
                ..Branding::default()
            });
            assert!(error.is_err(), "{color}");
        }
        for logo in [
            "http://example.com/logo.png",
            "javascript:alert(1)",
            "https://user:pass@example.com/logo.png",
            "data:image/png;base64,AAAA",
        ] {
            let error = branding(Branding {
                logo_url: Some(logo.into()),
                ..Branding::default()
            });
            assert!(error.is_err(), "{logo}");
        }
        for email in [
            "help",
            "help@",
            "a b@example.com",
            "help@example",
            "a@b@c.com",
        ] {
            let error = branding(Branding {
                support_email: Some(email.into()),
                ..Branding::default()
            });
            assert!(error.is_err(), "{email}");
        }
    }

    #[test]
    fn break_glass_requests_are_bounded() {
        let request = |role: &str, minutes: i64, reason: &str| OpenBreakGlassRequest {
            role: role.into(),
            duration_minutes: minutes,
            reason: reason.into(),
        };
        assert_eq!(
            break_glass(&request(
                "tenant_auditor",
                30,
                "  ticket #4521 login failure  "
            ))
            .unwrap(),
            "ticket #4521 login failure"
        );
        assert!(break_glass(&request("platform_admin", 30, "ticket #4521 login")).is_err());
        assert!(break_glass(&request("tenant_admin", 4, "ticket #4521 login")).is_err());
        assert!(break_glass(&request("tenant_admin", 241, "ticket #4521 login")).is_err());
        assert!(break_glass(&request("tenant_admin", 60, "too short")).is_err());
        assert!(break_glass(&request("tenant_admin", 60, "ticket\n#4521 login")).is_err());
    }

    #[test]
    fn mail_policy_overrides_stay_within_the_plan() {
        let (defaults, limits) = crate::model::plan_mail_policy("standard");
        let ok = MailPolicyOverrides {
            max_recipients: Some(limits.max_recipients),
            trash_retention_days: Some(1),
            ..Default::default()
        };
        assert!(mail_policy(&ok, &limits).is_ok());
        assert_eq!(defaults.with(&ok).max_recipients, limits.max_recipients);
        assert_eq!(
            defaults.with(&ok).send_rate_per_hour,
            defaults.send_rate_per_hour
        );
        for bad in [
            MailPolicyOverrides {
                max_recipients: Some(limits.max_recipients + 1),
                ..Default::default()
            },
            MailPolicyOverrides {
                max_message_bytes: Some(1024),
                ..Default::default()
            },
            MailPolicyOverrides {
                send_rate_per_hour: Some(0),
                ..Default::default()
            },
            MailPolicyOverrides {
                trash_retention_days: Some(366),
                ..Default::default()
            },
        ] {
            assert!(mail_policy(&bad, &limits).is_err(), "{bad:?}");
        }
        let (_, enterprise) = crate::model::plan_mail_policy("enterprise");
        let big = MailPolicyOverrides {
            send_rate_per_hour: Some(5000),
            ..Default::default()
        };
        assert!(mail_policy(&big, &limits).is_err());
        assert!(mail_policy(&big, &enterprise).is_ok());
    }

    #[test]
    fn backup_policies_and_texts_are_bounded() {
        assert!(backup_policy(&BackupPolicy::default()).is_ok());
        for (interval_hours, retention_days) in [(0, 30), (169, 30), (24, 0), (24, 3651)] {
            let policy = BackupPolicy {
                enabled: true,
                interval_hours,
                retention_days,
            };
            assert!(backup_policy(&policy).is_err(), "{policy:?}");
        }
        assert_eq!(text("reason", "  Case 42  ", 1, 10).unwrap(), "Case 42");
        assert!(text("reason", "   ", 1, 10).is_err());
        assert!(text("reason", "a\u{7}b", 1, 10).is_err());
        assert!(text("reason", "12345678901", 1, 10).is_err());
    }
}
