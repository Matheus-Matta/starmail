//! The DNS records a tenant publishes for a domain so mail reaches its
//! cell through the mail edge and leaves it authenticated: ownership
//! verification, MX, SPF, the cell's DKIM keys and DMARC. Each can be
//! checked against what DNS answers now.

use serde::Serialize;

use crate::{
    cell_admin::DkimRecord,
    config::MailConfig,
    dns::{self, CHALLENGE_LABEL, DomainVerifier},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    Verification,
    Mx,
    Spf,
    Dkim,
    Dmarc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RecordStatus {
    /// DNS answers the suggested record.
    Ok,
    /// DNS has no record of this kind at the name.
    Missing,
    /// DNS has a record of this kind at the name, but a different one.
    Mismatch,
    /// The lookup failed (a DNS error, not an absent record).
    Error,
    /// Development (`STARMAIL_DOMAIN_VERIFICATION=accept-all`): not looked up.
    Unchecked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SuggestedRecord {
    pub purpose: Purpose,
    #[serde(rename = "type")]
    pub record_type: &'static str,
    /// Fully qualified, without the trailing dot.
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<RecordStatus>,
}

/// The records `domain` needs. MX and SPF only when the mail host
/// (`STARMAIL_MAIL_HOSTNAME`) is configured; without it mail cannot reach
/// the cells from outside.
pub fn suggested_records(
    domain: &str,
    verification_token: &str,
    mail: &MailConfig,
    dkim: &[DkimRecord],
) -> Vec<SuggestedRecord> {
    let record = |purpose, record_type, name: String, value: String, priority| SuggestedRecord {
        purpose,
        record_type,
        name,
        value,
        priority,
        status: None,
    };
    let mut records = vec![record(
        Purpose::Verification,
        "TXT",
        format!("{CHALLENGE_LABEL}.{domain}"),
        dns::expected_value(verification_token),
        None,
    )];
    if let Some(hostname) = &mail.hostname {
        records.push(record(
            Purpose::Mx,
            "MX",
            domain.to_owned(),
            hostname.clone(),
            Some(10),
        ));
        records.push(record(
            Purpose::Spf,
            "TXT",
            domain.to_owned(),
            mail.spf.clone(),
            None,
        ));
    }
    for key in dkim {
        records.push(record(
            Purpose::Dkim,
            "TXT",
            key.name.clone(),
            key.value.clone(),
            None,
        ));
    }
    records.push(record(
        Purpose::Dmarc,
        "TXT",
        format!("_dmarc.{domain}"),
        mail.dmarc.clone(),
        None,
    ));
    records
}

/// Look every record up and set its status. Lookups run one after the
/// other; a domain has a handful of records.
pub async fn check(verifier: &DomainVerifier, records: &mut [SuggestedRecord]) {
    for record in records.iter_mut() {
        let observed = if record.record_type == "MX" {
            verifier.mx(&record.name).await
        } else {
            verifier.txt(&record.name).await
        };
        record.status = Some(match observed {
            Ok(None) => RecordStatus::Unchecked,
            Ok(Some(found)) => assess(record, found.as_deref().unwrap_or_default()),
            Err(_) => RecordStatus::Error,
        });
    }
}

/// Compare a suggested record with the values of its type DNS has at its
/// name.
fn assess(record: &SuggestedRecord, found: &[String]) -> RecordStatus {
    let relevant: Vec<&String> = found
        .iter()
        .filter(|value| same_kind(record.purpose, value))
        .collect();
    if relevant.is_empty() {
        RecordStatus::Missing
    } else if relevant.iter().any(|value| matches(record, value)) {
        RecordStatus::Ok
    } else {
        RecordStatus::Mismatch
    }
}

/// Whether a value DNS has at the record's name is of the record's kind
/// (other TXT records share names with SPF and verification).
fn same_kind(purpose: Purpose, value: &str) -> bool {
    match purpose {
        Purpose::Mx => true,
        Purpose::Verification => value.starts_with("starmail-verification="),
        Purpose::Spf => has_tag(value, "v=spf1"),
        Purpose::Dkim => has_tag(value, "v=DKIM1") || tag(value, "p").is_some(),
        Purpose::Dmarc => has_tag(value, "v=DMARC1"),
    }
}

/// Whether a value of the record's kind is the suggested one. DMARC only
/// needs a policy: which one is the tenant's choice.
fn matches(record: &SuggestedRecord, value: &str) -> bool {
    match record.purpose {
        Purpose::Mx => value.eq_ignore_ascii_case(&record.value),
        Purpose::Verification => value.trim() == record.value,
        Purpose::Spf => normalize(value) == normalize(&record.value),
        Purpose::Dkim => tag(value, "p").is_some() && tag(value, "p") == tag(&record.value, "p"),
        Purpose::Dmarc => true,
    }
}

fn has_tag(value: &str, version: &str) -> bool {
    value
        .trim_start()
        .get(..version.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(version))
}

/// Lowercase, single-spaced.
fn normalize(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// A tag of a `k=v; k=v` record, its value without whitespace.
fn tag(value: &str, name: &str) -> Option<String> {
    value.split(';').find_map(|part| {
        let (key, tag_value) = part.split_once('=')?;
        (key.trim() == name).then(|| tag_value.split_whitespace().collect())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mail(hostname: Option<&str>) -> MailConfig {
        MailConfig {
            hostname: hostname.map(str::to_owned),
            ..MailConfig::default()
        }
    }

    fn dkim() -> Vec<DkimRecord> {
        vec![DkimRecord {
            name: "s1._domainkey.example.com".into(),
            value: "v=DKIM1; k=ed25519; p=AbC+=".into(),
        }]
    }

    #[test]
    fn records_follow_the_configuration() {
        let records = suggested_records(
            "example.com",
            "tok",
            &mail(Some("mx.starmail.example")),
            &dkim(),
        );
        let purposes: Vec<Purpose> = records.iter().map(|record| record.purpose).collect();
        assert_eq!(
            purposes,
            [
                Purpose::Verification,
                Purpose::Mx,
                Purpose::Spf,
                Purpose::Dkim,
                Purpose::Dmarc
            ]
        );
        assert_eq!(records[0].name, "_starmail-verification.example.com");
        assert_eq!(records[0].value, "starmail-verification=tok");
        assert_eq!(records[1].value, "mx.starmail.example");
        assert_eq!(records[1].priority, Some(10));
        assert_eq!(records[4].name, "_dmarc.example.com");

        let without_host = suggested_records("example.com", "tok", &mail(None), &[]);
        let purposes: Vec<Purpose> = without_host.iter().map(|record| record.purpose).collect();
        assert_eq!(purposes, [Purpose::Verification, Purpose::Dmarc]);
    }

    #[test]
    fn records_are_assessed_against_dns() {
        let records = suggested_records(
            "example.com",
            "tok",
            &mail(Some("mx.starmail.example")),
            &dkim(),
        );
        let s = |values: &[&str]| values.iter().map(|v| (*v).to_owned()).collect::<Vec<_>>();
        let (verification, mx, spf, key, dmarc) = (
            &records[0],
            &records[1],
            &records[2],
            &records[3],
            &records[4],
        );

        assert_eq!(
            assess(verification, &s(&["starmail-verification=tok"])),
            RecordStatus::Ok
        );
        assert_eq!(
            assess(verification, &s(&["starmail-verification=old"])),
            RecordStatus::Mismatch
        );
        assert_eq!(
            assess(verification, &s(&["v=spf1 -all"])),
            RecordStatus::Missing
        );

        assert_eq!(
            assess(mx, &s(&["other.example", "mx.starmail.example"])),
            RecordStatus::Ok
        );
        assert_eq!(assess(mx, &s(&["other.example"])), RecordStatus::Mismatch);
        assert_eq!(assess(mx, &[]), RecordStatus::Missing);

        assert_eq!(
            assess(spf, &s(&["V=SPF1  MX -ALL", "google-site=x"])),
            RecordStatus::Ok
        );
        assert_eq!(
            assess(spf, &s(&["v=spf1 include:other -all"])),
            RecordStatus::Mismatch
        );
        assert_eq!(assess(spf, &s(&["google-site=x"])), RecordStatus::Missing);

        assert_eq!(
            assess(key, &s(&["v=DKIM1; k=ed25519; p=AbC +="])),
            RecordStatus::Ok
        );
        assert_eq!(
            assess(key, &s(&["v=DKIM1; k=ed25519; p=other"])),
            RecordStatus::Mismatch
        );
        assert_eq!(
            assess(key, &s(&["v=DKIM1; k=ed25519; p="])),
            RecordStatus::Mismatch
        );
        assert_eq!(assess(key, &[]), RecordStatus::Missing);

        assert_eq!(assess(dmarc, &s(&["v=DMARC1; p=none"])), RecordStatus::Ok);
        assert_eq!(assess(dmarc, &s(&["something"])), RecordStatus::Missing);
    }
}
