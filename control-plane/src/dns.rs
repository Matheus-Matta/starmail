//! Domain ownership verification through a DNS TXT challenge.

use hickory_resolver::TokioResolver;

pub const CHALLENGE_LABEL: &str = "_starmail-verification";

#[derive(Clone)]
pub enum DomainVerifier {
    Dns(Box<TokioResolver>),
    /// Development-only: treats every domain as verified. Rejected by the
    /// configuration loader unless development authentication is active.
    AcceptAll,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationOutcome {
    Verified,
    /// The record is absent or does not carry the expected token yet.
    NotYetPresent,
}

impl DomainVerifier {
    pub fn system() -> Result<Self, DnsError> {
        let resolver = TokioResolver::builder_tokio()
            .map_err(|error| DnsError::Init(error.to_string()))?
            .build();
        Ok(Self::Dns(Box::new(resolver)))
    }

    pub async fn verify(&self, domain: &str, token: &str) -> Result<VerificationOutcome, DnsError> {
        let resolver = match self {
            Self::AcceptAll => return Ok(VerificationOutcome::Verified),
            Self::Dns(resolver) => resolver,
        };
        let name = format!("{CHALLENGE_LABEL}.{domain}.");
        let lookup = match resolver.txt_lookup(name).await {
            Ok(lookup) => lookup,
            Err(error) if error.is_nx_domain() || error.is_no_records_found() => {
                return Ok(VerificationOutcome::NotYetPresent);
            }
            Err(error) => return Err(DnsError::Lookup(error.to_string())),
        };
        let records = lookup.iter().map(|txt| {
            txt.txt_data()
                .iter()
                .flat_map(|chunk| chunk.iter().copied())
                .collect::<Vec<u8>>()
        });
        Ok(match_challenge(records, token))
    }
}

/// What a lookup found: `None` when the name has no such records.
pub type Observed<T> = Option<Vec<T>>;

impl DomainVerifier {
    /// The TXT records at `name`, each with its strings concatenated.
    /// `Ok(None)` in development (`AcceptAll`): nothing is looked up.
    pub async fn txt(&self, name: &str) -> Result<Option<Observed<String>>, DnsError> {
        let Self::Dns(resolver) = self else {
            return Ok(None);
        };
        match resolver
            .txt_lookup(format!("{}.", name.trim_end_matches('.')))
            .await
        {
            Ok(lookup) => Ok(Some(Some(
                lookup
                    .iter()
                    .map(|txt| {
                        let bytes: Vec<u8> = txt
                            .txt_data()
                            .iter()
                            .flat_map(|chunk| chunk.iter().copied())
                            .collect();
                        String::from_utf8_lossy(&bytes).into_owned()
                    })
                    .collect(),
            ))),
            Err(error) if error.is_nx_domain() || error.is_no_records_found() => Ok(Some(None)),
            Err(error) => Err(DnsError::Lookup(error.to_string())),
        }
    }

    /// The MX hosts of `name`, lowercase and without the trailing dot.
    pub async fn mx(&self, name: &str) -> Result<Option<Observed<String>>, DnsError> {
        let Self::Dns(resolver) = self else {
            return Ok(None);
        };
        match resolver
            .mx_lookup(format!("{}.", name.trim_end_matches('.')))
            .await
        {
            Ok(lookup) => Ok(Some(Some(
                lookup
                    .iter()
                    .map(|mx| {
                        mx.exchange()
                            .to_ascii()
                            .trim_end_matches('.')
                            .to_ascii_lowercase()
                    })
                    .collect(),
            ))),
            Err(error) if error.is_nx_domain() || error.is_no_records_found() => Ok(Some(None)),
            Err(error) => Err(DnsError::Lookup(error.to_string())),
        }
    }
}

impl DomainVerifier {
    /// The SRV records of `name` as `priority weight port target`.
    pub async fn srv(&self, name: &str) -> Result<Option<Observed<String>>, DnsError> {
        let Self::Dns(resolver) = self else {
            return Ok(None);
        };
        match resolver
            .srv_lookup(format!("{}.", name.trim_end_matches('.')))
            .await
        {
            Ok(lookup) => Ok(Some(Some(
                lookup
                    .iter()
                    .map(|srv| {
                        format!(
                            "{} {} {} {}",
                            srv.priority(),
                            srv.weight(),
                            srv.port(),
                            srv.target()
                                .to_ascii()
                                .trim_end_matches('.')
                                .to_ascii_lowercase()
                        )
                    })
                    .collect(),
            ))),
            Err(error) if error.is_nx_domain() || error.is_no_records_found() => Ok(Some(None)),
            Err(error) => Err(DnsError::Lookup(error.to_string())),
        }
    }
}

pub fn expected_value(token: &str) -> String {
    format!("starmail-verification={token}")
}

fn match_challenge(records: impl IntoIterator<Item = Vec<u8>>, token: &str) -> VerificationOutcome {
    let expected = expected_value(token);
    let found = records
        .into_iter()
        .any(|record| String::from_utf8_lossy(&record).trim() == expected);
    if found {
        VerificationOutcome::Verified
    } else {
        VerificationOutcome::NotYetPresent
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    #[error("failed to initialise DNS resolver: {0}")]
    Init(String),
    #[error("DNS lookup failed: {0}")]
    Lookup(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_token_verifies() {
        let token = "abc123";
        assert_eq!(
            match_challenge([b"starmail-verification=abc123".to_vec()], token),
            VerificationOutcome::Verified
        );
        assert_eq!(
            match_challenge(
                [
                    b"v=spf1 -all".to_vec(),
                    b"starmail-verification=abc1234".to_vec()
                ],
                token
            ),
            VerificationOutcome::NotYetPresent
        );
        assert_eq!(
            match_challenge(Vec::<Vec<u8>>::new(), token),
            VerificationOutcome::NotYetPresent
        );
    }
}
