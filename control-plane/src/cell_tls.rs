//! Each cell's TLS identity, pinned by the mail edge.
//!
//! The edge replays a mail client's login to the tenant's cell over TLS. The
//! worker gives every cell a certificate of its own (ECDSA P-256, generated
//! here, the key sealed in `tenant_secrets` as `cell_tls`), installs it as
//! the cell's default certificate through Stalwart's management API, and
//! records its SHA-256 fingerprint with the cell. The edge reads the
//! fingerprint with the route and accepts no other certificate, so a login
//! can only ever reach the cell that the route names.

use rustls::pki_types::{CertificateDer, pem::PemObject};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// The sealed purpose of a cell's identity.
pub const PURPOSE: &str = "cell_tls";
/// How long a cell certificate is valid. It is pinned, not trusted through a
/// chain, so it is long; a new identity replaces it when needed.
const VALIDITY_YEARS: i32 = 20;

#[derive(Debug, thiserror::Error)]
pub enum CellTlsError {
    #[error("generating the cell certificate failed: {0}")]
    Generate(String),
    #[error("the stored cell certificate is invalid")]
    Invalid,
}

/// A cell's certificate and private key, both PEM.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CellIdentity {
    pub certificate: String,
    pub private_key: String,
}

impl std::fmt::Debug for CellIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CellIdentity")
            .field("certificate", &self.certificate)
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl CellIdentity {
    /// A new self-signed identity for the tenant's cell.
    pub fn generate(tenant_id: Uuid) -> Result<Self, CellTlsError> {
        use chrono::Datelike;
        let error = |cause: rcgen::Error| CellTlsError::Generate(cause.to_string());
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(error)?;
        let name = format!("{}.cell.starmail.internal", tenant_id.simple());
        let mut params = rcgen::CertificateParams::new(vec![name.clone()]).map_err(error)?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let year = chrono::Utc::now().year();
        params.not_before = rcgen::date_time_ymd(year - 1, 1, 1);
        params.not_after = rcgen::date_time_ymd(year + VALIDITY_YEARS, 1, 1);
        let certificate = params.self_signed(&key).map_err(error)?;
        Ok(Self {
            certificate: certificate.pem(),
            private_key: key.serialize_pem(),
        })
    }

    /// The SHA-256 of the certificate (DER), lowercase hex: the pin.
    pub fn fingerprint(&self) -> Result<String, CellTlsError> {
        let der = CertificateDer::from_pem_slice(self.certificate.as_bytes())
            .map_err(|_| CellTlsError::Invalid)?;
        Ok(fingerprint(&der))
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("identity serializes")
    }

    pub fn from_json(text: &str) -> Result<Self, CellTlsError> {
        serde_json::from_str(text).map_err(|_| CellTlsError::Invalid)
    }
}

/// The SHA-256 of a DER certificate, lowercase hex.
pub fn fingerprint(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

/// A pin as the edge reads it: 64 lowercase hex characters.
pub fn valid_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identities_are_distinct_valid_and_round_trip() {
        let tenant = Uuid::now_v7();
        let first = CellIdentity::generate(tenant).unwrap();
        let second = CellIdentity::generate(tenant).unwrap();
        assert!(first.certificate.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(first.private_key.starts_with("-----BEGIN PRIVATE KEY-----"));
        let pin = first.fingerprint().unwrap();
        assert!(valid_fingerprint(&pin), "{pin}");
        assert_ne!(pin, second.fingerprint().unwrap());
        let restored = CellIdentity::from_json(&first.to_json()).unwrap();
        assert_eq!(restored.fingerprint().unwrap(), pin);
        assert!(
            !format!("{first:?}").contains("PRIVATE KEY"),
            "the key is not printed"
        );
        assert!(CellIdentity::from_json("{}").is_err());
        let broken = CellIdentity {
            certificate: "not a certificate".into(),
            ..first
        };
        assert!(broken.fingerprint().is_err());
        for bad in ["", "AB", &"g".repeat(64), &"A".repeat(64), &"a".repeat(63)] {
            assert!(!valid_fingerprint(bad), "{bad}");
        }
    }
}
