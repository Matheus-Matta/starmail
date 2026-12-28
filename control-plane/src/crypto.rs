//! Sealing of control-plane secrets.
//!
//! Secrets are encrypted with XChaCha20-Poly1305 under a 256-bit master key
//! supplied through `STARMAIL_MASTER_KEY`. The tenant id and the purpose are
//! bound as associated data, so a ciphertext copied into another tenant's row
//! (or reused for another purpose) fails authentication instead of decrypting.
//!
//! The master key can be rotated: sealed values name the key that sealed them
//! (`v2.<key id>.<hex>`), retired keys stay readable through
//! `STARMAIL_MASTER_KEY_PREVIOUS`, and the worker re-seals every stored value
//! under the current key (`crate::keys`). Values sealed before key ids existed
//! (`v1.<hex>`) are tried with every configured key.
//!
//! Integration secrets that are derived rather than stored (webhook secrets,
//! SCIM tokens, fingerprints, the audit-export signing key, cell metrics
//! credentials) come from a separate derivation root. The root is random
//! key material kept sealed in the database, so rotating the master key
//! re-seals it and leaves those secrets unchanged.

use std::{fmt, sync::Arc};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hmac_sha256::hmac;
use uuid::Uuid;

const LEGACY_PREFIX: &str = "v1.";
const PREFIX: &str = "v2.";
const NONCE_LEN: usize = 24;

/// One master key: its public id and the sealing cipher derived from it.
struct MasterKey {
    id: String,
    material: [u8; 32],
    cipher: XChaCha20Poly1305,
}

impl MasterKey {
    fn from_hex(value: &str) -> Result<Self, CryptoError> {
        let bytes = hex::decode(value.trim()).map_err(|_| CryptoError::InvalidKey)?;
        let key: [u8; 32] = bytes.try_into().map_err(|_| CryptoError::InvalidKey)?;
        if key.iter().all(|byte| *byte == key[0]) {
            return Err(CryptoError::InvalidKey);
        }
        // Subkeys are independent: the sealing key never doubles as the id.
        let encryption_key = hmac(&key, b"starmail/seal/v1");
        Ok(Self {
            id: hex::encode(&hmac(&key, b"starmail/key-id/v1")[..8]),
            material: key,
            cipher: XChaCha20Poly1305::new(&encryption_key.into()),
        })
    }
}

/// Keys derived from the derivation root.
struct Derived {
    mac_key: [u8; 32],
    signing_key: ed25519_dalek::SigningKey,
}

impl Derived {
    fn from_root(root: &[u8; 32]) -> Self {
        Self {
            mac_key: hmac(root, b"starmail/fingerprint/v1"),
            signing_key: ed25519_dalek::SigningKey::from_bytes(&hmac(
                root,
                b"starmail/audit-signing/v1",
            )),
        }
    }
}

/// Which master key sealed a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealedBy {
    Current,
    /// A configured previous key, by id.
    Previous(String),
    /// Sealed before key ids existed: any configured key may open it.
    Legacy,
    /// A key that is not configured (or not a sealed value at all).
    Unknown,
}

#[derive(Clone)]
pub struct SecretBox {
    current: Arc<MasterKey>,
    previous: Arc<Vec<MasterKey>>,
    derived: Arc<Derived>,
}

impl fmt::Debug for SecretBox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBox(<redacted>)")
    }
}

impl SecretBox {
    /// Parses a 64-character hexadecimal master key. Until a derivation root
    /// is loaded the key itself is the root, as before rotation existed.
    pub fn from_hex(value: &str) -> Result<Self, CryptoError> {
        Self::from_keys(value, &[])
    }

    /// The current master key and the retired ones that must stay readable,
    /// newest first.
    pub fn from_keys(current: &str, previous: &[String]) -> Result<Self, CryptoError> {
        let current = MasterKey::from_hex(current)?;
        let mut retired: Vec<MasterKey> = Vec::with_capacity(previous.len());
        for value in previous {
            let key = MasterKey::from_hex(value)?;
            if key.id == current.id || retired.iter().any(|other| other.id == key.id) {
                return Err(CryptoError::DuplicateKey);
            }
            retired.push(key);
        }
        let derived = Derived::from_root(&current.material);
        Ok(Self {
            current: Arc::new(current),
            previous: Arc::new(retired),
            derived: Arc::new(derived),
        })
    }

    /// Uses `root` for every derived secret.
    #[must_use]
    pub fn with_root(mut self, root: &[u8; 32]) -> Self {
        self.derived = Arc::new(Derived::from_root(root));
        self
    }

    /// The root a deployment starts with when none is stored yet: the key
    /// that derived secrets came from before roots existed. That is the
    /// newest previous key when the master key was rotated in the same
    /// upgrade, and the current key otherwise.
    pub fn initial_root(&self) -> [u8; 32] {
        self.previous.first().unwrap_or(&self.current).material
    }

    pub fn key_id(&self) -> &str {
        &self.current.id
    }

    pub fn previous_key_ids(&self) -> Vec<String> {
        self.previous.iter().map(|key| key.id.clone()).collect()
    }

    /// Which key sealed `sealed`, from its prefix alone.
    pub fn sealed_by(&self, sealed: &str) -> SealedBy {
        if sealed.starts_with(LEGACY_PREFIX) {
            return SealedBy::Legacy;
        }
        match sealed
            .strip_prefix(PREFIX)
            .and_then(|rest| rest.split_once('.'))
        {
            Some((id, _)) if id == self.current.id => SealedBy::Current,
            Some((id, _)) if self.previous.iter().any(|key| key.id == id) => {
                SealedBy::Previous(id.to_owned())
            }
            _ => SealedBy::Unknown,
        }
    }

    /// The prefix of every value sealed under the current key.
    pub fn current_prefix(&self) -> String {
        format!("{PREFIX}{}.", self.current.id)
    }

    pub fn seal(
        &self,
        tenant_id: Uuid,
        purpose: &str,
        plaintext: &[u8],
    ) -> Result<String, CryptoError> {
        let mut nonce = [0_u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| CryptoError::Random)?;
        let aad = associated_data(tenant_id, purpose);
        let ciphertext = self
            .current
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::Seal)?;
        let mut sealed = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(&ciphertext);
        Ok(format!("{}{}", self.current_prefix(), hex::encode(sealed)))
    }

    pub fn open(
        &self,
        tenant_id: Uuid,
        purpose: &str,
        sealed: &str,
    ) -> Result<Vec<u8>, CryptoError> {
        let aad = associated_data(tenant_id, purpose);
        if let Some(encoded) = sealed.strip_prefix(LEGACY_PREFIX) {
            let bytes = hex::decode(encoded).map_err(|_| CryptoError::Open)?;
            return std::iter::once(self.current.as_ref())
                .chain(self.previous.iter())
                .find_map(|key| decrypt(key, &bytes, &aad).ok())
                .ok_or(CryptoError::Open);
        }
        let (id, encoded) = sealed
            .strip_prefix(PREFIX)
            .and_then(|rest| rest.split_once('.'))
            .ok_or(CryptoError::Open)?;
        let key = std::iter::once(self.current.as_ref())
            .chain(self.previous.iter())
            .find(|key| key.id == id)
            .ok_or(CryptoError::UnknownKey)?;
        let bytes = hex::decode(encoded).map_err(|_| CryptoError::Open)?;
        decrypt(key, &bytes, &aad)
    }

    /// The value sealed again under the current key, or `None` when it
    /// already is.
    pub fn reseal(
        &self,
        tenant_id: Uuid,
        purpose: &str,
        sealed: &str,
    ) -> Result<Option<String>, CryptoError> {
        if self.sealed_by(sealed) == SealedBy::Current {
            return Ok(None);
        }
        let plaintext = self.open(tenant_id, purpose, sealed)?;
        self.seal(tenant_id, purpose, &plaintext).map(Some)
    }

    pub fn open_string(
        &self,
        tenant_id: Uuid,
        purpose: &str,
        sealed: &str,
    ) -> Result<String, CryptoError> {
        String::from_utf8(self.open(tenant_id, purpose, sealed)?).map_err(|_| CryptoError::Open)
    }

    /// Keyed, non-reversible fingerprint for values that must be compared but
    /// never stored, such as passwords inside idempotency request hashes.
    pub fn fingerprint(&self, domain: &str, value: &[u8]) -> String {
        let mut input = Vec::with_capacity(domain.len() + 1 + value.len());
        input.extend_from_slice(domain.as_bytes());
        input.push(0);
        input.extend_from_slice(value);
        hex::encode(hmac(&self.derived.mac_key, &input))
    }
}

impl SecretBox {
    /// Signing secret of a webhook endpoint. It is derived, never stored:
    /// the same endpoint and generation always give the same secret, and
    /// rotation moves to the next generation.
    pub fn webhook_secret(&self, endpoint_id: Uuid, generation: i32) -> String {
        let mut input = Vec::with_capacity(20);
        input.extend_from_slice(endpoint_id.as_bytes());
        input.extend_from_slice(&generation.to_be_bytes());
        format!(
            "whsec_{}",
            self.fingerprint("starmail/webhook-secret/v1", &input)
        )
    }

    /// A tenant SCIM bearer token, derived from the token id and never
    /// stored: `scim_<id>_<mac>`. Revoking or expiring the token's row is
    /// what ends it.
    pub fn scim_token(&self, token_id: Uuid) -> String {
        format!(
            "scim_{}_{}",
            token_id.simple(),
            self.fingerprint("starmail/scim-token/v1", token_id.as_bytes())
        )
    }

    /// The id of a SCIM token this key issued, compared in constant time.
    pub fn scim_token_id(&self, token: &str) -> Option<Uuid> {
        use subtle::ConstantTimeEq;
        let (id, _) = token.strip_prefix("scim_")?.split_once('_')?;
        if id.len() != 32 {
            return None;
        }
        let id = Uuid::try_parse(id).ok()?;
        let expected = self.scim_token(id);
        bool::from(expected.as_bytes().ct_eq(token.as_bytes())).then_some(id)
    }

    /// The Basic credential a tenant cell serves its Prometheus metrics to:
    /// derived, never stored. The username carries a fingerprint of the
    /// password, so the cell's configuration shows when it is outdated.
    pub fn cell_metrics_credential(&self, tenant_id: Uuid) -> (String, String) {
        let password = self.fingerprint("starmail/cell-metrics/v1", tenant_id.as_bytes());
        let tag = self.fingerprint("starmail/cell-metrics-user/v1", password.as_bytes());
        (format!("starmail-metrics-{}", &tag[..12]), password)
    }

    /// Ed25519 key that signs audit exports, derived from the master key.
    pub fn audit_signing_key(&self) -> &ed25519_dalek::SigningKey {
        &self.derived.signing_key
    }
}

/// HMAC-SHA-256 of `message` under `key`, hex encoded.
pub fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    hex::encode(hmac(key, message))
}

/// Unpadded base64url (RFC 4648 section 5).
pub fn base64_url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        let symbols = chunk.len() + 1;
        for index in 0..symbols {
            out.push(char::from(
                ALPHABET[((n >> (18 - 6 * index)) & 63) as usize],
            ));
        }
    }
    out
}

/// Decodes unpadded base64url; `None` on any invalid input.
pub fn base64_url_decode(text: &str) -> Option<Vec<u8>> {
    fn value(symbol: u8) -> Option<u32> {
        match symbol {
            b'A'..=b'Z' => Some(u32::from(symbol - b'A')),
            b'a'..=b'z' => Some(u32::from(symbol - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(symbol - b'0') + 52),
            b'-' => Some(62),
            b'_' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0_u32;
        for (index, symbol) in chunk.iter().enumerate() {
            n |= value(*symbol)? << (18 - 6 * index);
        }
        for index in 0..chunk.len() - 1 {
            out.push((n >> (16 - 8 * index)) as u8);
        }
    }
    // Non-canonical input (unused low bits set) does not round-trip.
    if base64_url(&out) != text {
        return None;
    }
    Some(out)
}

/// Generates a random secret encoded as 64 lowercase hexadecimal characters.
pub fn random_secret() -> Result<String, CryptoError> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| CryptoError::Random)?;
    Ok(hex::encode(bytes))
}

fn decrypt(key: &MasterKey, bytes: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if bytes.len() <= NONCE_LEN {
        return Err(CryptoError::Open);
    }
    let (nonce, ciphertext) = bytes.split_at(NONCE_LEN);
    key.cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Open)
}

fn associated_data(tenant_id: Uuid, purpose: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 1 + purpose.len());
    aad.extend_from_slice(tenant_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(purpose.as_bytes());
    aad
}

/// Minimal HMAC-SHA-256 (RFC 2104) on top of the `sha2` crate.
mod hmac_sha256 {
    use sha2::{Digest, Sha256};

    pub fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
        const BLOCK: usize = 64;
        let mut block_key = [0_u8; BLOCK];
        if key.len() > BLOCK {
            block_key[..32].copy_from_slice(&Sha256::digest(key));
        } else {
            block_key[..key.len()].copy_from_slice(key);
        }
        let mut inner = Sha256::new();
        inner.update(block_key.map(|byte| byte ^ 0x36));
        inner.update(message);
        let inner = inner.finalize();
        let mut outer = Sha256::new();
        outer.update(block_key.map(|byte| byte ^ 0x5c));
        outer.update(inner);
        outer.finalize().into()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("STARMAIL_MASTER_KEY must be 64 hexadecimal characters of high-entropy key material")]
    InvalidKey,
    #[error("the operating system random number generator failed")]
    Random,
    #[error("failed to seal secret")]
    Seal,
    #[error("failed to open sealed secret")]
    Open,
    #[error("the secret was sealed with a master key that is not configured")]
    UnknownKey,
    #[error("STARMAIL_MASTER_KEY_PREVIOUS repeats a key")]
    DuplicateKey,
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "4f1c2a9e7b3d5f6a8c0e1d2b3a4c5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f";

    #[test]
    fn hmac_matches_rfc4231_test_case_2() {
        let mac = hmac(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn scim_tokens_verify_only_as_issued() {
        let secret_box = SecretBox::from_hex(KEY).unwrap();
        let other =
            SecretBox::from_hex("9a8b7c6d5e4f30211203f4e5d6c7b8a99a8b7c6d5e4f30211203f4e5d6c7b8a9")
                .unwrap();
        let id = Uuid::now_v7();
        let token = secret_box.scim_token(id);
        assert!(token.starts_with(&format!("scim_{}_", id.simple())));
        assert_eq!(token.len(), 5 + 32 + 1 + 64);
        assert_eq!(secret_box.scim_token_id(&token), Some(id));
        assert_eq!(other.scim_token_id(&token), None, "another master key");
        let mut tampered = token.clone();
        tampered.pop();
        tampered.push(if token.ends_with('0') { '1' } else { '0' });
        assert_eq!(secret_box.scim_token_id(&tampered), None);
        let forged = token.replacen(
            &id.simple().to_string(),
            &Uuid::now_v7().simple().to_string(),
            1,
        );
        assert_eq!(
            secret_box.scim_token_id(&forged),
            None,
            "another id, same mac"
        );
        for bad in ["", "scim_", "scim_x_y", &token[1..], &format!("{token}0")] {
            assert_eq!(secret_box.scim_token_id(bad), None, "{bad}");
        }
    }

    #[test]
    fn sealed_secrets_are_bound_to_tenant_and_purpose() {
        let secret_box = SecretBox::from_hex(KEY).unwrap();
        let tenant = Uuid::now_v7();
        let sealed = secret_box.seal(tenant, "cell_admin", b"s3cret").unwrap();
        assert!(!sealed.contains("s3cret"));
        assert_eq!(
            secret_box.open(tenant, "cell_admin", &sealed).unwrap(),
            b"s3cret"
        );
        assert!(
            secret_box
                .open(Uuid::now_v7(), "cell_admin", &sealed)
                .is_err()
        );
        assert!(
            secret_box
                .open(tenant, "mailbox_password", &sealed)
                .is_err()
        );
        let mut tampered = sealed.clone();
        tampered.pop();
        tampered.push(if sealed.ends_with('0') { '1' } else { '0' });
        assert!(secret_box.open(tenant, "cell_admin", &tampered).is_err());
    }

    const OLD: &str = "9a8b7c6d5e4f30211203f4e5d6c7b8a99a8b7c6d5e4f30211203f4e5d6c7b8a9";
    const OLDER: &str = "1122334455667788990011223344556677889900aabbccddeeff00112233aabb";

    /// A value sealed the way releases before key ids did.
    fn legacy_seal(key: &str, tenant: Uuid, purpose: &str, plaintext: &[u8]) -> String {
        let secret_box = SecretBox::from_hex(key).unwrap();
        let sealed = secret_box.seal(tenant, purpose, plaintext).unwrap();
        let hex = sealed.rsplit_once('.').unwrap().1;
        format!("v1.{hex}")
    }

    #[test]
    fn rotation_keeps_old_values_readable_and_reseals_them() {
        let tenant = Uuid::now_v7();
        let old = SecretBox::from_hex(OLD).unwrap();
        let sealed_old = old.seal(tenant, "cell_admin", b"pw").unwrap();
        assert!(sealed_old.starts_with(&format!("v2.{}.", old.key_id())));
        assert_eq!(old.key_id().len(), 16);
        let legacy = legacy_seal(OLDER, tenant, "cell_admin", b"legacy");

        let rotated = SecretBox::from_keys(KEY, &[OLD.into(), OLDER.into()]).unwrap();
        assert_eq!(
            rotated.previous_key_ids(),
            [
                old.key_id().to_owned(),
                SecretBox::from_hex(OLDER).unwrap().key_id().to_owned()
            ]
        );
        assert_eq!(
            rotated.sealed_by(&sealed_old),
            SealedBy::Previous(old.key_id().into())
        );
        assert_eq!(rotated.sealed_by(&legacy), SealedBy::Legacy);
        assert_eq!(
            rotated.open(tenant, "cell_admin", &sealed_old).unwrap(),
            b"pw"
        );
        assert_eq!(
            rotated.open(tenant, "cell_admin", &legacy).unwrap(),
            b"legacy"
        );

        let resealed = rotated
            .reseal(tenant, "cell_admin", &sealed_old)
            .unwrap()
            .unwrap();
        assert_eq!(rotated.sealed_by(&resealed), SealedBy::Current);
        assert!(resealed.starts_with(&rotated.current_prefix()));
        assert_eq!(
            rotated.reseal(tenant, "cell_admin", &resealed).unwrap(),
            None
        );
        assert!(
            rotated
                .reseal(tenant, "mailbox_password", &sealed_old)
                .is_err(),
            "purpose still bound"
        );

        // Without the old key the old value is refused by name, not tried.
        let current_only = SecretBox::from_hex(KEY).unwrap();
        assert!(matches!(
            current_only.open(tenant, "cell_admin", &sealed_old),
            Err(CryptoError::UnknownKey)
        ));
        assert_eq!(current_only.sealed_by(&sealed_old), SealedBy::Unknown);
        assert!(current_only.open(tenant, "cell_admin", &legacy).is_err());
        assert_eq!(
            current_only.open(tenant, "cell_admin", &resealed).unwrap(),
            b"pw"
        );
        // A forged key id in front of a valid ciphertext does not help.
        let forged = sealed_old.replacen(old.key_id(), current_only.key_id(), 1);
        assert!(current_only.open(tenant, "cell_admin", &forged).is_err());
    }

    #[test]
    fn derived_secrets_follow_the_root_not_the_master_key() {
        let old = SecretBox::from_hex(OLD).unwrap();
        let endpoint = Uuid::now_v7();
        let token_id = Uuid::now_v7();
        // Rotated in the same upgrade: the root starts as the previous key.
        let rotated = SecretBox::from_keys(KEY, &[OLD.into()]).unwrap();
        assert_eq!(rotated.initial_root(), old.initial_root());
        let rotated = rotated.clone().with_root(&old.initial_root());
        assert_eq!(
            rotated.webhook_secret(endpoint, 3),
            old.webhook_secret(endpoint, 3)
        );
        assert_eq!(
            rotated.scim_token_id(&old.scim_token(token_id)),
            Some(token_id)
        );
        assert_eq!(rotated.fingerprint("pw", b"x"), old.fingerprint("pw", b"x"));
        assert_eq!(
            rotated.cell_metrics_credential(endpoint),
            old.cell_metrics_credential(endpoint)
        );
        assert_eq!(
            rotated.audit_signing_key().verifying_key(),
            old.audit_signing_key().verifying_key()
        );
        // The root is used as given, and sealing still uses the current key.
        let other = SecretBox::from_hex(KEY).unwrap().with_root(&[7; 32]);
        assert_ne!(
            other.webhook_secret(endpoint, 3),
            old.webhook_secret(endpoint, 3)
        );
        assert_eq!(other.key_id(), rotated.key_id());
    }

    #[test]
    fn previous_keys_must_be_distinct() {
        assert!(matches!(
            SecretBox::from_keys(KEY, &[KEY.into()]),
            Err(CryptoError::DuplicateKey)
        ));
        assert!(matches!(
            SecretBox::from_keys(KEY, &[OLD.into(), OLD.into()]),
            Err(CryptoError::DuplicateKey)
        ));
        assert!(SecretBox::from_keys(KEY, &["abcd".into()]).is_err());
    }

    #[test]
    fn weak_or_malformed_master_keys_are_rejected() {
        assert!(SecretBox::from_hex("abcd").is_err());
        assert!(SecretBox::from_hex(&"00".repeat(32)).is_err());
        assert!(SecretBox::from_hex(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn base64url_round_trips_and_rejects_garbage() {
        for length in 0..40 {
            let bytes: Vec<u8> = (0..length).map(|i| (i * 37 + 11) as u8).collect();
            let encoded = base64_url(&bytes);
            assert_eq!(base64_url_decode(&encoded).unwrap(), bytes);
        }
        assert_eq!(base64_url(b"\xfb\xff"), "-_8");
        assert!(base64_url_decode("a").is_none());
        assert!(base64_url_decode("ab=c").is_none());
        assert!(base64_url_decode("-_9").is_none());
    }

    #[test]
    fn webhook_secrets_are_derived_per_endpoint_and_generation() {
        let secret_box = SecretBox::from_hex(KEY).unwrap();
        let endpoint = Uuid::now_v7();
        let first = secret_box.webhook_secret(endpoint, 1);
        assert!(first.starts_with("whsec_") && first.len() == 70);
        assert_eq!(first, secret_box.webhook_secret(endpoint, 1));
        assert_ne!(first, secret_box.webhook_secret(endpoint, 2));
        assert_ne!(first, secret_box.webhook_secret(Uuid::now_v7(), 1));
    }

    #[test]
    fn fingerprints_are_deterministic_and_keyed() {
        let a = SecretBox::from_hex(KEY).unwrap();
        let b = SecretBox::from_hex(&KEY.replace('4', "5")).unwrap();
        assert_eq!(a.fingerprint("pw", b"x"), a.fingerprint("pw", b"x"));
        assert_ne!(a.fingerprint("pw", b"x"), b.fingerprint("pw", b"x"));
        assert_ne!(a.fingerprint("pw", b"x"), a.fingerprint("other", b"x"));
    }
}
