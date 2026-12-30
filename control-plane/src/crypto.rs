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
//!
//! The root rotates too (`crate::keys`): a new root becomes current and the
//! previous one stays usable for what was issued under it (webhook secrets
//! and SCIM tokens record the root they came from) until it is retired. The
//! roots are shared by every clone of a [`SecretBox`] and replaced in place
//! when another process rotates them.
//!
//! Tenant values are sealed under a data key of their tenant (`t1.<hex>`),
//! not the master key directly. The data key is itself sealed under the
//! master key (`tenant_keys`) and, for each host running the tenant's cell,
//! under that host's own sealing key (`tenant_key_grants`). A box built
//! from a host's sealing key ([`SecretBox::with_host_grants`]) opens only
//! the tenants whose grants it loaded. Data keys are loaded into the box
//! (shared by its clones) by `crate::keys::ensure_tenant_key`.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, RwLock},
};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hmac_sha256::hmac;
use uuid::Uuid;

const LEGACY_PREFIX: &str = "v1.";
const PREFIX: &str = "v2.";
/// A value sealed under its tenant's data key: `t2.<generation>.<hex>`.
/// Values from before data keys rotated (`t1.<hex>`) are generation 1.
const TENANT_PREFIX: &str = "t2.";
const TENANT_LEGACY_PREFIX: &str = "t1.";

/// The prefix of a tenant's values under data-key `generation`.
pub fn tenant_prefix(generation: i32) -> String {
    format!("{TENANT_PREFIX}{generation}.")
}

/// The data-key generation a tenant value names, and its hex payload.
fn tenant_value(sealed: &str) -> Option<(i32, &str)> {
    if let Some(encoded) = sealed.strip_prefix(TENANT_LEGACY_PREFIX) {
        return Some((1, encoded));
    }
    let (generation, encoded) = sealed.strip_prefix(TENANT_PREFIX)?.split_once('.')?;
    Some((generation.parse().ok()?, encoded))
}
const NONCE_LEN: usize = 24;

/// A tenant's data key, sealed under the master key (`tenant_keys`).
pub const TENANT_KEY_PURPOSE: &str = "tenant_key";
/// A tenant's data key, sealed under a host's sealing key
/// (`tenant_key_grants`).
pub const GRANT_PURPOSE: &str = "tenant_key_grant";

/// Whether a tenant value with this purpose is sealed under the tenant's
/// data key; the data key itself, in either wrapping, is not.
fn tenant_keyed(tenant_id: Uuid, purpose: &str) -> bool {
    !tenant_id.is_nil() && purpose != TENANT_KEY_PURPOSE && purpose != GRANT_PURPOSE
}

/// One tenant's data key and the cipher derived from it.
struct TenantKey {
    material: [u8; 32],
    cipher: XChaCha20Poly1305,
}

/// A tenant's loaded data keys: the current one and, while a rotation is
/// finishing, the previous one.
struct TenantKeys {
    current: (i32, TenantKey),
    previous: Option<(i32, TenantKey)>,
}

impl TenantKeys {
    fn get(&self, generation: i32) -> Option<&TenantKey> {
        std::iter::once(&self.current)
            .chain(self.previous.as_ref())
            .find(|(number, _)| *number == generation)
            .map(|(_, key)| key)
    }
}

/// A tenant's data keys by generation, to load into a box or wrap for a
/// host.
#[derive(Clone, Copy)]
pub struct TenantKeyMaterial {
    pub current: (i32, [u8; 32]),
    pub previous: Option<(i32, [u8; 32])>,
}

impl fmt::Debug for TenantKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TenantKeyMaterial(generation {}, previous {:?}, <redacted>)",
            self.current.0,
            self.previous.map(|(generation, _)| generation)
        )
    }
}

impl TenantKey {
    fn new(material: [u8; 32]) -> Self {
        let key = hmac(&material, b"starmail/tenant-seal/v1");
        Self {
            material,
            cipher: XChaCha20Poly1305::new(&key.into()),
        }
    }
}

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

/// Keys derived from one derivation root.
struct Derived {
    /// Public fingerprint of the root.
    id: String,
    mac_key: [u8; 32],
    signing_key: ed25519_dalek::SigningKey,
}

impl Derived {
    fn from_root(root: &[u8; 32]) -> Self {
        Self {
            id: root_id(root),
            mac_key: hmac(root, b"starmail/fingerprint/v1"),
            signing_key: ed25519_dalek::SigningKey::from_bytes(&hmac(
                root,
                b"starmail/audit-signing/v1",
            )),
        }
    }
}

/// The public id of a derivation root: 16 hex characters.
pub fn root_id(root: &[u8; 32]) -> String {
    hex::encode(&hmac(root, b"starmail/root-id/v1")[..8])
}

/// The current derivation root and, during a root rotation, the previous one.
struct Roots {
    current: Derived,
    previous: Option<Derived>,
}

impl Roots {
    fn find(&self, id: &str) -> Option<&Derived> {
        std::iter::once(&self.current)
            .chain(self.previous.as_ref())
            .find(|root| root.id == id)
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
    /// Its tenant's data key: the master key does not seal it directly.
    TenantKey,
}

#[derive(Clone)]
pub struct SecretBox {
    current: Arc<MasterKey>,
    previous: Arc<Vec<MasterKey>>,
    roots: Arc<RwLock<Arc<Roots>>>,
    /// Tenant data keys loaded so far.
    tenant_keys: Arc<RwLock<HashMap<Uuid, Arc<TenantKeys>>>>,
    /// A host's box: its key is the host's sealing key, not the master key,
    /// and tenant data keys come from this host's grants.
    host: Option<Arc<str>>,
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
        let roots = Roots {
            current: Derived::from_root(&current.material),
            previous: None,
        };
        Ok(Self {
            current: Arc::new(current),
            previous: Arc::new(retired),
            roots: Arc::new(RwLock::new(Arc::new(roots))),
            tenant_keys: Arc::default(),
            host: None,
        })
    }

    /// A box for `host`'s workers, from the host's sealing key given as
    /// this box's key: tenant data keys come from the host's grants.
    #[must_use]
    pub fn with_host_grants(mut self, host: &str) -> Self {
        self.host = Some(Arc::from(host));
        self
    }

    /// The host whose grants this box opens, if it is a host's box.
    pub fn grant_host(&self) -> Option<&str> {
        self.host.as_deref()
    }

    /// Whether this box holds the master key (it is not a host's box).
    pub fn holds_master_key(&self) -> bool {
        self.host.is_none()
    }

    /// Whether `tenant_id`'s data key is loaded.
    pub fn has_tenant_key(&self, tenant_id: Uuid) -> bool {
        self.tenant_keys
            .read()
            .expect("tenant keys lock")
            .contains_key(&tenant_id)
    }

    /// Loads `tenant_id`'s data keys into this box and every clone of it,
    /// replacing what was loaded.
    pub fn insert_tenant_keys(&self, tenant_id: Uuid, material: TenantKeyMaterial) {
        let keys = TenantKeys {
            current: (material.current.0, TenantKey::new(material.current.1)),
            previous: material
                .previous
                .map(|(generation, key)| (generation, TenantKey::new(key))),
        };
        self.tenant_keys
            .write()
            .expect("tenant keys lock")
            .insert(tenant_id, Arc::new(keys));
    }

    /// Loads a single data key, generation 1.
    pub fn insert_tenant_key(&self, tenant_id: Uuid, material: [u8; 32]) {
        self.insert_tenant_keys(
            tenant_id,
            TenantKeyMaterial {
                current: (1, material),
                previous: None,
            },
        );
    }

    /// The loaded data keys of `tenant_id`, to wrap them for a host.
    pub fn tenant_key_material(&self, tenant_id: Uuid) -> Option<TenantKeyMaterial> {
        self.tenant_key(tenant_id).map(|keys| TenantKeyMaterial {
            current: (keys.current.0, keys.current.1.material),
            previous: keys
                .previous
                .as_ref()
                .map(|(generation, key)| (*generation, key.material)),
        })
    }

    /// The generation of `tenant_id`'s current data key, if loaded, and of
    /// its previous one.
    pub fn tenant_key_generations(&self, tenant_id: Uuid) -> Option<(i32, Option<i32>)> {
        self.tenant_key(tenant_id).map(|keys| {
            (
                keys.current.0,
                keys.previous.as_ref().map(|(generation, _)| *generation),
            )
        })
    }

    fn tenant_key(&self, tenant_id: Uuid) -> Option<Arc<TenantKeys>> {
        self.tenant_keys
            .read()
            .expect("tenant keys lock")
            .get(&tenant_id)
            .cloned()
    }

    /// Uses `root` for every derived secret, in a box of its own.
    #[must_use]
    pub fn with_root(mut self, root: &[u8; 32]) -> Self {
        self.roots = Arc::new(RwLock::new(Arc::new(Roots {
            current: Derived::from_root(root),
            previous: None,
        })));
        self
    }

    /// Replaces the roots of this box and of every clone of it.
    pub fn set_roots(&self, current: &[u8; 32], previous: Option<&[u8; 32]>) {
        let roots = Arc::new(Roots {
            current: Derived::from_root(current),
            previous: previous.map(Derived::from_root),
        });
        *self.roots.write().expect("derivation roots lock") = roots;
    }

    fn roots(&self) -> Arc<Roots> {
        self.roots.read().expect("derivation roots lock").clone()
    }

    /// The id of the current derivation root.
    pub fn root_id(&self) -> String {
        self.roots().current.id.clone()
    }

    /// Whether the current derivation root is a master key (current or
    /// previous): a deployment whose root was never rotated. Whoever holds
    /// that master key, such as a host-scoped worker, can then derive every
    /// tenant's webhook secrets and SCIM tokens.
    pub fn root_is_master_key(&self) -> bool {
        let current = self.roots().current.id.clone();
        std::iter::once(&*self.current)
            .chain(self.previous.iter())
            .any(|key| root_id(&key.material) == current)
    }

    /// The id of the previous root, while a root rotation is in progress.
    pub fn previous_root_id(&self) -> Option<String> {
        self.roots().previous.as_ref().map(|root| root.id.clone())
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
        if sealed.starts_with(TENANT_PREFIX) || sealed.starts_with(TENANT_LEGACY_PREFIX) {
            return SealedBy::TenantKey;
        }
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

    /// Seals a value of `tenant_id` (nil for the platform's own) for
    /// `purpose`: under the tenant's data key when it is loaded, under this
    /// box's key otherwise. A host's box seals tenant values only under
    /// their data key.
    pub fn seal(
        &self,
        tenant_id: Uuid,
        purpose: &str,
        plaintext: &[u8],
    ) -> Result<String, CryptoError> {
        if tenant_keyed(tenant_id, purpose) {
            match self.tenant_key(tenant_id) {
                Some(keys) => {
                    let (generation, key) = &keys.current;
                    let sealed = encrypt(&key.cipher, tenant_id, purpose, plaintext)?;
                    return Ok(format!(
                        "{}{}",
                        tenant_prefix(*generation),
                        hex::encode(sealed)
                    ));
                }
                None if self.host.is_some() => return Err(CryptoError::TenantKeyMissing),
                None => {}
            }
        }
        let sealed = encrypt(&self.current.cipher, tenant_id, purpose, plaintext)?;
        Ok(format!("{}{}", self.current_prefix(), hex::encode(sealed)))
    }

    pub fn open(
        &self,
        tenant_id: Uuid,
        purpose: &str,
        sealed: &str,
    ) -> Result<Vec<u8>, CryptoError> {
        let aad = associated_data(tenant_id, purpose);
        if let Some((generation, encoded)) = tenant_value(sealed) {
            let keys = self
                .tenant_key(tenant_id)
                .ok_or(CryptoError::TenantKeyMissing)?;
            let key = keys.get(generation).ok_or(CryptoError::TenantKeyMissing)?;
            let bytes = hex::decode(encoded).map_err(|_| CryptoError::Open)?;
            return decrypt_with(&key.cipher, &bytes, &aad);
        }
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
        // The value's place: its tenant's current data key when that is
        // loaded, otherwise the current master key.
        if tenant_keyed(tenant_id, purpose)
            && let Some((generation, _)) = self.tenant_key_generations(tenant_id)
        {
            if sealed.starts_with(&tenant_prefix(generation)) {
                return Ok(None);
            }
        } else if self.sealed_by(sealed) == SealedBy::Current {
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
        fingerprint(&self.roots().current, domain, value)
    }
}

fn fingerprint(root: &Derived, domain: &str, value: &[u8]) -> String {
    let mut input = Vec::with_capacity(domain.len() + 1 + value.len());
    input.extend_from_slice(domain.as_bytes());
    input.push(0);
    input.extend_from_slice(value);
    hex::encode(hmac(&root.mac_key, &input))
}

impl SecretBox {
    /// Signing secret of a webhook endpoint. It is derived, never stored:
    /// the same endpoint and generation always give the same secret, and
    /// rotation moves to the next generation.
    pub fn webhook_secret(&self, endpoint_id: Uuid, generation: i32) -> String {
        webhook_secret(&self.roots().current, endpoint_id, generation)
    }

    /// The webhook secret under the root with id `root_id`, if that root is
    /// still current or previous.
    pub fn webhook_secret_under(
        &self,
        root_id: &str,
        endpoint_id: Uuid,
        generation: i32,
    ) -> Option<String> {
        let roots = self.roots();
        roots
            .find(root_id)
            .map(|root| webhook_secret(root, endpoint_id, generation))
    }

    /// A tenant SCIM bearer token, derived from the token id and never
    /// stored: `scim_<id>_<mac>`. Revoking or expiring the token's row is
    /// what ends it.
    pub fn scim_token(&self, token_id: Uuid) -> String {
        scim_token(&self.roots().current, token_id)
    }

    /// The SCIM token under the root with id `root_id`, if that root is
    /// still current or previous.
    pub fn scim_token_under(&self, root_id: &str, token_id: Uuid) -> Option<String> {
        let roots = self.roots();
        roots.find(root_id).map(|root| scim_token(root, token_id))
    }

    /// The id of a SCIM token issued under the current or the previous root,
    /// and that root's id, compared in constant time.
    pub fn scim_token_id(&self, token: &str) -> Option<(Uuid, String)> {
        use subtle::ConstantTimeEq;
        let (id, _) = token.strip_prefix("scim_")?.split_once('_')?;
        if id.len() != 32 {
            return None;
        }
        let id = Uuid::try_parse(id).ok()?;
        let roots = self.roots();
        let mut found = None;
        // Both roots are tried, so timing does not tell which one matched.
        for root in std::iter::once(&roots.current).chain(roots.previous.as_ref()) {
            let expected = scim_token(root, id);
            if bool::from(expected.as_bytes().ct_eq(token.as_bytes())) {
                found = Some((id, root.id.clone()));
            }
        }
        found
    }

    /// The Basic credential a tenant cell serves its Prometheus metrics to:
    /// derived, never stored. The username carries a fingerprint of the
    /// password, so the cell's configuration shows when it is outdated.
    pub fn cell_metrics_credential(&self, tenant_id: Uuid) -> (String, String) {
        cell_metrics_credential(&self.roots().current, tenant_id)
    }

    /// The credential under the previous root, which cells keep until the
    /// worker reconfigures them, while a root rotation is in progress.
    pub fn previous_cell_metrics_credential(&self, tenant_id: Uuid) -> Option<(String, String)> {
        let roots = self.roots();
        roots
            .previous
            .as_ref()
            .map(|root| cell_metrics_credential(root, tenant_id))
    }

    /// Ed25519 key that signs audit exports, derived from the current root.
    pub fn audit_signing_key(&self) -> ed25519_dalek::SigningKey {
        self.roots().current.signing_key.clone()
    }

    /// The verifying keys of the current and previous roots.
    pub fn audit_verifying_keys(&self) -> Vec<ed25519_dalek::VerifyingKey> {
        let roots = self.roots();
        std::iter::once(&roots.current)
            .chain(roots.previous.as_ref())
            .map(|root| root.signing_key.verifying_key())
            .collect()
    }
}

fn webhook_secret(root: &Derived, endpoint_id: Uuid, generation: i32) -> String {
    let mut input = Vec::with_capacity(20);
    input.extend_from_slice(endpoint_id.as_bytes());
    input.extend_from_slice(&generation.to_be_bytes());
    format!(
        "whsec_{}",
        fingerprint(root, "starmail/webhook-secret/v1", &input)
    )
}

fn scim_token(root: &Derived, token_id: Uuid) -> String {
    format!(
        "scim_{}_{}",
        token_id.simple(),
        fingerprint(root, "starmail/scim-token/v1", token_id.as_bytes())
    )
}

fn cell_metrics_credential(root: &Derived, tenant_id: Uuid) -> (String, String) {
    let password = fingerprint(root, "starmail/cell-metrics/v1", tenant_id.as_bytes());
    let tag = fingerprint(root, "starmail/cell-metrics-user/v1", password.as_bytes());
    (format!("starmail-metrics-{}", &tag[..12]), password)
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

/// A random nonce followed by the ciphertext of `plaintext`, bound to its
/// tenant and purpose.
fn encrypt(
    cipher: &XChaCha20Poly1305,
    tenant_id: Uuid,
    purpose: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut nonce = [0_u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| CryptoError::Random)?;
    let aad = associated_data(tenant_id, purpose);
    let ciphertext = cipher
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
    Ok(sealed)
}

fn decrypt(key: &MasterKey, bytes: &[u8], aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    decrypt_with(&key.cipher, bytes, aad)
}

fn decrypt_with(
    cipher: &XChaCha20Poly1305,
    bytes: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if bytes.len() <= NONCE_LEN {
        return Err(CryptoError::Open);
    }
    let (nonce, ciphertext) = bytes.split_at(NONCE_LEN);
    cipher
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
    #[error("the tenant's data key (of that generation) is not loaded")]
    TenantKeyMissing,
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
        assert_eq!(
            secret_box.scim_token_id(&token),
            Some((id, secret_box.root_id()))
        );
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
            rotated
                .scim_token_id(&old.scim_token(token_id))
                .map(|found| found.0),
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
    fn root_rotation_keeps_the_previous_root_until_retired() {
        let secret_box = SecretBox::from_hex(KEY).unwrap();
        let clone = secret_box.clone();
        let endpoint = Uuid::now_v7();
        let token_id = Uuid::now_v7();
        let old_root = secret_box.initial_root();
        let old_id = secret_box.root_id();
        assert_eq!(old_id, root_id(&old_root));
        let old_secret = secret_box.webhook_secret(endpoint, 1);
        let old_token = secret_box.scim_token(token_id);
        let old_metrics = secret_box.cell_metrics_credential(endpoint);
        let old_signing = secret_box.audit_signing_key().verifying_key();
        let old_fingerprint = secret_box.fingerprint("pw", b"x");

        // Rotating replaces the roots of every clone.
        let new_root = [9_u8; 32];
        secret_box.set_roots(&new_root, Some(&old_root));
        let new_id = clone.root_id();
        assert_ne!(new_id, old_id);
        assert_eq!(clone.previous_root_id(), Some(old_id.clone()));
        assert_ne!(clone.webhook_secret(endpoint, 1), old_secret);
        assert_eq!(
            clone.webhook_secret_under(&old_id, endpoint, 1),
            Some(old_secret.clone())
        );
        assert_eq!(
            clone.webhook_secret_under(&new_id, endpoint, 1),
            Some(clone.webhook_secret(endpoint, 1))
        );
        assert_eq!(
            clone.scim_token_id(&old_token),
            Some((token_id, old_id.clone()))
        );
        let new_token = clone.scim_token(token_id);
        assert_ne!(new_token, old_token);
        assert_eq!(
            clone.scim_token_id(&new_token),
            Some((token_id, new_id.clone()))
        );
        assert_eq!(
            clone.scim_token_under(&old_id, token_id),
            Some(old_token.clone())
        );
        assert_eq!(
            clone.previous_cell_metrics_credential(endpoint),
            Some(old_metrics.clone())
        );
        assert_ne!(clone.cell_metrics_credential(endpoint), old_metrics);
        assert_ne!(clone.audit_signing_key().verifying_key(), old_signing);
        assert_eq!(clone.audit_verifying_keys()[1], old_signing);
        assert_ne!(clone.fingerprint("pw", b"x"), old_fingerprint);
        // Sealing does not depend on the root.
        let tenant = Uuid::now_v7();
        let sealed = SecretBox::from_hex(KEY)
            .unwrap()
            .seal(tenant, "p", b"v")
            .unwrap();
        assert_eq!(clone.open(tenant, "p", &sealed).unwrap(), b"v");

        // Retiring the previous root ends what was issued under it.
        clone.set_roots(&new_root, None);
        assert_eq!(secret_box.previous_root_id(), None);
        assert_eq!(secret_box.scim_token_id(&old_token), None);
        assert_eq!(secret_box.webhook_secret_under(&old_id, endpoint, 1), None);
        assert_eq!(
            secret_box.scim_token_id(&new_token),
            Some((token_id, new_id))
        );
        assert_eq!(secret_box.previous_cell_metrics_credential(endpoint), None);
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
    #[test]
    fn tenant_values_open_only_with_their_data_key() {
        const HOST_KEY: &str = "9a8b7c6d5e4f30211203f4e5d6c7b8a99a8b7c6d5e4f30211203f4e5d6c7b8a9";
        let fleet = SecretBox::from_hex(KEY).unwrap();
        let tenant = Uuid::now_v7();
        let other = Uuid::now_v7();

        // Before its data key is loaded, the master key seals (and the
        // value is moved later); after, the data key does.
        let early = fleet.seal(tenant, "cell_admin", b"early").unwrap();
        assert!(early.starts_with(PREFIX));
        let data_key = [7_u8; 32];
        fleet.insert_tenant_key(tenant, data_key);
        let sealed = fleet.seal(tenant, "cell_admin", b"secret").unwrap();
        assert!(sealed.starts_with("t2.1."));
        assert_eq!(fleet.sealed_by(&sealed), SealedBy::TenantKey);
        assert_eq!(
            fleet.open(tenant, "cell_admin", &sealed).unwrap(),
            b"secret"
        );
        assert!(fleet.open(tenant, "other_purpose", &sealed).is_err());
        let moved = fleet.reseal(tenant, "cell_admin", &early).unwrap().unwrap();
        assert!(moved.starts_with("t2.1."));
        assert_eq!(fleet.reseal(tenant, "cell_admin", &moved).unwrap(), None);
        // The data key itself and platform values stay under the master key.
        assert!(
            fleet
                .seal(tenant, TENANT_KEY_PURPOSE, &data_key)
                .unwrap()
                .starts_with(PREFIX)
        );
        assert!(
            fleet
                .seal(Uuid::nil(), "derivation_root", b"r")
                .unwrap()
                .starts_with(PREFIX)
        );

        // A host's box opens the value once its grant is loaded, and only
        // for that tenant; it never seals a tenant value under its own key.
        let wrapped = SecretBox::from_hex(HOST_KEY)
            .unwrap()
            .seal(tenant, GRANT_PURPOSE, &data_key)
            .unwrap();
        let host = SecretBox::from_hex(HOST_KEY).unwrap().with_host_grants("b");
        assert!(!host.holds_master_key());
        assert!(matches!(
            host.open(tenant, "cell_admin", &sealed),
            Err(CryptoError::TenantKeyMissing)
        ));
        assert!(matches!(
            host.seal(other, "cell_admin", b"x"),
            Err(CryptoError::TenantKeyMissing)
        ));
        let opened: [u8; 32] = host
            .open(tenant, GRANT_PURPOSE, &wrapped)
            .unwrap()
            .try_into()
            .unwrap();
        host.clone().insert_tenant_key(tenant, opened);
        assert_eq!(host.open(tenant, "cell_admin", &sealed).unwrap(), b"secret");
        assert!(
            host.open(tenant, "cell_admin", &early).is_err(),
            "no master key"
        );
        // The grant is bound to its tenant.
        assert!(host.open(other, GRANT_PURPOSE, &wrapped).is_err());
        // A value moved into another tenant's row does not open there.
        host.insert_tenant_key(other, data_key);
        assert!(host.open(other, "cell_admin", &sealed).is_err());
    }
    #[test]
    fn rotated_data_keys_keep_the_previous_generation_until_dropped() {
        let fleet = SecretBox::from_hex(KEY).unwrap();
        let tenant = Uuid::now_v7();
        fleet.insert_tenant_key(tenant, [1; 32]);
        let first = fleet.seal(tenant, "cell_admin", b"one").unwrap();
        assert!(first.starts_with("t2.1."));
        // The format before generations: generation 1.
        let legacy = format!("t1.{}", first.strip_prefix("t2.1.").unwrap());
        assert_eq!(fleet.sealed_by(&legacy), SealedBy::TenantKey);
        assert_eq!(fleet.open(tenant, "cell_admin", &legacy).unwrap(), b"one");

        // Rotated: new values under generation 2, old ones still open and
        // move over.
        fleet.insert_tenant_keys(
            tenant,
            TenantKeyMaterial {
                current: (2, [2; 32]),
                previous: Some((1, [1; 32])),
            },
        );
        assert_eq!(fleet.tenant_key_generations(tenant), Some((2, Some(1))));
        let second = fleet.seal(tenant, "cell_admin", b"two").unwrap();
        assert!(second.starts_with("t2.2."));
        assert_eq!(fleet.open(tenant, "cell_admin", &first).unwrap(), b"one");
        let moved = fleet.reseal(tenant, "cell_admin", &first).unwrap().unwrap();
        assert!(moved.starts_with("t2.2."));
        assert_eq!(fleet.reseal(tenant, "cell_admin", &moved).unwrap(), None);
        assert!(
            fleet
                .reseal(tenant, "cell_admin", &legacy)
                .unwrap()
                .is_some()
        );

        // A box that only ever had the old key cannot open the new values.
        let old_host = SecretBox::from_hex(KEY).unwrap().with_host_grants("b");
        old_host.insert_tenant_key(tenant, [1; 32]);
        assert!(matches!(
            old_host.open(tenant, "cell_admin", &second),
            Err(CryptoError::TenantKeyMissing)
        ));

        // The previous key dropped: what was under it no longer opens.
        fleet.insert_tenant_keys(
            tenant,
            TenantKeyMaterial {
                current: (2, [2; 32]),
                previous: None,
            },
        );
        assert!(fleet.open(tenant, "cell_admin", &first).is_err());
        assert_eq!(fleet.open(tenant, "cell_admin", &moved).unwrap(), b"one");
        // Key material is never printed.
        let material = fleet.tenant_key_material(tenant).unwrap();
        assert!(!format!("{material:?}").contains("2, 2"));
    }
}
