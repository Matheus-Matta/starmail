//! Signed audit export.
//!
//! An export is newline-delimited JSON (one compact object per line):
//!
//! 1. `{"type":"header","format":"starmail.audit-export.v1",...}`
//! 2. one `{"type":"event",...}` line per audit event, oldest first;
//! 3. `{"type":"footer","eventCount":n,"complete":bool,"next":id|null}`;
//! 4. `{"type":"signature","algorithm":"Ed25519","keyId":...,"sha256":...,"signature":...}`.
//!
//! `sha256` is the hex digest of every byte before the signature line, and
//! `signature` is the unpadded base64url Ed25519 signature of
//! `"starmail.audit-export.v1\n"` followed by the 32 raw digest bytes. So
//! the header, every event and the footer (including whether the export is
//! complete) are covered, and nothing can be added, removed or edited
//! without breaking the signature. The public key is published, unsigned
//! and unauthenticated, at `GET /v1/audit-export/keys`, and the
//! `verify-audit-export` command checks a file offline.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::crypto::{base64_url, base64_url_decode};

pub const FORMAT: &str = "starmail.audit-export.v1";

/// Stable identifier of a verifying key: the first 16 hex digits of the
/// SHA-256 of its bytes.
pub fn key_id(key: &VerifyingKey) -> String {
    hex::encode(&Sha256::digest(key.as_bytes())[..8])
}

/// The public key as a JSON Web Key (RFC 8037).
pub fn jwk(key: &VerifyingKey) -> Value {
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "alg": "EdDSA",
        "use": "sig",
        "kid": key_id(key),
        "x": base64_url(key.as_bytes()),
    })
}

fn signed_message(digest: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(FORMAT.len() + 1 + digest.len());
    message.extend_from_slice(FORMAT.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(digest);
    message
}

fn push_line(out: &mut Vec<u8>, value: &Value) {
    // Serializing a `Value` cannot fail.
    out.extend_from_slice(&serde_json::to_vec(value).unwrap_or_default());
    out.push(b'\n');
}

/// Render and sign an export. `header` and `footer` gain their `type`; each
/// event gains `"type":"event"`.
pub fn render(header: Value, events: &[Value], footer: Value, key: &SigningKey) -> Vec<u8> {
    let mut out = Vec::new();
    push_line(&mut out, &tagged("header", header));
    for event in events {
        push_line(&mut out, &tagged("event", event.clone()));
    }
    push_line(&mut out, &tagged("footer", footer));
    let digest = Sha256::digest(&out);
    let signature = key.sign(&signed_message(&digest));
    push_line(
        &mut out,
        &json!({
            "type": "signature",
            "algorithm": "Ed25519",
            "keyId": key_id(&key.verifying_key()),
            "sha256": hex::encode(digest),
            "signature": base64_url(&signature.to_bytes()),
        }),
    );
    out
}

fn tagged(kind: &str, value: Value) -> Value {
    let mut object = serde_json::Map::new();
    object.insert("type".to_owned(), Value::from(kind));
    if let Value::Object(fields) = value {
        for (name, field) in fields {
            if name != "type" {
                object.insert(name, field);
            }
        }
    }
    Value::Object(object)
}

/// What a valid export says about itself.
#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    pub tenant_id: String,
    pub event_count: usize,
    pub complete: bool,
    pub next: Option<String>,
    pub key_id: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VerifyError {
    #[error("the export is malformed: {0}")]
    Malformed(&'static str),
    #[error("the export was signed by key {0}, not by the given key")]
    WrongKey(String),
    #[error("the content does not match the signed digest")]
    DigestMismatch,
    #[error("the signature is invalid")]
    BadSignature,
}

/// The `keyId` an export says it was signed by (unchecked), to pick the
/// key to verify it with.
pub fn signer_key_id(bytes: &[u8]) -> Option<String> {
    let body = bytes.strip_suffix(b"\n")?;
    let line = &body[body.iter().rposition(|byte| *byte == b'\n')? + 1..];
    let trailer: Value = serde_json::from_slice(line).ok()?;
    trailer.get("keyId")?.as_str().map(str::to_owned)
}

/// Check an export against a public key.
pub fn verify(bytes: &[u8], key: &VerifyingKey) -> Result<Verified, VerifyError> {
    let malformed = VerifyError::Malformed;
    let body = bytes
        .strip_suffix(b"\n")
        .ok_or(malformed("missing final newline"))?;
    let split = body
        .iter()
        .rposition(|byte| *byte == b'\n')
        .ok_or(malformed("too few lines"))?;
    let (signed, signature_line) = (&bytes[..=split], &body[split + 1..]);

    let trailer: Value =
        serde_json::from_slice(signature_line).map_err(|_| malformed("signature line"))?;
    let field = |name: &str| trailer.get(name).and_then(Value::as_str);
    if field("type") != Some("signature") || field("algorithm") != Some("Ed25519") {
        return Err(malformed("signature line"));
    }
    let signer = field("keyId").unwrap_or_default().to_owned();
    if signer != key_id(key) {
        return Err(VerifyError::WrongKey(signer));
    }
    let digest = Sha256::digest(signed);
    if field("sha256") != Some(hex::encode(digest).as_str()) {
        return Err(VerifyError::DigestMismatch);
    }
    let signature: [u8; 64] = field("signature")
        .and_then(base64_url_decode)
        .and_then(|raw| raw.try_into().ok())
        .ok_or(malformed("signature encoding"))?;
    key.verify_strict(&signed_message(&digest), &Signature::from_bytes(&signature))
        .map_err(|_| VerifyError::BadSignature)?;

    // The signature holds; now read what was signed.
    let lines: Vec<Value> = signed
        .strip_suffix(b"\n")
        .unwrap_or(signed)
        .split(|byte| *byte == b'\n')
        .map(serde_json::from_slice)
        .collect::<Result<_, _>>()
        .map_err(|_| malformed("content line"))?;
    let kind = |line: &Value| line.get("type").and_then(Value::as_str).map(str::to_owned);
    let (Some(header), Some(footer)) = (lines.first(), lines.last()) else {
        return Err(malformed("too few lines"));
    };
    if lines.len() < 2
        || kind(header).as_deref() != Some("header")
        || header.get("format").and_then(Value::as_str) != Some(FORMAT)
        || kind(footer).as_deref() != Some("footer")
    {
        return Err(malformed("header or footer"));
    }
    let events = &lines[1..lines.len() - 1];
    if events
        .iter()
        .any(|line| kind(line).as_deref() != Some("event"))
    {
        return Err(malformed("unexpected line"));
    }
    let declared = footer.get("eventCount").and_then(Value::as_u64);
    if declared != Some(events.len() as u64) {
        return Err(malformed("event count"));
    }
    Ok(Verified {
        tenant_id: header
            .get("tenantId")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        event_count: events.len(),
        complete: footer
            .get("complete")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        next: footer
            .get("next")
            .and_then(Value::as_str)
            .map(str::to_owned),
        key_id: signer,
    })
}

/// Parse a public key given as unpadded base64url (the JWK `x`) or hex.
pub fn parse_public_key(text: &str) -> Option<VerifyingKey> {
    let text = text.trim();
    let raw = if text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        hex::decode(text).ok()?
    } else {
        base64_url_decode(text)?
    };
    VerifyingKey::from_bytes(&raw.try_into().ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn sample(signing: &SigningKey) -> Vec<u8> {
        render(
            json!({"format": FORMAT, "tenantId": "t-1", "type": "spoofed"}),
            &[
                json!({"id": "e1", "action": "tenant.created"}),
                json!({"id": "e2", "action": "mailbox.created"}),
            ],
            json!({"eventCount": 2, "complete": true, "next": null}),
            signing,
        )
    }

    #[test]
    fn rendered_exports_verify() {
        let signing = key(7);
        let bytes = sample(&signing);
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert_eq!(text.lines().count(), 5);
        let first: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(first["type"], "header");
        let verified = verify(&bytes, &signing.verifying_key()).unwrap();
        assert_eq!(
            verified,
            Verified {
                tenant_id: "t-1".into(),
                event_count: 2,
                complete: true,
                next: None,
                key_id: key_id(&signing.verifying_key()),
            }
        );
        let jwk = jwk(&signing.verifying_key());
        let public = parse_public_key(jwk["x"].as_str().unwrap()).unwrap();
        assert_eq!(public, signing.verifying_key());
        assert_eq!(
            parse_public_key(&hex::encode(signing.verifying_key().as_bytes())).unwrap(),
            public
        );
    }

    #[test]
    fn tampering_is_detected() {
        let signing = key(7);
        let bytes = sample(&signing);
        let public = signing.verifying_key();
        let text = String::from_utf8(bytes.clone()).unwrap();

        let edited = text.replace("mailbox.created", "mailbox.deleted");
        assert_eq!(
            verify(edited.as_bytes(), &public),
            Err(VerifyError::DigestMismatch)
        );

        // Dropping an event and fixing the digest still fails: the signature
        // covers the digest.
        let mut lines: Vec<&str> = text.lines().collect();
        lines.remove(2);
        let content = format!("{}\n", lines[..lines.len() - 1].join("\n"));
        let digest = hex::encode(Sha256::digest(content.as_bytes()));
        let mut trailer: Value = serde_json::from_str(lines[lines.len() - 1]).unwrap();
        trailer["sha256"] = Value::from(digest);
        let forged = format!("{content}{trailer}\n");
        assert_eq!(
            verify(forged.as_bytes(), &public),
            Err(VerifyError::BadSignature)
        );

        assert!(matches!(
            verify(&bytes, &key(8).verifying_key()),
            Err(VerifyError::WrongKey(_))
        ));
        assert!(verify(&bytes[..bytes.len() - 1], &public).is_err());
        assert!(verify(b"", &public).is_err());
    }

    #[test]
    fn a_resigned_export_with_a_wrong_count_is_malformed() {
        let signing = key(9);
        let bytes = render(
            json!({"format": FORMAT, "tenantId": "t"}),
            &[json!({"id": "e1"})],
            json!({"eventCount": 3, "complete": true}),
            &signing,
        );
        assert_eq!(
            verify(&bytes, &signing.verifying_key()),
            Err(VerifyError::Malformed("event count"))
        );
    }
}
