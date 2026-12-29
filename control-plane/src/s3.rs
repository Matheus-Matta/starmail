//! A small S3 client for off-site backup storage.
//!
//! Only what backups need: single and multipart uploads, downloads and
//! deletes of objects in one bucket, signed with AWS Signature Version 4
//! (written from AWS's public specification). It speaks to AWS S3 and to
//! S3-compatible stores (path-style addressing for those that need it).
//! Objects are already encrypted by the backup format; the store only
//! ever sees ciphertext.

use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use futures_util::{Stream, TryStreamExt};
use reqwest::{Method, StatusCode};
use sha2::{Digest, Sha256};
use url::Url;

/// SHA-256 of an empty payload.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// S3's smallest part (except the last) and the default part size.
pub const MIN_PART_BYTES: usize = 5 * 1024 * 1024;
pub const DEFAULT_PART_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PART_BYTES: usize = 512 * 1024 * 1024;
/// S3 allows at most 10,000 parts per upload.
pub const MAX_PARTS: u32 = 10_000;
const ATTEMPTS: u32 = 4;

#[derive(Debug, thiserror::Error)]
pub enum S3Error {
    #[error("S3 request failed: {0}")]
    Transport(#[from] reqwest::Error),
    #[error("S3 answered {status} ({code})")]
    Status { status: u16, code: String },
    #[error("S3 response was not understood")]
    Protocol,
    #[error("object not found")]
    NotFound,
    #[error("the object would need more than {MAX_PARTS} parts")]
    TooManyParts,
}

impl S3Error {
    /// Worth another attempt: network failures, throttling and server
    /// errors. Credentials, permissions and missing buckets are not.
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Transport(error) => !error.is_builder(),
            Self::Status { status, .. } => *status >= 500 || *status == 429 || *status == 408,
            Self::Protocol | Self::NotFound | Self::TooManyParts => false,
        }
    }
}

/// S3 Object Lock retention mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockMode {
    /// No one, the root account included, can shorten or remove the lock.
    Compliance,
    /// Users with `s3:BypassGovernanceRetention` can.
    Governance,
}

impl LockMode {
    pub fn as_str(self) -> &'static str {
        match self {
            LockMode::Compliance => "COMPLIANCE",
            LockMode::Governance => "GOVERNANCE",
        }
    }
}

/// The retain-until date as S3 takes it (ISO 8601, UTC, milliseconds).
fn lock_date(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

/// A lock from the `x-amz-object-lock-*` response headers.
fn parse_lock(mode: Option<&str>, until: Option<&str>) -> Option<(LockMode, DateTime<Utc>)> {
    let mode = match mode? {
        "COMPLIANCE" => LockMode::Compliance,
        "GOVERNANCE" => LockMode::Governance,
        _ => return None,
    };
    let until = DateTime::parse_from_rfc3339(until?)
        .ok()?
        .with_timezone(&Utc);
    Some((mode, until))
}

/// Where and how to reach the bucket.
#[derive(Clone)]
pub struct S3Config {
    /// `https://s3.<region>.amazonaws.com` for AWS, or the store's URL.
    pub endpoint: Url,
    pub region: String,
    pub bucket: String,
    /// Prepended to every object key; empty or ending in `/`.
    pub prefix: String,
    /// `endpoint/bucket/key` instead of `bucket.endpoint/key`.
    pub path_style: bool,
    pub access_key_id: String,
    pub secret_access_key: String,
    /// Temporary credentials' session token, if any.
    pub session_token: Option<String>,
    pub part_bytes: usize,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint.as_str())
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("path_style", &self.path_style)
            .field("access_key_id", &self.access_key_id)
            .field("part_bytes", &self.part_bytes)
            .finish_non_exhaustive()
    }
}

/// A valid bucket name (the DNS-compatible rules AWS enforces today).
pub fn valid_bucket(name: &str) -> bool {
    (3..=63).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name.as_bytes()[name.len() - 1].is_ascii_alphanumeric()
        && !name.contains("..")
}

/// A key prefix: plain path segments, normalized to end in `/`.
pub fn normalize_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Some(String::new());
    }
    let ok = trimmed.len() <= 200
        && trimmed.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        });
    ok.then(|| format!("{trimmed}/"))
}

#[derive(Debug, Clone)]
pub struct S3Client {
    config: S3Config,
    http: reqwest::Client,
}

/// An upload in progress: parts are sent as they fill, nothing is visible
/// under the key until [`S3Client::complete`].
#[derive(Debug)]
pub struct MultipartUpload {
    pub key: String,
    upload_id: String,
    etags: Vec<String>,
}

impl MultipartUpload {
    pub fn parts(&self) -> u32 {
        self.etags.len() as u32
    }
}

impl S3Client {
    pub fn new(config: S3Config) -> Result<Self, S3Error> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(120))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self { config, http })
    }

    pub fn config(&self) -> &S3Config {
        &self.config
    }

    /// The full object key for a key relative to the prefix.
    pub fn object_key(&self, relative: &str) -> String {
        format!("{}{relative}", self.config.prefix)
    }

    /// The URL, host header and canonical path of an object (or of the
    /// bucket, for an empty key).
    fn locate(&self, key: &str) -> Result<(Url, String, String), S3Error> {
        let endpoint = &self.config.endpoint;
        let base_path = endpoint.path().trim_end_matches('/');
        let encoded_key = uri_encode(key, false);
        let (host, path) = if self.config.path_style {
            let host = endpoint.host_str().ok_or(S3Error::Protocol)?.to_owned();
            (
                host,
                format!("{base_path}/{}/{encoded_key}", self.config.bucket),
            )
        } else {
            let host = format!(
                "{}.{}",
                self.config.bucket,
                endpoint.host_str().ok_or(S3Error::Protocol)?
            );
            (host, format!("{base_path}/{encoded_key}"))
        };
        let host_header = match endpoint.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.clone(),
        };
        let url = Url::parse(&format!("{}://{host_header}{path}", endpoint.scheme()))
            .map_err(|_| S3Error::Protocol)?;
        Ok((url, host_header, path))
    }

    /// Send one signed request, with retries on transient failures. The
    /// body is buffered so it can be sent again.
    async fn send(
        &self,
        method: Method,
        key: &str,
        query: &[(&str, &str)],
        body: Bytes,
        extra_headers: &[(&str, String)],
    ) -> Result<reqwest::Response, S3Error> {
        let payload_hash = if body.is_empty() {
            EMPTY_SHA256.to_owned()
        } else {
            hex::encode(Sha256::digest(&body))
        };
        let mut delay = Duration::from_millis(250);
        let mut attempt = 1;
        loop {
            let result = self
                .send_once(
                    &method,
                    key,
                    query,
                    body.clone(),
                    &payload_hash,
                    extra_headers,
                )
                .await;
            match result {
                Err(error) if attempt < ATTEMPTS && error.is_transient() => {
                    tracing::warn!(%error, attempt, "S3 request failed, retrying");
                    tokio::time::sleep(delay).await;
                    delay *= 4;
                    attempt += 1;
                }
                other => return other,
            }
        }
    }

    async fn send_once(
        &self,
        method: &Method,
        key: &str,
        query: &[(&str, &str)],
        body: Bytes,
        payload_hash: &str,
        extra_headers: &[(&str, String)],
    ) -> Result<reqwest::Response, S3Error> {
        let (mut url, host, path) = self.locate(key)?;
        let canonical_query = canonical_query(query);
        if !canonical_query.is_empty() {
            url.set_query(Some(&canonical_query));
        }
        let mut headers: Vec<(String, String)> = vec![
            ("host".to_owned(), host),
            ("x-amz-content-sha256".to_owned(), payload_hash.to_owned()),
        ];
        let now = Utc::now();
        headers.push(("x-amz-date".to_owned(), amz_date(now)));
        if let Some(token) = &self.config.session_token {
            headers.push(("x-amz-security-token".to_owned(), token.clone()));
        }
        for (name, value) in extra_headers {
            headers.push((name.to_ascii_lowercase(), value.clone()));
        }
        let authorization = sign(
            &Credentials {
                access_key_id: &self.config.access_key_id,
                secret_access_key: &self.config.secret_access_key,
                region: &self.config.region,
            },
            method.as_str(),
            &path,
            &canonical_query,
            &headers,
            payload_hash,
            now,
        );
        let mut request = self
            .http
            .request(method.clone(), url)
            .header("authorization", authorization)
            .timeout(Duration::from_secs(600));
        for (name, value) in &headers {
            if name != "host" {
                request = request.header(name.as_str(), value.as_str());
            }
        }
        let response = request.body(body).send().await?;
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        if status == StatusCode::NOT_FOUND {
            let text = response.text().await.unwrap_or_default();
            if xml_value(&text, "Code").as_deref() == Some("NoSuchBucket") {
                return Err(S3Error::Status {
                    status: 404,
                    code: "NoSuchBucket".to_owned(),
                });
            }
            return Err(S3Error::NotFound);
        }
        let text = response.text().await.unwrap_or_default();
        Err(S3Error::Status {
            status: status.as_u16(),
            code: xml_value(&text, "Code").unwrap_or_else(|| "unknown".to_owned()),
        })
    }

    /// Upload a whole object in one request.
    pub async fn put(&self, key: &str, body: Bytes) -> Result<(), S3Error> {
        self.send(Method::PUT, key, &[], body, &[]).await?;
        Ok(())
    }

    /// Upload a whole object under S3 Object Lock: it cannot be overwritten
    /// or deleted (in `Compliance` mode, by anyone) until `retain_until`.
    /// The bucket must have Object Lock enabled. `Content-MD5` is sent, as
    /// S3 requires on locked uploads. Returns the version the store gave
    /// the object (Object Lock buckets are versioned): a later upload to
    /// the same key adds a version on top, and only this one is locked.
    pub async fn put_locked(
        &self,
        key: &str,
        body: Bytes,
        mode: LockMode,
        retain_until: DateTime<Utc>,
    ) -> Result<Option<String>, S3Error> {
        use base64::Engine as _;
        let content_md5 = base64::engine::general_purpose::STANDARD.encode(md5::Md5::digest(&body));
        let headers = [
            ("content-md5", content_md5),
            ("x-amz-object-lock-mode", mode.as_str().to_owned()),
            (
                "x-amz-object-lock-retain-until-date",
                lock_date(retain_until),
            ),
        ];
        let response = self.send(Method::PUT, key, &[], body, &headers).await?;
        Ok(version_id(&response))
    }

    /// The lock and version of an object (of `version`, or of the latest):
    /// the lock is `None` when the object has none (or the store ignores
    /// Object Lock).
    pub async fn head(&self, key: &str, version: Option<&str>) -> Result<ObjectHead, S3Error> {
        let query: Vec<(&str, &str)> = version.map(|v| ("versionId", v)).into_iter().collect();
        let response = self
            .send(Method::HEAD, key, &query, Bytes::new(), &[])
            .await?;
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        Ok(ObjectHead {
            lock: parse_lock(
                header("x-amz-object-lock-mode").as_deref(),
                header("x-amz-object-lock-retain-until-date").as_deref(),
            ),
            version_id: version_id(&response),
        })
    }

    /// The lock an object carries, read back from the store: `None` when
    /// the object has none (or the store ignores Object Lock).
    pub async fn object_lock(
        &self,
        key: &str,
    ) -> Result<Option<(LockMode, DateTime<Utc>)>, S3Error> {
        let response = self.send(Method::HEAD, key, &[], Bytes::new(), &[]).await?;
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        Ok(parse_lock(
            header("x-amz-object-lock-mode").as_deref(),
            header("x-amz-object-lock-retain-until-date").as_deref(),
        ))
    }

    /// Whether the bucket has Object Lock enabled.
    pub async fn bucket_lock_enabled(&self) -> Result<bool, S3Error> {
        let response = match self
            .send(Method::GET, "", &[("object-lock", "")], Bytes::new(), &[])
            .await
        {
            Ok(response) => response,
            // No configuration at all.
            Err(S3Error::NotFound) => return Ok(false),
            Err(S3Error::Status { code, .. }) if code == "ObjectLockConfigurationNotFoundError" => {
                return Ok(false);
            }
            Err(error) => return Err(error),
        };
        let text = response.text().await?;
        Ok(xml_value(&text, "ObjectLockEnabled").as_deref() == Some("Enabled"))
    }

    pub async fn start_multipart(&self, key: &str) -> Result<MultipartUpload, S3Error> {
        let response = self
            .send(Method::POST, key, &[("uploads", "")], Bytes::new(), &[])
            .await?;
        let text = response.text().await?;
        let upload_id = xml_value(&text, "UploadId").ok_or(S3Error::Protocol)?;
        Ok(MultipartUpload {
            key: key.to_owned(),
            upload_id,
            etags: Vec::new(),
        })
    }

    pub async fn upload_part(
        &self,
        upload: &mut MultipartUpload,
        body: Bytes,
    ) -> Result<(), S3Error> {
        let number = upload.parts() + 1;
        if number > MAX_PARTS {
            return Err(S3Error::TooManyParts);
        }
        let number_text = number.to_string();
        let response = self
            .send(
                Method::PUT,
                &upload.key,
                &[
                    ("partNumber", &number_text),
                    ("uploadId", &upload.upload_id),
                ],
                body,
                &[],
            )
            .await?;
        let etag = response
            .headers()
            .get("etag")
            .and_then(|value| value.to_str().ok())
            .ok_or(S3Error::Protocol)?
            .to_owned();
        upload.etags.push(etag);
        Ok(())
    }

    pub async fn complete(&self, upload: MultipartUpload) -> Result<(), S3Error> {
        let mut body = String::from("<CompleteMultipartUpload>");
        for (index, etag) in upload.etags.iter().enumerate() {
            body.push_str(&format!(
                "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
                index + 1,
                xml_escape(etag)
            ));
        }
        body.push_str("</CompleteMultipartUpload>");
        let response = self
            .send(
                Method::POST,
                &upload.key,
                &[("uploadId", &upload.upload_id)],
                Bytes::from(body),
                &[("content-type", "application/xml".to_owned())],
            )
            .await?;
        // S3 can report a failed completion inside a 200 response.
        let text = response.text().await?;
        if text.contains("<Error>") {
            return Err(S3Error::Status {
                status: 200,
                code: xml_value(&text, "Code").unwrap_or_else(|| "unknown".to_owned()),
            });
        }
        Ok(())
    }

    /// Give up an upload, so its parts stop costing storage.
    pub async fn abort(&self, upload: MultipartUpload) -> Result<(), S3Error> {
        match self
            .send(
                Method::DELETE,
                &upload.key,
                &[("uploadId", &upload.upload_id)],
                Bytes::new(),
                &[],
            )
            .await
        {
            Ok(_) | Err(S3Error::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Stream an object's bytes. The request is retried until the first
    /// byte; a failure mid-stream ends the stream with an error.
    pub async fn get(
        &self,
        key: &str,
    ) -> Result<
        (
            Option<u64>,
            impl Stream<Item = Result<Bytes, S3Error>> + use<>,
        ),
        S3Error,
    > {
        self.get_version(key, None).await
    }

    /// Like `get`, for one version of the object (`None`: the latest).
    pub async fn get_version(
        &self,
        key: &str,
        version: Option<&str>,
    ) -> Result<
        (
            Option<u64>,
            impl Stream<Item = Result<Bytes, S3Error>> + use<>,
        ),
        S3Error,
    > {
        let query: Vec<(&str, &str)> = version.map(|v| ("versionId", v)).into_iter().collect();
        let response = self
            .send(Method::GET, key, &query, Bytes::new(), &[])
            .await?;
        let length = response.content_length();
        Ok((length, response.bytes_stream().map_err(S3Error::from)))
    }

    /// Delete an object; one already gone is not an error.
    pub async fn delete(&self, key: &str) -> Result<(), S3Error> {
        match self.send(Method::DELETE, key, &[], Bytes::new(), &[]).await {
            Ok(_) | Err(S3Error::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }
}

/// What `HEAD` tells of an object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectHead {
    pub lock: Option<(LockMode, DateTime<Utc>)>,
    /// `None` from a store without versioning (or `null`, unversioned).
    pub version_id: Option<String>,
}

/// The `x-amz-version-id` a store answered with; `null` means unversioned.
fn version_id(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get("x-amz-version-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && *value != "null" && value.len() <= 1024)
        .map(str::to_owned)
}

struct Credentials<'a> {
    access_key_id: &'a str,
    secret_access_key: &'a str,
    region: &'a str,
}

fn amz_date(now: DateTime<Utc>) -> String {
    now.format("%Y%m%dT%H%M%SZ").to_string()
}

/// URI-encode as SigV4 requires: unreserved characters stay, everything
/// else becomes `%XX`; `/` stays in paths.
fn uri_encode(value: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b'/' if !encode_slash => out.push('/'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn canonical_query(query: &[(&str, &str)]) -> String {
    let mut pairs: Vec<(String, String)> = query
        .iter()
        .map(|(name, value)| (uri_encode(name, true), uri_encode(value, true)))
        .collect();
    pairs.sort();
    pairs
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0_u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// The `Authorization` header of a request. `headers` must hold every
/// header to sign (lowercase names), including `host`, `x-amz-date` and
/// `x-amz-content-sha256`.
fn sign(
    credentials: &Credentials<'_>,
    method: &str,
    canonical_path: &str,
    canonical_query: &str,
    headers: &[(String, String)],
    payload_hash: &str,
    now: DateTime<Utc>,
) -> String {
    let mut sorted: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| {
            (
                name.to_ascii_lowercase(),
                value.split_whitespace().collect::<Vec<_>>().join(" "),
            )
        })
        .collect();
    sorted.sort();
    let canonical_headers: String = sorted
        .iter()
        .map(|(name, value)| format!("{name}:{value}\n"))
        .collect();
    let signed_headers = sorted
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let path = if canonical_path.is_empty() {
        "/"
    } else {
        canonical_path
    };
    let canonical_request = format!(
        "{method}\n{path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let date = now.format("%Y%m%d").to_string();
    let scope = format!("{date}/{}/s3/aws4_request", credentials.region);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        amz_date(now),
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let mut key = hmac_sha256(
        format!("AWS4{}", credentials.secret_access_key).as_bytes(),
        date.as_bytes(),
    );
    for part in [credentials.region, "s3", "aws4_request"] {
        key = hmac_sha256(&key, part.as_bytes());
    }
    let signature = hex::encode(hmac_sha256(&key, string_to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        credentials.access_key_id
    )
}

/// The text of the first `<name>` element, unescaped. S3's responses here
/// are flat enough that this is all the XML reading needed.
fn xml_value(document: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = document.find(&open)? + open.len();
    let end = start + document[start..].find(&close)?;
    Some(
        document[start..end]
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&"),
    )
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {

    #[test]
    fn object_lock_headers_round_trip() {
        let at = DateTime::parse_from_rfc3339("2033-12-28T10:11:12.345Z")
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!(lock_date(at), "2033-12-28T10:11:12.345Z");
        assert_eq!(
            parse_lock(Some("COMPLIANCE"), Some(&lock_date(at))),
            Some((LockMode::Compliance, at))
        );
        assert_eq!(
            parse_lock(Some("GOVERNANCE"), Some("2033-12-28T10:11:12Z")).map(|lock| lock.0),
            Some(LockMode::Governance)
        );
        assert_eq!(parse_lock(None, Some("2033-12-28T10:11:12Z")), None);
        assert_eq!(parse_lock(Some("COMPLIANCE"), None), None);
        assert_eq!(
            parse_lock(Some("LEGAL"), Some("2033-12-28T10:11:12Z")),
            None
        );
        assert_eq!(parse_lock(Some("COMPLIANCE"), Some("tomorrow")), None);
    }

    use super::*;
    use chrono::TimeZone;

    fn example() -> Credentials<'static> {
        Credentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            region: "us-east-1",
        }
    }

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    // The examples of AWS's "Signature Calculations for the Authorization
    // Header" documentation for Amazon S3.
    #[test]
    fn signs_the_aws_get_object_example() {
        let now = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
        let authorization = sign(
            &example(),
            "GET",
            "/test.txt",
            "",
            &headers(&[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("range", "bytes=0-9"),
                ("x-amz-content-sha256", EMPTY_SHA256),
                ("x-amz-date", "20130524T000000Z"),
            ]),
            EMPTY_SHA256,
            now,
        );
        assert_eq!(
            authorization,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn signs_the_aws_list_objects_example() {
        let now = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
        let authorization = sign(
            &example(),
            "GET",
            "/",
            &canonical_query(&[("prefix", "J"), ("max-keys", "2")]),
            &headers(&[
                ("host", "examplebucket.s3.amazonaws.com"),
                ("x-amz-content-sha256", EMPTY_SHA256),
                ("x-amz-date", "20130524T000000Z"),
            ]),
            EMPTY_SHA256,
            now,
        );
        assert!(authorization.ends_with(
            "Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
        ));
    }

    #[test]
    fn hmac_matches_rfc_4231() {
        // Test case 2.
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 6: a key longer than the block.
        assert_eq!(
            hex::encode(hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn encodes_keys_and_queries() {
        assert_eq!(uri_encode("a b/c$d~", false), "a%20b/c%24d~");
        assert_eq!(uri_encode("a/b", true), "a%2Fb");
        assert_eq!(
            canonical_query(&[("uploadId", "x/y+z"), ("partNumber", "2")]),
            "partNumber=2&uploadId=x%2Fy%2Bz"
        );
        assert_eq!(canonical_query(&[("uploads", "")]), "uploads=");
    }

    #[test]
    fn locates_objects_in_both_styles() {
        let config = |path_style, endpoint: &str| S3Config {
            endpoint: Url::parse(endpoint).unwrap(),
            region: "eu-west-1".to_owned(),
            bucket: "backups".to_owned(),
            prefix: "starmail/".to_owned(),
            path_style,
            access_key_id: "id".to_owned(),
            secret_access_key: "secret".to_owned(),
            session_token: None,
            part_bytes: DEFAULT_PART_BYTES,
        };
        let client = S3Client::new(config(false, "https://s3.eu-west-1.amazonaws.com")).unwrap();
        let key = client.object_key("abc/def.smbk");
        let (url, host, path) = client.locate(&key).unwrap();
        assert_eq!(
            url.as_str(),
            "https://backups.s3.eu-west-1.amazonaws.com/starmail/abc/def.smbk"
        );
        assert_eq!(host, "backups.s3.eu-west-1.amazonaws.com");
        assert_eq!(path, "/starmail/abc/def.smbk");

        let client = S3Client::new(config(true, "http://seaweed:8333/")).unwrap();
        let (url, host, path) = client.locate("x/y.smbk").unwrap();
        assert_eq!(url.as_str(), "http://seaweed:8333/backups/x/y.smbk");
        assert_eq!(host, "seaweed:8333");
        assert_eq!(path, "/backups/x/y.smbk");
    }

    #[test]
    fn reads_flat_xml_and_validates_names() {
        let body = "<?xml version=\"1.0\"?><InitiateMultipartUploadResult><Bucket>b</Bucket>\
                    <UploadId>VXBsb2&amp;Fk</UploadId></InitiateMultipartUploadResult>";
        assert_eq!(xml_value(body, "UploadId").as_deref(), Some("VXBsb2&Fk"));
        assert_eq!(xml_value(body, "Missing"), None);
        assert_eq!(xml_escape("\"abc\""), "&quot;abc&quot;");

        assert!(valid_bucket("starmail-backups.eu"));
        assert!(!valid_bucket("Starmail"));
        assert!(!valid_bucket("ab"));
        assert!(!valid_bucket("a..b"));
        assert!(!valid_bucket("-ab"));
        assert_eq!(normalize_prefix("").as_deref(), Some(""));
        assert_eq!(
            normalize_prefix("/prod/backups/").as_deref(),
            Some("prod/backups/")
        );
        assert_eq!(normalize_prefix("a/../b"), None);
        assert_eq!(normalize_prefix("a b"), None);
        assert_eq!(normalize_prefix("a//b"), None);
    }
}
