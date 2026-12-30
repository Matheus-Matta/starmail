//! Per-tenant encryption at rest for cell data (R6).
//!
//! Each cell's data volume is backed by a LUKS2 image of its own, keyed by
//! a random 256-bit key per tenant and host that the control plane keeps
//! sealed under the tenant's data key (`cell_volume_keys`; earlier
//! releases: `tenant_secrets`, purpose `cell_volume_key`). Volume keys never
//! touch the host's disk; cellcrypt's own TLS key does (in its store).
//!
//! `starmail-cellcrypt` is a small daemon on the host (privileged: it drives
//! dm-crypt, loop devices and mounts in the host's mount namespace). It
//! keeps one image per volume (`<store>/<volume>.img`, sparse) and mounts
//! the opened, ext4-formatted image over the Docker volume's directory, so
//! the cell writes only through the encryption layer. It serves HTTPS with
//! a certificate of its own, made on first start: the private key stays in
//! its store, the certificate is written where the worker reads it
//! (`STARMAIL_CELLCRYPT_TLS_CERT`, a volume shared read-only), and the
//! worker accepts no other certificate (its SHA-256 is the pin), so volume
//! keys never cross the network in clear. The worker asks it, over the
//! internal docker-control network with a bearer token, to:
//!
//! * open a volume (`PUT /v1/volumes/{name}`): create and format the image
//!   on first use, open it with the tenant's key, grow it when asked for
//!   more, and mount it. A volume that still holds plaintext (a cell from
//!   before encryption) is copied into the image and the plaintext removed,
//!   when the worker allows it (the cell is stopped meanwhile);
//! * report it (`GET /v1/volumes/{name}`, `GET /v1/volumes`);
//! * close it (`POST /v1/volumes/{name}/close`);
//! * destroy it (`DELETE /v1/volumes/{name}`): unmount, close, erase the
//!   LUKS header (its key slots) and delete the image. Together with the
//!   deleted tenant key, the data is unrecoverable (crypto-shredding).
//!
//! Under the mount, the volume's own directory is left empty and closed to
//! everyone but root (mode 000): a cell started before its volume is opened
//! (after a host reboot) cannot write plaintext there, and fails until the
//! worker opens the volume and restarts it.
//!
//! Only volumes named like StarMail cell data volumes (`<prefix>-data-<32
//! hex>`) are touched.

use std::{
    collections::BTreeMap,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
};

use axum::{
    Json, Router,
    extract::{Path as UrlPath, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq;
use tracing::{info, warn};

/// The sealing purpose of volume keys (`cell_volume_key:<host>`), and the
/// `tenant_secrets` purpose of the tenant-wide key of earlier releases.
pub const KEY_PURPOSE: &str = "cell_volume_key";
/// Device-mapper names: `starmail-crypt-<volume>`.
const MAPPER_PREFIX: &str = "starmail-crypt-";
/// Smallest image: room for the LUKS2 header and a usable filesystem.
const MIN_SIZE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_SIZE_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum CryptError {
    #[error("{0} is not a cell data volume name")]
    InvalidName(String),
    #[error("volume {0} does not exist")]
    VolumeMissing(String),
    #[error("volume {0} holds unencrypted data and migration was not allowed")]
    Plaintext(String),
    #[error("something else is mounted on volume {0}")]
    ForeignMount(String),
    #[error("the key does not open the image of volume {0}")]
    KeyRejected(String),
    #[error("invalid request: {0}")]
    BadRequest(String),
    #[error("{program} failed: {detail}")]
    Command { program: String, detail: String },
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

impl CryptError {
    fn status(&self) -> StatusCode {
        match self {
            Self::InvalidName(_) | Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::VolumeMissing(_) => StatusCode::NOT_FOUND,
            Self::Plaintext(_) | Self::ForeignMount(_) => StatusCode::CONFLICT,
            Self::KeyRejected(_) => StatusCode::FORBIDDEN,
            Self::Command { .. } | Self::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn code(&self) -> &'static str {
        match self {
            Self::InvalidName(_) => "invalid_name",
            Self::BadRequest(_) => "bad_request",
            Self::VolumeMissing(_) => "volume_missing",
            Self::Plaintext(_) => "plaintext_present",
            Self::ForeignMount(_) => "foreign_mount",
            Self::KeyRejected(_) => "key_rejected",
            Self::Command { .. } | Self::Io(_) => "internal",
        }
    }
}

/// What the daemon does to the host: commands, mounts and device-mapper.
/// A trait so the volume logic can be tested without root.
pub trait System: Send + Sync {
    /// Runs a program, with `stdin` (a key) if given; fails on a non-zero
    /// exit with its standard error.
    fn run(&self, program: &str, args: &[&str], stdin: Option<&[u8]>)
    -> Result<String, CryptError>;
    fn is_mounted(&self, path: &Path) -> Result<bool, CryptError>;
    fn mapper_exists(&self, name: &str) -> bool;
}

/// The real host.
pub struct HostSystem;

impl System for HostSystem {
    fn run(
        &self,
        program: &str,
        args: &[&str],
        stdin: Option<&[u8]>,
    ) -> Result<String, CryptError> {
        let mut child = Command::new(program)
            .args(args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if let Some(input) = stdin
            && let Some(mut pipe) = child.stdin.take()
        {
            pipe.write_all(input)?;
        }
        let output = child.wait_with_output()?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(CryptError::Command {
                program: program.to_owned(),
                detail: format!("{} ({})", stderr.trim(), output.status),
            })
        }
    }

    fn is_mounted(&self, path: &Path) -> Result<bool, CryptError> {
        let info = std::fs::read_to_string("/proc/self/mountinfo")?;
        Ok(mounted_in(&info, path))
    }

    fn mapper_exists(&self, name: &str) -> bool {
        Path::new("/dev/mapper").join(name).exists()
    }
}

/// Whether `/proc/self/mountinfo` lists a mount on `path` (field 5, with
/// spaces and the like octal-escaped).
fn mounted_in(mountinfo: &str, path: &Path) -> bool {
    let wanted = path.to_string_lossy();
    mountinfo.lines().any(|line| {
        line.split(' ')
            .nth(4)
            .is_some_and(|point| unescape_mount(point) == wanted)
    })
}

fn unescape_mount(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && let Ok(value) = u8::from_str_radix(&field[index + 1..index + 4], 8)
        {
            out.push(value);
            index += 4;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OpenRequest {
    /// The 32-byte volume key, base64.
    pub key: String,
    pub size_bytes: u64,
    /// The owner of a new filesystem's root (the cell's user).
    pub owner: Owner,
    /// Copy plaintext found in the volume into the image, then remove it.
    #[serde(default)]
    pub migrate: bool,
    /// Destroy any existing image first (the volume's data is replaced).
    #[serde(default)]
    pub fresh: bool,
}

#[derive(Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VolumeState {
    /// An image exists.
    pub encrypted: bool,
    /// Its mapping is open.
    pub open: bool,
    /// It is mounted over the volume.
    pub mounted: bool,
    /// The image's size, 0 without one.
    pub size_bytes: u64,
}

#[derive(Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Opened {
    /// The image was created (and formatted) now.
    pub created: bool,
    /// Plaintext was copied in now.
    pub migrated: bool,
    /// It was not mounted before this call.
    pub newly_mounted: bool,
    pub size_bytes: u64,
}

/// The volume logic, over a `System`.
pub struct Volumes {
    prefix: String,
    volumes_dir: PathBuf,
    store_dir: PathBuf,
    system: Arc<dyn System>,
}

impl Volumes {
    pub fn new(
        prefix: &str,
        volumes_dir: impl Into<PathBuf>,
        store_dir: impl Into<PathBuf>,
        system: Arc<dyn System>,
    ) -> Self {
        Self {
            prefix: prefix.to_owned(),
            volumes_dir: volumes_dir.into(),
            store_dir: store_dir.into(),
            system,
        }
    }

    fn check_name(&self, name: &str) -> Result<(), CryptError> {
        let valid = name
            .strip_prefix(&format!("{}-data-", self.prefix))
            .is_some_and(|suffix| {
                suffix.len() == 32
                    && suffix
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            });
        if valid {
            Ok(())
        } else {
            Err(CryptError::InvalidName(name.to_owned()))
        }
    }

    fn mount_point(&self, name: &str) -> PathBuf {
        self.volumes_dir.join(name).join("_data")
    }

    fn image(&self, name: &str) -> PathBuf {
        self.store_dir.join(format!("{name}.img"))
    }

    fn mapper(name: &str) -> String {
        format!("{MAPPER_PREFIX}{name}")
    }

    pub fn state(&self, name: &str) -> Result<VolumeState, CryptError> {
        self.check_name(name)?;
        let image = self.image(name);
        let size_bytes = std::fs::metadata(&image).map(|m| m.len()).unwrap_or(0);
        Ok(VolumeState {
            encrypted: image.exists(),
            open: self.system.mapper_exists(&Self::mapper(name)),
            mounted: self.system.is_mounted(&self.mount_point(name))?,
            size_bytes,
        })
    }

    /// Every image in the store and its state.
    pub fn list(&self) -> Result<BTreeMap<String, VolumeState>, CryptError> {
        let mut volumes = BTreeMap::new();
        if !self.store_dir.is_dir() {
            return Ok(volumes);
        }
        for entry in std::fs::read_dir(&self.store_dir)? {
            let file = entry?.file_name().to_string_lossy().into_owned();
            if let Some(name) = file.strip_suffix(".img")
                && self.check_name(name).is_ok()
            {
                volumes.insert(name.to_owned(), self.state(name)?);
            }
        }
        Ok(volumes)
    }

    pub fn open(&self, name: &str, request: &OpenRequest) -> Result<Opened, CryptError> {
        self.check_name(name)?;
        let key = decode_key(&request.key)?;
        if !(MIN_SIZE_BYTES..=MAX_SIZE_BYTES).contains(&request.size_bytes) {
            return Err(CryptError::BadRequest(format!(
                "sizeBytes must be between {MIN_SIZE_BYTES} and {MAX_SIZE_BYTES}"
            )));
        }
        let mount_point = self.mount_point(name);
        if !mount_point.is_dir() {
            return Err(CryptError::VolumeMissing(name.to_owned()));
        }
        if request.fresh {
            self.destroy(name)?;
        }
        let mapper = Self::mapper(name);
        let device = format!("/dev/mapper/{mapper}");
        let image = self.image(name);
        let mut opened = Opened::default();

        if self.system.is_mounted(&mount_point)? {
            if !self.system.mapper_exists(&mapper) {
                return Err(CryptError::ForeignMount(name.to_owned()));
            }
            opened.size_bytes = std::fs::metadata(&image)?.len();
            if request.size_bytes > opened.size_bytes {
                self.grow(&image, &mapper, &key, request.size_bytes)?;
                self.system.run("resize2fs", &[device.as_str()], None)?;
                opened.size_bytes = request.size_bytes;
            }
            return Ok(opened);
        }

        let plaintext = std::fs::read_dir(&mount_point)?.next().is_some();
        if plaintext && !request.migrate {
            return Err(CryptError::Plaintext(name.to_owned()));
        }
        let mut grown = false;
        if !image.exists() {
            std::fs::create_dir_all(&self.store_dir)?;
            let file = std::fs::File::create(&image)?;
            file.set_len(request.size_bytes)?;
            file.sync_all()?;
            let image_path = image.to_string_lossy().into_owned();
            // The key is 256 random bits: a slow key derivation would add
            // nothing but memory pressure on the host.
            self.system.run(
                "cryptsetup",
                &[
                    "luksFormat",
                    "--batch-mode",
                    "--type",
                    "luks2",
                    "--cipher",
                    "aes-xts-plain64",
                    "--key-size",
                    "512",
                    "--pbkdf",
                    "pbkdf2",
                    "--pbkdf-force-iterations",
                    "1000",
                    "--label",
                    "starmail-cell",
                    "--key-file",
                    "-",
                    &image_path,
                ],
                Some(&key),
            )?;
            opened.created = true;
        } else if request.size_bytes > std::fs::metadata(&image)?.len() {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&image)?
                .set_len(request.size_bytes)?;
            grown = true;
        }
        if !self.system.mapper_exists(&mapper) {
            let image_path = image.to_string_lossy().into_owned();
            self.system
                .run(
                    "cryptsetup",
                    &[
                        "open",
                        "--type",
                        "luks2",
                        "--key-file",
                        "-",
                        &image_path,
                        &mapper,
                    ],
                    Some(&key),
                )
                .map_err(|error| match error {
                    CryptError::Command { ref detail, .. }
                        if detail.contains("No key available") =>
                    {
                        CryptError::KeyRejected(name.to_owned())
                    }
                    other => other,
                })?;
        } else if grown {
            self.system.run(
                "cryptsetup",
                &["resize", "--key-file", "-", &mapper],
                Some(&key),
            )?;
        }
        if opened.created {
            self.system.run(
                "mkfs.ext4",
                &["-q", "-L", "starmail-cell", "-E", "root_owner=0:0", &device],
                None,
            )?;
        }

        let mount_text = mount_point.to_string_lossy().into_owned();
        if plaintext {
            // Copy the cell's data in through a staging mount, then remove
            // the plaintext. (On flash storage the old blocks may linger
            // until the device reuses them.)
            let staging = self.store_dir.join(format!(".staging-{name}"));
            std::fs::create_dir_all(&staging)?;
            let staging_text = staging.to_string_lossy().into_owned();
            self.system
                .run("mount", &[device.as_str(), &staging_text], None)?;
            let copied = self.system.run(
                "cp",
                &["-a", &format!("{mount_text}/."), &staging_text],
                None,
            );
            let synced = copied.and_then(|_| self.system.run("sync", &[], None));
            self.system.run("umount", &[&staging_text], None)?;
            std::fs::remove_dir(&staging)?;
            synced?;
            for entry in std::fs::read_dir(&mount_point)? {
                let path = entry?.path();
                if path.is_dir() && !path.is_symlink() {
                    std::fs::remove_dir_all(&path)?;
                } else {
                    std::fs::remove_file(&path)?;
                }
            }
            opened.migrated = true;
        }
        // Closed to the cell while nothing is mounted on it.
        set_mode(&mount_point, 0o000)?;
        self.system
            .run("mount", &[device.as_str(), &mount_text], None)?;
        if opened.created && !opened.migrated {
            let owner = format!("{}:{}", request.owner.uid, request.owner.gid);
            self.system.run("chown", &[&owner, &mount_text], None)?;
            self.system.run("chmod", &["0750", &mount_text], None)?;
        }
        if grown {
            self.system.run("resize2fs", &[device.as_str()], None)?;
        }
        opened.newly_mounted = true;
        opened.size_bytes = std::fs::metadata(&image)?.len();
        info!(
            volume = name,
            created = opened.created,
            migrated = opened.migrated,
            "cell volume opened"
        );
        Ok(opened)
    }

    fn grow(&self, image: &Path, mapper: &str, key: &[u8], size: u64) -> Result<(), CryptError> {
        std::fs::OpenOptions::new()
            .write(true)
            .open(image)?
            .set_len(size)?;
        self.system.run(
            "cryptsetup",
            &["resize", "--key-file", "-", mapper],
            Some(key),
        )?;
        Ok(())
    }

    /// Unmounts and closes; the image stays.
    pub fn close(&self, name: &str) -> Result<(), CryptError> {
        self.check_name(name)?;
        let mount_point = self.mount_point(name);
        let mapper = Self::mapper(name);
        if self.system.is_mounted(&mount_point)? {
            if !self.system.mapper_exists(&mapper) {
                return Err(CryptError::ForeignMount(name.to_owned()));
            }
            self.system
                .run("umount", &[&mount_point.to_string_lossy()], None)?;
        }
        if self.system.mapper_exists(&mapper) {
            self.system.run("cryptsetup", &["close", &mapper], None)?;
        }
        Ok(())
    }

    /// Closes, erases the header's key slots and deletes the image.
    pub fn destroy(&self, name: &str) -> Result<bool, CryptError> {
        self.close(name)?;
        let image = self.image(name);
        if !image.exists() {
            return Ok(false);
        }
        self.system.run(
            "cryptsetup",
            &["erase", "--batch-mode", &image.to_string_lossy()],
            None,
        )?;
        std::fs::remove_file(&image)?;
        info!(volume = name, "cell volume destroyed");
        Ok(true)
    }
}

/// Sets a Unix mode (a no-op elsewhere: the daemon only runs on Linux).
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
        Ok(())
    }
}

fn decode_key(text: &str) -> Result<Vec<u8>, CryptError> {
    let key = BASE64
        .decode(text)
        .map_err(|_| CryptError::BadRequest("key is not base64".to_owned()))?;
    if key.len() != 32 {
        return Err(CryptError::BadRequest("key must be 32 bytes".to_owned()));
    }
    Ok(key)
}

// ------------------------------------------------------------------ server

#[derive(Clone)]
struct ServerState {
    volumes: Arc<Volumes>,
    token: Arc<str>,
    /// One change at a time.
    lock: Arc<tokio::sync::Mutex<()>>,
}

pub struct ServerConfig {
    pub bind: std::net::SocketAddr,
    pub token: String,
    pub prefix: String,
    pub volumes_dir: PathBuf,
    pub store_dir: PathBuf,
    /// `STARMAIL_CELLCRYPT_TLS_CERT` (default `/tls/cellcrypt.crt`): where
    /// the certificate is written for the worker; `off` serves plain HTTP.
    pub tls_cert: Option<PathBuf>,
    /// `STARMAIL_CELLCRYPT_TLS_KEY` (default `<store>/cellcrypt.key`).
    pub tls_key: PathBuf,
}

impl ServerConfig {
    pub fn from_env() -> Result<Self, String> {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        let token =
            var("STARMAIL_CELLCRYPT_TOKEN").ok_or("STARMAIL_CELLCRYPT_TOKEN is required")?;
        if token.len() < 32 {
            return Err("STARMAIL_CELLCRYPT_TOKEN must be at least 32 characters".into());
        }
        let store_dir: PathBuf = var("STARMAIL_CELLCRYPT_STORE_DIR")
            .unwrap_or_else(|| "/store".to_owned())
            .into();
        let tls_cert = match var("STARMAIL_CELLCRYPT_TLS_CERT").as_deref() {
            Some("off") => None,
            Some(path) => Some(path.into()),
            None => Some("/tls/cellcrypt.crt".into()),
        };
        let tls_key = var("STARMAIL_CELLCRYPT_TLS_KEY")
            .map(PathBuf::from)
            .unwrap_or_else(|| store_dir.join("cellcrypt.key"));
        Ok(Self {
            tls_cert,
            tls_key,
            bind: var("STARMAIL_CELLCRYPT_BIND")
                .unwrap_or_else(|| "0.0.0.0:7300".to_owned())
                .parse()
                .map_err(|_| "STARMAIL_CELLCRYPT_BIND is not an address")?,
            token,
            prefix: var("STARMAIL_DOCKER_RESOURCE_PREFIX").unwrap_or_else(|| "starmail".to_owned()),
            volumes_dir: var("STARMAIL_CELLCRYPT_VOLUMES_DIR")
                .unwrap_or_else(|| "/volumes".to_owned())
                .into(),
            store_dir,
        })
    }
}

pub fn router(volumes: Arc<Volumes>, token: &str) -> Router {
    let state = ServerState {
        volumes,
        token: Arc::from(token),
        lock: Arc::default(),
    };
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/v1/volumes", get(list))
        .route(
            "/v1/volumes/{name}",
            get(state_of).put(open).delete(destroy),
        )
        .route("/v1/volumes/{name}/close", post(close))
        .with_state(state)
}

pub async fn serve(config: ServerConfig) -> std::io::Result<()> {
    let volumes = Arc::new(Volumes::new(
        &config.prefix,
        &config.volumes_dir,
        &config.store_dir,
        Arc::new(HostSystem),
    ));
    std::fs::create_dir_all(&config.store_dir)?;
    set_mode(&config.store_dir, 0o700)?;
    let listener = tokio::net::TcpListener::bind(config.bind).await?;
    let app = router(volumes, &config.token);
    let Some(cert) = &config.tls_cert else {
        warn!(bind = %config.bind, "cellcrypt listening without TLS: volume keys cross the network in clear");
        return axum::serve(listener, app).await;
    };
    let (tls, fingerprint) = server_tls(cert, &config.tls_key)?;
    info!(bind = %config.bind, %fingerprint, "cellcrypt listening (TLS)");
    axum::serve(TlsListener::new(listener, tls), app).await
}

/// The server's certificate and key: loaded, or made (self-signed) when
/// either is missing. The key is written only to its own path (0600); the
/// certificate is replaced atomically, so the worker never reads half of
/// it.
pub fn server_tls(cert: &Path, key: &Path) -> std::io::Result<(Arc<rustls::ServerConfig>, String)> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let invalid = |error: &dyn std::fmt::Display| std::io::Error::other(error.to_string());
    if !(cert.exists() && key.exists()) {
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| invalid(&e))?;
        let mut params =
            rcgen::CertificateParams::new(vec!["cellcrypt".to_owned()]).map_err(|e| invalid(&e))?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "cellcrypt");
        let certificate = params.self_signed(&pair).map_err(|e| invalid(&e))?;
        if let Some(dir) = key.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let _ = std::fs::remove_file(key);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(key)?
            .write_all(pair.serialize_pem().as_bytes())?;
        if let Some(dir) = cert.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let partial = cert.with_extension("crt.partial");
        std::fs::write(&partial, certificate.pem())?;
        std::fs::rename(&partial, cert)?;
        info!(cert = %cert.display(), "cellcrypt: TLS certificate made");
    }
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(|iter| iter.collect::<Result<Vec<_>, _>>())
        .map_err(|e| invalid(&e))?;
    let first = chain
        .first()
        .ok_or_else(|| std::io::Error::other("no certificate in the cellcrypt certificate file"))?;
    let fingerprint = crate::cell_tls::fingerprint(first);
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| invalid(&e))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| invalid(&e))?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| invalid(&e))?;
    Ok((Arc::new(config), fingerprint))
}

/// TLS connections for `axum::serve`: handshakes run in their own tasks
/// (ten seconds at most), so a slow client holds up no other.
pub struct TlsListener {
    incoming: tokio::sync::mpsc::Receiver<(
        tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
        std::net::SocketAddr,
    )>,
    local: std::net::SocketAddr,
}

impl TlsListener {
    pub fn new(listener: tokio::net::TcpListener, tls: Arc<rustls::ServerConfig>) -> Self {
        let local = listener
            .local_addr()
            .unwrap_or_else(|_| std::net::SocketAddr::from(([0, 0, 0, 0], 0)));
        let (sender, incoming) = tokio::sync::mpsc::channel(64);
        let acceptor = tokio_rustls::TlsAcceptor::from(tls);
        tokio::spawn(async move {
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                };
                let (acceptor, sender) = (acceptor.clone(), sender.clone());
                tokio::spawn(async move {
                    let handshake = tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        acceptor.accept(stream),
                    );
                    if let Ok(Ok(stream)) = handshake.await {
                        let _ = sender.send((stream, peer)).await;
                    }
                });
            }
        });
        Self { incoming, local }
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.incoming.recv().await {
            Some(connection) => connection,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.local)
    }
}

fn authorized(state: &ServerState, headers: &HeaderMap) -> bool {
    headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|token| bool::from(token.as_bytes().ct_eq(state.token.as_bytes())))
}

fn failure(error: CryptError) -> Response {
    if error.status().is_server_error() {
        warn!(%error, "cellcrypt request failed");
    }
    (
        error.status(),
        Json(json!({"error": {"code": error.code(), "message": error.to_string()}})),
    )
        .into_response()
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error": {"code": "unauthorized", "message": "a valid token is required"}})),
    )
        .into_response()
}

async fn blocking<T: Send + 'static>(
    state: &ServerState,
    work: impl FnOnce(&Volumes) -> Result<T, CryptError> + Send + 'static,
) -> Result<T, CryptError> {
    let _guard = state.lock.lock().await;
    let volumes = state.volumes.clone();
    tokio::task::spawn_blocking(move || work(&volumes))
        .await
        .map_err(|error| CryptError::Io(std::io::Error::other(error)))?
}

async fn list(State(state): State<ServerState>, headers: HeaderMap) -> Response {
    if !authorized(&state, &headers) {
        return unauthorized();
    }
    match blocking(&state, |volumes| volumes.list()).await {
        Ok(volumes) => Json(json!({ "volumes": volumes })).into_response(),
        Err(error) => failure(error),
    }
}

async fn state_of(
    State(state): State<ServerState>,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
) -> Response {
    if !authorized(&state, &headers) {
        return unauthorized();
    }
    match blocking(&state, move |volumes| volumes.state(&name)).await {
        Ok(volume) => Json(volume).into_response(),
        Err(error) => failure(error),
    }
}

async fn open(
    State(state): State<ServerState>,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
    Json(request): Json<OpenRequest>,
) -> Response {
    if !authorized(&state, &headers) {
        return unauthorized();
    }
    match blocking(&state, move |volumes| volumes.open(&name, &request)).await {
        Ok(opened) => Json(opened).into_response(),
        Err(error) => failure(error),
    }
}

async fn close(
    State(state): State<ServerState>,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
) -> Response {
    if !authorized(&state, &headers) {
        return unauthorized();
    }
    match blocking(&state, move |volumes| volumes.close(&name)).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => failure(error),
    }
}

async fn destroy(
    State(state): State<ServerState>,
    headers: HeaderMap,
    UrlPath(name): UrlPath<String>,
) -> Response {
    if !authorized(&state, &headers) {
        return unauthorized();
    }
    match blocking(&state, move |volumes| volumes.destroy(&name)).await {
        Ok(existed) => Json(json!({ "destroyed": existed })).into_response(),
        Err(error) => failure(error),
    }
}

// ------------------------------------------------------------------ client

/// The worker's side: `STARMAIL_CELL_ENCRYPTION=luks`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellCryptConfig {
    /// `STARMAIL_CELLCRYPT_URL`, e.g. `https://cellcrypt:7300`.
    pub url: String,
    /// `STARMAIL_CELLCRYPT_CERT`: cellcrypt's certificate (PEM), the only
    /// one accepted over https.
    pub cert: Option<PathBuf>,
    /// `STARMAIL_CELLCRYPT_TOKEN`.
    pub token: String,
    /// `STARMAIL_CELL_VOLUME_BYTES`: each image's size (sparse; grown, never
    /// shrunk, when raised).
    pub volume_bytes: u64,
}

impl CellCryptConfig {
    pub fn volume_bytes_valid(bytes: u64) -> bool {
        (MIN_SIZE_BYTES..=MAX_SIZE_BYTES).contains(&bytes)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("cellcrypt request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("cellcrypt TLS: {0}")]
    Tls(String),
    #[error("cellcrypt refused ({status}): {code}: {message}")]
    Refused {
        status: u16,
        code: String,
        message: String,
    },
}

/// A client and the modification time of the certificate it pins.
type PinnedClient = (Option<std::time::SystemTime>, reqwest::Client);

#[derive(Clone)]
pub struct CellCryptClient {
    config: CellCryptConfig,
    http: Arc<std::sync::Mutex<Option<PinnedClient>>>,
}

impl CellCryptClient {
    pub fn new(config: CellCryptConfig) -> Result<Self, ClientError> {
        if !config.url.starts_with("https://") {
            warn!(url = %config.url, "cellcrypt without TLS: volume keys cross the network in clear");
        }
        Ok(Self {
            config,
            http: Arc::default(),
        })
    }

    /// The HTTP client: over https, pinned to the certificate in
    /// `config.cert`, reloaded when that file changes (cellcrypt made a new
    /// one).
    fn http(&self) -> Result<reqwest::Client, ClientError> {
        use rustls::pki_types::{CertificateDer, pem::PemObject};
        let builder = || reqwest::Client::builder().timeout(std::time::Duration::from_secs(1800));
        let mut cached = self
            .http
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.config.url.starts_with("https://") {
            if let Some((_, client)) = &*cached {
                return Ok(client.clone());
            }
            let client = builder().build()?;
            *cached = Some((None, client.clone()));
            return Ok(client);
        }
        let cert = self.config.cert.as_ref().ok_or_else(|| {
            ClientError::Tls("no certificate to pin (STARMAIL_CELLCRYPT_CERT)".to_owned())
        })?;
        let modified = std::fs::metadata(cert)
            .and_then(|meta| meta.modified())
            .ok();
        if let Some((when, client)) = &*cached
            && when.is_some()
            && *when == modified
        {
            return Ok(client.clone());
        }
        let pem = std::fs::read(cert)
            .map_err(|error| ClientError::Tls(format!("{}: {error}", cert.display())))?;
        let der = CertificateDer::pem_slice_iter(&pem)
            .next()
            .and_then(Result::ok)
            .ok_or_else(|| ClientError::Tls(format!("{}: no certificate", cert.display())))?;
        let pin = crate::cell_tls::fingerprint(&der);
        let tls = crate::edge::client::CellTls::new()
            .pinned(&pin)
            .ok_or_else(|| ClientError::Tls("invalid pin".to_owned()))?;
        let client = builder()
            .tls_backend_preconfigured(rustls::ClientConfig::clone(&tls))
            .build()?;
        *cached = Some((modified, client.clone()));
        Ok(client)
    }

    pub fn volume_bytes(&self) -> u64 {
        self.config.volume_bytes
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.config.url.trim_end_matches('/'))
    }

    async fn send<T: serde::de::DeserializeOwned>(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<Option<T>, ClientError> {
        let response = request.bearer_auth(&self.config.token).send().await?;
        let status = response.status();
        if status == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        if !status.is_success() {
            let body: serde_json::Value = response.json().await.unwrap_or_default();
            return Err(ClientError::Refused {
                status: status.as_u16(),
                code: body["error"]["code"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_owned(),
                message: body["error"]["message"].as_str().unwrap_or("").to_owned(),
            });
        }
        Ok(Some(response.json().await?))
    }

    pub async fn state(&self, volume: &str) -> Result<VolumeState, ClientError> {
        Ok(self
            .send(self.http()?.get(self.url(&format!("/v1/volumes/{volume}"))))
            .await?
            .unwrap_or_default())
    }

    pub async fn list(&self) -> Result<BTreeMap<String, VolumeState>, ClientError> {
        #[derive(Deserialize)]
        struct Listing {
            volumes: BTreeMap<String, VolumeState>,
        }
        Ok(self
            .send::<Listing>(self.http()?.get(self.url("/v1/volumes")))
            .await?
            .map(|listing| listing.volumes)
            .unwrap_or_default())
    }

    pub async fn open(
        &self,
        volume: &str,
        key: &[u8; 32],
        owner: Owner,
        migrate: bool,
        fresh: bool,
    ) -> Result<Opened, ClientError> {
        let request = OpenRequest {
            key: BASE64.encode(key),
            size_bytes: self.config.volume_bytes,
            owner,
            migrate,
            fresh,
        };
        Ok(self
            .send(
                self.http()?
                    .put(self.url(&format!("/v1/volumes/{volume}")))
                    .json(&request),
            )
            .await?
            .unwrap_or_default())
    }

    pub async fn destroy(&self, volume: &str) -> Result<(), ClientError> {
        self.send::<serde_json::Value>(
            self.http()?
                .delete(self.url(&format!("/v1/volumes/{volume}"))),
        )
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, sync::Mutex};

    use super::*;

    /// Records commands and keeps mounts and mappings in memory.
    #[derive(Default)]
    struct FakeSystem {
        commands: Mutex<Vec<String>>,
        mounted: Mutex<HashSet<PathBuf>>,
        mappers: Mutex<HashSet<String>>,
        /// The key the image was formatted with.
        key: Mutex<Option<Vec<u8>>>,
    }

    impl System for FakeSystem {
        fn run(
            &self,
            program: &str,
            args: &[&str],
            stdin: Option<&[u8]>,
        ) -> Result<String, CryptError> {
            self.commands
                .lock()
                .unwrap()
                .push(format!("{program} {}", args.join(" ")));
            match (program, args.first().copied()) {
                ("cryptsetup", Some("luksFormat")) => {
                    *self.key.lock().unwrap() = stdin.map(<[u8]>::to_vec);
                }
                ("cryptsetup", Some("open")) => {
                    if self.key.lock().unwrap().as_deref() != stdin {
                        return Err(CryptError::Command {
                            program: program.to_owned(),
                            detail: "No key available with this passphrase.".to_owned(),
                        });
                    }
                    self.mappers
                        .lock()
                        .unwrap()
                        .insert(args.last().unwrap().to_string());
                }
                ("cryptsetup", Some("close")) => {
                    self.mappers.lock().unwrap().remove(args[1]);
                }
                ("mount", _) => {
                    self.mounted.lock().unwrap().insert(PathBuf::from(args[1]));
                }
                ("umount", _) => {
                    self.mounted.lock().unwrap().remove(Path::new(args[0]));
                }
                _ => {}
            }
            Ok(String::new())
        }

        fn is_mounted(&self, path: &Path) -> Result<bool, CryptError> {
            Ok(self.mounted.lock().unwrap().contains(path))
        }

        fn mapper_exists(&self, name: &str) -> bool {
            self.mappers.lock().unwrap().contains(name)
        }
    }

    const NAME: &str = "starmail-data-018f22d283f07c2b9f73846c52da9068";

    fn setup() -> (Arc<FakeSystem>, Volumes, PathBuf) {
        let root =
            std::env::temp_dir().join(format!("cellcrypt-{}", uuid::Uuid::now_v7().simple()));
        std::fs::create_dir_all(root.join("volumes").join(NAME).join("_data")).unwrap();
        let system = Arc::new(FakeSystem::default());
        let volumes = Volumes::new(
            "starmail",
            root.join("volumes"),
            root.join("store"),
            system.clone(),
        );
        (system, volumes, root)
    }

    fn request(key: u8) -> OpenRequest {
        OpenRequest {
            key: BASE64.encode([key; 32]),
            size_bytes: MIN_SIZE_BYTES,
            owner: Owner {
                uid: 2000,
                gid: 2000,
            },
            migrate: false,
            fresh: false,
        }
    }

    fn commands(system: &FakeSystem) -> Vec<String> {
        std::mem::take(&mut *system.commands.lock().unwrap())
    }

    #[test]
    fn only_cell_data_volumes_are_touched() {
        let (_, volumes, root) = setup();
        for name in [
            "starmail-config-018f22d283f07c2b9f73846c52da9068",
            "starmail-data-018f22d283f07c2b9f73846c52da906",
            "starmail-data-../../etc",
            "other-data-018f22d283f07c2b9f73846c52da9068",
            "starmail-data-018F22D283F07C2B9F73846C52DA9068",
        ] {
            assert!(
                matches!(volumes.state(name), Err(CryptError::InvalidName(_))),
                "{name}"
            );
            assert!(volumes.open(name, &request(1)).is_err());
            assert!(volumes.destroy(name).is_err());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_new_volume_is_formatted_mounted_and_reopened_without_reformatting() {
        let (system, volumes, root) = setup();
        let opened = volumes.open(NAME, &request(7)).unwrap();
        assert!(opened.created && opened.newly_mounted && !opened.migrated);
        let ran = commands(&system);
        assert!(ran[0].starts_with("cryptsetup luksFormat --batch-mode --type luks2"));
        assert!(
            ran[0].contains("--key-file -"),
            "the key goes through stdin"
        );
        assert!(ran[1].starts_with("cryptsetup open --type luks2 --key-file -"));
        assert!(ran[2].starts_with("mkfs.ext4"));
        assert!(ran[3].starts_with("mount /dev/mapper/starmail-crypt-"));
        assert_eq!(
            ran[4],
            format!(
                "chown 2000:2000 {}",
                root.join("volumes").join(NAME).join("_data").display()
            )
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(root.join("volumes").join(NAME).join("_data"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0, "the directory under the mount is closed");
        }

        // Already open: nothing to do.
        let again = volumes.open(NAME, &request(7)).unwrap();
        assert!(!again.created && !again.newly_mounted);
        assert!(commands(&system).is_empty());
        let state = volumes.state(NAME).unwrap();
        assert!(state.encrypted && state.open && state.mounted);

        // After a reboot (closed), opened again without formatting.
        volumes.close(NAME).unwrap();
        let ran = commands(&system);
        assert!(ran[0].starts_with("umount") && ran[1].starts_with("cryptsetup close"));
        let reopened = volumes.open(NAME, &request(7)).unwrap();
        assert!(!reopened.created && reopened.newly_mounted);
        assert!(
            commands(&system)
                .iter()
                .all(|c| !c.contains("luksFormat") && !c.starts_with("mkfs"))
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_wrong_key_is_refused() {
        let (_, volumes, root) = setup();
        volumes.open(NAME, &request(7)).unwrap();
        volumes.close(NAME).unwrap();
        assert!(matches!(
            volumes.open(NAME, &request(8)),
            Err(CryptError::KeyRejected(_))
        ));
        assert!(matches!(
            volumes.open(
                NAME,
                &OpenRequest {
                    key: BASE64.encode([1; 16]),
                    ..request(7)
                }
            ),
            Err(CryptError::BadRequest(_))
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn plaintext_is_migrated_only_when_allowed() {
        let (system, volumes, root) = setup();
        let data = root.join("volumes").join(NAME).join("_data");
        std::fs::create_dir_all(data.join("data")).unwrap();
        std::fs::write(data.join("data").join("CURRENT"), b"mail").unwrap();
        assert!(matches!(
            volumes.open(NAME, &request(7)),
            Err(CryptError::Plaintext(_))
        ));
        let opened = volumes
            .open(
                NAME,
                &OpenRequest {
                    migrate: true,
                    ..request(7)
                },
            )
            .unwrap();
        assert!(opened.migrated && opened.created);
        let ran = commands(&system);
        assert!(
            ran.iter()
                .any(|c| c.starts_with("cp -a ") && c.contains(".staging-"))
        );
        assert!(
            !ran.iter().any(|c| c.starts_with("chown")),
            "copied files keep their owners"
        );
        assert_eq!(
            std::fs::read_dir(&data).unwrap().count(),
            0,
            "the plaintext is gone"
        );
        set_mode(&data, 0o755).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn destroy_erases_the_header_and_deletes_the_image() {
        let (system, volumes, root) = setup();
        volumes.open(NAME, &request(7)).unwrap();
        commands(&system);
        assert!(volumes.destroy(NAME).unwrap());
        let ran = commands(&system);
        assert!(ran[0].starts_with("umount"));
        assert!(ran[1].starts_with("cryptsetup close"));
        assert!(ran[2].starts_with("cryptsetup erase --batch-mode"));
        assert!(!volumes.state(NAME).unwrap().encrypted);
        assert!(
            !volumes.destroy(NAME).unwrap(),
            "destroying twice is harmless"
        );
        // A fresh open replaces whatever was there.
        volumes.open(NAME, &request(7)).unwrap();
        let fresh = volumes
            .open(
                NAME,
                &OpenRequest {
                    fresh: true,
                    ..request(9)
                },
            )
            .unwrap();
        assert!(fresh.created);
        let data = root.join("volumes").join(NAME).join("_data");
        set_mode(&data, 0o755).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn something_else_mounted_on_the_volume_is_left_alone() {
        let (system, volumes, root) = setup();
        system
            .mounted
            .lock()
            .unwrap()
            .insert(root.join("volumes").join(NAME).join("_data"));
        assert!(matches!(
            volumes.open(NAME, &request(7)),
            Err(CryptError::ForeignMount(_))
        ));
        assert!(matches!(
            volumes.close(NAME),
            Err(CryptError::ForeignMount(_))
        ));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn mountinfo_mount_points_are_unescaped() {
        let info = "36 35 98:0 / /mnt/a\\040b rw - ext4 /dev/x rw\n37 35 98:0 / /v/_data rw - ext4 /dev/y rw\n";
        assert!(mounted_in(info, Path::new("/mnt/a b")));
        assert!(mounted_in(info, Path::new("/v/_data")));
        assert!(!mounted_in(info, Path::new("/v")));
    }

    #[tokio::test]
    async fn the_worker_reaches_cellcrypt_only_over_its_pinned_certificate() {
        let (_, volumes, root) = setup();
        let token = "t".repeat(32);
        let cert = root.join("tls").join("cellcrypt.crt");
        let key = root.join("private").join("cellcrypt.key");
        let (tls, fingerprint) = server_tls(&cert, &key).unwrap();
        // Made once, then loaded with the same pin.
        assert_eq!(server_tls(&cert, &key).unwrap().1, fingerprint);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = router(Arc::new(volumes), &token);
        tokio::spawn(async move {
            let _ = axum::serve(TlsListener::new(listener, tls), app).await;
        });
        let client = |url: String, cert: Option<PathBuf>| {
            CellCryptClient::new(CellCryptConfig {
                url,
                cert,
                token: token.clone(),
                volume_bytes: MIN_SIZE_BYTES,
            })
            .unwrap()
        };
        let https = format!("https://127.0.0.1:{port}");
        assert!(
            client(https.clone(), Some(cert.clone()))
                .list()
                .await
                .is_ok()
        );
        // Another certificate, none at all, or plain HTTP: no answer.
        let other = root.join("other").join("cellcrypt.crt");
        server_tls(&other, &root.join("other").join("cellcrypt.key")).unwrap();
        assert!(matches!(
            client(https.clone(), Some(other)).list().await,
            Err(ClientError::Http(_))
        ));
        assert!(matches!(
            client(https.clone(), Some(root.join("missing.crt")))
                .list()
                .await,
            Err(ClientError::Tls(_))
        ));
        assert!(
            client(format!("http://127.0.0.1:{port}"), None)
                .list()
                .await
                .is_err()
        );
        // A new certificate (the key lost): the client follows the file.
        std::fs::remove_file(&key).unwrap();
        let pinned = client(https.clone(), Some(cert.clone()));
        assert!(pinned.list().await.is_ok());
        let (_, renewed) = server_tls(&cert, &key).unwrap();
        assert_ne!(renewed, fingerprint);
        // The running server still has the old certificate: refused now.
        assert!(pinned.list().await.is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn the_api_requires_the_token() {
        use tower::ServiceExt;
        let (_, volumes, root) = setup();
        let app = router(Arc::new(volumes), &"t".repeat(32));
        for auth in [None, Some("Bearer wrong")] {
            let mut builder = axum::http::Request::builder().uri("/v1/volumes");
            if let Some(value) = auth {
                builder = builder.header("authorization", value);
            }
            let response = app
                .clone()
                .oneshot(builder.body(axum::body::Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
        let response = app
            .oneshot(
                axum::http::Request::builder()
                    .uri("/v1/volumes")
                    .header("authorization", format!("Bearer {}", "t".repeat(32)))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        std::fs::remove_dir_all(root).unwrap();
    }
}
