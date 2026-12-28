//! Encrypted tenant backups.
//!
//! A backup is the tar archive of a cell's data volume, taken while the
//! cell is stopped, encrypted by the worker before it touches the disk.
//! Each backup has its own random 256-bit data key. The key is sealed under
//! the master key (bound to the tenant and the backup id) and stored only in
//! the control-plane database, never next to the file, so erasing the key
//! erases the backup even where the file survives (a copied disk, a
//! snapshot of the backup volume).
//!
//! File format, version 1:
//!
//! ```text
//! magic   "STARMAIL-BACKUP" 0x01            16 bytes
//! prefix  random nonce prefix               19 bytes
//! chunk*  XChaCha20-Poly1305(plaintext)     up to CHUNK + 16 bytes each
//! ```
//!
//! The nonce of chunk `i` is `prefix || i (u32, big endian) || last`, where
//! `last` is 1 for the final chunk and 0 otherwise, and every chunk is
//! authenticated with the tenant id and backup id as associated data. So a
//! chunk cannot be reordered, dropped, moved into another backup or
//! another tenant's backup, and a truncated file fails: no chunk of it is
//! marked last. The final chunk may be empty.
//!
//! Files go to a local directory or, for off-site storage, to an S3 bucket
//! (see [`crate::s3`]); either way the store only ever holds ciphertext.

use std::{
    io,
    path::{Path, PathBuf},
};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

use crate::{
    crypto::{CryptoError, SecretBox},
    s3::{MultipartUpload, S3Client, S3Error},
};

const MAGIC: &[u8; 16] = b"STARMAIL-BACKUP\x01";
const PREFIX_LEN: usize = 19;
const TAG_LEN: usize = 16;
pub const HEADER_LEN: usize = MAGIC.len() + PREFIX_LEN;
/// Plaintext bytes per chunk.
pub const CHUNK: usize = 1024 * 1024;
const FILE_EXTENSION: &str = "smbk";

/// The sealing purpose of a backup's data key.
fn key_purpose(backup_id: Uuid) -> String {
    format!("backup_key:{backup_id}")
}

fn associated_data(tenant_id: Uuid, backup_id: Uuid) -> Vec<u8> {
    let mut aad = Vec::with_capacity(18 + 32);
    aad.extend_from_slice(b"starmail/backup/v1");
    aad.extend_from_slice(tenant_id.as_bytes());
    aad.extend_from_slice(backup_id.as_bytes());
    aad
}

fn nonce(prefix: &[u8; PREFIX_LEN], counter: u32, last: bool) -> XNonce {
    let mut nonce = [0_u8; 24];
    nonce[..PREFIX_LEN].copy_from_slice(prefix);
    nonce[PREFIX_LEN..PREFIX_LEN + 4].copy_from_slice(&counter.to_be_bytes());
    nonce[23] = u8::from(last);
    XNonce::from(nonce)
}

#[derive(Debug, thiserror::Error)]
pub enum BackupError {
    #[error("the backup is not a StarMail backup or is damaged")]
    Corrupt,
    #[error("the backup is too large for its format")]
    TooLarge,
    #[error("backup storage: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    S3(#[from] S3Error),
    #[error("the backup's storage location is not configured")]
    NotConfigured,
}

impl BackupError {
    /// Worth another attempt (network trouble with the bucket).
    pub fn transient(&self) -> bool {
        match self {
            Self::S3(error) => error.is_transient(),
            Self::Io(_) => true,
            _ => false,
        }
    }
}

/// A fresh data key and its sealed form, as stored in the database.
pub struct DataKey {
    key: [u8; 32],
    pub sealed: String,
}

impl DataKey {
    pub fn generate(
        secrets: &SecretBox,
        tenant_id: Uuid,
        backup_id: Uuid,
    ) -> Result<Self, BackupError> {
        let mut key = [0_u8; 32];
        getrandom::fill(&mut key).map_err(|_| CryptoError::Random)?;
        let sealed = secrets.seal(tenant_id, &key_purpose(backup_id), &key)?;
        Ok(Self { key, sealed })
    }

    pub fn open(
        secrets: &SecretBox,
        tenant_id: Uuid,
        backup_id: Uuid,
        sealed: &str,
    ) -> Result<Self, BackupError> {
        let key: [u8; 32] = secrets
            .open(tenant_id, &key_purpose(backup_id), sealed)?
            .try_into()
            .map_err(|_| BackupError::Corrupt)?;
        Ok(Self {
            key,
            sealed: sealed.to_owned(),
        })
    }
}

/// Streaming encryptor: feed plaintext with `push`, end with `finish`.
pub struct Encryptor {
    cipher: XChaCha20Poly1305,
    prefix: [u8; PREFIX_LEN],
    aad: Vec<u8>,
    counter: u32,
    pending: Vec<u8>,
    chunk: usize,
    header_sent: bool,
}

impl Encryptor {
    pub fn new(key: &DataKey, tenant_id: Uuid, backup_id: Uuid) -> Result<Self, BackupError> {
        Self::with_chunk(key, tenant_id, backup_id, CHUNK)
    }

    fn with_chunk(
        key: &DataKey,
        tenant_id: Uuid,
        backup_id: Uuid,
        chunk: usize,
    ) -> Result<Self, BackupError> {
        let mut prefix = [0_u8; PREFIX_LEN];
        getrandom::fill(&mut prefix).map_err(|_| CryptoError::Random)?;
        Ok(Self {
            cipher: XChaCha20Poly1305::new(&key.key.into()),
            prefix,
            aad: associated_data(tenant_id, backup_id),
            counter: 0,
            pending: Vec::with_capacity(chunk + 1),
            chunk,
            header_sent: false,
        })
    }

    fn seal_chunk(
        &mut self,
        plaintext: &[u8],
        last: bool,
        out: &mut Vec<u8>,
    ) -> Result<(), BackupError> {
        let sealed = self
            .cipher
            .encrypt(
                &nonce(&self.prefix, self.counter, last),
                Payload {
                    msg: plaintext,
                    aad: &self.aad,
                },
            )
            .map_err(|_| CryptoError::Seal)?;
        out.extend_from_slice(&sealed);
        self.counter = self.counter.checked_add(1).ok_or(BackupError::TooLarge)?;
        Ok(())
    }

    fn header(&mut self, out: &mut Vec<u8>) {
        if !self.header_sent {
            out.extend_from_slice(MAGIC);
            out.extend_from_slice(&self.prefix);
            self.header_sent = true;
        }
    }

    /// Encrypt what is complete; the last chunk waits for `finish`, as only
    /// then is it known to be the last.
    pub fn push(&mut self, mut data: &[u8]) -> Result<Vec<u8>, BackupError> {
        let mut out = Vec::new();
        self.header(&mut out);
        while !data.is_empty() {
            let room = self.chunk + 1 - self.pending.len();
            let take = room.min(data.len());
            self.pending.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.pending.len() > self.chunk {
                let rest = self.pending.split_off(self.chunk);
                let full = std::mem::replace(&mut self.pending, rest);
                self.seal_chunk(&full, false, &mut out)?;
            }
        }
        Ok(out)
    }

    pub fn finish(mut self) -> Result<Vec<u8>, BackupError> {
        let mut out = Vec::new();
        self.header(&mut out);
        let last = std::mem::take(&mut self.pending);
        self.seal_chunk(&last, true, &mut out)?;
        Ok(out)
    }
}

/// Streaming decryptor, the inverse of [`Encryptor`]. Nothing it returns is
/// unauthenticated, but only `finish` proves the file was complete: a
/// consumer must not act on the data before `finish` succeeded, or must be
/// able to undo it.
pub struct Decryptor {
    cipher: XChaCha20Poly1305,
    prefix: Option<[u8; PREFIX_LEN]>,
    aad: Vec<u8>,
    counter: u32,
    pending: Vec<u8>,
    chunk: usize,
    done: bool,
}

impl Decryptor {
    pub fn new(key: &DataKey, tenant_id: Uuid, backup_id: Uuid) -> Self {
        Self::with_chunk(key, tenant_id, backup_id, CHUNK)
    }

    fn with_chunk(key: &DataKey, tenant_id: Uuid, backup_id: Uuid, chunk: usize) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new(&key.key.into()),
            prefix: None,
            aad: associated_data(tenant_id, backup_id),
            counter: 0,
            pending: Vec::new(),
            chunk,
            done: false,
        }
    }

    fn open_chunk(&mut self, sealed: &[u8], last: bool) -> Result<Vec<u8>, BackupError> {
        let prefix = self.prefix.ok_or(BackupError::Corrupt)?;
        let plaintext = self
            .cipher
            .decrypt(
                &nonce(&prefix, self.counter, last),
                Payload {
                    msg: sealed,
                    aad: &self.aad,
                },
            )
            .map_err(|_| BackupError::Corrupt)?;
        self.counter = self.counter.checked_add(1).ok_or(BackupError::Corrupt)?;
        Ok(plaintext)
    }

    pub fn push(&mut self, data: &[u8]) -> Result<Vec<u8>, BackupError> {
        if self.done {
            return Err(BackupError::Corrupt);
        }
        self.pending.extend_from_slice(data);
        if self.prefix.is_none() {
            if self.pending.len() < HEADER_LEN {
                return Ok(Vec::new());
            }
            if &self.pending[..MAGIC.len()] != MAGIC {
                return Err(BackupError::Corrupt);
            }
            let mut prefix = [0_u8; PREFIX_LEN];
            prefix.copy_from_slice(&self.pending[MAGIC.len()..HEADER_LEN]);
            self.prefix = Some(prefix);
            self.pending.drain(..HEADER_LEN);
        }
        let sealed_chunk = self.chunk + TAG_LEN;
        let mut out = Vec::new();
        // A full chunk followed by more data is not the last one.
        while self.pending.len() > sealed_chunk {
            let rest = self.pending.split_off(sealed_chunk);
            let sealed = std::mem::replace(&mut self.pending, rest);
            out.extend_from_slice(&self.open_chunk(&sealed, false)?);
        }
        Ok(out)
    }

    pub fn finish(mut self) -> Result<Vec<u8>, BackupError> {
        if self.done || self.prefix.is_none() || self.pending.len() < TAG_LEN {
            return Err(BackupError::Corrupt);
        }
        let sealed = std::mem::take(&mut self.pending);
        let plaintext = self.open_chunk(&sealed, true)?;
        self.done = true;
        Ok(plaintext)
    }
}

/// Where a backup's file lives. Recorded with each backup, so backups
/// already written stay readable after the configuration changes (local
/// ones while `STARMAIL_BACKUP_DIR` remains set, S3 ones while the bucket
/// does).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Location {
    Local,
    S3,
}

impl Location {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::S3 => "s3",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "local" => Some(Self::Local),
            "s3" => Some(Self::S3),
            _ => None,
        }
    }
}

/// Where a finished backup was written.
#[derive(Debug, Clone)]
pub struct StoredBackup {
    pub location: Location,
    /// `<tenant id>/<backup id>.smbk`, relative to the store root or the
    /// bucket prefix.
    pub storage_key: String,
    /// Size of the encrypted file.
    pub size_bytes: i64,
    /// Size of the archive inside.
    pub plaintext_bytes: i64,
    /// SHA-256 of the encrypted file, checked before a restore.
    pub sha256: String,
}

/// Backup files: on a local (or mounted) filesystem, in an S3 bucket, or
/// both. New backups go to the bucket when one is configured.
#[derive(Debug, Clone)]
pub struct BackupStore {
    local: Option<PathBuf>,
    s3: Option<S3Client>,
    /// Where backups read from the bucket are staged before a restore.
    staging: PathBuf,
}

impl BackupStore {
    /// A store on the local filesystem only.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            staging: root.clone(),
            local: Some(root),
            s3: None,
        }
    }

    /// The configured store, if any. Restores from the bucket are staged in
    /// the local directory when there is one, else in the system's
    /// temporary directory.
    pub fn configure(local: Option<PathBuf>, s3: Option<S3Client>) -> Option<Self> {
        if local.is_none() && s3.is_none() {
            return None;
        }
        let staging = local
            .clone()
            .unwrap_or_else(|| std::env::temp_dir().join("starmail-backup-staging"));
        Some(Self { local, s3, staging })
    }

    /// Where new backups are written.
    pub fn primary(&self) -> Location {
        if self.s3.is_some() {
            Location::S3
        } else {
            Location::Local
        }
    }

    pub fn has(&self, location: Location) -> bool {
        match location {
            Location::Local => self.local.is_some(),
            Location::S3 => self.s3.is_some(),
        }
    }

    /// The configured locations, for queries.
    pub fn locations(&self) -> Vec<String> {
        [Location::Local, Location::S3]
            .into_iter()
            .filter(|location| self.has(*location))
            .map(|location| location.as_str().to_owned())
            .collect()
    }

    pub fn storage_key(tenant_id: Uuid, backup_id: Uuid) -> String {
        format!(
            "{}/{}.{FILE_EXTENSION}",
            tenant_id.simple(),
            backup_id.simple()
        )
    }

    /// Refuse any key this store did not make.
    fn check_key(storage_key: &str) -> Result<(), BackupError> {
        let valid = storage_key.split_once('/').is_some_and(|(tenant, file)| {
            tenant.len() == 32
                && tenant.bytes().all(|b| b.is_ascii_hexdigit())
                && file
                    .strip_suffix(&format!(".{FILE_EXTENSION}"))
                    .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        });
        if valid {
            Ok(())
        } else {
            Err(BackupError::Corrupt)
        }
    }

    /// The local file of a storage key.
    fn path(&self, storage_key: &str) -> Result<PathBuf, BackupError> {
        Self::check_key(storage_key)?;
        let root = self.local.as_ref().ok_or(BackupError::NotConfigured)?;
        Ok(root.join(storage_key))
    }

    fn s3(&self) -> Result<&S3Client, BackupError> {
        self.s3.as_ref().ok_or(BackupError::NotConfigured)
    }

    /// Start writing a backup; nothing is visible under its key until
    /// [`BackupWriter::commit`].
    pub async fn create(
        &self,
        key: &DataKey,
        tenant_id: Uuid,
        backup_id: Uuid,
    ) -> Result<BackupWriter, BackupError> {
        let storage_key = Self::storage_key(tenant_id, backup_id);
        let sink = match self.primary() {
            Location::S3 => {
                let client = self.s3()?.clone();
                Sink::S3(Box::new(S3Sink {
                    object: client.object_key(&storage_key),
                    part_bytes: client.config().part_bytes,
                    client,
                    buffer: Vec::new(),
                    upload: None,
                }))
            }
            Location::Local => {
                let path = self.path(&storage_key)?;
                let directory = path.parent().ok_or(BackupError::Corrupt)?.to_owned();
                let partial = path.with_extension(format!("{FILE_EXTENSION}.part"));
                // `remove` deletes a tenant directory once it is empty,
                // possibly between these two steps on another worker:
                // create it again then.
                tokio::fs::create_dir_all(&directory).await?;
                let file = match tokio::fs::File::create(&partial).await {
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        tokio::fs::create_dir_all(&directory).await?;
                        tokio::fs::File::create(&partial).await?
                    }
                    result => result?,
                };
                Sink::File {
                    file,
                    partial,
                    path,
                }
            }
        };
        Ok(BackupWriter {
            sink,
            location: self.primary(),
            storage_key,
            encryptor: Some(Encryptor::new(key, tenant_id, backup_id)?),
            hasher: Sha256::new(),
            size_bytes: 0,
            plaintext_bytes: 0,
        })
    }

    /// Make a backup's file available locally for a restore, checking it
    /// is exactly what was written. A local backup is used in place; one
    /// in the bucket is downloaded into the staging directory first, so a
    /// network failure cannot interrupt the restore itself. `None` when
    /// the file does not match `sha256`.
    pub async fn stage(
        &self,
        location: Location,
        storage_key: &str,
        sha256: &str,
    ) -> Result<Option<Staged>, BackupError> {
        Self::check_key(storage_key)?;
        match location {
            Location::Local => {
                let path = self.path(storage_key)?;
                let digest = digest_file(&path).await?;
                Ok((digest == sha256).then_some(Staged {
                    path,
                    temporary: false,
                }))
            }
            Location::S3 => {
                let client = self.s3()?;
                tokio::fs::create_dir_all(&self.staging).await?;
                let path = self.staging.join(format!(
                    ".restore-{}.{FILE_EXTENSION}",
                    Uuid::now_v7().simple()
                ));
                let staged = Staged {
                    path,
                    temporary: true,
                };
                let object = client.object_key(storage_key);
                let mut attempt = 1;
                let digest = loop {
                    match download(client, &object, &staged.path).await {
                        Ok(digest) => break digest,
                        Err(error) if attempt < 3 && error.transient() => {
                            tracing::warn!(%error, attempt, "backup download failed, retrying");
                            tokio::time::sleep(std::time::Duration::from_secs(2 * attempt)).await;
                            attempt += 1;
                        }
                        Err(error) => {
                            staged.discard().await;
                            return Err(error);
                        }
                    }
                };
                if digest == sha256 {
                    Ok(Some(staged))
                } else {
                    staged.discard().await;
                    Ok(None)
                }
            }
        }
    }

    /// Open a staged backup for decryption, read in blocks with
    /// [`BackupReader::next_block`].
    pub async fn open(
        &self,
        staged: &Staged,
        key: &DataKey,
        tenant_id: Uuid,
        backup_id: Uuid,
    ) -> Result<BackupReader, BackupError> {
        let file = tokio::fs::File::open(&staged.path).await?;
        Ok(BackupReader {
            file,
            decryptor: Some(Decryptor::new(key, tenant_id, backup_id)),
        })
    }

    /// Remove a backup file; one already gone is not an error.
    pub async fn remove(&self, location: Location, storage_key: &str) -> Result<(), BackupError> {
        Self::check_key(storage_key)?;
        if location == Location::S3 {
            let client = self.s3()?;
            client.delete(&client.object_key(storage_key)).await?;
            return Ok(());
        }
        let path = self.path(storage_key)?;
        for candidate in [
            path.with_extension(format!("{FILE_EXTENSION}.part")),
            path.clone(),
        ] {
            match tokio::fs::remove_file(&candidate).await {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        // The tenant's directory goes with its last backup; one still in
        // use is not empty, and removing it fails harmlessly.
        if let Some(directory) = path.parent() {
            let _ = tokio::fs::remove_dir(directory).await;
        }
        Ok(())
    }

    /// Remove staged copies left behind by a worker that stopped during a
    /// restore, once they are a day old.
    pub async fn sweep_staging(&self) -> Result<u64, BackupError> {
        let mut entries = match tokio::fs::read_dir(&self.staging).await {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error.into()),
        };
        let mut removed = 0;
        while let Some(entry) = entries.next_entry().await? {
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with(".restore-") {
                continue;
            }
            let old = entry
                .metadata()
                .await?
                .modified()?
                .elapsed()
                .is_ok_and(|age| age > std::time::Duration::from_secs(24 * 3600));
            if old && tokio::fs::remove_file(entry.path()).await.is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Check every configured location can be written (and, for the
    /// bucket, deleted from), at worker start.
    pub async fn check_writable(&self) -> Result<(), BackupError> {
        if let Some(root) = &self.local {
            tokio::fs::create_dir_all(root).await?;
            let probe = root.join(format!(".probe-{}", Uuid::now_v7().simple()));
            tokio::fs::write(&probe, b"ok").await?;
            tokio::fs::remove_file(&probe).await?;
        }
        if let Some(client) = &self.s3 {
            let probe = client.object_key(&format!(".probe-{}", Uuid::now_v7().simple()));
            client.put(&probe, bytes::Bytes::from_static(b"ok")).await?;
            client.delete(&probe).await?;
        }
        Ok(())
    }
}

/// A backup file ready to restore from.
#[derive(Debug)]
pub struct Staged {
    path: PathBuf,
    /// A downloaded copy, removed by [`Staged::discard`].
    temporary: bool,
}

impl Staged {
    pub async fn discard(self) {
        if self.temporary {
            let _ = tokio::fs::remove_file(&self.path).await;
        }
    }
}

async fn digest_file(path: &Path) -> Result<String, BackupError> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 256 * 1024];
    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Download an object into `path`, returning its SHA-256.
async fn download(client: &S3Client, object: &str, path: &Path) -> Result<String, BackupError> {
    let (_, body) = client.get(object).await?;
    futures_util::pin_mut!(body);
    let mut file = tokio::fs::File::create(path).await?;
    let mut hasher = Sha256::new();
    while let Some(block) = futures_util::TryStreamExt::try_next(&mut body).await? {
        hasher.update(&block);
        file.write_all(&block).await?;
    }
    file.flush().await?;
    file.sync_all().await?;
    Ok(hex::encode(hasher.finalize()))
}

enum Sink {
    File {
        file: tokio::fs::File,
        partial: PathBuf,
        path: PathBuf,
    },
    S3(Box<S3Sink>),
}

struct S3Sink {
    client: S3Client,
    object: String,
    part_bytes: usize,
    buffer: Vec<u8>,
    upload: Option<MultipartUpload>,
}

pub struct BackupWriter {
    sink: Sink,
    location: Location,
    storage_key: String,
    encryptor: Option<Encryptor>,
    hasher: Sha256,
    size_bytes: u64,
    plaintext_bytes: u64,
}

impl BackupWriter {
    async fn write_sealed(&mut self, sealed: &[u8]) -> Result<(), BackupError> {
        if sealed.is_empty() {
            return Ok(());
        }
        self.hasher.update(sealed);
        self.size_bytes += sealed.len() as u64;
        match &mut self.sink {
            Sink::File { file, .. } => file.write_all(sealed).await?,
            Sink::S3(sink) => {
                let S3Sink {
                    client,
                    object,
                    part_bytes,
                    buffer,
                    upload,
                } = sink.as_mut();
                buffer.extend_from_slice(sealed);
                // Full parts go out as they fill; the rest waits for more
                // data or for the commit.
                while buffer.len() >= *part_bytes {
                    let rest = buffer.split_off(*part_bytes);
                    let part = std::mem::replace(buffer, rest);
                    if upload.is_none() {
                        *upload = Some(client.start_multipart(object).await?);
                    }
                    let current = upload.as_mut().ok_or(BackupError::Corrupt)?;
                    client
                        .upload_part(current, bytes::Bytes::from(part))
                        .await?;
                }
            }
        }
        Ok(())
    }

    pub async fn write(&mut self, plaintext: &[u8]) -> Result<(), BackupError> {
        self.plaintext_bytes += plaintext.len() as u64;
        let sealed = self
            .encryptor
            .as_mut()
            .ok_or(BackupError::Corrupt)?
            .push(plaintext)?;
        self.write_sealed(&sealed).await
    }

    /// Seal the last chunk, make the data durable and visible.
    pub async fn commit(mut self) -> Result<StoredBackup, BackupError> {
        let encryptor = self.encryptor.take().ok_or(BackupError::Corrupt)?;
        let last = encryptor.finish()?;
        if let Err(error) = self.write_sealed(&last).await {
            self.abandon().await;
            return Err(error);
        }
        let stored = StoredBackup {
            location: self.location,
            storage_key: self.storage_key.clone(),
            size_bytes: i64::try_from(self.size_bytes).map_err(|_| BackupError::TooLarge)?,
            plaintext_bytes: i64::try_from(self.plaintext_bytes)
                .map_err(|_| BackupError::TooLarge)?,
            sha256: hex::encode(self.hasher.clone().finalize()),
        };
        match self.sink {
            Sink::File {
                mut file,
                partial,
                path,
            } => {
                file.flush().await?;
                file.sync_all().await?;
                tokio::fs::rename(&partial, &path).await?;
            }
            Sink::S3(sink) => {
                let S3Sink {
                    client,
                    object,
                    buffer,
                    upload,
                    ..
                } = *sink;
                match upload {
                    // Smaller than one part: a single upload.
                    None => client.put(&object, bytes::Bytes::from(buffer)).await?,
                    Some(mut upload) => {
                        let finished = if buffer.is_empty() {
                            Ok(())
                        } else {
                            client
                                .upload_part(&mut upload, bytes::Bytes::from(buffer))
                                .await
                        };
                        match finished {
                            Ok(()) => client.complete(upload).await?,
                            Err(error) => {
                                if let Err(abort) = client.abort(upload).await {
                                    tracing::warn!(error = %abort, "could not abort the upload");
                                }
                                return Err(error.into());
                            }
                        }
                    }
                }
            }
        }
        Ok(stored)
    }

    /// Drop a backup that will not be completed.
    pub async fn abandon(self) {
        match self.sink {
            Sink::File { file, partial, .. } => {
                drop(file);
                let _ = tokio::fs::remove_file(&partial).await;
            }
            Sink::S3(sink) => {
                let S3Sink { client, upload, .. } = *sink;
                if let Some(upload) = upload
                    && let Err(error) = client.abort(upload).await
                {
                    tracing::warn!(%error, "could not abort the upload");
                }
            }
        }
    }
}

pub struct BackupReader {
    file: tokio::fs::File,
    decryptor: Option<Decryptor>,
}

impl BackupReader {
    /// The next block of the archive, `None` once the file is fully read
    /// and proven complete.
    pub async fn next_block(&mut self) -> Result<Option<Vec<u8>>, BackupError> {
        let mut buffer = vec![0_u8; 256 * 1024];
        loop {
            let Some(decryptor) = self.decryptor.as_mut() else {
                return Ok(None);
            };
            let read = self.file.read(&mut buffer).await?;
            if read == 0 {
                let decryptor = self.decryptor.take().ok_or(BackupError::Corrupt)?;
                let last = decryptor.finish()?;
                return Ok(Some(last));
            }
            let plaintext = decryptor.push(&buffer[..read])?;
            if !plaintext.is_empty() {
                return Ok(Some(plaintext));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "4f1c2a9e7b3d5f6a8c0e1d2b3a4c5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f";

    fn setup() -> (SecretBox, Uuid, Uuid, DataKey) {
        let secrets = SecretBox::from_hex(KEY).unwrap();
        let tenant = Uuid::now_v7();
        let backup = Uuid::now_v7();
        let key = DataKey::generate(&secrets, tenant, backup).unwrap();
        (secrets, tenant, backup, key)
    }

    fn encrypt(key: &DataKey, tenant: Uuid, backup: Uuid, data: &[u8], feed: usize) -> Vec<u8> {
        let mut encryptor = Encryptor::with_chunk(key, tenant, backup, 64).unwrap();
        let mut out = Vec::new();
        for piece in data.chunks(feed.max(1)) {
            out.extend(encryptor.push(piece).unwrap());
        }
        out.extend(encryptor.finish().unwrap());
        out
    }

    fn decrypt(
        key: &DataKey,
        tenant: Uuid,
        backup: Uuid,
        file: &[u8],
        feed: usize,
    ) -> Result<Vec<u8>, BackupError> {
        let mut decryptor = Decryptor::with_chunk(key, tenant, backup, 64);
        let mut out = Vec::new();
        for piece in file.chunks(feed.max(1)) {
            out.extend(decryptor.push(piece)?);
        }
        out.extend(decryptor.finish()?);
        Ok(out)
    }

    #[test]
    fn round_trips_every_size_and_feed() {
        let (_, tenant, backup, key) = setup();
        for size in [0, 1, 63, 64, 65, 128, 129, 1000] {
            let data: Vec<u8> = (0..size).map(|i| (i * 7 % 251) as u8).collect();
            for feed in [1, 7, 64, 65, 4096] {
                let file = encrypt(&key, tenant, backup, &data, feed);
                assert_eq!(&file[..16], MAGIC);
                for read_feed in [1, 13, 80, 4096] {
                    assert_eq!(
                        decrypt(&key, tenant, backup, &file, read_feed).unwrap(),
                        data,
                        "size {size} feed {feed}/{read_feed}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_damaged_truncated_or_moved_backup_fails() {
        let (secrets, tenant, backup, key) = setup();
        let data = vec![42_u8; 300];
        let file = encrypt(&key, tenant, backup, &data, 300);

        // Truncated at a chunk boundary: no chunk is marked last.
        let boundary = HEADER_LEN + 2 * (64 + TAG_LEN);
        assert!(decrypt(&key, tenant, backup, &file[..boundary], 4096).is_err());
        assert!(decrypt(&key, tenant, backup, &file[..file.len() - 1], 4096).is_err());
        assert!(decrypt(&key, tenant, backup, &file[..HEADER_LEN], 4096).is_err());

        let mut flipped = file.clone();
        flipped[HEADER_LEN + 3] ^= 1;
        assert!(decrypt(&key, tenant, backup, &flipped, 4096).is_err());

        // Two chunks swapped.
        let mut swapped = file.clone();
        let (a, b) = (HEADER_LEN, HEADER_LEN + 64 + TAG_LEN);
        let first = swapped[a..b].to_vec();
        let second = swapped[b..b + 64 + TAG_LEN].to_vec();
        swapped[a..b].copy_from_slice(&second);
        swapped[b..b + 64 + TAG_LEN].copy_from_slice(&first);
        assert!(decrypt(&key, tenant, backup, &swapped, 4096).is_err());

        // Another tenant's or another backup's slot.
        assert!(decrypt(&key, Uuid::now_v7(), backup, &file, 4096).is_err());
        assert!(decrypt(&key, tenant, Uuid::now_v7(), &file, 4096).is_err());
        // The sealed key only opens for its own tenant and backup.
        assert!(DataKey::open(&secrets, tenant, backup, &key.sealed).is_ok());
        assert!(DataKey::open(&secrets, Uuid::now_v7(), backup, &key.sealed).is_err());
        assert!(DataKey::open(&secrets, tenant, Uuid::now_v7(), &key.sealed).is_err());

        let mut not_a_backup = file.clone();
        not_a_backup[0] = b'X';
        assert!(decrypt(&key, tenant, backup, &not_a_backup, 4096).is_err());
    }

    #[test]
    fn storage_keys_are_only_those_the_store_makes() {
        let store = BackupStore::new("/backups");
        let key = BackupStore::storage_key(Uuid::now_v7(), Uuid::now_v7());
        assert!(store.path(&key).is_ok());
        assert!(BackupStore::configure(None, None).is_none());
        for bad in [
            "../etc/passwd",
            "/abs/x.smbk",
            "0123456789abcdef0123456789abcdef/../x.smbk",
            "0123456789abcdef0123456789abcdef/0123456789abcdef0123456789abcdef.tar",
            "",
        ] {
            assert!(store.path(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn the_store_writes_verifies_reads_and_removes() {
        let (secrets, tenant, backup, key) = setup();
        let root =
            std::env::temp_dir().join(format!("starmail-backup-{}", Uuid::now_v7().simple()));
        let store = BackupStore::new(&root);
        store.check_writable().await.unwrap();
        let data: Vec<u8> = (0..(CHUNK * 2 + 17)).map(|i| (i % 253) as u8).collect();
        let mut writer = store.create(&key, tenant, backup).await.unwrap();
        for piece in data.chunks(100_000) {
            writer.write(piece).await.unwrap();
        }
        let stored = writer.commit().await.unwrap();
        assert_eq!(stored.plaintext_bytes, data.len() as i64);
        assert_eq!(stored.location, Location::Local);
        assert!(
            store
                .stage(Location::Local, &stored.storage_key, &"0".repeat(64))
                .await
                .unwrap()
                .is_none(),
            "a different digest is refused"
        );
        let staged = store
            .stage(Location::Local, &stored.storage_key, &stored.sha256)
            .await
            .unwrap()
            .expect("the digest matches");

        let reopened = DataKey::open(&secrets, tenant, backup, &key.sealed).unwrap();
        let mut reader = store
            .open(&staged, &reopened, tenant, backup)
            .await
            .unwrap();
        let mut read = Vec::new();
        while let Some(block) = reader.next_block().await.unwrap() {
            read.extend(block);
        }
        assert_eq!(read, data);
        staged.discard().await;
        assert!(
            root.join(&stored.storage_key).is_file(),
            "a local file is used in place"
        );
        assert!(matches!(
            store.remove(Location::S3, &stored.storage_key).await,
            Err(BackupError::NotConfigured)
        ));

        // A tenant directory stays while it holds a backup, and goes with
        // the last one.
        let second = Uuid::now_v7();
        let other_key = DataKey::generate(&secrets, tenant, second).unwrap();
        let mut writer = store.create(&other_key, tenant, second).await.unwrap();
        writer.write(b"x").await.unwrap();
        let other = writer.commit().await.unwrap();
        let directory = root.join(tenant.simple().to_string());
        store
            .remove(Location::Local, &stored.storage_key)
            .await
            .unwrap();
        store
            .remove(Location::Local, &stored.storage_key)
            .await
            .unwrap();
        assert!(
            store
                .stage(Location::Local, &stored.storage_key, &stored.sha256)
                .await
                .is_err()
        );
        assert!(directory.is_dir(), "still holds a backup");
        store
            .remove(Location::Local, &other.storage_key)
            .await
            .unwrap();
        assert!(!directory.exists(), "the empty tenant directory is removed");
        // A later backup of the tenant creates it again.
        let third = Uuid::now_v7();
        let third_key = DataKey::generate(&secrets, tenant, third).unwrap();
        let mut writer = store.create(&third_key, tenant, third).await.unwrap();
        writer.write(b"y").await.unwrap();
        writer.commit().await.unwrap();
        assert!(directory.is_dir());
        let _ = tokio::fs::remove_dir_all(&root).await;
    }
}
