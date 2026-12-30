use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use bollard::{
    Docker,
    errors::Error as DockerError,
    models::{
        ContainerCreateBody, ContainerInspectResponse, HealthStatusEnum, HostConfig,
        HostConfigLogConfig, Ipam, IpamConfig, NetworkConnectRequest, NetworkCreateRequest,
        NetworkDisconnectRequest, PortBinding, RestartPolicy, RestartPolicyNameEnum,
        VolumeCreateRequest,
    },
    query_parameters::{
        CreateContainerOptionsBuilder, CreateImageOptionsBuilder,
        DownloadFromContainerOptionsBuilder, InspectContainerOptions, InspectImageOptions,
        InspectNetworkOptions, LogsOptionsBuilder, RemoveContainerOptionsBuilder,
        RemoveVolumeOptionsBuilder, RestartContainerOptionsBuilder, StartContainerOptions,
        StopContainerOptionsBuilder, UploadToContainerOptionsBuilder, WaitContainerOptions,
    },
};
use futures_util::TryStreamExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    cell_admin::ONLINE_BACKUP_DIR,
    cellcrypt::{CellCryptClient, Owner},
    config::{CellAccess, CellPublicUrl, DockerProvisionerConfig, ProvisionerMode},
};

const MANAGED_LABEL: &str = "com.starmail.managed";
const TENANT_LABEL: &str = "com.starmail.tenant-id";
const SPEC_LABEL: &str = "com.starmail.spec-hash";
const ADMIN_PORT: &str = "8080/tcp";
/// Username of the per-tenant administrator injected through
/// `STALWART_RECOVERY_ADMIN`. Its secret is generated, sealed and rotated by
/// the control plane and never leaves the worker except towards the cell.
pub const CELL_ADMIN_USER: &str = "starmail-admin";
/// Where the restore helper receives an online backup: a directory of the
/// image (an upload needs an existing one), in the helper's own layer.
const RESTORE_SOURCE_DIR: &str = "/var/tmp";

/// What a backup archive holds, and so how it is restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    /// The tar of the whole data volume, copied with the cell stopped.
    Volume,
    /// The tar of a Stalwart store backup directory, taken online.
    StalwartBackup,
}

impl ArchiveFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Volume => "volume",
            Self::StalwartBackup => "stalwart",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "volume" => Some(Self::Volume),
            "stalwart" => Some(Self::StalwartBackup),
            _ => None,
        }
    }
}

/// `backup-<UTC time>[-n]`, as Stalwart names its backups.
fn valid_backup_name(name: &str) -> bool {
    name.strip_prefix("backup-").is_some_and(|rest| {
        !rest.is_empty()
            && rest.len() <= 40
            && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}
const STALWART_UID: u64 = 2000;
/// Persistent data-store settings. Without this file Stalwart boots into its
/// bootstrap mode with an ephemeral store, losing all data on restart.
/// The data volume's mount point. Its archive is taken of `<path>/.`, so
/// entries are relative (`./data/...`) and unpack into the volume itself:
/// Docker refuses to unpack into the read-only root filesystem around it.
const DATA_PATH: &str = "/var/lib/stalwart";
const DATA_ARCHIVE_PATH: &str = "/var/lib/stalwart/.";
const DATA_STORE_CONFIG: &str = r#"{"@type":"RocksDb","path":"/var/lib/stalwart/data"}"#;

#[derive(Clone)]
pub enum Provisioner {
    Disabled,
    Mock,
    Docker(Arc<DockerProvisioner>),
}

impl Provisioner {
    pub fn from_config(
        mode: ProvisionerMode,
        docker_config: &DockerProvisionerConfig,
    ) -> Result<Self, ProvisionerError> {
        match mode {
            ProvisionerMode::Disabled => Ok(Self::Disabled),
            ProvisionerMode::Mock => Ok(Self::Mock),
            ProvisionerMode::Docker => Ok(Self::Docker(Arc::new(DockerProvisioner::connect(
                docker_config.clone(),
            )?))),
        }
    }

    pub async fn check_ready(&self) -> Result<(), ProvisionerError> {
        if let Self::Docker(provisioner) = self {
            provisioner.docker.ping().await?;
        }
        Ok(())
    }

    /// The resolvers this host's cells use (`STARMAIL_TENANT_DNS`), as
    /// reported with the host's check-in; `None` without Docker.
    pub fn cell_resolvers(&self) -> Option<Vec<String>> {
        match self {
            Self::Docker(provisioner) => Some(
                provisioner
                    .config
                    .tenant_dns
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            ),
            Self::Mock | Self::Disabled => None,
        }
    }

    pub fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }

    /// The image new cells are pinned to (`mock` without Docker).
    pub fn default_image(&self) -> &str {
        match self {
            Self::Docker(provisioner) => provisioner.default_image(),
            Self::Mock | Self::Disabled => MOCK_IMAGE,
        }
    }
}

/// The image a mock cell is pinned to until an upgrade moves it.
pub const MOCK_IMAGE: &str = "mock";

pub struct DockerProvisioner {
    docker: Docker,
    config: DockerProvisionerConfig,
    /// Encrypts data volumes (`STARMAIL_CELL_ENCRYPTION=luks`).
    crypt: Option<CellCryptClient>,
}

/// A tenant's data volume key (`cellcrypt::KEY_PURPOSE`).
pub type VolumeKey = [u8; 32];

/// The cell's user owns a new encrypted filesystem.
const CELL_OWNER: Owner = Owner {
    uid: STALWART_UID as u32,
    gid: STALWART_UID as u32,
};

#[derive(Debug, Clone)]
pub struct CellRuntime {
    pub hostname: String,
    pub metadata: Value,
}

#[derive(Debug)]
struct ResourceNames {
    container: String,
    network: String,
    config_volume: String,
    data_volume: String,
}

impl DockerProvisioner {
    fn connect(config: DockerProvisionerConfig) -> Result<Self, ProvisionerError> {
        let crypt = config
            .cell_crypt
            .clone()
            .map(CellCryptClient::new)
            .transpose()?;
        Ok(Self {
            docker: Docker::connect_with_defaults()?,
            config,
            crypt,
        })
    }

    /// Create or update the tenant's cell so it runs `image` with the
    /// current specification, and start it. A container that differs (a new
    /// image, limits or credential) is recreated; the volumes keep the data.
    pub async fn ensure_tenant(
        &self,
        tenant_id: Uuid,
        slug: &str,
        admin_secret: &str,
        image: &str,
        volume_key: Option<&VolumeKey>,
    ) -> Result<CellRuntime, ProvisionerError> {
        let names = self.names(tenant_id);
        let labels = resource_labels(tenant_id);

        self.ensure_image(image).await?;
        self.move_network_into_pool(&names, tenant_id).await?;
        self.ensure_network(&names.network, tenant_id, &labels)
            .await?;
        self.ensure_volume(&names.config_volume, tenant_id, &labels)
            .await?;
        self.ensure_volume(&names.data_volume, tenant_id, &labels)
            .await?;

        let public_url = self.config.public_url.templated(slug, tenant_id);
        let spec_hash = self.spec_hash(&names, image, admin_secret, public_url.as_deref());
        // Development: the port Docker published before, kept across a recreate.
        let mut host_port = None;
        let recreate = match self.inspect_container(&names.container).await? {
            Some(container) => {
                host_port = published_port(&container);
                verify_owned(
                    &names.container,
                    container
                        .config
                        .as_ref()
                        .and_then(|config| config.labels.as_ref()),
                    tenant_id,
                )?;
                let observed_spec = container
                    .config
                    .as_ref()
                    .and_then(|config| config.labels.as_ref())
                    .and_then(|labels| labels.get(SPEC_LABEL));
                let recreate = observed_spec != Some(&spec_hash);
                if recreate {
                    self.stop_if_running(&names.container).await?;
                    self.docker
                        .remove_container(
                            &names.container,
                            Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                        )
                        .await?;
                }
                recreate
            }
            None => true,
        };
        // An encrypted volume is opened (created, or after a host reboot)
        // with the cell stopped, never under a running one.
        if let Some(crypt) = &self.crypt {
            let key = volume_key.ok_or(ProvisionerError::VolumeKeyMissing)?;
            if !crypt.state(&names.data_volume).await?.mounted {
                self.stop_if_running(&names.container).await?;
            }
            crypt
                .open(&names.data_volume, key, CELL_OWNER, true, false)
                .await?;
        }

        let published =
            self.config.public_url == CellPublicUrl::Published && self.config.publish_admin_port;
        if recreate {
            let url = if published {
                host_port.as_deref().map(|port| self.published_url(port))
            } else {
                public_url.clone()
            };
            self.create_container(
                &names,
                image,
                tenant_id,
                &spec_hash,
                admin_secret,
                host_port.as_deref(),
                url.as_deref(),
            )
            .await?;
            self.write_data_store_config(&names.container).await?;
        }
        let mut container = self.start_until_ready(&names).await?;
        // Development: the cell's address is the port Docker published, only
        // known once it started. A cell that does not know it yet is created
        // again on that same port, telling it (the volumes keep its data).
        if published && let Some(port) = published_port(&container) {
            let url = self.published_url(&port);
            if container_env(&container, "STALWART_PUBLIC_URL") != Some(url.as_str()) {
                self.stop_if_running(&names.container).await?;
                self.docker
                    .remove_container(
                        &names.container,
                        Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                    )
                    .await?;
                self.create_container(
                    &names,
                    image,
                    tenant_id,
                    &spec_hash,
                    admin_secret,
                    Some(&port),
                    Some(&url),
                )
                .await?;
                self.write_data_store_config(&names.container).await?;
                container = self.start_until_ready(&names).await?;
            }
        }
        let mut runtime = self.runtime(&names, image, container, &spec_hash)?;
        if self.crypt.is_some() {
            runtime.metadata["volumeEncryption"] = serde_json::json!("luks2");
        }
        Ok(runtime)
    }

    /// Whether data volumes are encrypted (a volume key is needed).
    pub fn encrypts_volumes(&self) -> bool {
        self.crypt.is_some()
    }

    /// The tenant's data volume name.
    pub fn data_volume(&self, tenant_id: Uuid) -> String {
        self.names(tenant_id).data_volume
    }

    /// Whether this host holds an encrypted image of the tenant's data
    /// volume.
    pub async fn has_encrypted_volume(&self, tenant_id: Uuid) -> Result<bool, ProvisionerError> {
        match &self.crypt {
            Some(crypt) => Ok(crypt
                .state(&self.names(tenant_id).data_volume)
                .await?
                .encrypted),
            None => Ok(false),
        }
    }

    /// The encrypted data volumes and whether each is mounted; `None`
    /// without encryption.
    pub async fn volume_states(
        &self,
    ) -> Result<
        Option<std::collections::BTreeMap<String, crate::cellcrypt::VolumeState>>,
        ProvisionerError,
    > {
        match &self.crypt {
            Some(crypt) => Ok(Some(crypt.list().await?)),
            None => Ok(None),
        }
    }

    /// Opens the tenant's encrypted data volume if it is not (after a host
    /// reboot), for work on a stopped cell such as an offline backup. The
    /// cell must be stopped.
    pub async fn open_volume(
        &self,
        tenant_id: Uuid,
        volume_key: Option<&VolumeKey>,
    ) -> Result<(), ProvisionerError> {
        let Some(crypt) = &self.crypt else {
            return Ok(());
        };
        let key = volume_key.ok_or(ProvisionerError::VolumeKeyMissing)?;
        let names = self.names(tenant_id);
        crypt
            .open(&names.data_volume, key, CELL_OWNER, true, false)
            .await?;
        Ok(())
    }

    async fn start_until_ready(
        &self,
        names: &ResourceNames,
    ) -> Result<ContainerInspectResponse, ProvisionerError> {
        self.docker
            .start_container(&names.container, None::<StartContainerOptions>)
            .await?;
        if self.config.cell_access == CellAccess::Network {
            self.attach_self(&names.network).await?;
        }
        self.wait_until_ready(&names.container).await
    }

    fn published_url(&self, port: &str) -> String {
        format!("http://{}:{port}", self.config.host_ip)
    }

    /// Base URL the worker uses to reach the cell management API.
    pub fn admin_endpoint(&self, runtime_metadata: &Value) -> Option<String> {
        let key = match self.config.cell_access {
            CellAccess::Published => "managementUrl",
            CellAccess::Network => "internalAdminUrl",
        };
        runtime_metadata
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    /// Removes every Docker resource owned by the tenant. Resources that are
    /// already absent are skipped; resources not owned by the tenant abort the
    /// operation so a naming collision can never destroy foreign data.
    pub async fn destroy_tenant(&self, tenant_id: Uuid) -> Result<(), ProvisionerError> {
        let names = self.names(tenant_id);
        if let Some(container) = self.inspect_container(&names.container).await? {
            verify_owned(
                &names.container,
                container
                    .config
                    .as_ref()
                    .and_then(|config| config.labels.as_ref()),
                tenant_id,
            )?;
            self.docker
                .remove_container(
                    &names.container,
                    Some(
                        RemoveContainerOptionsBuilder::default()
                            .force(true)
                            .v(false)
                            .build(),
                    ),
                )
                .await
                .or_else(ignore_not_found)?;
        }

        match self
            .docker
            .inspect_network(&names.network, None::<InspectNetworkOptions>)
            .await
        {
            Ok(network) => {
                verify_owned(&names.network, network.labels.as_ref(), tenant_id)?;
                self.detach_all(&names.network).await?;
                self.docker
                    .remove_network(&names.network)
                    .await
                    .or_else(ignore_not_found)?;
            }
            Err(error) if is_not_found(&error) => {}
            Err(error) => return Err(error.into()),
        }

        for volume in [&names.config_volume, &names.data_volume] {
            match self.docker.inspect_volume(volume).await {
                Ok(found) => {
                    verify_owned(volume, Some(&found.labels), tenant_id)?;
                    // Unmount, then erase the image's key slots and delete
                    // it: the data cannot be recovered after this.
                    if volume == &names.data_volume
                        && let Some(crypt) = &self.crypt
                    {
                        crypt.destroy(volume).await?;
                    }
                    self.docker
                        .remove_volume(
                            volume,
                            Some(RemoveVolumeOptionsBuilder::default().force(false).build()),
                        )
                        .await
                        .or_else(ignore_not_found)?;
                }
                Err(error) if is_not_found(&error) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    async fn write_data_store_config(&self, container: &str) -> Result<(), ProvisionerError> {
        let archive = single_file_tar(
            "config.json",
            DATA_STORE_CONFIG.as_bytes(),
            0o600,
            STALWART_UID,
        );
        self.docker
            .upload_to_container(
                container,
                Some(
                    UploadToContainerOptionsBuilder::default()
                        .path("/etc/stalwart")
                        .build(),
                ),
                bollard::body_full(bytes::Bytes::from(archive)),
            )
            .await?;
        Ok(())
    }

    async fn attach_self(&self, network: &str) -> Result<(), ProvisionerError> {
        let container = self
            .config
            .self_container
            .as_deref()
            .ok_or(ProvisionerError::SelfContainerUnknown)?;
        self.attach(container, network).await
    }

    async fn attach(&self, container: &str, network: &str) -> Result<(), ProvisionerError> {
        let attached = self
            .inspect_container(container)
            .await?
            .and_then(|inspect| inspect.network_settings)
            .and_then(|settings| settings.networks)
            .is_some_and(|networks| networks.contains_key(network));
        if !attached {
            self.docker
                .connect_network(
                    network,
                    NetworkConnectRequest {
                        container: container.to_owned(),
                        endpoint_config: None,
                    },
                )
                .await?;
        }
        Ok(())
    }

    async fn detach_self(&self, network: &str) -> Result<(), ProvisionerError> {
        let Some(container) = self.config.self_container.as_deref() else {
            return Ok(());
        };
        self.detach(container, network).await
    }

    /// Detaches every container still on a tenant network (this worker,
    /// the other worker replicas, the mail edge) so that it can be removed.
    async fn detach_all(&self, network: &str) -> Result<(), ProvisionerError> {
        self.detach_self(network).await?;
        if let Some(edge) = self.config.edge_container.as_deref() {
            self.detach(edge, network).await?;
        }
        let attached = match self
            .docker
            .inspect_network(network, None::<InspectNetworkOptions>)
            .await
        {
            Ok(inspect) => inspect.containers.unwrap_or_default(),
            Err(error) if is_not_found(&error) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        for endpoint in attached.into_values() {
            if let Some(name) = endpoint.name {
                self.detach(&name, network).await?;
            }
        }
        Ok(())
    }

    async fn detach(&self, container: &str, network: &str) -> Result<(), ProvisionerError> {
        let result = self
            .docker
            .disconnect_network(
                network,
                NetworkDisconnectRequest {
                    container: container.to_owned(),
                    force: Some(true),
                },
            )
            .await;
        match result {
            Err(error) if !is_already_detached(&error) && !is_not_found(&error) => {
                Err(error.into())
            }
            _ => Ok(()),
        }
    }

    /// Joins this worker to the tenant's network when it reaches cells
    /// there. Cells keep running when the worker container is recreated,
    /// and the new container starts on none of their networks; without this
    /// every cell-admin job would fail until the cell is started again.
    pub async fn reach_cell(&self, tenant_id: Uuid) -> Result<(), ProvisionerError> {
        if self.config.cell_access != CellAccess::Network {
            return Ok(());
        }
        let names = self.names(tenant_id);
        let network = self
            .docker
            .inspect_network(&names.network, None::<InspectNetworkOptions>)
            .await?;
        verify_owned(&names.network, network.labels.as_ref(), tenant_id)?;
        self.attach_self(&names.network).await
    }

    /// Attach the mail edge to the tenant's network (it is detached when
    /// the edge container is recreated) and return the network's subnets,
    /// the addresses the cell trusts PROXY protocol headers from on its
    /// SMTP port. `None` without a mail edge.
    pub async fn attach_edge(
        &self,
        tenant_id: Uuid,
    ) -> Result<Option<Vec<String>>, ProvisionerError> {
        let Some(edge) = self.config.edge_container.as_deref() else {
            return Ok(None);
        };
        let names = self.names(tenant_id);
        let network = self
            .docker
            .inspect_network(&names.network, None::<InspectNetworkOptions>)
            .await?;
        verify_owned(&names.network, network.labels.as_ref(), tenant_id)?;
        // A missing or stopped edge does not hold the cell back: the
        // periodic collection attaches it again later.
        if let Err(error) = self.attach(edge, &names.network).await {
            tracing::warn!(%tenant_id, edge, %error, "attaching the mail edge failed");
        }
        let subnets: Vec<String> = network
            .ipam
            .and_then(|ipam| ipam.config)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|config| config.subnet)
            .filter(|subnet| valid_subnet(subnet))
            .collect();
        if subnets.is_empty() {
            return Err(ProvisionerError::InvalidResponse(names.network));
        }
        Ok(Some(subnets))
    }

    /// Restart the tenant's container (so the cell rereads settings it only
    /// loads at start) and wait until it is healthy again.
    pub async fn restart_tenant(&self, tenant_id: Uuid) -> Result<(), ProvisionerError> {
        let names = self.names(tenant_id);
        let Some(container) = self.inspect_container(&names.container).await? else {
            return Err(ProvisionerError::ContainerMissing(names.container));
        };
        verify_owned(
            &names.container,
            container
                .config
                .as_ref()
                .and_then(|config| config.labels.as_ref()),
            tenant_id,
        )?;
        self.docker
            .restart_container(
                &names.container,
                Some(RestartContainerOptionsBuilder::default().t(30).build()),
            )
            .await?;
        self.wait_until_ready(&names.container).await?;
        Ok(())
    }

    pub async fn stop_tenant(&self, tenant_id: Uuid) -> Result<(), ProvisionerError> {
        let names = self.names(tenant_id);
        let Some(container) = self.inspect_container(&names.container).await? else {
            return Err(ProvisionerError::ContainerMissing(names.container));
        };
        verify_owned(
            &names.container,
            container
                .config
                .as_ref()
                .and_then(|config| config.labels.as_ref()),
            tenant_id,
        )?;
        self.stop_if_running(&names.container).await
    }

    /// The cell image, recorded with each backup.
    /// The image of cells created from now on (`STARMAIL_DOCKER_IMAGE`);
    /// an existing cell runs the image it is pinned to.
    pub fn default_image(&self) -> &str {
        &self.config.image
    }

    /// The tenant's container, checked to be the tenant's own.
    async fn owned_container(
        &self,
        tenant_id: Uuid,
    ) -> Result<(ResourceNames, ContainerInspectResponse), ProvisionerError> {
        let names = self.names(tenant_id);
        let Some(container) = self.inspect_container(&names.container).await? else {
            return Err(ProvisionerError::ContainerMissing(names.container));
        };
        verify_owned(
            &names.container,
            container
                .config
                .as_ref()
                .and_then(|config| config.labels.as_ref()),
            tenant_id,
        )?;
        Ok((names, container))
    }

    /// Start a stopped cell again and wait until it is healthy.
    pub async fn start_tenant(&self, tenant_id: Uuid) -> Result<(), ProvisionerError> {
        let (names, _) = self.owned_container(tenant_id).await?;
        self.start_until_ready(&names).await?;
        Ok(())
    }

    /// The tar archive of the cell's data volume (`./...`). The cell
    /// must be stopped (see `stop_tenant`): the store is copied file by
    /// file, which is only consistent while nothing writes to it.
    pub async fn data_archive(
        &self,
        tenant_id: Uuid,
    ) -> Result<
        impl futures_util::Stream<Item = Result<bytes::Bytes, DockerError>> + use<>,
        ProvisionerError,
    > {
        let (names, container) = self.owned_container(tenant_id).await?;
        if container
            .state
            .as_ref()
            .and_then(|state| state.running)
            .unwrap_or(false)
        {
            return Err(ProvisionerError::ContainerRunning(names.container));
        }
        Ok(self.docker.download_from_container(
            &names.container,
            Some(
                DownloadFromContainerOptionsBuilder::default()
                    .path(DATA_ARCHIVE_PATH)
                    .build(),
            ),
        ))
    }

    /// Run a command in the tenant's running container, returning its exit
    /// code and (bounded) output.
    async fn exec(&self, container: &str, cmd: &[&str]) -> Result<(i64, String), ProvisionerError> {
        let created = self
            .docker
            .create_exec(
                container,
                bollard::exec::CreateExecOptions {
                    cmd: Some(cmd.iter().map(|part| (*part).to_owned()).collect()),
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    ..Default::default()
                },
            )
            .await?;
        let mut output = String::new();
        if let bollard::exec::StartExecResults::Attached {
            output: mut stream, ..
        } = self.docker.start_exec(&created.id, None).await?
        {
            while let Some(chunk) = stream.try_next().await? {
                if output.len() < 64 * 1024 {
                    output.push_str(&chunk.to_string());
                }
            }
        }
        let inspected = self.docker.inspect_exec(&created.id).await?;
        Ok((inspected.exit_code.unwrap_or(-1), output))
    }

    /// Whether the tenant's container is running (an online backup needs
    /// it; a stopped cell is copied offline instead).
    pub async fn is_running(&self, tenant_id: Uuid) -> Result<bool, ProvisionerError> {
        let (_, container) = self.owned_container(tenant_id).await?;
        Ok(container
            .state
            .as_ref()
            .and_then(|state| state.running)
            .unwrap_or(false))
    }

    /// Remove the online backup directory from the running cell (before a
    /// backup, so only one is ever there, and after copying it out).
    pub async fn clear_online_backup(&self, tenant_id: Uuid) -> Result<(), ProvisionerError> {
        let (names, _) = self.owned_container(tenant_id).await?;
        let (code, output) = self
            .exec(&names.container, &["rm", "-rf", "--", ONLINE_BACKUP_DIR])
            .await?;
        if code != 0 {
            return Err(ProvisionerError::ContainerFailed {
                name: names.container,
                status: "exec".to_owned(),
                exit_code: Some(code),
                detail: output.chars().take(500).collect(),
            });
        }
        Ok(())
    }

    /// The tar archive of the cell's finished online backup directory
    /// (`.starmail-backup/backup-<time>/...`), checked to hold exactly one
    /// backup with its manifest, which Stalwart writes last.
    pub async fn online_backup_archive(
        &self,
        tenant_id: Uuid,
    ) -> Result<
        impl futures_util::Stream<Item = Result<bytes::Bytes, DockerError>> + use<>,
        ProvisionerError,
    > {
        let (names, _) = self.owned_container(tenant_id).await?;
        let (code, output) = self
            .exec(
                &names.container,
                &[
                    "sh",
                    "-c",
                    "cd \"$1\" && for d in backup-*; do [ -f \"$d/manifest.json\" ] && echo \"$d\"; done",
                    "sh",
                    ONLINE_BACKUP_DIR,
                ],
            )
            .await?;
        let found: Vec<&str> = output
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        if code != 0 || found.len() != 1 || !valid_backup_name(found[0]) {
            return Err(ProvisionerError::ContainerFailed {
                name: names.container,
                status: "online backup".to_owned(),
                exit_code: Some(code),
                detail: format!("expected one finished backup, found {found:?}"),
            });
        }
        Ok(self.docker.download_from_container(
            &names.container,
            Some(
                DownloadFromContainerOptionsBuilder::default()
                    .path(ONLINE_BACKUP_DIR)
                    .build(),
            ),
        ))
    }

    /// Replace the cell's data with `archive` (as `data_archive` made it):
    /// the container and the data volume are removed, then created empty
    /// and filled, so nothing of the current data survives (a store file
    /// the archive lacks could otherwise be replayed into it). The cell is
    /// left stopped; `ensure_tenant` starts it. In development it keeps the
    /// host port it had, so its address does not change.
    ///
    /// An online backup (`ArchiveFormat::StalwartBackup`) is not unpacked
    /// into the volume: a one-off container of the cell image, without
    /// network, runs Stalwart's own offline restore into the empty volume.
    #[allow(clippy::too_many_arguments)]
    pub async fn replace_data(
        &self,
        tenant_id: Uuid,
        slug: &str,
        admin_secret: &str,
        image: &str,
        volume_key: Option<&VolumeKey>,
        format: ArchiveFormat,
        archive: impl futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static,
    ) -> Result<(), ProvisionerError> {
        let names = self.names(tenant_id);
        let labels = resource_labels(tenant_id);
        let mut host_port = None;
        if let Some(container) = self.inspect_container(&names.container).await? {
            verify_owned(
                &names.container,
                container
                    .config
                    .as_ref()
                    .and_then(|config| config.labels.as_ref()),
                tenant_id,
            )?;
            host_port = published_port(&container);
            self.stop_if_running(&names.container).await?;
            self.docker
                .remove_container(
                    &names.container,
                    Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                )
                .await
                .or_else(ignore_not_found)?;
        }
        match self.docker.inspect_volume(&names.data_volume).await {
            Ok(found) => {
                verify_owned(&names.data_volume, Some(&found.labels), tenant_id)?;
                // The old data's image goes with it.
                if let Some(crypt) = &self.crypt {
                    crypt.destroy(&names.data_volume).await?;
                }
                self.docker
                    .remove_volume(
                        &names.data_volume,
                        Some(RemoveVolumeOptionsBuilder::default().force(false).build()),
                    )
                    .await
                    .or_else(ignore_not_found)?;
            }
            Err(error) if is_not_found(&error) => {}
            Err(error) => return Err(error.into()),
        }

        self.ensure_image(image).await?;
        self.ensure_network(&names.network, tenant_id, &labels)
            .await?;
        self.ensure_volume(&names.config_volume, tenant_id, &labels)
            .await?;
        self.ensure_volume(&names.data_volume, tenant_id, &labels)
            .await?;
        if let Some(crypt) = &self.crypt {
            let key = volume_key.ok_or(ProvisionerError::VolumeKeyMissing)?;
            crypt
                .open(&names.data_volume, key, CELL_OWNER, false, true)
                .await?;
        }
        let public_url = self.config.public_url.templated(slug, tenant_id);
        let spec_hash = self.spec_hash(&names, image, admin_secret, public_url.as_deref());
        let published =
            self.config.public_url == CellPublicUrl::Published && self.config.publish_admin_port;
        let url = if published {
            host_port.as_deref().map(|port| self.published_url(port))
        } else {
            public_url
        };
        self.create_container(
            &names,
            image,
            tenant_id,
            &spec_hash,
            admin_secret,
            host_port.as_deref(),
            url.as_deref(),
        )
        .await?;
        self.write_data_store_config(&names.container).await?;
        match format {
            ArchiveFormat::Volume => {
                self.docker
                    .upload_to_container(
                        &names.container,
                        Some(
                            UploadToContainerOptionsBuilder::default()
                                .path(DATA_PATH)
                                .build(),
                        ),
                        bollard::body_try_stream(archive),
                    )
                    .await?;
            }
            ArchiveFormat::StalwartBackup => {
                self.restore_store_backup(&names, tenant_id, image, archive)
                    .await?;
            }
        }
        Ok(())
    }

    async fn ensure_image(&self, image: &str) -> Result<(), ProvisionerError> {
        match self
            .docker
            .inspect_image(image, None::<InspectImageOptions>)
            .await
        {
            Ok(_) => Ok(()),
            Err(error) if is_not_found(&error) && self.config.pull_missing_image => {
                let options = CreateImageOptionsBuilder::default()
                    .from_image(image)
                    .build();
                self.docker
                    .create_image(Some(options), None, None)
                    .try_collect::<Vec<_>>()
                    .await?;
                Ok(())
            }
            Err(error) if is_not_found(&error) => {
                Err(ProvisionerError::ImageMissing(image.to_owned()))
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn ensure_network(
        &self,
        name: &str,
        tenant_id: Uuid,
        labels: &HashMap<String, String>,
    ) -> Result<(), ProvisionerError> {
        match self
            .docker
            .inspect_network(name, None::<InspectNetworkOptions>)
            .await
        {
            Ok(network) => verify_owned(name, network.labels.as_ref(), tenant_id),
            Err(error) if is_not_found(&error) => {
                self.create_network(name, tenant_id, labels).await
            }
            Err(error) => Err(error.into()),
        }
    }

    /// Creates the tenant's network, on a free /28 of the pool when one is
    /// configured: the search starts at a slot spread by tenant id and moves
    /// on while Docker reports the subnet as taken.
    async fn create_network(
        &self,
        name: &str,
        tenant_id: Uuid,
        labels: &HashMap<String, String>,
    ) -> Result<(), ProvisionerError> {
        let request = |subnet: Option<String>| NetworkCreateRequest {
            name: name.to_owned(),
            driver: Some("bridge".to_owned()),
            labels: Some(labels.clone()),
            ipam: subnet.map(|subnet| Ipam {
                config: Some(vec![IpamConfig {
                    subnet: Some(subnet),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let Some(pool) = self.config.tenant_subnets else {
            self.docker.create_network(request(None)).await?;
            return Ok(());
        };
        const ATTEMPTS: u32 = 64;
        let first = pool.first_slot(tenant_id);
        for attempt in 0..ATTEMPTS.min(pool.slots()) {
            let subnet = pool.subnet(first.wrapping_add(attempt)).to_string();
            match self.docker.create_network(request(Some(subnet))).await {
                Ok(_) => return Ok(()),
                Err(error) if is_subnet_taken(&error) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(ProvisionerError::NoFreeSubnet)
    }

    /// A tenant network created before the pool was configured (or on
    /// another pool) is outside the guard's reach: it is removed, with the
    /// cell container (its volumes stay), so that it is created again inside
    /// the pool. The cell is down until it is recreated, moments later.
    async fn move_network_into_pool(
        &self,
        names: &ResourceNames,
        tenant_id: Uuid,
    ) -> Result<(), ProvisionerError> {
        let Some(pool) = self.config.tenant_subnets else {
            return Ok(());
        };
        let network = match self
            .docker
            .inspect_network(&names.network, None::<InspectNetworkOptions>)
            .await
        {
            Ok(network) => network,
            Err(error) if is_not_found(&error) => return Ok(()),
            Err(error) => return Err(error.into()),
        };
        verify_owned(&names.network, network.labels.as_ref(), tenant_id)?;
        let subnets: Vec<String> = network
            .ipam
            .and_then(|ipam| ipam.config)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|config| config.subnet)
            .collect();
        if !subnets.is_empty() && subnets.iter().all(|subnet| pool.contains(subnet)) {
            return Ok(());
        }
        tracing::info!(%tenant_id, network = names.network, ?subnets,
            "moving the tenant network into the guarded pool");
        if let Some(container) = self.inspect_container(&names.container).await? {
            verify_owned(
                &names.container,
                container
                    .config
                    .as_ref()
                    .and_then(|config| config.labels.as_ref()),
                tenant_id,
            )?;
            self.docker
                .remove_container(
                    &names.container,
                    Some(
                        RemoveContainerOptionsBuilder::default()
                            .force(true)
                            .v(false)
                            .build(),
                    ),
                )
                .await
                .or_else(ignore_not_found)?;
        }
        self.detach_all(&names.network).await?;
        self.docker
            .remove_network(&names.network)
            .await
            .or_else(ignore_not_found)?;
        Ok(())
    }

    async fn ensure_volume(
        &self,
        name: &str,
        tenant_id: Uuid,
        labels: &HashMap<String, String>,
    ) -> Result<(), ProvisionerError> {
        match self.docker.inspect_volume(name).await {
            Ok(volume) => verify_owned(name, Some(&volume.labels), tenant_id),
            Err(error) if is_not_found(&error) => {
                self.docker
                    .create_volume(VolumeCreateRequest {
                        name: Some(name.to_owned()),
                        labels: Some(labels.clone()),
                        ..Default::default()
                    })
                    .await?;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_container(
        &self,
        names: &ResourceNames,
        image: &str,
        tenant_id: Uuid,
        spec_hash: &str,
        admin_secret: &str,
        host_port: Option<&str>,
        public_url: Option<&str>,
    ) -> Result<(), ProvisionerError> {
        let mut labels = resource_labels(tenant_id);
        labels.insert(SPEC_LABEL.to_owned(), spec_hash.to_owned());
        let port_bindings = self.config.publish_admin_port.then(|| {
            HashMap::from([(
                ADMIN_PORT.to_owned(),
                Some(vec![PortBinding {
                    host_ip: Some(self.config.host_ip.clone()),
                    host_port: Some(host_port.unwrap_or_default().to_owned()),
                }]),
            )])
        });
        let log_config = HostConfigLogConfig {
            typ: Some("json-file".to_owned()),
            config: Some(HashMap::from([
                ("max-size".to_owned(), "10m".to_owned()),
                ("max-file".to_owned(), "3".to_owned()),
            ])),
        };
        let host_config = HostConfig {
            binds: Some(vec![
                format!("{}:/etc/stalwart:rw", names.config_volume),
                format!("{}:/var/lib/stalwart:rw", names.data_volume),
            ]),
            network_mode: Some(names.network.clone()),
            port_bindings,
            restart_policy: Some(RestartPolicy {
                name: Some(RestartPolicyNameEnum::UNLESS_STOPPED),
                maximum_retry_count: None,
            }),
            cap_drop: Some(vec!["ALL".to_owned()]),
            cap_add: Some(vec!["NET_BIND_SERVICE".to_owned()]),
            security_opt: Some(vec!["no-new-privileges:true".to_owned()]),
            readonly_rootfs: Some(true),
            tmpfs: Some(HashMap::from([(
                "/tmp".to_owned(),
                "rw,noexec,nosuid,size=67108864".to_owned(),
            )])),
            memory: Some(self.config.memory_bytes),
            nano_cpus: Some(self.config.nano_cpus),
            pids_limit: Some(self.config.pids_limit),
            init: Some(true),
            log_config: Some(log_config),
            // Docker's embedded DNS forwards to these from the cell's
            // network: the resolvers the guard lets DNS reach.
            dns: (!self.config.tenant_dns.is_empty()).then(|| {
                self.config
                    .tenant_dns
                    .iter()
                    .map(ToString::to_string)
                    .collect()
            }),
            ..Default::default()
        };
        self.docker
            .create_container(
                Some(
                    CreateContainerOptionsBuilder::default()
                        .name(&names.container)
                        .build(),
                ),
                ContainerCreateBody {
                    hostname: Some(names.container.clone()),
                    image: Some(image.to_owned()),
                    env: Some(
                        [
                            Some(format!(
                                "STALWART_HOSTNAME={}",
                                self.config
                                    .mail_hostname
                                    .as_deref()
                                    .unwrap_or(&names.container)
                            )),
                            Some(format!(
                                "STALWART_RECOVERY_ADMIN={CELL_ADMIN_USER}:{admin_secret}"
                            )),
                            public_url.map(|url| format!("STALWART_PUBLIC_URL={url}")),
                        ]
                        .into_iter()
                        .flatten()
                        .collect(),
                    ),
                    exposed_ports: Some(vec![ADMIN_PORT.to_owned()]),
                    labels: Some(labels),
                    stop_timeout: Some(30),
                    host_config: Some(host_config),
                    ..Default::default()
                },
            )
            .await?;
        Ok(())
    }

    /// Restore an online backup into the (empty) data volume with a
    /// one-off container: the archive goes into the container's own
    /// writable layer, which disappears with it, and Stalwart restores from
    /// there into the store path its configuration names.
    async fn restore_store_backup(
        &self,
        names: &ResourceNames,
        tenant_id: Uuid,
        image: &str,
        archive: impl futures_util::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static,
    ) -> Result<(), ProvisionerError> {
        let helper = format!("{}-restore", names.container);
        if let Some(existing) = self.inspect_container(&helper).await? {
            verify_owned(
                &helper,
                existing
                    .config
                    .as_ref()
                    .and_then(|config| config.labels.as_ref()),
                tenant_id,
            )?;
            self.docker
                .remove_container(
                    &helper,
                    Some(RemoveContainerOptionsBuilder::default().force(true).build()),
                )
                .await
                .or_else(ignore_not_found)?;
        }
        let host_config = HostConfig {
            binds: Some(vec![
                format!("{}:/etc/stalwart:ro", names.config_volume),
                format!("{}:/var/lib/stalwart:rw", names.data_volume),
            ]),
            network_mode: Some("none".to_owned()),
            cap_drop: Some(vec!["ALL".to_owned()]),
            // The binary carries this file capability; without it in the
            // bounding set, no-new-privileges refuses to run it.
            cap_add: Some(vec!["NET_BIND_SERVICE".to_owned()]),
            security_opt: Some(vec!["no-new-privileges:true".to_owned()]),
            memory: Some(self.config.memory_bytes),
            nano_cpus: Some(self.config.nano_cpus),
            pids_limit: Some(self.config.pids_limit),
            ..Default::default()
        };
        let source = format!("{RESTORE_SOURCE_DIR}/.starmail-backup");
        self.docker
            .create_container(
                Some(
                    CreateContainerOptionsBuilder::default()
                        .name(&helper)
                        .build(),
                ),
                ContainerCreateBody {
                    image: Some(image.to_owned()),
                    cmd: Some(vec![
                        "--config".to_owned(),
                        "/etc/stalwart/config.json".to_owned(),
                        "--restore-backup".to_owned(),
                        source,
                    ]),
                    labels: Some(resource_labels(tenant_id)),
                    host_config: Some(host_config),
                    ..Default::default()
                },
            )
            .await?;
        let result = async {
            self.docker
                .upload_to_container(
                    &helper,
                    Some(
                        UploadToContainerOptionsBuilder::default()
                            .path(RESTORE_SOURCE_DIR)
                            .build(),
                    ),
                    bollard::body_try_stream(archive),
                )
                .await?;
            self.docker
                .start_container(&helper, None::<StartContainerOptions>)
                .await?;
            let exit = self
                .docker
                .wait_container(&helper, None::<WaitContainerOptions>)
                .try_collect::<Vec<_>>()
                .await;
            let code = match exit {
                Ok(responses) => responses.last().map_or(-1, |response| response.status_code),
                Err(DockerError::DockerContainerWaitError { code, .. }) => code,
                Err(error) => return Err(error.into()),
            };
            if code != 0 {
                let logs: Vec<String> = self
                    .docker
                    .logs(
                        &helper,
                        Some(
                            LogsOptionsBuilder::default()
                                .stdout(true)
                                .stderr(true)
                                .tail("20")
                                .build(),
                        ),
                    )
                    .map_ok(|line| line.to_string())
                    .try_collect()
                    .await
                    .unwrap_or_default();
                return Err(ProvisionerError::ContainerFailed {
                    name: helper.clone(),
                    status: "restore".to_owned(),
                    exit_code: Some(code),
                    detail: logs.concat().chars().take(1000).collect(),
                });
            }
            Ok(())
        }
        .await;
        self.docker
            .remove_container(
                &helper,
                Some(RemoveContainerOptionsBuilder::default().force(true).build()),
            )
            .await
            .or_else(ignore_not_found)?;
        result
    }

    async fn wait_until_ready(
        &self,
        container_name: &str,
    ) -> Result<ContainerInspectResponse, ProvisionerError> {
        let deadline = Instant::now() + Duration::from_secs(self.config.ready_timeout_secs);
        loop {
            let container = self
                .docker
                .inspect_container(container_name, None::<InspectContainerOptions>)
                .await?;
            let state = container
                .state
                .as_ref()
                .ok_or_else(|| ProvisionerError::InvalidResponse(container_name.to_owned()))?;
            if !state.running.unwrap_or(false) {
                return Err(ProvisionerError::ContainerFailed {
                    name: container_name.to_owned(),
                    status: state
                        .status
                        .map(|status| status.to_string())
                        .unwrap_or_else(|| "unknown".to_owned()),
                    exit_code: state.exit_code,
                    detail: state.error.clone().unwrap_or_default(),
                });
            }
            match state.health.as_ref().and_then(|health| health.status) {
                Some(HealthStatusEnum::HEALTHY) => return Ok(container),
                Some(HealthStatusEnum::UNHEALTHY) => {
                    return Err(ProvisionerError::ContainerFailed {
                        name: container_name.to_owned(),
                        status: "unhealthy".to_owned(),
                        exit_code: state.exit_code,
                        detail: "the image healthcheck failed".to_owned(),
                    });
                }
                _ if Instant::now() >= deadline => {
                    return Err(ProvisionerError::ReadyTimeout {
                        name: container_name.to_owned(),
                        seconds: self.config.ready_timeout_secs,
                    });
                }
                _ => tokio::time::sleep(Duration::from_secs(2)).await,
            }
        }
    }

    async fn stop_if_running(&self, container_name: &str) -> Result<(), ProvisionerError> {
        let Some(container) = self.inspect_container(container_name).await? else {
            return Ok(());
        };
        // A cell in a restart loop counts as running: Docker would start it
        // again in the middle of what the caller does next.
        if container.state.as_ref().is_some_and(|state| {
            state.running.unwrap_or(false) || state.restarting.unwrap_or(false)
        }) {
            self.docker
                .stop_container(
                    container_name,
                    Some(StopContainerOptionsBuilder::default().t(30).build()),
                )
                .await?;
        }
        Ok(())
    }

    async fn inspect_container(
        &self,
        name: &str,
    ) -> Result<Option<ContainerInspectResponse>, ProvisionerError> {
        match self
            .docker
            .inspect_container(name, None::<InspectContainerOptions>)
            .await
        {
            Ok(container) => Ok(Some(container)),
            Err(error) if is_not_found(&error) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn runtime(
        &self,
        names: &ResourceNames,
        image: &str,
        container: ContainerInspectResponse,
        spec_hash: &str,
    ) -> Result<CellRuntime, ProvisionerError> {
        let container_id = container
            .id
            .ok_or_else(|| ProvisionerError::InvalidResponse(names.container.clone()))?;
        let host_binding = container
            .network_settings
            .as_ref()
            .and_then(|settings| settings.ports.as_ref())
            .and_then(|ports| ports.get(ADMIN_PORT))
            .and_then(Option::as_ref)
            .and_then(|bindings| bindings.first());
        let management_url = host_binding.and_then(|binding| {
            binding
                .host_port
                .as_ref()
                .map(|port| format!("http://{}:{port}", self.config.host_ip))
        });
        Ok(CellRuntime {
            hostname: names.container.clone(),
            metadata: json!({
                "containerId": container_id,
                "containerName": names.container,
                "image": image,
                "network": names.network,
                "volumes": {
                    "config": names.config_volume,
                    "data": names.data_volume,
                },
                "internalAdminUrl": format!("http://{}:8080", names.container),
                "managementUrl": management_url,
                "specHash": spec_hash,
                "dataStore": "rocksdb",
                // The resolvers the cell was given: a host whose
                // STARMAIL_TENANT_DNS changed re-provisions the others.
                "dns": self
                    .config
                    .tenant_dns
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>(),
            }),
        })
    }

    fn names(&self, tenant_id: Uuid) -> ResourceNames {
        let suffix = tenant_id.simple();
        ResourceNames {
            container: format!("{}-cell-{suffix}", self.config.resource_prefix),
            network: format!("{}-net-{suffix}", self.config.resource_prefix),
            config_volume: format!("{}-config-{suffix}", self.config.resource_prefix),
            data_volume: format!("{}-data-{suffix}", self.config.resource_prefix),
        }
    }

    fn spec_hash(
        &self,
        names: &ResourceNames,
        image: &str,
        admin_secret: &str,
        public_url: Option<&str>,
    ) -> String {
        // The secret only contributes through its digest so a rotation forces
        // the container to be recreated with the new credential.
        let secret_digest = hex::encode(Sha256::digest(admin_secret.as_bytes()));
        // A published port is the cell's own and is checked after it starts.
        let address = match (&self.config.public_url, public_url) {
            (_, Some(url)) => url.to_owned(),
            (CellPublicUrl::Published, None) => "published".to_owned(),
            _ => String::new(),
        };
        let mut value = format!(
            "v3\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}\0{}",
            image,
            names.network,
            names.config_volume,
            names.data_volume,
            self.config.host_ip,
            self.config.publish_admin_port,
            self.config.memory_bytes,
            self.config.nano_cpus,
            self.config.pids_limit,
            DATA_STORE_CONFIG,
            secret_digest,
            address,
        );
        // Only when set, so cells created before it are not recreated.
        if let Some(hostname) = &self.config.mail_hostname {
            value.push_str("\0mail\0");
            value.push_str(hostname);
        }
        // Likewise: setting resolvers recreates cells once, to take them.
        if !self.config.tenant_dns.is_empty() {
            value.push_str("\0dns\0");
            value.push_str(
                &self
                    .config
                    .tenant_dns
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        hex::encode(Sha256::digest(value.as_bytes()))
    }
}

/// An IPv4 or IPv6 network in CIDR notation.
fn valid_subnet(subnet: &str) -> bool {
    subnet.split_once('/').is_some_and(|(address, prefix)| {
        address.parse::<std::net::IpAddr>().is_ok_and(|ip| {
            prefix
                .parse::<u8>()
                .is_ok_and(|bits| bits <= if ip.is_ipv4() { 32 } else { 128 })
        })
    })
}

/// The host port the cell's HTTP port is published on.
fn published_port(container: &ContainerInspectResponse) -> Option<String> {
    container
        .network_settings
        .as_ref()
        .and_then(|settings| settings.ports.as_ref())
        .and_then(|ports| ports.get(ADMIN_PORT))
        .and_then(Option::as_ref)
        .and_then(|bindings| bindings.first())
        .and_then(|binding| binding.host_port.clone())
        .filter(|port| !port.is_empty())
}

/// A variable of the container's environment.
fn container_env<'a>(container: &'a ContainerInspectResponse, name: &str) -> Option<&'a str> {
    container
        .config
        .as_ref()
        .and_then(|config| config.env.as_ref())?
        .iter()
        .find_map(|entry| {
            entry
                .strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('='))
        })
}

fn resource_labels(tenant_id: Uuid) -> HashMap<String, String> {
    HashMap::from([
        (MANAGED_LABEL.to_owned(), "true".to_owned()),
        (TENANT_LABEL.to_owned(), tenant_id.to_string()),
    ])
}

fn verify_owned(
    name: &str,
    labels: Option<&HashMap<String, String>>,
    tenant_id: Uuid,
) -> Result<(), ProvisionerError> {
    let owned = labels.is_some_and(|labels| {
        labels
            .get(MANAGED_LABEL)
            .is_some_and(|value| value == "true")
            && labels
                .get(TENANT_LABEL)
                .is_some_and(|value| value == &tenant_id.to_string())
    });
    if owned {
        Ok(())
    } else {
        Err(ProvisionerError::ForeignResource(name.to_owned()))
    }
}

fn ignore_not_found(error: DockerError) -> Result<(), DockerError> {
    if is_not_found(&error) {
        Ok(())
    } else {
        Err(error)
    }
}

/// Builds a POSIX ustar archive holding a single regular file.
fn single_file_tar(name: &str, contents: &[u8], mode: u32, owner: u64) -> Vec<u8> {
    fn octal(field: &mut [u8], value: u64) {
        let digits = format!("{:0width$o}", value, width = field.len() - 1);
        field[..digits.len()].copy_from_slice(digits.as_bytes());
        field[digits.len()] = 0;
    }
    let mut header = [0_u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    octal(&mut header[100..108], u64::from(mode));
    octal(&mut header[108..116], owner);
    octal(&mut header[116..124], owner);
    octal(&mut header[124..136], contents.len() as u64);
    octal(&mut header[136..148], 0);
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[148..156].fill(b' ');
    let checksum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
    let digits = format!("{checksum:06o}");
    header[148..154].copy_from_slice(digits.as_bytes());
    header[154] = 0;
    header[155] = b' ';

    let padding = (512 - contents.len() % 512) % 512;
    let mut archive = Vec::with_capacity(512 + contents.len() + padding + 1024);
    archive.extend_from_slice(&header);
    archive.extend_from_slice(contents);
    archive.resize(archive.len() + padding + 1024, 0);
    archive
}

fn is_not_found(error: &DockerError) -> bool {
    matches!(
        error,
        DockerError::DockerResponseServerError {
            status_code: 404,
            ..
        }
    )
}

#[derive(Debug, thiserror::Error)]
pub enum ProvisionerError {
    #[error("Docker operation failed: {0}")]
    Docker(#[from] DockerError),
    #[error("Docker resource {0} already exists but is not owned by StarMail for this tenant")]
    ForeignResource(String),
    #[error("Docker image {0} is missing; build the pinned StarMail Stalwart OSS image first")]
    ImageMissing(String),
    #[error("tenant container {0} does not exist yet")]
    ContainerMissing(String),
    #[error("tenant container {0} must be stopped to copy its data")]
    ContainerRunning(String),
    #[error("Docker returned an incomplete response for container {0}")]
    InvalidResponse(String),
    #[error("container {name} failed (status {status}, exit {exit_code:?}): {detail}")]
    ContainerFailed {
        name: String,
        status: String,
        exit_code: Option<i64>,
        detail: String,
    },
    #[error("container {name} did not become healthy within {seconds} seconds")]
    ReadyTimeout { name: String, seconds: u64 },
    #[error(
        "STARMAIL_DOCKER_CELL_ACCESS=network requires the worker container name (STARMAIL_DOCKER_SELF_CONTAINER)"
    )]
    SelfContainerUnknown,
    #[error("the cell's data volume is encrypted but no volume key was given")]
    VolumeKeyMissing,
    #[error("{0}")]
    CellCrypt(#[from] crate::cellcrypt::ClientError),
    #[error("no free tenant subnet found in STARMAIL_TENANT_SUBNETS")]
    NoFreeSubnet,
}

/// Docker refused a network because its subnet overlaps one in use.
fn is_subnet_taken(error: &DockerError) -> bool {
    matches!(
        error,
        DockerError::DockerResponseServerError { status_code: 400 | 403 | 409, message }
            if message.contains("overlap")
    )
}

/// Whether a network-disconnect error only means the worker was not
/// attached, which happens when the worker container was recreated after the
/// cell was provisioned. 404: no such network or container; 403/409: not
/// connected on some engine versions; newer engines answer 500 with an
/// "is not connected" message.
fn is_already_detached(error: &DockerError) -> bool {
    match error {
        DockerError::DockerResponseServerError {
            status_code: 403 | 404 | 409,
            ..
        } => true,
        DockerError::DockerResponseServerError {
            status_code: 500,
            message,
        } => message.contains("is not connected"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn online_backup_names_and_formats() {
        assert!(valid_backup_name("backup-20261227T230444Z"));
        assert!(valid_backup_name("backup-20261227T230444Z-2"));
        for bad in [
            "backup-",
            "backup-../x",
            "backup-a b",
            "other-20261227",
            "backup-x/y",
        ] {
            assert!(!valid_backup_name(bad), "{bad}");
        }
        for format in [ArchiveFormat::Volume, ArchiveFormat::StalwartBackup] {
            assert_eq!(ArchiveFormat::parse(format.as_str()), Some(format));
        }
        assert_eq!(ArchiveFormat::parse("zip"), None);
    }

    #[test]
    fn detaching_an_unattached_worker_is_not_an_error() {
        let error = |status_code: u16, message: &str| DockerError::DockerResponseServerError {
            status_code,
            message: message.to_owned(),
        };
        assert!(is_already_detached(&error(404, "no such network")));
        assert!(is_already_detached(&error(409, "conflict")));
        assert!(is_already_detached(&error(
            500,
            "container 18d7 is not connected to network starmail-net-x"
        )));
        assert!(!is_already_detached(&error(500, "driver failed")));
        assert!(!is_already_detached(&error(401, "unauthorized")));
    }

    #[test]
    fn an_overlapping_subnet_is_taken() {
        let error = |status_code: u16, message: &str| DockerError::DockerResponseServerError {
            status_code,
            message: message.to_owned(),
        };
        assert!(is_subnet_taken(&error(
            403,
            "Pool overlaps with other one on this address space"
        )));
        assert!(!is_subnet_taken(&error(403, "forbidden")));
        assert!(!is_subnet_taken(&error(500, "overlaps")));
    }

    use super::*;

    fn config() -> DockerProvisionerConfig {
        DockerProvisionerConfig {
            image: "starmail/stalwart-oss:1.3.2".to_owned(),
            resource_prefix: "starmail".to_owned(),
            host_ip: "127.0.0.1".to_owned(),
            publish_admin_port: true,
            pull_missing_image: false,
            ready_timeout_secs: 180,
            memory_bytes: 1_073_741_824,
            nano_cpus: 2_000_000_000,
            pids_limit: 512,
            cell_access: CellAccess::Published,
            self_container: None,
            public_url: CellPublicUrl::Disabled,
            mail_hostname: None,
            edge_container: None,
            tenant_subnets: None,
            tenant_dns: Vec::new(),
            cell_crypt: None,
        }
    }

    #[test]
    fn resource_names_are_deterministic_and_tenant_scoped() {
        let provisioner = DockerProvisioner {
            docker: Docker::connect_with_defaults().unwrap(),
            config: config(),
            crypt: None,
        };
        let tenant = Uuid::parse_str("018f22d2-83f0-7c2b-9f73-846c52da9068").unwrap();
        let names = provisioner.names(tenant);
        assert_eq!(
            names.container,
            "starmail-cell-018f22d283f07c2b9f73846c52da9068"
        );
        assert_ne!(names.config_volume, names.data_volume);
        let image = "starmail/stalwart-oss:1.3.2";
        assert_eq!(provisioner.spec_hash(&names, image, "a", None).len(), 64);
        assert_ne!(
            provisioner.spec_hash(&names, image, "a", None),
            provisioner.spec_hash(&names, image, "b", None),
            "rotating the admin secret must change the container spec"
        );
        assert_ne!(
            provisioner.spec_hash(&names, image, "a", None),
            provisioner.spec_hash(&names, "starmail/stalwart-oss:1.3.3", "a", None),
            "a new image must recreate the cell"
        );
        assert_ne!(
            provisioner.spec_hash(&names, image, "a", None),
            provisioner.spec_hash(&names, image, "a", Some("https://acme.mail.example.com")),
            "a new public address must recreate the cell, which reads it at start"
        );
        let resolved = DockerProvisioner {
            docker: Docker::connect_with_defaults().unwrap(),
            config: DockerProvisionerConfig {
                tenant_dns: crate::netguard::parse_resolvers("1.1.1.1").unwrap(),
                ..config()
            },
            crypt: None,
        };
        assert_ne!(
            provisioner.spec_hash(&names, image, "a", None),
            resolved.spec_hash(&names, image, "a", None),
            "setting resolvers must recreate the cell to take them"
        );
    }

    #[test]
    fn a_container_environment_variable_is_read_by_its_exact_name() {
        let container = ContainerInspectResponse {
            config: Some(bollard::models::ContainerConfig {
                env: Some(vec![
                    "STALWART_PUBLIC_URL_X=nope".to_owned(),
                    "STALWART_PUBLIC_URL=http://127.0.0.1:61000".to_owned(),
                ]),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            container_env(&container, "STALWART_PUBLIC_URL"),
            Some("http://127.0.0.1:61000")
        );
        assert_eq!(container_env(&container, "STALWART_HOSTNAME"), None);
    }

    #[test]
    fn tar_archive_has_valid_header_and_padding() {
        let archive = single_file_tar("config.json", b"{}", 0o600, 2000);
        assert_eq!(archive.len(), 512 * 4);
        assert_eq!(&archive[..11], b"config.json");
        assert_eq!(&archive[257..263], b"ustar\0");
        assert_eq!(&archive[100..107], b"0000600");
        assert_eq!(&archive[108..115], b"0003720");
        let mut header = archive[..512].to_vec();
        let stored = std::str::from_utf8(&header[148..154]).unwrap().to_owned();
        header[148..156].fill(b' ');
        let sum: u64 = header.iter().map(|byte| u64::from(*byte)).sum();
        assert_eq!(u64::from_str_radix(&stored, 8).unwrap(), sum);
        assert_eq!(&archive[512..514], b"{}");
    }

    #[test]
    fn ownership_check_is_deny_by_default() {
        let tenant = Uuid::now_v7();
        assert!(verify_owned("cell", None, tenant).is_err());
        assert!(verify_owned("cell", Some(&resource_labels(tenant)), tenant).is_ok());
        assert!(verify_owned("cell", Some(&resource_labels(Uuid::now_v7())), tenant).is_err());
    }
}
