/** Control-plane resources as the console reads them (control-plane/openapi.yaml). */

export interface Tenant {
  id: string;
  slug: string;
  displayName: string;
  status: string;
  plan: string;
  branding: Branding;
  version: number;
  createdAt: string;
  updatedAt: string;
}

/** Per-tenant branding (PUT /v1/tenants/{id}/branding). */
export interface Branding {
  primaryColor?: string;
  logoUrl?: string;
  supportEmail?: string;
}

export interface Cell {
  id: string;
  tenantId: string;
  provider: string;
  status: string;
  hostname: string;
  metadata: Record<string, unknown>;
  updatedAt: string;
}

export interface Domain {
  id: string;
  tenantId: string;
  name: string;
  status: string;
  verificationToken: string;
  verifiedAt: string | null;
  lastCheckedAt: string | null;
  version: number;
  createdAt: string;
}

export interface Mailbox {
  id: string;
  tenantId: string;
  domainId: string;
  localPart: string;
  address: string;
  displayName: string | null;
  status: string;
  quotaBytes: number;
  usedBytes: number | null;
  usageObservedAt: string | null;
  version: number;
  createdAt: string;
}

export interface TenantQuota {
  tenantId: string;
  maxDomains: number;
  maxMailboxes: number;
  maxStorageBytes: number;
  defaultMailboxQuotaBytes: number;
  softLimitPercent: number;
  version: number;
}

export interface Usage {
  domains: { used: number; max: number };
  mailboxes: { used: number; max: number };
  storage: {
    allocatedBytes: number;
    usedBytes: number;
    maxBytes: number;
    softLimitBytes: number;
    softLimitExceeded: boolean;
    observedAt: string | null;
  };
}

export interface Job {
  id: string;
  tenantId: string;
  kind: string;
  status: string;
  resourceId: string | null;
  attempts: number;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface AuditEvent {
  id: string;
  tenantId: string | null;
  actorId: string;
  action: string;
  resourceType: string;
  resourceId: string;
  metadata: Record<string, unknown>;
  createdAt: string;
}

export interface RoleBinding {
  id: string;
  actorId: string;
  tenantId: string | null;
  role: string;
  /** `break_glass` bindings are time-bound support access. */
  kind: 'standard' | 'break_glass';
  expiresAt: string | null;
  reason: string | null;
  createdBy: string;
  createdAt: string;
}

export const TENANT_ROLES = ['tenant_admin', 'tenant_operator', 'tenant_auditor'] as const;
export const PLANS = ['standard', 'business', 'enterprise'] as const;
/** Break-glass durations offered by the console, in minutes (API: 5-240). */
export const BREAK_GLASS_MINUTES = [15, 30, 60, 120, 240] as const;
export const COLOR_PATTERN = /^#[0-9a-fA-F]{6}$/;

/** A DNS record a domain publishes (control-plane/src/mail_dns.rs). */
export interface DnsRecord {
  purpose:
    | 'verification'
    | 'mx'
    | 'spf'
    | 'dkim'
    | 'dmarc'
    | 'submissions'
    | 'imaps'
    | 'pop3s';
  type: 'TXT' | 'MX' | 'SRV';
  name: string;
  value: string;
  priority?: number;
  /** Only when checked: what DNS answers now. */
  status?: 'ok' | 'missing' | 'mismatch' | 'error' | 'unchecked';
}

export interface DnsRecordsMeta {
  mailHostname: string | null;
  dkimObservedAt: string | null;
  checkedAt: string | null;
}

/** The DNS record that proves a domain (control-plane/src/dns.rs). */
export function verificationRecord(domain: Pick<Domain, 'name' | 'verificationToken'>) {
  return {
    type: 'TXT',
    name: `_starmail-verification.${domain.name}`,
    value: `starmail-verification=${domain.verificationToken}`,
  };
}

export interface Webhook {
  id: string;
  tenantId: string;
  url: string;
  description: string | null;
  /** `*`, an audit action, or a prefix such as `mailbox.*`. */
  eventTypes: string[];
  enabled: boolean;
  secretGeneration: number;
  version: number;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
  /** Present in lists only. */
  deliveryStats?: { pending: number; failed: number; lastDeliveredAt: string | null };
}

export interface WebhookDelivery {
  id: string;
  endpointId: string;
  eventId: string;
  eventType: string;
  status: 'pending' | 'delivered' | 'failed';
  attempts: number;
  nextAttemptAt: string;
  lastStatusCode: number | null;
  lastError: string | null;
  deliveredAt: string | null;
  createdAt: string;
}

/** Event groups the console offers; each is a `<group>.*` pattern. */
export const WEBHOOK_EVENT_GROUPS = ['tenant', 'domain', 'mailbox', 'role_binding', 'break_glass', 'quota', 'job', 'webhook', 'audit'] as const;

export interface MailPolicy {
  maxMessageBytes: number;
  maxRecipients: number;
  sendRatePerHour: number;
  trashRetentionDays: number;
}

export interface MailPolicyState {
  effective: MailPolicy;
  /** Only the values the tenant chose; the rest follow the plan. */
  overrides: Partial<MailPolicy>;
  defaults: MailPolicy;
  limits: MailPolicy;
  minimum: MailPolicy;
  generation: number;
  appliedGeneration: number;
  /** Whether the cell runs the current policy. */
  applied: boolean;
}

export interface SsoConfig {
  enabled: boolean;
  issuerUrl: string | null;
  clientId: string | null;
  audiences: string[];
  usernameClaim: string;
  requireScopes: boolean;
}

export interface SsoState {
  config: SsoConfig;
  generation: number;
  appliedGeneration: number;
  /** Whether the cell runs the current configuration. */
  applied: boolean;
  /** Why the last attempt to apply it failed, while it is not applied. */
  lastError: string | null;
  applyStatus: string | null;
}

export interface ScimToken {
  id: string;
  tenantId: string;
  description: string;
  createdBy: string;
  expiresAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
  version: number;
  createdAt: string;
  updatedAt: string;
}

export interface BackupPolicy {
  enabled: boolean;
  intervalHours: number;
  retentionDays: number;
}

export interface BackupPolicyState {
  policy: BackupPolicy;
  limits: {
    intervalHours: { min: number; max: number };
    retentionDays: { min: number; max: number };
  };
  /** Backups are kept past their expiry while a legal hold is active. */
  legalHold: boolean;
}

export interface Backup {
  id: string;
  tenantId: string;
  trigger: 'manual' | 'scheduled' | 'pre_restore';
  status: 'pending' | 'running' | 'completed' | 'failed' | 'deleted';
  requestedBy: string;
  /** Where the file is kept, once written: the worker's directory or the off-site bucket. */
  location: 'local' | 's3' | null;
  /** Taken while the cell kept serving, once the file is written. */
  online: boolean | null;
  sizeBytes: number | null;
  plaintextBytes: number | null;
  sha256: string | null;
  image: string | null;
  error: string | null;
  createdAt: string;
  startedAt: string | null;
  completedAt: string | null;
  expiresAt: string | null;
  deletedAt: string | null;
  deletedBy: string | null;
  restoredAt: string | null;
}

export interface LegalHold {
  id: string;
  tenantId: string;
  /** Null: the whole tenant. */
  mailboxId: string | null;
  reason: string;
  caseReference: string | null;
  placedBy: string;
  placedByPlatform: boolean;
  placedAt: string;
  releasedBy: string | null;
  releasedAt: string | null;
  releaseReason: string | null;
}

/** Why a secret must be rotated: it works until the previous root is retired, or it already stopped. */
export type SecretNoticeReason = 'previous_root' | 'retired_root';

/** Where StarMail e-mails the tenant's security notices (`/v1/tenants/{id}/security-contacts`). */
/**
 * What the control plane holds about one address of the tenant, for a data
 * subject's request (`GET /v1/tenants/{id}/personal-data?address=`, LGPD).
 */
export interface PersonalDataReport {
  address: string;
  generatedAt: string;
  mailbox: Record<string, unknown> | null;
  legalHolds: Record<string, unknown>[];
  migrations: Record<string, unknown>[];
  securityContact: boolean;
  auditEvents: { total: number; listed: Record<string, unknown>[]; retainedBecause: string };
  mail: { where: string; export: string; erase: string };
  retention: Record<string, unknown>;
}

export interface SecurityContacts {
  emails: string[];
}

/** What the tenant must rotate after a root rotation (`GET /v1/tenants/{id}/secret-notices`). */
export interface SecretNotices {
  actionRequired: boolean;
  /**
   * `retireBy`: during a rotation, when secrets under the previous root stop working.
   * `reason`: `compromise` when the previous root may have leaked.
   */
  rotation: { rotatedAt: string; retireBy?: string | null; reason?: 'routine' | 'compromise' } | null;
  counts: { webhookEndpoints: number; scimTokens: number };
  /** Null when the actor may not see webhooks. */
  webhookEndpoints: Array<{ id: string; url: string; description: string | null; reason: SecretNoticeReason }> | null;
  /** Null when the actor may not manage SCIM. */
  scimTokens: Array<{ id: string; description: string | null; expiresAt: string; reason: SecretNoticeReason }> | null;
}

export type AlertSeverity = 'critical' | 'warning' | 'info';

/** An alert as the tenant sees it (`GET /v1/tenants/{id}/alerts`). */
export interface TenantAlert {
  id: string;
  name: string;
  severity: AlertSeverity;
  status: 'firing' | 'resolved';
  summary: string | null;
  description: string | null;
  startsAt: string;
  resolvedAt: string | null;
}

/** An alert as platform administrators see it (`GET /v1/alerts`). */
export interface PlatformAlert extends TenantAlert {
  tenantId: string | null;
  audience: 'tenant' | 'platform';
  labels: Record<string, string>;
  fingerprint: string;
  endsAt: string | null;
  notifications: number;
  lastReceivedAt: string;
}

export interface ImportRowError {
  row: number;
  field: string;
  code: string;
  message: string;
}

export interface ImportResult {
  dryRun: boolean;
  importId?: string;
  create?: Array<{ row: number; address: string }>;
  created?: Array<{ row: number; id: string; address: string; jobId: string }>;
  skipped: Array<{ row: number; address: string; reason: string }>;
}

export type MigrationStatus = 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled';

export interface MailMigration {
  id: string;
  tenantId: string;
  mailboxId: string;
  mailboxAddress: string;
  status: MigrationStatus;
  sourceHost: string;
  sourcePort: number;
  sourceSecurity: 'tls' | 'starttls' | 'none';
  sourceUsername: string;
  excludeFolders: string[];
  foldersTotal: number;
  foldersDone: number;
  messagesImported: number;
  messagesSkipped: number;
  bytesImported: number;
  error: string | null;
  requestedBy: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  startedAt: string | null;
  finishedAt: string | null;
}
