'use client';

import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { cn } from '@/lib/cn';
import { can, ConsoleApiError, formatBytes, GIB, request, type Identity } from '@/lib/starmail/client';
import type { MessageKey } from '@/lib/starmail/messages';
import type { Cell as CellRecord, Tenant, TenantQuota, Usage } from '@/lib/starmail/types';
import { ConfirmModal, describeError, Field, Section, StatusBadge, TRANSITIONAL, useAction, useDateFormat, useNotice, usePolling, useText } from './shared';
import { DomainsTab } from './domains-tab';
import { MailboxesTab } from './mailboxes-tab';
import { MigrationsTab } from './migrations-tab';
import { AccessTab, AuditTab, JobsTab } from './activity-tabs';
import { BreakGlassBanner, BreakGlassRequest } from './break-glass';
import { BrandingSection, BrandMark } from './branding';
import { WebhooksTab } from './webhooks-tab';
import { ScimTab } from './scim-tab';
import { BackupsTab } from './backups-tab';
import { MailPolicySection } from './mail-policy';
import { SsoSection } from './sso';
import { TenantAlerts } from './alerts';
import { SecretNoticesBanner } from './secret-notices';

type Tab = 'overview' | 'domains' | 'mailboxes' | 'migrations' | 'access' | 'jobs' | 'audit' | 'webhooks' | 'scim' | 'backups';

const TABS: Array<{ id: Tab; permission: string }> = [
  { id: 'overview', permission: 'read_tenant' },
  { id: 'domains', permission: 'read_tenant' },
  { id: 'mailboxes', permission: 'read_tenant' },
  { id: 'migrations', permission: 'read_tenant' },
  { id: 'access', permission: 'manage_access' },
  { id: 'jobs', permission: 'view_jobs' },
  { id: 'audit', permission: 'view_audit' },
  { id: 'webhooks', permission: 'view_audit' },
  { id: 'scim', permission: 'manage_scim' },
  { id: 'backups', permission: 'read_tenant' },
];

export function TenantView({
  identity,
  tenantId,
  tab,
  onTab,
  onBack,
  onSessionLost,
  onIdentityChanged,
}: {
  identity: Identity;
  tenantId: string;
  tab: string | null;
  onTab: (tab: Tab) => void;
  onBack: () => void;
  onSessionLost: () => void;
  /** Reloads the session's identity after the actor's own access changed. */
  onIdentityChanged: () => Promise<void>;
}) {
  const { t } = useText();
  const notice = useNotice();
  const [tenant, setTenant] = useState<{ record: Tenant; version: number } | null>(null);
  const [missing, setMissing] = useState(false);

  // No access is an expected state here (support staff without a
  // break-glass session), so it is shown in place rather than as an error.
  const load = useCallback(async () => {
    try {
      const result = await request<Tenant>('GET', `/tenants/${tenantId}`);
      setTenant({ record: result.data, version: result.version ?? result.data.version });
      setMissing(false);
    } catch (error) {
      if (error instanceof ConsoleApiError && error.status === 401) onSessionLost();
      else if (error instanceof ConsoleApiError && (error.status === 404 || error.status === 403)) {
        setTenant(null);
        setMissing(true);
      } else notice('error', describeError(t, error));
    }
  }, [tenantId, onSessionLost, notice, t]);

  const accessChanged = useCallback(async () => {
    await onIdentityChanged();
    await load();
  }, [onIdentityChanged, load]);

  useEffect(() => {
    void load();
  }, [load]);
  usePolling(load, !!tenant && TRANSITIONAL.has(tenant.record.status));

  const tabs = TABS.filter((entry) => can(identity, tenantId, entry.permission));
  const current = tabs.find((entry) => entry.id === tab)?.id ?? 'overview';

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-col gap-1">
          <button type="button" onClick={onBack} className="self-start text-sm text-muted-foreground hover:text-foreground">
            ← {t('app.back')}
          </button>
          {tenant ? (
            <div className="flex flex-wrap items-center gap-3">
              <BrandMark branding={tenant.record.branding ?? {}} name={tenant.record.displayName} />
              <h2 className="text-xl font-semibold">{tenant.record.displayName}</h2>
              <span className="font-mono text-xs text-muted-foreground">{tenant.record.slug}</span>
              <StatusBadge status={tenant.record.status} />
              <span className="text-sm text-muted-foreground">{t(`plan.${tenant.record.plan}` as MessageKey)}</span>
            </div>
          ) : null}
        </div>
        <Button variant="outline" size="sm" onClick={() => void load()}>
          {t('app.refresh')}
        </Button>
      </div>

      {missing ? (
        identity.platformSupport ? (
          <BreakGlassRequest tenantId={tenantId} onOpened={accessChanged} />
        ) : (
          <p className="text-sm text-muted-foreground">{t('breakGlass.noAccess')}</p>
        )
      ) : null}

      {tenant ? (
        <>
          <BreakGlassBanner identity={identity} tenantId={tenantId} onEnded={accessChanged} />
          <SecretNoticesBanner identity={identity} tenantId={tenantId} onOpen={onTab} />
          <nav className="flex flex-wrap gap-1 border-b border-border" role="tablist">
            {tabs.map((entry) => (
              <button
                key={entry.id}
                type="button"
                role="tab"
                aria-selected={current === entry.id}
                onClick={() => onTab(entry.id)}
                className={cn(
                  '-mb-px border-b-2 px-3 py-2 text-sm',
                  current === entry.id ? 'border-primary font-medium text-foreground' : 'border-transparent text-muted-foreground hover:text-foreground',
                )}
              >
                {t(`tab.${entry.id}` as MessageKey)}
              </button>
            ))}
          </nav>
          <div role="tabpanel">
            {current === 'overview' ? <Overview identity={identity} tenant={tenant.record} version={tenant.version} reload={load} onDeleted={onBack} /> : null}
            {current === 'domains' ? <DomainsTab identity={identity} tenant={tenant.record} /> : null}
            {current === 'mailboxes' ? <MailboxesTab identity={identity} tenant={tenant.record} /> : null}
            {current === 'migrations' ? <MigrationsTab identity={identity} tenant={tenant.record} /> : null}
            {current === 'access' ? <AccessTab identity={identity} tenant={tenant.record} /> : null}
            {current === 'jobs' ? <JobsTab tenant={tenant.record} /> : null}
            {current === 'audit' ? <AuditTab tenant={tenant.record} /> : null}
            {current === 'webhooks' ? <WebhooksTab identity={identity} tenant={tenant.record} /> : null}
            {current === 'scim' ? <ScimTab identity={identity} tenant={tenant.record} /> : null}
            {current === 'backups' ? <BackupsTab identity={identity} tenant={tenant.record} /> : null}
          </div>
        </>
      ) : null}
    </div>
  );
}

type Lifecycle = 'suspend' | 'resume' | 'rotate' | 'delete';

function Overview({
  identity,
  tenant,
  version,
  reload,
  onDeleted,
}: {
  identity: Identity;
  tenant: Tenant;
  version: number;
  reload: () => Promise<void>;
  onDeleted: () => void;
}) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const notice = useNotice();
  const [cell, setCell] = useState<CellRecord | null | undefined>(undefined);
  const [usage, setUsage] = useState<Usage | null>(null);
  const [asking, setAsking] = useState<Lifecycle | null>(null);
  const { busy, run } = useAction();
  const canUsage = can(identity, tenant.id, 'view_usage');
  const canLifecycle = can(identity, tenant.id, 'manage_lifecycle');

  const load = useCallback(async () => {
    try {
      setCell((await request<CellRecord | null>('GET', `/tenants/${tenant.id}/cell`)).data);
    } catch (error) {
      setCell(error instanceof ConsoleApiError && error.status === 404 ? null : undefined);
    }
    if (canUsage) {
      try {
        setUsage((await request<Usage>('GET', `/tenants/${tenant.id}/usage`)).data);
      } catch {
        setUsage(null);
      }
    }
  }, [tenant.id, canUsage]);

  useEffect(() => {
    void load();
  }, [load, tenant.version]);

  const act = async (action: Lifecycle) => {
    const path = action === 'delete' ? `/tenants/${tenant.id}` : `/tenants/${tenant.id}/${action === 'rotate' ? 'rotate-credentials' : action}`;
    const result = await run(
      () => request(action === 'delete' ? 'DELETE' : 'POST', path, { version }),
      () => void reload(),
    );
    setAsking(null);
    if (result) {
      notice('info', t('common.queued'));
      if (action === 'delete') onDeleted();
      else await reload();
    }
  };

  const lifecycle: Array<{ id: Lifecycle; label: MessageKey; show: boolean; destructive?: boolean }> = [
    { id: 'suspend', label: 'overview.suspend', show: canLifecycle && ['provisioning', 'active', 'failed'].includes(tenant.status) },
    { id: 'resume', label: 'overview.resume', show: canLifecycle && ['suspended', 'failed'].includes(tenant.status) },
    { id: 'rotate', label: 'overview.rotate', show: canLifecycle && tenant.status === 'active' },
    {
      id: 'delete',
      label: 'overview.delete',
      show: identity.platformAdmin && ['provisioning', 'active', 'suspended', 'failed'].includes(tenant.status),
      destructive: true,
    },
  ];
  const shown = lifecycle.filter((entry) => entry.show);
  const confirmText: Record<Lifecycle, MessageKey> = {
    suspend: 'overview.suspendConfirm',
    resume: 'overview.resume',
    rotate: 'overview.rotateConfirm',
    delete: 'overview.deleteConfirm',
  };

  return (
    <div className="grid gap-4 md:grid-cols-2">
      <div className="md:col-span-2">
        <TenantAlerts tenantId={tenant.id} />
      </div>
      <Section title={t('overview.cell')}>
        {cell === undefined ? (
          <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
        ) : cell === null ? (
          <p className="text-sm text-muted-foreground">{t('overview.cellNone')}</p>
        ) : (
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
            <dt className="text-muted-foreground">{t('tenants.status')}</dt>
            <dd><StatusBadge status={cell.status} /></dd>
            <dt className="text-muted-foreground">{t('overview.provider')}</dt>
            <dd>{cell.provider}</dd>
            <dt className="text-muted-foreground">{t('overview.hostname')}</dt>
            <dd className="font-mono text-xs break-all">{cell.hostname}</dd>
            <dt className="text-muted-foreground">{t('jobs.updated')}</dt>
            <dd>{formatDate(cell.updatedAt)}</dd>
          </dl>
        )}
      </Section>

      <BrandingSection key={version} identity={identity} tenant={tenant} version={version} onSaved={reload} />

      {canUsage ? (
        <Section title={t('overview.usage')}>
          {usage ? (
            <div className="flex flex-col gap-3 text-sm">
              <Meter label={t('overview.domains')} used={usage.domains.used} max={usage.domains.max} />
              <Meter label={t('overview.mailboxes')} used={usage.mailboxes.used} max={usage.mailboxes.max} />
              <Meter
                label={t('overview.storageAllocated')}
                used={usage.storage.allocatedBytes}
                max={usage.storage.maxBytes}
                format={formatBytes}
              />
              <Meter
                label={t('overview.storageUsed')}
                used={usage.storage.usedBytes}
                max={usage.storage.maxBytes}
                format={formatBytes}
                warn={usage.storage.softLimitExceeded}
              />
              <p className="text-xs text-muted-foreground">
                {usage.storage.observedAt ? t('overview.observedAt', { time: formatDate(usage.storage.observedAt) }) : t('overview.neverObserved')}
              </p>
              {usage.storage.softLimitExceeded ? (
                <p className="rounded-md bg-warning/15 px-3 py-2 text-warning">{t('overview.softLimit', { limit: formatBytes(usage.storage.softLimitBytes) })}</p>
              ) : null}
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
          )}
        </Section>
      ) : null}

      {canUsage ? <QuotaSection identity={identity} tenant={tenant} onSaved={() => void load()} /> : null}

      <MailPolicySection identity={identity} tenant={tenant} onSaved={reload} />

      <SsoSection identity={identity} tenant={tenant} onSaved={reload} />

      {shown.length > 0 ? (
        <Section title={t('overview.lifecycle')}>
          <div className="flex flex-wrap gap-2">
            {shown.map((entry) => (
              <Button key={entry.id} variant={entry.destructive ? 'destructive' : 'outline'} size="sm" onClick={() => setAsking(entry.id)} disabled={busy}>
                {t(entry.label)}
              </Button>
            ))}
          </div>
        </Section>
      ) : null}

      <ConfirmModal
        open={asking !== null}
        title={asking ? t(lifecycle.find((entry) => entry.id === asking)!.label) : ''}
        message={asking ? t(confirmText[asking], { name: tenant.displayName }) : ''}
        confirmLabel={t('common.confirm')}
        destructive={asking === 'delete' || asking === 'suspend'}
        requireText={asking === 'delete' ? tenant.slug : undefined}
        requireLabel={t('overview.deleteSlug')}
        busy={busy}
        onConfirm={() => asking && void act(asking)}
        onClose={() => setAsking(null)}
      />
    </div>
  );
}

function Meter({ label, used, max, format = String, warn }: { label: string; used: number; max: number; format?: (value: number) => string; warn?: boolean }) {
  const percent = max > 0 ? Math.min(100, Math.round((used / max) * 100)) : 0;
  return (
    <div className="flex flex-col gap-1">
      <div className="flex justify-between gap-2">
        <span>{label}</span>
        <span className="tabular-nums text-muted-foreground">
          {format(used)} / {format(max)}
        </span>
      </div>
      <div
        className="h-2 overflow-hidden rounded-full bg-muted"
        role="meter"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={max}
        aria-valuenow={used}
      >
        <div className={cn('h-full rounded-full', warn || percent >= 100 ? 'bg-destructive' : percent >= 80 ? 'bg-warning' : 'bg-primary')} style={{ width: `${percent}%` }} />
      </div>
    </div>
  );
}

function QuotaSection({ identity, tenant, onSaved }: { identity: Identity; tenant: Tenant; onSaved: () => void }) {
  const { t } = useText();
  const notice = useNotice();
  const [quota, setQuota] = useState<{ record: TenantQuota; version: number } | null>(null);
  const [draft, setDraft] = useState({ maxDomains: '', maxMailboxes: '', maxStorageGiB: '', defaultMailboxGiB: '', softLimitPercent: '' });
  const { busy, run } = useAction();
  const editable = identity.platformAdmin;

  const load = useCallback(async () => {
    try {
      const result = await request<TenantQuota>('GET', `/tenants/${tenant.id}/quota`);
      const record = result.data;
      setQuota({ record, version: result.version ?? record.version });
      setDraft({
        maxDomains: String(record.maxDomains),
        maxMailboxes: String(record.maxMailboxes),
        maxStorageGiB: String(+(record.maxStorageBytes / GIB).toFixed(2)),
        defaultMailboxGiB: String(+(record.defaultMailboxQuotaBytes / GIB).toFixed(2)),
        softLimitPercent: String(record.softLimitPercent),
      });
    } catch {
      setQuota(null);
    }
  }, [tenant.id]);

  useEffect(() => {
    void load();
  }, [load]);

  const save = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!quota) return;
    const body = {
      maxDomains: Number(draft.maxDomains),
      maxMailboxes: Number(draft.maxMailboxes),
      maxStorageBytes: Math.round(Number(draft.maxStorageGiB) * GIB),
      defaultMailboxQuotaBytes: Math.round(Number(draft.defaultMailboxGiB) * GIB),
      softLimitPercent: Number(draft.softLimitPercent),
    };
    const result = await run(() => request<TenantQuota>('PUT', `/tenants/${tenant.id}/quota`, { body, version: quota.version }), () => void load());
    if (result) {
      notice('info', result.meta?.overAllocated ? t('overview.overAllocated') : t('overview.quotaSaved'));
      await load();
      onSaved();
    }
  };

  if (!quota) return null;
  const fields: Array<{ key: keyof typeof draft; label: MessageKey; step: string; min: string; max?: string }> = [
    { key: 'maxDomains', label: 'overview.maxDomains', step: '1', min: '0' },
    { key: 'maxMailboxes', label: 'overview.maxMailboxes', step: '1', min: '0' },
    { key: 'maxStorageGiB', label: 'overview.maxStorage', step: '0.01', min: '0' },
    { key: 'defaultMailboxGiB', label: 'overview.defaultMailboxQuota', step: '0.01', min: '0.02' },
    { key: 'softLimitPercent', label: 'overview.softLimitPercent', step: '1', min: '1', max: '100' },
  ];
  return (
    <Section title={t('overview.quota')}>
      <form onSubmit={save} className="grid gap-3 sm:grid-cols-2">
        {fields.map((field) => (
          <Field key={field.key} id={`quota-${field.key}`} label={t(field.label)}>
            <Input
              id={`quota-${field.key}`}
              type="number"
              inputMode="decimal"
              step={field.step}
              min={field.min}
              max={field.max}
              value={draft[field.key]}
              onChange={(event) => { const value = event.target.value; setDraft((current) => ({ ...current, [field.key]: value })); }}
              disabled={!editable}
              required
            />
          </Field>
        ))}
        {editable ? (
          <div className="flex items-end justify-end sm:col-span-2">
            <Button type="submit" size="sm" disabled={busy}>
              {busy ? t('common.working') : t('overview.saveQuota')}
            </Button>
          </div>
        ) : null}
      </form>
    </Section>
  );
}
