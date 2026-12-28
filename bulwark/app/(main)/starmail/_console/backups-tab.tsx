'use client';

import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { can, formatBytes, request, type Identity } from '@/lib/starmail/client';
import type { MessageKey } from '@/lib/starmail/messages';
import type { Backup, BackupPolicy, BackupPolicyState, LegalHold, Mailbox, Tenant } from '@/lib/starmail/types';
import { Cell, ConfirmModal, Field, Modal, Section, SelectInput, StatusBadge, Table, TRANSITIONAL, useAction, useDateFormat, useNotice, usePolling, useText } from './shared';

/**
 * Backups, their schedule and retention, and legal holds. Everyone who can
 * read the tenant sees the backups; tenant administrators (manage_backups)
 * take, restore and delete them. Legal holds are shown to auditors
 * (view_audit) and placed or released with manage_legal_holds.
 */
export function BackupsTab({ identity, tenant }: { identity: Identity; tenant: Tenant }) {
  const seeHolds = can(identity, tenant.id, 'view_audit');
  // A hold changes what can be done with the backups: reload them.
  const [holdRevision, setHoldRevision] = useState(0);
  return (
    <div className="flex flex-col gap-4">
      <BackupsSection identity={identity} tenant={tenant} holdRevision={holdRevision} />
      <BackupPolicySection identity={identity} tenant={tenant} />
      {seeHolds ? <LegalHoldsSection identity={identity} tenant={tenant} onChanged={() => setHoldRevision((value) => value + 1)} /> : null}
    </div>
  );
}

function BackupsSection({ identity, tenant, holdRevision }: { identity: Identity; tenant: Tenant; holdRevision: number }) {
  const { t } = useText();
  const notice = useNotice();
  const formatDate = useDateFormat();
  const [backups, setBackups] = useState<Backup[] | null>(null);
  const [held, setHeld] = useState(false);
  const [showDeleted, setShowDeleted] = useState(false);
  const [restoring, setRestoring] = useState<Backup | null>(null);
  const [deleting, setDeleting] = useState<Backup | null>(null);
  const { busy, run } = useAction();
  const base = `/tenants/${tenant.id}/backups`;
  const manage = can(identity, tenant.id, 'manage_backups');
  const canBackUp = manage && (tenant.status === 'active' || tenant.status === 'suspended');

  const load = useCallback(async () => {
    const result = await run(() => request<Backup[]>('GET', `${base}?limit=100${showDeleted ? '&includeDeleted=true' : ''}`));
    if (result) {
      setBackups(result.data);
      setHeld(result.meta?.legalHold === true);
    }
  }, [run, base, showDeleted]);

  useEffect(() => {
    void load();
  }, [load, holdRevision]);
  usePolling(load, !!backups?.some((backup) => TRANSITIONAL.has(backup.status)), 3000);

  const take = async () => {
    const result = await run(() => request<Backup>('POST', base));
    if (result) {
      notice('info', t('backup.queued'));
      await load();
    }
  };

  const remove = async (backup: Backup) => {
    const result = await run(() => request<Backup>('DELETE', `${base}/${backup.id}`));
    setDeleting(null);
    if (result) {
      notice('info', t('backup.deleted'));
      await load();
    }
  };

  return (
    <Section
      title={t('backup.title')}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-1 text-xs text-muted-foreground">
            <input type="checkbox" checked={showDeleted} onChange={(event) => setShowDeleted(event.target.checked)} />
            {t('backup.showDeleted')}
          </label>
          <Button variant="outline" size="sm" onClick={() => void load()}>
            {t('app.refresh')}
          </Button>
          {canBackUp ? (
            <Button size="sm" disabled={busy} onClick={() => void take()}>
              {t('backup.take')}
            </Button>
          ) : null}
        </div>
      }
    >
      <p className="mb-3 text-sm text-muted-foreground">{t('backup.intro')}</p>
      {held ? (
        <p className="mb-3 text-sm font-medium text-warning" role="status">
          {t('hold.active')}
        </p>
      ) : null}
      {backups === null ? (
        <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
      ) : (
        <Table
          head={[t('backup.when'), t('backup.trigger'), t('backup.status'), t('backup.size'), t('backup.expires'), t('common.actions')]}
          isEmpty={backups.length === 0}
          empty={t('backup.empty')}
        >
          {backups.map((backup) => (
            <tr key={backup.id}>
              <Cell>
                <span className="block">{formatDate(backup.completedAt ?? backup.createdAt)}</span>
                <span className="block text-xs text-muted-foreground">{backup.requestedBy}</span>
                {backup.restoredAt ? <span className="block text-xs text-info">{t('backup.restored', { time: formatDate(backup.restoredAt) })}</span> : null}
              </Cell>
              <Cell className="text-xs">
                {t(`backup.trigger.${backup.trigger}` as MessageKey)}
                {backup.online !== null ? (
                  <span className="block text-muted-foreground" data-backup-online={String(backup.online)}>
                    {t(backup.online ? 'backup.online' : 'backup.offline')}
                  </span>
                ) : null}
              </Cell>
              <Cell>
                <StatusBadge status={backup.status} />
                {backup.error ? <span className="mt-1 block max-w-xs text-xs text-destructive">{backup.error}</span> : null}
              </Cell>
              <Cell className="text-xs tabular-nums">
                {backup.sizeBytes !== null ? formatBytes(backup.sizeBytes) : t('common.none')}
                {backup.location ? (
                  <span className="block text-muted-foreground" data-backup-location={backup.location}>
                    {t(`backup.location.${backup.location}` as MessageKey)}
                  </span>
                ) : null}
              </Cell>
              <Cell className="text-xs text-muted-foreground">
                {backup.status === 'completed' && backup.expiresAt ? (held ? t('backup.held') : formatDate(backup.expiresAt)) : t('common.none')}
              </Cell>
              <Cell>
                <div className="flex justify-end gap-1">
                  {manage && backup.status === 'completed' && tenant.status === 'active' && !held ? (
                    <Button variant="outline" size="xs" onClick={() => setRestoring(backup)}>
                      {t('backup.restore')}
                    </Button>
                  ) : null}
                  {manage && (backup.status === 'completed' || backup.status === 'failed') && !held ? (
                    <Button variant="outline" size="xs" onClick={() => setDeleting(backup)}>
                      {t('backup.delete')}
                    </Button>
                  ) : null}
                </div>
              </Cell>
            </tr>
          ))}
        </Table>
      )}
      <RestoreBackup
        tenant={tenant}
        backup={restoring}
        onClose={() => setRestoring(null)}
        onQueued={() => {
          setRestoring(null);
          notice('info', t('backup.restoreQueued'));
          void load();
        }}
      />
      <ConfirmModal
        open={deleting !== null}
        title={t('backup.delete')}
        message={deleting ? t('backup.deleteConfirm', { time: formatDate(deleting.completedAt ?? deleting.createdAt) }) : ''}
        confirmLabel={t('backup.delete')}
        destructive
        busy={busy}
        onConfirm={() => deleting && void remove(deleting)}
        onClose={() => setDeleting(null)}
      />
    </Section>
  );
}

/** A restore discards everything since the backup, so the tenant's slug must be typed. */
function RestoreBackup({ tenant, backup, onClose, onQueued }: { tenant: Tenant; backup: Backup | null; onClose: () => void; onQueued: () => void }) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const [safety, setSafety] = useState(true);
  const [typed, setTyped] = useState('');
  const { busy, run } = useAction();

  useEffect(() => {
    if (backup) {
      setSafety(true);
      setTyped('');
    }
  }, [backup]);

  const confirm = async () => {
    if (!backup) return;
    const result = await run(async () => {
      // The current version: a restore must not follow a stale view.
      const current = await request<Tenant>('GET', `/tenants/${tenant.id}`);
      return request<Backup>('POST', `/tenants/${tenant.id}/backups/${backup.id}/restore`, {
        body: { safetyBackup: safety },
        version: current.version ?? current.data.version,
      });
    });
    if (result) onQueued();
  };

  return (
    <Modal
      open={backup !== null}
      title={t('backup.restoreTitle')}
      onClose={onClose}
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="destructive" disabled={busy || typed !== tenant.slug} onClick={() => void confirm()}>
            {busy ? t('common.working') : t('backup.restore')}
          </Button>
        </>
      }
    >
      <p className="text-sm">{backup ? t('backup.restoreConfirm', { time: formatDate(backup.completedAt ?? backup.createdAt) }) : ''}</p>
      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={safety} onChange={(event) => setSafety(event.target.checked)} />
        {t('backup.safety')}
      </label>
      <Field id="restore-confirm" label={t('overview.deleteSlug')}>
        <Input id="restore-confirm" value={typed} autoComplete="off" spellCheck={false} onChange={(event) => setTyped(event.target.value)} />
      </Field>
    </Modal>
  );
}

function BackupPolicySection({ identity, tenant }: { identity: Identity; tenant: Tenant }) {
  const { t } = useText();
  const notice = useNotice();
  const [state, setState] = useState<{ policy: BackupPolicyState; version: number } | null>(null);
  const [draft, setDraft] = useState<{ enabled: boolean; intervalHours: string; retentionDays: string } | null>(null);
  const { busy, run } = useAction();
  const editable = can(identity, tenant.id, 'manage_backups') && tenant.status !== 'deleting' && tenant.status !== 'deleted';

  const load = useCallback(async () => {
    try {
      const result = await request<BackupPolicyState>('GET', `/tenants/${tenant.id}/backup-policy`);
      setState({ policy: result.data, version: result.version ?? tenant.version });
      setDraft(
        (current) =>
          current ?? {
            enabled: result.data.policy.enabled,
            intervalHours: String(result.data.policy.intervalHours),
            retentionDays: String(result.data.policy.retentionDays),
          },
      );
    } catch {
      setState(null);
    }
  }, [tenant.id, tenant.version]);

  useEffect(() => {
    void load();
  }, [load]);

  const save = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!state || !draft) return;
    const body: BackupPolicy = { enabled: draft.enabled, intervalHours: Number(draft.intervalHours), retentionDays: Number(draft.retentionDays) };
    const result = await run(
      async () => {
        const current = await request<Tenant>('GET', `/tenants/${tenant.id}`);
        return request<BackupPolicyState>('PUT', `/tenants/${tenant.id}/backup-policy`, { body, version: current.version ?? current.data.version });
      },
      () => void load(),
    );
    if (result) {
      setState({ policy: result.data, version: result.version ?? state.version });
      notice('info', t('backup.policySaved'));
    }
  };

  if (!state || !draft) return null;
  const { limits } = state.policy;
  return (
    <Section title={t('backup.policy')}>
      <form onSubmit={save} className="grid gap-3 sm:grid-cols-2">
        <label className="flex items-center gap-2 text-sm sm:col-span-2">
          <input type="checkbox" checked={draft.enabled} disabled={!editable} onChange={(event) => setDraft({ ...draft, enabled: event.target.checked })} />
          {t('backup.enabled')}
        </label>
        <Field id="backup-interval" label={t('backup.interval')} help={t('backup.limits', { min: limits.intervalHours.min, max: limits.intervalHours.max })}>
          <Input
            id="backup-interval"
            type="number"
            min={limits.intervalHours.min}
            max={limits.intervalHours.max}
            step={1}
            required
            disabled={!editable}
            value={draft.intervalHours}
            onChange={(event) => setDraft({ ...draft, intervalHours: event.target.value })}
          />
        </Field>
        <Field id="backup-retention" label={t('backup.retention')} help={t('backup.limits', { min: limits.retentionDays.min, max: limits.retentionDays.max })}>
          <Input
            id="backup-retention"
            type="number"
            min={limits.retentionDays.min}
            max={limits.retentionDays.max}
            step={1}
            required
            disabled={!editable}
            value={draft.retentionDays}
            onChange={(event) => setDraft({ ...draft, retentionDays: event.target.value })}
          />
        </Field>
        {editable ? (
          <div className="flex justify-end sm:col-span-2">
            <Button type="submit" size="sm" disabled={busy}>
              {busy ? t('common.working') : t('backup.savePolicy')}
            </Button>
          </div>
        ) : null}
      </form>
    </Section>
  );
}

function LegalHoldsSection({ identity, tenant, onChanged }: { identity: Identity; tenant: Tenant; onChanged: () => void }) {
  const { t } = useText();
  const notice = useNotice();
  const formatDate = useDateFormat();
  const [holds, setHolds] = useState<LegalHold[] | null>(null);
  const [mailboxes, setMailboxes] = useState<Mailbox[]>([]);
  const [placing, setPlacing] = useState(false);
  const [releasing, setReleasing] = useState<LegalHold | null>(null);
  const { run } = useAction();
  const manage = can(identity, tenant.id, 'manage_legal_holds') && tenant.status !== 'deleting' && tenant.status !== 'deleted';
  const base = `/tenants/${tenant.id}/legal-holds`;

  const load = useCallback(async () => {
    const result = await run(() => request<LegalHold[]>('GET', base));
    if (result) setHolds(result.data);
  }, [run, base]);

  useEffect(() => {
    void load();
    void request<Mailbox[]>('GET', `/tenants/${tenant.id}/mailboxes?limit=200`)
      .then((result) => setMailboxes(result.data.filter((mailbox) => mailbox.status !== 'deleted' && mailbox.status !== 'deleting')))
      .catch(() => setMailboxes([]));
  }, [load, tenant.id]);

  const addressOf = (id: string) => mailboxes.find((mailbox) => mailbox.id === id)?.address ?? id;

  return (
    <Section
      title={t('hold.title')}
      actions={
        manage ? (
          <Button size="sm" onClick={() => setPlacing(true)}>
            {t('hold.place')}
          </Button>
        ) : null
      }
    >
      <p className="mb-3 text-sm text-muted-foreground">{t('hold.intro')}</p>
      {holds === null ? (
        <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
      ) : (
        <Table head={[t('hold.scope'), t('hold.reason'), t('backup.status'), t('common.actions')]} isEmpty={holds.length === 0} empty={t('hold.empty')}>
          {holds.map((hold) => {
            const releasable = manage && !hold.releasedAt && (!hold.placedByPlatform || identity.platformAdmin);
            return (
              <tr key={hold.id}>
                <Cell>
                  <span className="block">{hold.mailboxId ? t('hold.mailbox', { address: addressOf(hold.mailboxId) }) : t('hold.tenant')}</span>
                  {hold.caseReference ? <span className="block text-xs text-muted-foreground">{hold.caseReference}</span> : null}
                </Cell>
                <Cell>
                  <span className="block">{hold.reason}</span>
                  <span className="block text-xs text-muted-foreground">
                    {t('hold.placedBy', { actor: hold.placedBy, time: formatDate(hold.placedAt) })}
                    {hold.placedByPlatform ? ` · ${t('hold.platform')}` : ''}
                  </span>
                  {hold.releasedAt ? (
                    <span className="block text-xs text-muted-foreground">
                      {t('hold.releasedBy', { actor: hold.releasedBy ?? '', time: formatDate(hold.releasedAt), reason: hold.releaseReason ?? '' })}
                    </span>
                  ) : null}
                </Cell>
                <Cell>
                  <StatusBadge status={hold.releasedAt ? 'released' : 'active'} />
                </Cell>
                <Cell>
                  <div className="flex justify-end">
                    {releasable ? (
                      <Button variant="outline" size="xs" onClick={() => setReleasing(hold)}>
                        {t('hold.release')}
                      </Button>
                    ) : null}
                  </div>
                </Cell>
              </tr>
            );
          })}
        </Table>
      )}
      <PlaceHold
        tenant={tenant}
        mailboxes={mailboxes}
        open={placing}
        onClose={() => setPlacing(false)}
        onPlaced={() => {
          setPlacing(false);
          notice('info', t('hold.placed'));
          void load();
          onChanged();
        }}
      />
      <ReleaseHold
        tenant={tenant}
        hold={releasing}
        onClose={() => setReleasing(null)}
        onReleased={() => {
          setReleasing(null);
          notice('info', t('hold.released'));
          void load();
          onChanged();
        }}
      />
    </Section>
  );
}

function PlaceHold({ tenant, mailboxes, open, onClose, onPlaced }: { tenant: Tenant; mailboxes: Mailbox[]; open: boolean; onClose: () => void; onPlaced: () => void }) {
  const { t } = useText();
  const [reason, setReason] = useState('');
  const [caseReference, setCaseReference] = useState('');
  const [mailboxId, setMailboxId] = useState('');
  const [key, setKey] = useState(() => crypto.randomUUID());
  const { busy, run } = useAction();

  useEffect(() => {
    if (!open) return;
    setReason('');
    setCaseReference('');
    setMailboxId('');
    setKey(crypto.randomUUID());
  }, [open]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    const body = { reason: reason.trim(), caseReference: caseReference.trim() || null, mailboxId: mailboxId || null };
    const result = await run(() => request<LegalHold>('POST', `/tenants/${tenant.id}/legal-holds`, { body, idempotencyKey: key }));
    if (result) onPlaced();
  };

  return (
    <Modal
      open={open}
      title={t('hold.place')}
      onClose={onClose}
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button type="submit" form="legal-hold-form" disabled={busy || !reason.trim()}>
            {busy ? t('common.working') : t('hold.place')}
          </Button>
        </>
      }
    >
      <form id="legal-hold-form" onSubmit={submit} className="flex flex-col gap-3">
        <Field id="hold-reason" label={t('hold.reason')}>
          <Input id="hold-reason" value={reason} maxLength={500} required onChange={(event) => setReason(event.target.value)} />
        </Field>
        <Field id="hold-case" label={t('hold.case')}>
          <Input id="hold-case" value={caseReference} maxLength={120} onChange={(event) => setCaseReference(event.target.value)} />
        </Field>
        <Field id="hold-mailbox" label={t('hold.mailboxField')} help={t('hold.mailboxHelp')}>
          <SelectInput id="hold-mailbox" value={mailboxId} onChange={(event) => setMailboxId(event.target.value)}>
            <option value="">{t('hold.tenant')}</option>
            {mailboxes.map((mailbox) => (
              <option key={mailbox.id} value={mailbox.id}>
                {mailbox.address}
              </option>
            ))}
          </SelectInput>
        </Field>
      </form>
    </Modal>
  );
}

function ReleaseHold({ tenant, hold, onClose, onReleased }: { tenant: Tenant; hold: LegalHold | null; onClose: () => void; onReleased: () => void }) {
  const { t } = useText();
  const [reason, setReason] = useState('');
  const { busy, run } = useAction();

  useEffect(() => {
    if (hold) setReason('');
  }, [hold]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!hold) return;
    const result = await run(() => request<LegalHold>('POST', `/tenants/${tenant.id}/legal-holds/${hold.id}/release`, { body: { reason: reason.trim() } }));
    if (result) onReleased();
  };

  return (
    <Modal
      open={hold !== null}
      title={t('hold.releaseTitle')}
      onClose={onClose}
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button type="submit" form="release-hold-form" variant="destructive" disabled={busy || !reason.trim()}>
            {busy ? t('common.working') : t('hold.release')}
          </Button>
        </>
      }
    >
      <form id="release-hold-form" onSubmit={submit} className="flex flex-col gap-3">
        <p className="text-sm">{hold?.reason}</p>
        <Field id="release-reason" label={t('hold.releaseReason')}>
          <Input id="release-reason" value={reason} maxLength={500} required onChange={(event) => setReason(event.target.value)} />
        </Field>
      </form>
    </Modal>
  );
}
