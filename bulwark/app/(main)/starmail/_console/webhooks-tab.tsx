'use client';

import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { can, request, type Identity } from '@/lib/starmail/client';
import type { MessageKey } from '@/lib/starmail/messages';
import { WEBHOOK_EVENT_GROUPS, type Tenant, type Webhook, type WebhookDelivery } from '@/lib/starmail/types';
import { Cell, ConfirmModal, CopyValue, Field, Modal, Section, StatusBadge, Table, useAction, useDateFormat, useNotice, usePolling, useText } from './shared';

/**
 * Webhook endpoints of a tenant. Reading needs view_audit (deliveries carry
 * audit events); changes need manage_webhooks. Signing secrets are shown
 * once, after create and rotate, and never kept by the console.
 */
export function WebhooksTab({ identity, tenant }: { identity: Identity; tenant: Tenant }) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const notice = useNotice();
  const [hooks, setHooks] = useState<Webhook[] | null>(null);
  const [editing, setEditing] = useState<Webhook | 'new' | null>(null);
  const [secret, setSecret] = useState<string | null>(null);
  const [rotating, setRotating] = useState<Webhook | null>(null);
  const [deleting, setDeleting] = useState<Webhook | null>(null);
  const [history, setHistory] = useState<Webhook | null>(null);
  const { busy, run } = useAction();
  const manage = can(identity, tenant.id, 'manage_webhooks') && tenant.status !== 'deleting' && tenant.status !== 'deleted';
  const base = `/tenants/${tenant.id}/webhooks`;

  const load = useCallback(async () => {
    const result = await run(() => request<Webhook[]>('GET', base));
    if (result) setHooks(result.data);
  }, [run, base]);

  useEffect(() => {
    void load();
  }, [load]);
  usePolling(load, !!hooks?.some((hook) => (hook.deliveryStats?.pending ?? 0) > 0));

  const sendTest = async (hook: Webhook) => {
    const result = await run(() => request('POST', `${base}/${hook.id}/test`));
    if (result) {
      notice('info', t('webhooks.testQueued'));
      await load();
    }
  };

  const rotate = async (hook: Webhook) => {
    const result = await run(() => request<Webhook>('POST', `${base}/${hook.id}/rotate-secret`, { version: hook.version }), () => void load());
    setRotating(null);
    if (result) {
      setSecret(typeof result.body?.secret === 'string' ? result.body.secret : null);
      await load();
    }
  };

  const remove = async (hook: Webhook) => {
    const result = await run(() => request('DELETE', `${base}/${hook.id}`, { version: hook.version }), () => void load());
    setDeleting(null);
    if (result) await load();
  };

  return (
    <div className="flex flex-col gap-4">
      <Section
        title={t('webhooks.title')}
        actions={
          <div className="flex gap-2">
            <Button variant="outline" size="sm" onClick={() => void load()}>
              {t('app.refresh')}
            </Button>
            {manage ? (
              <Button size="sm" onClick={() => setEditing('new')}>
                {t('webhooks.add')}
              </Button>
            ) : null}
          </div>
        }
      >
        <p className="mb-3 text-sm text-muted-foreground">{t('webhooks.intro')}</p>
        {hooks === null ? (
          <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
        ) : (
          <Table
            head={[t('webhooks.url'), t('webhooks.events'), t('webhooks.status'), t('webhooks.deliveries'), t('common.actions')]}
            isEmpty={hooks.length === 0}
            empty={t('webhooks.empty')}
          >
            {hooks.map((hook) => (
              <tr key={hook.id}>
                <Cell className="max-w-xs">
                  <span className="block font-mono text-xs break-all">{hook.url}</span>
                  {hook.description ? <span className="mt-1 block text-xs text-muted-foreground">{hook.description}</span> : null}
                </Cell>
                <Cell>
                  <div className="flex flex-wrap gap-1">
                    {hook.eventTypes.map((pattern) => (
                      <span key={pattern} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                        {pattern}
                      </span>
                    ))}
                  </div>
                </Cell>
                <Cell>
                  <StatusBadge status={hook.enabled ? 'active' : 'disabled'} />
                </Cell>
                <Cell className="text-xs text-muted-foreground">
                  <span className="block tabular-nums">
                    {t('webhooks.stats', { pending: hook.deliveryStats?.pending ?? 0, failed: hook.deliveryStats?.failed ?? 0 })}
                  </span>
                  <span className="block">
                    {hook.deliveryStats?.lastDeliveredAt
                      ? t('webhooks.lastDelivered', { time: formatDate(hook.deliveryStats.lastDeliveredAt) })
                      : t('webhooks.neverDelivered')}
                  </span>
                </Cell>
                <Cell>
                  <div className="flex flex-wrap justify-end gap-2">
                    <Button variant="outline" size="xs" onClick={() => setHistory(hook)}>
                      {t('webhooks.deliveries')}
                    </Button>
                    {manage ? (
                      <>
                        <Button variant="outline" size="xs" disabled={busy || !hook.enabled} onClick={() => void sendTest(hook)}>
                          {t('webhooks.test')}
                        </Button>
                        <Button variant="outline" size="xs" onClick={() => setEditing(hook)}>
                          {t('webhooks.edit')}
                        </Button>
                        <Button variant="outline" size="xs" onClick={() => setRotating(hook)}>
                          {t('webhooks.rotate')}
                        </Button>
                        <Button variant="outline" size="xs" onClick={() => setDeleting(hook)}>
                          {t('webhooks.delete')}
                        </Button>
                      </>
                    ) : null}
                  </div>
                </Cell>
              </tr>
            ))}
          </Table>
        )}
      </Section>

      <WebhookForm
        tenant={tenant}
        hook={editing}
        onClose={() => setEditing(null)}
        onSaved={(created) => {
          setEditing(null);
          if (created) setSecret(created);
          void load();
        }}
      />
      <Modal open={secret !== null} title={t('webhooks.secretTitle')} onClose={() => setSecret(null)} footer={<Button onClick={() => setSecret(null)}>{t('common.close')}</Button>}>
        <p className="text-sm font-medium text-warning">{t('webhooks.secretOnce')}</p>
        {secret ? <CopyValue value={secret} /> : null}
        <p className="text-xs text-muted-foreground">{t('webhooks.secretHelp')}</p>
      </Modal>
      <Deliveries tenant={tenant} hook={history} manage={manage} onClose={() => setHistory(null)} onChanged={() => void load()} />
      <ConfirmModal
        open={rotating !== null}
        title={t('webhooks.rotate')}
        message={t('webhooks.rotateConfirm')}
        confirmLabel={t('webhooks.rotate')}
        busy={busy}
        onConfirm={() => rotating && void rotate(rotating)}
        onClose={() => setRotating(null)}
      />
      <ConfirmModal
        open={deleting !== null}
        title={t('webhooks.delete')}
        message={deleting ? t('webhooks.deleteConfirm', { url: deleting.url }) : ''}
        confirmLabel={t('webhooks.delete')}
        destructive
        busy={busy}
        onConfirm={() => deleting && void remove(deleting)}
        onClose={() => setDeleting(null)}
      />
    </div>
  );
}

function groupsOf(patterns: string[]): { all: boolean; groups: Set<string>; custom: string[] } {
  const groups = new Set<string>();
  const custom: string[] = [];
  for (const pattern of patterns) {
    const group = pattern.endsWith('.*') ? pattern.slice(0, -2) : null;
    if (group && (WEBHOOK_EVENT_GROUPS as readonly string[]).includes(group)) groups.add(group);
    else if (pattern !== '*') custom.push(pattern);
  }
  return { all: patterns.includes('*'), groups, custom };
}

/** Create (hook = 'new') or edit an endpoint. `onSaved` gets the secret of a new one. */
function WebhookForm({
  tenant,
  hook,
  onClose,
  onSaved,
}: {
  tenant: Tenant;
  hook: Webhook | 'new' | null;
  onClose: () => void;
  onSaved: (secret: string | null) => void;
}) {
  const { t } = useText();
  const [url, setUrl] = useState('');
  const [description, setDescription] = useState('');
  const [all, setAll] = useState(true);
  const [groups, setGroups] = useState<Set<string>>(new Set());
  const [custom, setCustom] = useState<string[]>([]);
  const [enabled, setEnabled] = useState(true);
  const [key, setKey] = useState(() => crypto.randomUUID());
  const { busy, run } = useAction();
  const open = hook !== null;

  useEffect(() => {
    if (!hook) return;
    setKey(crypto.randomUUID());
    if (hook === 'new') {
      setUrl('');
      setDescription('');
      setAll(true);
      setGroups(new Set());
      setCustom([]);
      setEnabled(true);
    } else {
      const parsed = groupsOf(hook.eventTypes);
      setUrl(hook.url);
      setDescription(hook.description ?? '');
      setAll(parsed.all);
      setGroups(parsed.groups);
      setCustom(parsed.custom);
      setEnabled(hook.enabled);
    }
  }, [hook]);

  // Exact actions set through the API are kept as they are.
  const eventTypes = all ? ['*'] : [...[...groups].map((group) => `${group}.*`), ...custom];

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!hook) return;
    const body = { url: url.trim(), description: description.trim() || null, eventTypes, enabled };
    const base = `/tenants/${tenant.id}/webhooks`;
    const result = await run(() =>
      hook === 'new'
        ? request<Webhook>('POST', base, { body, idempotencyKey: key })
        : request<Webhook>('PUT', `${base}/${hook.id}`, { body, version: hook.version, idempotencyKey: key }),
    );
    if (result) onSaved(hook === 'new' && typeof result.body?.secret === 'string' ? result.body.secret : null);
  };

  const toggle = (group: string) =>
    setGroups((current) => {
      const next = new Set(current);
      if (next.has(group)) next.delete(group);
      else next.add(group);
      return next;
    });

  return (
    <Modal open={open} title={hook === 'new' ? t('webhooks.add') : t('webhooks.edit')} onClose={onClose}>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <Field id="webhook-url" label={t('webhooks.url')} help={t('webhooks.urlHelp')}>
          <Input
            id="webhook-url"
            type="url"
            value={url}
            onChange={(event) => setUrl(event.target.value)}
            placeholder="https://hooks.example.com/starmail"
            required
            maxLength={2048}
            spellCheck={false}
            autoComplete="off"
          />
        </Field>
        <Field id="webhook-description" label={t('webhooks.description')}>
          <Input id="webhook-description" value={description} onChange={(event) => setDescription(event.target.value)} maxLength={200} autoComplete="off" />
        </Field>
        <fieldset className="flex flex-col gap-2">
          <legend className="mb-1 text-sm font-medium">{t('webhooks.events')}</legend>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={all} onChange={(event) => setAll(event.target.checked)} />
            {t('webhooks.allEvents')}
          </label>
          {!all ? (
            <div className="grid grid-cols-2 gap-1 pl-6">
              {WEBHOOK_EVENT_GROUPS.map((group) => (
                <label key={group} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={groups.has(group)} onChange={() => toggle(group)} />
                  {t(`webhooks.group.${group}` as MessageKey)}
                </label>
              ))}
            </div>
          ) : null}
          {!all && custom.length > 0 ? (
            <p className="pl-6 text-xs text-muted-foreground">{t('webhooks.customKept', { patterns: custom.join(', ') })}</p>
          ) : null}
        </fieldset>
        {hook !== 'new' ? (
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={enabled} onChange={(event) => setEnabled(event.target.checked)} />
            {t('webhooks.enabled')}
          </label>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button type="submit" disabled={busy || eventTypes.length === 0 || !url.trim()}>
            {busy ? t('common.working') : hook === 'new' ? t('common.create') : t('common.save')}
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function Deliveries({
  tenant,
  hook,
  manage,
  onClose,
  onChanged,
}: {
  tenant: Tenant;
  hook: Webhook | null;
  manage: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const notice = useNotice();
  const [rows, setRows] = useState<WebhookDelivery[] | null>(null);
  const { busy, run } = useAction();
  const base = hook ? `/tenants/${tenant.id}/webhooks/${hook.id}` : null;

  const load = useCallback(async () => {
    if (!base) return;
    const result = await run(() => request<WebhookDelivery[]>('GET', `${base}/deliveries?limit=50`));
    if (result) setRows(result.data);
  }, [run, base]);

  useEffect(() => {
    setRows(null);
    void load();
  }, [load]);
  usePolling(load, !!rows?.some((row) => row.status === 'pending'));

  const retry = async (delivery: WebhookDelivery) => {
    if (!base) return;
    const result = await run(() => request('POST', `${base}/deliveries/${delivery.id}/retry`));
    if (result) {
      notice('info', t('webhooks.retried'));
      await load();
      onChanged();
    }
  };

  return (
    <Modal open={hook !== null} title={t('webhooks.deliveriesTitle')} onClose={onClose} footer={<Button onClick={onClose}>{t('common.close')}</Button>}>
      {hook ? <p className="font-mono text-xs break-all text-muted-foreground">{hook.url}</p> : null}
      {rows === null ? (
        <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
      ) : (
        <div className="max-h-[60vh] overflow-auto">
          <Table head={[t('webhooks.event'), t('webhooks.status'), t('webhooks.result'), '']} isEmpty={rows.length === 0} empty={t('webhooks.noDeliveries')}>
            {rows.map((row) => (
              <tr key={row.id}>
                <Cell className="text-xs">
                  <span className="block font-mono">{row.eventType}</span>
                  <span className="block text-muted-foreground">{formatDate(row.createdAt)}</span>
                </Cell>
                <Cell>
                  <StatusBadge status={row.status} />
                  <span className="mt-1 block text-xs tabular-nums text-muted-foreground">{t('webhooks.attempts', { count: row.attempts })}</span>
                </Cell>
                <Cell className="text-xs text-muted-foreground">
                  {row.status === 'delivered'
                    ? `HTTP ${row.lastStatusCode ?? ''}`
                    : row.lastError ?? t('common.none')}
                  {row.status === 'pending' && row.attempts > 0 ? (
                    <span className="block">{t('webhooks.nextAttempt', { time: formatDate(row.nextAttemptAt) })}</span>
                  ) : null}
                </Cell>
                <Cell className="text-right">
                  {manage && row.status === 'failed' ? (
                    <Button variant="outline" size="xs" disabled={busy} onClick={() => void retry(row)}>
                      {t('webhooks.retry')}
                    </Button>
                  ) : null}
                </Cell>
              </tr>
            ))}
          </Table>
        </div>
      )}
    </Modal>
  );
}
