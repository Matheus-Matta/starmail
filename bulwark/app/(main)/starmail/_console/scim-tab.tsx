'use client';

import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { request, type Identity } from '@/lib/starmail/client';
import type { ScimToken, Tenant } from '@/lib/starmail/types';
import { Cell, ConfirmModal, CopyValue, Field, Modal, Section, StatusBadge, Table, useAction, useDateFormat, useText } from './shared';

/** live, revoked or expired, from the token's dates. */
export function tokenStatus(token: ScimToken, now = Date.now()): 'active' | 'revoked' | 'expired' {
  if (token.revokedAt) return 'revoked';
  return Date.parse(token.expiresAt) <= now ? 'expired' : 'active';
}

/**
 * SCIM 2.0 provisioning: the base URL and the bearer tokens the tenant's
 * identity provider uses to create, update and remove mailboxes. Needs
 * manage_scim. A token is shown once, when it is created, and never kept by
 * the console.
 */
export function ScimTab({ tenant }: { identity: Identity; tenant: Tenant }) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const [tokens, setTokens] = useState<ScimToken[] | null>(null);
  const [baseUrl, setBaseUrl] = useState<string>('');
  const [creating, setCreating] = useState(false);
  const [secret, setSecret] = useState<string | null>(null);
  const [revoking, setRevoking] = useState<ScimToken | null>(null);
  const { busy, run } = useAction();
  const manage = tenant.status !== 'deleting' && tenant.status !== 'deleted';
  const base = `/tenants/${tenant.id}/scim-tokens`;

  const load = useCallback(async () => {
    const result = await run(() => request<ScimToken[]>('GET', base));
    if (result) {
      setTokens(result.data);
      setBaseUrl(typeof result.meta?.scimBaseUrl === 'string' ? result.meta.scimBaseUrl : '');
    }
  }, [run, base]);

  useEffect(() => {
    void load();
  }, [load]);

  const revoke = async (token: ScimToken) => {
    const result = await run(() => request('DELETE', `${base}/${token.id}`, { version: token.version }), () => void load());
    setRevoking(null);
    if (result) await load();
  };

  // A bare path means the control plane does not know its public address.
  const relative = baseUrl.startsWith('/');

  return (
    <div className="flex flex-col gap-4">
      <Section
        title={t('scim.title')}
        actions={
          <div className="flex gap-2">
            <Button variant="outline" size="sm" onClick={() => void load()}>
              {t('app.refresh')}
            </Button>
            {manage ? (
              <Button size="sm" onClick={() => setCreating(true)}>
                {t('scim.add')}
              </Button>
            ) : null}
          </div>
        }
      >
        <p className="mb-3 text-sm text-muted-foreground">{t('scim.intro')}</p>
        <div className="mb-4 flex flex-col gap-1">
          <span className="text-sm font-medium">{t('scim.baseUrl')}</span>
          {baseUrl ? <CopyValue value={baseUrl} /> : null}
          {relative ? <p className="text-xs text-muted-foreground">{t('scim.relativeHint')}</p> : null}
          <p className="text-xs text-muted-foreground">{t('scim.mapping')}</p>
        </div>
        {tokens === null ? (
          <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
        ) : (
          <Table
            head={[t('scim.description'), t('scim.status'), t('scim.expires'), t('scim.lastUsed'), t('common.actions')]}
            isEmpty={tokens.length === 0}
            empty={t('scim.empty')}
          >
            {tokens.map((token) => {
              const status = tokenStatus(token);
              return (
                <tr key={token.id}>
                  <Cell>
                    <span className="block">{token.description}</span>
                    <span className="block text-xs text-muted-foreground">{t('scim.createdBy', { actor: token.createdBy, time: formatDate(token.createdAt) })}</span>
                  </Cell>
                  <Cell>
                    <StatusBadge status={status} />
                  </Cell>
                  <Cell className="text-xs text-muted-foreground">{formatDate(token.expiresAt)}</Cell>
                  <Cell className="text-xs text-muted-foreground">{token.lastUsedAt ? formatDate(token.lastUsedAt) : t('scim.neverUsed')}</Cell>
                  <Cell>
                    <div className="flex justify-end">
                      {manage && status === 'active' ? (
                        <Button variant="outline" size="xs" onClick={() => setRevoking(token)}>
                          {t('scim.revoke')}
                        </Button>
                      ) : null}
                    </div>
                  </Cell>
                </tr>
              );
            })}
          </Table>
        )}
      </Section>

      <CreateToken
        tenant={tenant}
        open={creating}
        onClose={() => setCreating(false)}
        onCreated={(token) => {
          setCreating(false);
          setSecret(token);
          void load();
        }}
      />
      <Modal open={secret !== null} title={t('scim.tokenTitle')} onClose={() => setSecret(null)} footer={<Button onClick={() => setSecret(null)}>{t('common.close')}</Button>}>
        <p className="text-sm font-medium text-warning">{t('scim.tokenOnce')}</p>
        {secret ? <CopyValue value={secret} /> : null}
        <p className="text-xs text-muted-foreground">{t('scim.tokenHelp')}</p>
      </Modal>
      <ConfirmModal
        open={revoking !== null}
        title={t('scim.revoke')}
        message={revoking ? t('scim.revokeConfirm', { description: revoking.description }) : ''}
        confirmLabel={t('scim.revoke')}
        destructive
        busy={busy}
        onConfirm={() => revoking && void revoke(revoking)}
        onClose={() => setRevoking(null)}
      />
    </div>
  );
}

function CreateToken({ tenant, open, onClose, onCreated }: { tenant: Tenant; open: boolean; onClose: () => void; onCreated: (token: string | null) => void }) {
  const { t } = useText();
  const [description, setDescription] = useState('');
  const [days, setDays] = useState('365');
  const [key, setKey] = useState(() => crypto.randomUUID());
  const { busy, run } = useAction();

  useEffect(() => {
    if (!open) return;
    setDescription('');
    setDays('365');
    setKey(crypto.randomUUID());
  }, [open]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    const body = { description: description.trim(), expiresInDays: Number(days) };
    const result = await run(() => request<ScimToken>('POST', `/tenants/${tenant.id}/scim-tokens`, { body, idempotencyKey: key }));
    if (result) onCreated(typeof result.body?.token === 'string' ? result.body.token : null);
  };

  return (
    <Modal
      open={open}
      title={t('scim.add')}
      onClose={onClose}
      footer={
        <>
          <Button variant="outline" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button type="submit" form="scim-token-form" disabled={busy || !description.trim()}>
            {busy ? t('common.working') : t('scim.create')}
          </Button>
        </>
      }
    >
      <form id="scim-token-form" onSubmit={submit} className="flex flex-col gap-3">
        <Field id="scim-description" label={t('scim.description')} help={t('scim.descriptionHelp')}>
          <Input id="scim-description" value={description} maxLength={120} required onChange={(event) => setDescription(event.target.value)} />
        </Field>
        <Field id="scim-days" label={t('scim.expiresIn')}>
          <Input id="scim-days" type="number" min={1} max={730} step={1} value={days} required onChange={(event) => setDays(event.target.value)} />
        </Field>
      </form>
    </Modal>
  );
}
