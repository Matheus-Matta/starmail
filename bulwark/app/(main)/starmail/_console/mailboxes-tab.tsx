'use client';

import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { can, download, formatBytes, GIB, generatePassword, request, type Identity } from '@/lib/starmail/client';
import type { Domain, Mailbox, Tenant } from '@/lib/starmail/types';
import { ImportMailboxes } from './bulk-import';
import { Cell, ConfirmModal, Field, Modal, Section, SelectInput, StatusBadge, Table, TRANSITIONAL, useAction, useNotice, usePolling, useText } from './shared';

type Pending = { kind: 'disable' | 'enable' | 'delete'; mailbox: Mailbox } | { kind: 'rotate'; mailbox: Mailbox } | null;

export function MailboxesTab({ identity, tenant }: { identity: Identity; tenant: Tenant }) {
  const { t } = useText();
  const notice = useNotice();
  const [mailboxes, setMailboxes] = useState<Mailbox[] | null>(null);
  const [domains, setDomains] = useState<Domain[]>([]);
  const [creating, setCreating] = useState(false);
  const [importing, setImporting] = useState(false);
  const [pending, setPending] = useState<Pending>(null);
  const { busy, run } = useAction();
  const manage = can(identity, tenant.id, 'manage_mailboxes') && tenant.status === 'active';

  const load = useCallback(async () => {
    const result = await run(() => Promise.all([
      request<Mailbox[]>('GET', `/tenants/${tenant.id}/mailboxes`),
      request<Domain[]>('GET', `/tenants/${tenant.id}/domains`),
    ]));
    if (result) {
      setMailboxes(result[0].data.filter((mailbox) => mailbox.status !== 'deleted'));
      setDomains(result[1].data);
    }
  }, [run, tenant.id]);

  useEffect(() => {
    void load();
  }, [load]);
  usePolling(load, !!mailboxes?.some((mailbox) => TRANSITIONAL.has(mailbox.status)));

  const usable = domains.filter((domain) => domain.status === 'verified' || domain.status === 'active');

  const mutate = async (kind: 'disable' | 'enable' | 'delete', mailbox: Mailbox) => {
    const base = `/tenants/${tenant.id}/mailboxes/${mailbox.id}`;
    const result = await run(
      () => (kind === 'delete' ? request('DELETE', base, { version: mailbox.version }) : request('POST', `${base}/${kind}`, { version: mailbox.version })),
      () => void load(),
    );
    setPending(null);
    if (result) {
      notice('info', t('common.queued'));
      await load();
    }
  };

  const exportCsv = async () => {
    const text = await run(() => download(`/tenants/${tenant.id}/mailbox-export`, `${tenant.slug}-mailboxes.csv`));
    if (text !== undefined) notice('info', t('bulk.exported'));
  };

  return (
    <Section
      title={t('tab.mailboxes')}
      actions={
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" onClick={() => void exportCsv()} disabled={busy || !mailboxes?.length}>
            {t('bulk.export')}
          </Button>
          {manage ? (
            <>
              <Button variant="outline" size="sm" onClick={() => setImporting(true)} disabled={usable.length === 0}>
                {t('bulk.import')}
              </Button>
              <Button size="sm" onClick={() => setCreating(true)} disabled={usable.length === 0} title={usable.length === 0 ? t('mailboxes.noDomain') : undefined}>
                {t('mailboxes.add')}
              </Button>
            </>
          ) : null}
        </div>
      }
    >
      {manage && usable.length === 0 && mailboxes !== null ? <p className="mb-3 text-sm text-muted-foreground">{t('mailboxes.noDomain')}</p> : null}
      {mailboxes === null ? (
        <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
      ) : (
        <Table
          head={[t('mailboxes.address'), t('mailboxes.displayName'), t('mailboxes.status'), t('mailboxes.used'), manage ? t('common.actions') : '']}
          isEmpty={mailboxes.length === 0}
          empty={t('mailboxes.empty')}
        >
          {mailboxes.map((mailbox) => (
            <tr key={mailbox.id}>
              <Cell className="font-medium">{mailbox.address}</Cell>
              <Cell className="text-muted-foreground">{mailbox.displayName ?? t('common.none')}</Cell>
              <Cell><StatusBadge status={mailbox.status} /></Cell>
              <Cell className="tabular-nums text-muted-foreground">
                {formatBytes(mailbox.usedBytes)} / {formatBytes(mailbox.quotaBytes)}
              </Cell>
              <Cell>
                <div className="flex flex-wrap justify-end gap-2">
                {manage && mailbox.status === 'active' ? (
                  <>
                    <Button variant="outline" size="xs" onClick={() => setPending({ kind: 'rotate', mailbox })}>
                      {t('mailboxes.rotate')}
                    </Button>
                    <Button variant="outline" size="xs" onClick={() => setPending({ kind: 'disable', mailbox })}>
                      {t('mailboxes.disable')}
                    </Button>
                  </>
                ) : null}
                {manage && mailbox.status === 'disabled' ? (
                  <>
                    <Button variant="outline" size="xs" onClick={() => setPending({ kind: 'rotate', mailbox })}>
                      {t('mailboxes.rotate')}
                    </Button>
                    <Button variant="outline" size="xs" onClick={() => void mutate('enable', mailbox)} disabled={busy}>
                      {t('mailboxes.enable')}
                    </Button>
                  </>
                ) : null}
                {manage && ['active', 'disabled', 'failed'].includes(mailbox.status) ? (
                  <Button variant="destructive" size="xs" onClick={() => setPending({ kind: 'delete', mailbox })}>
                    {t('mailboxes.delete')}
                  </Button>
                ) : null}
                </div>
              </Cell>
            </tr>
          ))}
        </Table>
      )}

      <CreateMailbox
        open={creating}
        tenant={tenant}
        domains={usable}
        onClose={() => setCreating(false)}
        onCreated={() => {
          setCreating(false);
          void load();
        }}
      />
      <ImportMailboxes
        open={importing}
        tenant={tenant}
        onClose={() => setImporting(false)}
        onImported={() => {
          setImporting(false);
          void load();
        }}
      />
      <ConfirmModal
        open={pending?.kind === 'disable' || pending?.kind === 'delete'}
        title={pending?.kind === 'delete' ? t('mailboxes.delete') : t('mailboxes.disable')}
        message={pending?.kind === 'delete' ? t('mailboxes.deleteConfirm', { address: pending.mailbox.address }) : pending?.mailbox.address ?? ''}
        confirmLabel={t('common.confirm')}
        destructive
        busy={busy}
        onConfirm={() => pending && pending.kind !== 'rotate' && void mutate(pending.kind, pending.mailbox)}
        onClose={() => setPending(null)}
      />
      <RotatePassword
        mailbox={pending?.kind === 'rotate' ? pending.mailbox : null}
        tenant={tenant}
        onClose={() => setPending(null)}
        onDone={() => {
          setPending(null);
          void load();
        }}
      />
    </Section>
  );
}

function PasswordField({ id, value, onChange }: { id: string; value: string; onChange: (value: string) => void }) {
  const { t } = useText();
  return (
    <Field id={id} label={t('mailboxes.password')} help={t('mailboxes.passwordHelp')}>
      <div className="flex gap-2">
        <Input
          id={id}
          type="text"
          value={value}
          onChange={(event) => onChange(event.target.value)}
          minLength={12}
          maxLength={256}
          required
          autoComplete="new-password"
          spellCheck={false}
          className="font-mono"
        />
        <Button type="button" variant="outline" onClick={() => onChange(generatePassword())}>
          {t('mailboxes.generate')}
        </Button>
      </div>
    </Field>
  );
}

function CreateMailbox({
  open,
  tenant,
  domains,
  onClose,
  onCreated,
}: {
  open: boolean;
  tenant: Tenant;
  domains: Domain[];
  onClose: () => void;
  onCreated: () => void;
}) {
  const { t } = useText();
  const notice = useNotice();
  const [form, setForm] = useState({ domainId: '', localPart: '', displayName: '', password: '', quotaGiB: '' });
  const [key, setKey] = useState(() => crypto.randomUUID());
  const { busy, run } = useAction();

  // Reset only when the form opens: the domain list is rebuilt on every
  // refresh of the tab, and what the operator typed must survive that.
  useEffect(() => {
    if (open) {
      setForm({ domainId: '', localPart: '', displayName: '', password: generatePassword(), quotaGiB: '' });
      setKey(crypto.randomUUID());
    }
  }, [open]);
  // The chosen domain, or the first one while none (or a vanished one) is
  // chosen: derived here, so no update can race what the operator types.
  const domainId = domains.some((entry) => entry.id === form.domainId) ? form.domainId : (domains[0]?.id ?? '');
  const update = (patch: Partial<typeof form>) => setForm((current) => ({ ...current, ...patch }));

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    const body: Record<string, unknown> = {
      domainId,
      localPart: form.localPart.trim(),
      password: form.password,
    };
    if (form.displayName.trim()) body.displayName = form.displayName.trim();
    if (form.quotaGiB.trim()) body.quotaBytes = Math.round(Number(form.quotaGiB) * GIB);
    const result = await run(() => request<Mailbox>('POST', `/tenants/${tenant.id}/mailboxes`, { body, idempotencyKey: key }));
    if (result) {
      // The password exists in readable form only here: show it once.
      notice('secret', t('mailboxes.passwordShown', { password: form.password }));
      setForm((current) => ({ ...current, password: '' }));
      onCreated();
    }
  };

  const domain = domains.find((entry) => entry.id === domainId);
  return (
    <Modal open={open} title={t('mailboxes.add')} onClose={onClose}>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <div className="grid grid-cols-[1fr_auto_1fr] items-end gap-2">
          <Field id="mailbox-local" label={t('mailboxes.localPart')}>
            <Input
              id="mailbox-local"
              value={form.localPart}
              onChange={(event) => update({ localPart: event.target.value.toLowerCase() })}
              required
              maxLength={64}
              spellCheck={false}
              autoComplete="off"
            />
          </Field>
          <span className="pb-2 text-muted-foreground">@</span>
          <Field id="mailbox-domain" label={t('mailboxes.domain')}>
            <SelectInput id="mailbox-domain" value={domainId} onChange={(event) => update({ domainId: event.target.value })} required>
              {domains.map((entry) => (
                <option key={entry.id} value={entry.id}>
                  {entry.name}
                </option>
              ))}
            </SelectInput>
          </Field>
        </div>
        {domain && form.localPart ? <p className="text-xs text-muted-foreground">{`${form.localPart}@${domain.name}`}</p> : null}
        <Field id="mailbox-display" label={t('mailboxes.displayName')}>
          <Input id="mailbox-display" value={form.displayName} onChange={(event) => update({ displayName: event.target.value })} maxLength={120} />
        </Field>
        <PasswordField id="mailbox-password" value={form.password} onChange={(password) => update({ password })} />
        <Field id="mailbox-quota" label={t('mailboxes.quota')} help={t('mailboxes.quotaHelp')}>
          <Input
            id="mailbox-quota"
            type="number"
            inputMode="decimal"
            min="0.02"
            step="0.01"
            value={form.quotaGiB}
            onChange={(event) => update({ quotaGiB: event.target.value })}
          />
        </Field>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button type="submit" disabled={busy || !domainId}>
            {busy ? t('common.working') : t('common.create')}
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function RotatePassword({ mailbox, tenant, onClose, onDone }: { mailbox: Mailbox | null; tenant: Tenant; onClose: () => void; onDone: () => void }) {
  const { t } = useText();
  const notice = useNotice();
  const [password, setPassword] = useState('');
  const [key, setKey] = useState(() => crypto.randomUUID());
  const { busy, run } = useAction();

  useEffect(() => {
    if (mailbox) {
      setPassword(generatePassword());
      setKey(crypto.randomUUID());
    }
  }, [mailbox]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!mailbox) return;
    const result = await run(() =>
      request('POST', `/tenants/${tenant.id}/mailboxes/${mailbox.id}/rotate-credentials`, {
        body: { password },
        version: mailbox.version,
        idempotencyKey: key,
      }),
    );
    if (result) {
      notice('secret', t('mailboxes.passwordShown', { password }));
      setPassword('');
      onDone();
    }
  };

  return (
    <Modal open={mailbox !== null} title={mailbox ? t('mailboxes.rotateTitle', { address: mailbox.address }) : ''} onClose={onClose}>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <PasswordField id="rotate-password" value={password} onChange={setPassword} />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button type="submit" disabled={busy}>
            {busy ? t('common.working') : t('common.save')}
          </Button>
        </div>
      </form>
    </Modal>
  );
}
