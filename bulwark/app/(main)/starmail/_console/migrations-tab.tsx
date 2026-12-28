'use client';

import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { can, formatBytes, request, type Identity } from '@/lib/starmail/client';
import type { MailMigration, Mailbox, Tenant } from '@/lib/starmail/types';
import { Cell, ConfirmModal, Field, Modal, Section, SelectInput, StatusBadge, Table, TRANSITIONAL, useAction, useDateFormat, useNotice, usePolling, useText } from './shared';

type Pending = { kind: 'cancel' | 'retry'; migration: MailMigration } | null;

/**
 * Mail migrations from an external IMAP server into the tenant's
 * mailboxes: the list with live progress, a form to start one, and cancel
 * and retry. Source passwords go to the control plane and never come back.
 */
export function MigrationsTab({ identity, tenant }: { identity: Identity; tenant: Tenant }) {
  const { t } = useText();
  const notice = useNotice();
  const formatDate = useDateFormat();
  const [migrations, setMigrations] = useState<MailMigration[] | null>(null);
  const [mailboxes, setMailboxes] = useState<Mailbox[]>([]);
  const [creating, setCreating] = useState(false);
  const [pending, setPending] = useState<Pending>(null);
  const { busy, run } = useAction();
  const manage = can(identity, tenant.id, 'manage_mailboxes') && tenant.status === 'active';

  const load = useCallback(async () => {
    const result = await run(() => Promise.all([
      request<MailMigration[]>('GET', `/tenants/${tenant.id}/migrations`),
      request<Mailbox[]>('GET', `/tenants/${tenant.id}/mailboxes`),
    ]));
    if (result) {
      setMigrations(result[0].data);
      setMailboxes(result[1].data.filter((mailbox) => mailbox.status === 'active' || mailbox.status === 'provisioning'));
    }
  }, [run, tenant.id]);

  useEffect(() => {
    void load();
  }, [load]);
  usePolling(load, !!migrations?.some((migration) => TRANSITIONAL.has(migration.status)), 3000);

  const cancel = async (migration: MailMigration) => {
    const result = await run(
      () => request('POST', `/tenants/${tenant.id}/migrations/${migration.id}/cancel`, { version: migration.version }),
      () => void load(),
    );
    setPending(null);
    if (result) await load();
  };

  return (
    <Section
      title={t('migration.title')}
      actions={
        manage ? (
          <Button size="sm" onClick={() => setCreating(true)} disabled={mailboxes.length === 0} title={mailboxes.length === 0 ? t('migration.noMailbox') : undefined}>
            {t('migration.new')}
          </Button>
        ) : null
      }
    >
      <p className="mb-3 text-sm text-muted-foreground">{t('migration.help')}</p>
      {manage && mailboxes.length === 0 && migrations !== null ? <p className="mb-3 text-sm text-muted-foreground">{t('migration.noMailbox')}</p> : null}
      {migrations === null ? (
        <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
      ) : (
        <Table
          head={[t('migration.mailbox'), t('migration.source'), t('mailboxes.status'), t('migration.progress'), manage ? t('common.actions') : '']}
          isEmpty={migrations.length === 0}
          empty={t('migration.empty')}
        >
          {migrations.map((migration) => (
            <tr key={migration.id} data-migration={migration.status}>
              <Cell className="font-medium">
                {migration.mailboxAddress}
                <div className="text-xs font-normal text-muted-foreground">{formatDate(migration.createdAt)}</div>
              </Cell>
              <Cell className="text-muted-foreground">
                <div className="font-mono text-xs">{migration.sourceUsername}</div>
                <div className="font-mono text-xs">{`${migration.sourceHost}:${migration.sourcePort} (${migration.sourceSecurity})`}</div>
              </Cell>
              <Cell>
                <StatusBadge status={migration.status} />
                {migration.error ? <div className="mt-1 max-w-xs text-xs text-destructive">{migration.error}</div> : null}
              </Cell>
              <Cell className="tabular-nums text-muted-foreground">
                <div>{t('migration.folders', { done: migration.foldersDone, total: migration.foldersTotal })}</div>
                <div data-migration-messages>{t('migration.messages', { imported: migration.messagesImported, skipped: migration.messagesSkipped })}</div>
                <div className="text-xs">{formatBytes(migration.bytesImported)}</div>
              </Cell>
              <Cell>
                <div className="flex flex-wrap justify-end gap-2">
                  {manage && (migration.status === 'queued' || migration.status === 'running') ? (
                    <Button variant="outline" size="xs" onClick={() => setPending({ kind: 'cancel', migration })}>
                      {t('migration.cancel')}
                    </Button>
                  ) : null}
                  {manage && migration.status === 'failed' ? (
                    <Button variant="outline" size="xs" onClick={() => setPending({ kind: 'retry', migration })}>
                      {t('migration.retry')}
                    </Button>
                  ) : null}
                </div>
              </Cell>
            </tr>
          ))}
        </Table>
      )}

      <StartMigration
        open={creating}
        tenant={tenant}
        mailboxes={mailboxes}
        onClose={() => setCreating(false)}
        onStarted={() => {
          setCreating(false);
          notice('info', t('migration.started'));
          void load();
        }}
      />
      <ConfirmModal
        open={pending?.kind === 'cancel'}
        title={t('migration.cancel')}
        message={pending ? t('migration.cancelConfirm', { address: pending.migration.mailboxAddress }) : ''}
        confirmLabel={t('common.confirm')}
        destructive
        busy={busy}
        onConfirm={() => pending && void cancel(pending.migration)}
        onClose={() => setPending(null)}
      />
      <RetryMigration
        migration={pending?.kind === 'retry' ? pending.migration : null}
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

function StartMigration({
  open,
  tenant,
  mailboxes,
  onClose,
  onStarted,
}: {
  open: boolean;
  tenant: Tenant;
  mailboxes: Mailbox[];
  onClose: () => void;
  onStarted: () => void;
}) {
  const { t } = useText();
  const { busy, run } = useAction();
  const [form, setForm] = useState({ mailboxId: '', host: '', port: '', security: 'tls', username: '', password: '', exclude: '' });
  const [key, setKey] = useState(() => crypto.randomUUID());

  useEffect(() => {
    if (open) {
      setForm({ mailboxId: '', host: '', port: '', security: 'tls', username: '', password: '', exclude: '' });
      setKey(crypto.randomUUID());
    }
  }, [open]);
  const mailboxId = mailboxes.some((entry) => entry.id === form.mailboxId) ? form.mailboxId : (mailboxes[0]?.id ?? '');
  const update = (patch: Partial<typeof form>) => setForm((current) => ({ ...current, ...patch }));

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    const source: Record<string, unknown> = {
      host: form.host.trim(),
      security: form.security,
      username: form.username.trim(),
      password: form.password,
    };
    if (form.port.trim()) source.port = Number(form.port);
    const excludeFolders = form.exclude
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean);
    const result = await run(() =>
      request<MailMigration>('POST', `/tenants/${tenant.id}/migrations`, { body: { mailboxId, source, excludeFolders }, idempotencyKey: key }),
    );
    if (result) {
      setForm((current) => ({ ...current, password: '' }));
      onStarted();
    }
  };

  return (
    <Modal open={open} title={t('migration.new')} onClose={onClose}>
      <form onSubmit={submit} className="flex flex-col gap-3" data-start-migration>
        <Field id="migration-mailbox" label={t('migration.mailbox')}>
          <SelectInput id="migration-mailbox" value={mailboxId} onChange={(event) => update({ mailboxId: event.target.value })} required>
            {mailboxes.map((entry) => (
              <option key={entry.id} value={entry.id}>
                {entry.address}
              </option>
            ))}
          </SelectInput>
        </Field>
        <div className="grid grid-cols-[1fr_7rem] gap-2">
          <Field id="migration-host" label={t('migration.host')}>
            <Input id="migration-host" value={form.host} onChange={(event) => update({ host: event.target.value })} required maxLength={253} spellCheck={false} autoComplete="off" placeholder="imap.example.com" />
          </Field>
          <Field id="migration-port" label={t('migration.port')}>
            <Input
              id="migration-port"
              type="number"
              min="1"
              max="65535"
              value={form.port}
              onChange={(event) => update({ port: event.target.value })}
              placeholder={form.security === 'tls' ? '993' : '143'}
            />
          </Field>
        </div>
        <Field id="migration-security" label={t('migration.security')}>
          <SelectInput id="migration-security" value={form.security} onChange={(event) => update({ security: event.target.value })}>
            <option value="tls">{t('migration.security.tls')}</option>
            <option value="starttls">{t('migration.security.starttls')}</option>
          </SelectInput>
        </Field>
        <Field id="migration-username" label={t('migration.username')}>
          <Input id="migration-username" value={form.username} onChange={(event) => update({ username: event.target.value })} required maxLength={256} spellCheck={false} autoComplete="off" />
        </Field>
        <Field id="migration-password" label={t('migration.password')} help={t('migration.passwordHelp')}>
          <Input id="migration-password" type="password" value={form.password} onChange={(event) => update({ password: event.target.value })} required maxLength={1024} autoComplete="off" />
        </Field>
        <Field id="migration-exclude" label={t('migration.exclude')} help={t('migration.excludeHelp')}>
          <textarea
            id="migration-exclude"
            value={form.exclude}
            onChange={(event) => update({ exclude: event.target.value })}
            rows={3}
            spellCheck={false}
            className="w-full rounded-md border border-input bg-background px-3 py-2 font-mono text-sm"
          />
        </Field>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button type="submit" disabled={busy || !mailboxId}>
            {busy ? t('common.working') : t('migration.start')}
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function RetryMigration({ migration, tenant, onClose, onDone }: { migration: MailMigration | null; tenant: Tenant; onClose: () => void; onDone: () => void }) {
  const { t } = useText();
  const { busy, run } = useAction();
  const [password, setPassword] = useState('');
  const [key, setKey] = useState(() => crypto.randomUUID());

  useEffect(() => {
    if (migration) {
      setPassword('');
      setKey(crypto.randomUUID());
    }
  }, [migration]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!migration) return;
    const result = await run(() =>
      request('POST', `/tenants/${tenant.id}/migrations/${migration.id}/retry`, { body: { password }, version: migration.version, idempotencyKey: key }),
    );
    if (result) {
      setPassword('');
      onDone();
    }
  };

  return (
    <Modal open={migration !== null} title={migration ? t('migration.retryTitle', { address: migration.mailboxAddress }) : ''} onClose={onClose}>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <p className="text-sm text-muted-foreground">{t('migration.retryHelp')}</p>
        <Field id="retry-migration-password" label={t('migration.password')}>
          <Input id="retry-migration-password" type="password" value={password} onChange={(event) => setPassword(event.target.value)} required maxLength={1024} autoComplete="off" />
        </Field>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button type="submit" disabled={busy}>
            {busy ? t('common.working') : t('migration.retry')}
          </Button>
        </div>
      </form>
    </Modal>
  );
}
