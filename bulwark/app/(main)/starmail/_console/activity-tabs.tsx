'use client';

import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { download, request, type Identity } from '@/lib/starmail/client';
import type { MessageKey } from '@/lib/starmail/messages';
import { TENANT_ROLES, type AuditEvent, type Job, type PersonalDataReport, type RoleBinding, type SecurityContacts, type Tenant } from '@/lib/starmail/types';
import { Cell, ConfirmModal, Field, Section, SelectInput, StatusBadge, Table, TRANSITIONAL, useAction, useDateFormat, useNotice, usePolling, useText } from './shared';

export function AccessTab({ identity, tenant }: { identity: Identity; tenant: Tenant }) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const [bindings, setBindings] = useState<RoleBinding[] | null>(null);
  const [actorId, setActorId] = useState('');
  const [role, setRole] = useState<string>('tenant_operator');
  const [removing, setRemoving] = useState<RoleBinding | null>(null);
  const [key, setKey] = useState(() => crypto.randomUUID());
  const { busy, run } = useAction();

  const load = useCallback(async () => {
    const result = await run(() => request<RoleBinding[]>('GET', `/role-bindings?tenantId=${tenant.id}`));
    if (result) setBindings(result.data);
  }, [run, tenant.id]);

  useEffect(() => {
    void load();
  }, [load]);

  const grant = async (event: React.FormEvent) => {
    event.preventDefault();
    const result = await run(() =>
      request<RoleBinding>('POST', '/role-bindings', { body: { actorId: actorId.trim(), tenantId: tenant.id, role }, idempotencyKey: key }),
    );
    if (result) {
      setActorId('');
      setKey(crypto.randomUUID());
      await load();
    }
  };

  const remove = async (binding: RoleBinding) => {
    const result = await run(() => request('DELETE', `/role-bindings/${binding.id}`));
    setRemoving(null);
    if (result) await load();
  };

  const roleLabel = (value: string) => t(`role.${value}` as MessageKey);
  return (
    <div className="flex flex-col gap-4">
      <Section title={t('access.title')}>
        {bindings === null ? (
          <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
        ) : (
          <Table
            head={[t('access.actor'), t('access.role'), t('access.createdBy'), t('tenants.created'), '']}
            isEmpty={bindings.length === 0}
            empty={t('access.empty')}
          >
            {bindings.map((binding) => (
              <tr key={binding.id}>
                <Cell className="font-mono text-xs break-all">
                  {binding.actorId}
                  {binding.actorId === identity.actorId ? <span className="ml-2 font-sans text-muted-foreground">({t('access.you')})</span> : null}
                </Cell>
                <Cell>
                  {roleLabel(binding.role)}
                  {binding.kind === 'break_glass' ? (
                    <span className="mt-1 block text-xs text-warning">
                      <span className="rounded-full bg-warning/15 px-2 py-0.5">{t('breakGlass.badge')}</span>{' '}
                      {binding.expiresAt ? t('breakGlass.until', { time: formatDate(binding.expiresAt) }) : null}
                      {binding.reason ? <span className="mt-1 block text-muted-foreground">{binding.reason}</span> : null}
                    </span>
                  ) : null}
                </Cell>
                <Cell className="font-mono text-xs text-muted-foreground break-all">{binding.createdBy}</Cell>
                <Cell className="text-muted-foreground">{formatDate(binding.createdAt)}</Cell>
                <Cell className="text-right">
                  {binding.actorId !== identity.actorId ? (
                    <Button variant="outline" size="xs" onClick={() => setRemoving(binding)}>
                      {t('access.remove')}
                    </Button>
                  ) : null}
                </Cell>
              </tr>
            ))}
          </Table>
        )}
      </Section>

      <Section title={t('access.grant')}>
        <form onSubmit={grant} className="grid gap-3 md:grid-cols-[2fr_1fr_auto] md:items-start">
          <Field id="access-actor" label={t('access.actor')} help={t('access.actorHelp')}>
            <Input id="access-actor" value={actorId} onChange={(event) => setActorId(event.target.value)} required maxLength={255} spellCheck={false} autoComplete="off" />
          </Field>
          <Field id="access-role" label={t('access.role')} help={t(`role.${role}.help` as MessageKey)}>
            <SelectInput id="access-role" value={role} onChange={(event) => setRole(event.target.value)}>
              {TENANT_ROLES.map((value) => (
                <option key={value} value={value}>
                  {roleLabel(value)}
                </option>
              ))}
            </SelectInput>
          </Field>
          <Button type="submit" className="md:mt-6" disabled={busy || !actorId.trim()}>
            {t('access.grant')}
          </Button>
        </form>
      </Section>

      <SecurityContactsSection tenant={tenant} />
      <DataSubjectSection tenant={tenant} />

      <ConfirmModal
        open={removing !== null}
        title={t('access.remove')}
        message={removing ? t('access.removeConfirm', { role: roleLabel(removing.role), actor: removing.actorId }) : ''}
        confirmLabel={t('access.remove')}
        destructive
        busy={busy}
        onConfirm={() => removing && void remove(removing)}
        onClose={() => setRemoving(null)}
      />
    </div>
  );
}

/**
 * A data subject's request (LGPD art. 18): what the platform holds about one
 * address, shown as a summary and downloaded as JSON for the reply.
 */
function DataSubjectSection({ tenant }: { tenant: Tenant }) {
  const { t } = useText();
  const [address, setAddress] = useState('');
  const [report, setReport] = useState<PersonalDataReport | null>(null);
  const { busy, run } = useAction();

  const generate = async (event: React.FormEvent) => {
    event.preventDefault();
    const value = address.trim();
    if (!value) return;
    const query = new URLSearchParams({ address: value }).toString();
    const result = await run(() => request<PersonalDataReport>('GET', `/tenants/${tenant.id}/personal-data?${query}`));
    if (result) setReport(result.data);
  };

  const saveReport = () => {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `personal-data-${report.address}-${report.generatedAt.slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <Section title={t('subject.title')}>
      <form onSubmit={generate} className="flex flex-col gap-3" data-data-subject>
        <Field id="data-subject-address" label={t('subject.address')} help={t('subject.help')}>
          <Input
            id="data-subject-address"
            type="email"
            value={address}
            onChange={(event) => setAddress(event.target.value)}
            maxLength={254}
            autoComplete="off"
            spellCheck={false}
          />
        </Field>
        <div className="flex gap-2">
          <Button type="submit" disabled={busy || !address.trim()}>
            {t('subject.generate')}
          </Button>
          {report ? (
            <Button type="button" variant="outline" onClick={saveReport}>
              {t('subject.download')}
            </Button>
          ) : null}
        </div>
        {report ? (
          <p className="text-sm text-muted-foreground" data-data-subject-summary>
            {t('subject.summary', {
              mailbox: report.mailbox ? t('subject.found') : t('subject.notFound'),
              events: String(report.auditEvents.total),
              holds: String(report.legalHolds.length),
              migrations: String(report.migrations.length),
            })}
          </p>
        ) : null}
      </form>
    </Section>
  );
}

/** Where security notices are e-mailed: one address per line. */
function SecurityContactsSection({ tenant }: { tenant: Tenant }) {
  const { t } = useText();
  const notice = useNotice();
  const [saved, setSaved] = useState<string[] | null>(null);
  const [draft, setDraft] = useState('');
  const { busy, run } = useAction();

  const load = useCallback(async () => {
    const result = await run(() => request<SecurityContacts>('GET', `/tenants/${tenant.id}/security-contacts`));
    if (result) {
      setSaved(result.data.emails);
      setDraft(result.data.emails.join('\n'));
    }
  }, [run, tenant.id]);

  useEffect(() => {
    void load();
  }, [load]);

  const save = async (event: React.FormEvent) => {
    event.preventDefault();
    const emails = draft
      .split(/[\n,;]+/)
      .map((value) => value.trim())
      .filter(Boolean);
    const result = await run(() =>
      request<SecurityContacts>('PUT', `/tenants/${tenant.id}/security-contacts`, { body: { emails } }),
    );
    if (result) {
      setSaved(result.data.emails);
      setDraft(result.data.emails.join('\n'));
      notice('info', t('contacts.saved'));
    }
  };

  return (
    <Section title={t('contacts.title')}>
      <form onSubmit={save} className="flex flex-col gap-3" data-security-contacts>
        <Field id="security-contacts" label={t('contacts.title')} help={t('contacts.help')}>
          <textarea
            id="security-contacts"
            className="min-h-20 rounded-md border border-input bg-background px-3 py-2 text-sm"
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
            disabled={saved === null}
            rows={3}
            spellCheck={false}
            autoComplete="off"
          />
        </Field>
        {saved !== null && saved.length === 0 ? <p className="text-sm text-muted-foreground">{t('contacts.none')}</p> : null}
        <div>
          <Button type="submit" disabled={busy || saved === null}>
            {t('contacts.save')}
          </Button>
        </div>
      </form>
    </Section>
  );
}

export function JobsTab({ tenant }: { tenant: Tenant }) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const [jobs, setJobs] = useState<Job[] | null>(null);
  const { run } = useAction();

  const load = useCallback(async () => {
    const result = await run(() => request<Job[]>('GET', `/jobs?tenantId=${tenant.id}`));
    if (result) setJobs(result.data);
  }, [run, tenant.id]);

  useEffect(() => {
    void load();
  }, [load]);
  usePolling(load, !!jobs?.some((job) => TRANSITIONAL.has(job.status)));

  return (
    <Section title={t('tab.jobs')} actions={<Button variant="outline" size="sm" onClick={() => void load()}>{t('app.refresh')}</Button>}>
      {jobs === null ? (
        <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
      ) : (
        <Table
          head={[t('jobs.kind'), t('jobs.status'), t('jobs.attempts'), t('jobs.error'), t('jobs.updated')]}
          isEmpty={jobs.length === 0}
          empty={t('jobs.empty')}
        >
          {jobs.map((job) => (
            <tr key={job.id}>
              <Cell className="font-mono text-xs">{job.kind}</Cell>
              <Cell><StatusBadge status={job.status} /></Cell>
              <Cell className="tabular-nums">{job.attempts}</Cell>
              <Cell className="max-w-xs truncate text-xs text-muted-foreground" >
                <span title={job.lastError ?? undefined}>{job.lastError ?? t('common.none')}</span>
              </Cell>
              <Cell className="whitespace-nowrap text-muted-foreground">{formatDate(job.updatedAt)}</Cell>
            </tr>
          ))}
        </Table>
      )}
    </Section>
  );
}

/** The footer of a signed export: how many events, and where the next part starts. */
export function exportFooter(text: string): { eventCount: number; next: string | null } | null {
  const lines = text.trimEnd().split('\n');
  try {
    const footer = JSON.parse(lines[lines.length - 2] ?? '') as { type?: string; eventCount?: number; next?: string | null };
    if (footer.type !== 'footer' || typeof footer.eventCount !== 'number') return null;
    return { eventCount: footer.eventCount, next: typeof footer.next === 'string' ? footer.next : null };
  } catch {
    return null;
  }
}

export function AuditTab({ tenant }: { tenant: Tenant }) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const notice = useNotice();
  const [events, setEvents] = useState<AuditEvent[] | null>(null);
  // Where the next part of a long export starts, after a partial one.
  const [after, setAfter] = useState<string | null>(null);
  const { busy, run } = useAction();

  const load = useCallback(async () => {
    const result = await run(() => request<AuditEvent[]>('GET', `/audit-events?tenantId=${tenant.id}`));
    if (result) setEvents(result.data);
  }, [run, tenant.id]);

  useEffect(() => {
    void load();
  }, [load]);

  const exportSigned = async () => {
    const query = after ? `?after=${after}` : '';
    const text = await run(() => download(`/tenants/${tenant.id}/audit-export${query}`, `starmail-audit-${tenant.slug}.ndjson`));
    if (text === undefined) return;
    const footer = exportFooter(text);
    setAfter(footer?.next ?? null);
    notice('info', t(footer?.next ? 'audit.exportPartial' : 'audit.exported', { count: footer?.eventCount ?? 0 }));
    await load();
  };

  return (
    <Section
      title={t('tab.audit')}
      actions={
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={() => void load()}>
            {t('app.refresh')}
          </Button>
          <Button variant="outline" size="sm" disabled={busy} onClick={() => void exportSigned()} title={t('audit.exportHelp')}>
            {after ? t('audit.exportNext') : t('audit.export')}
          </Button>
        </div>
      }
    >
      {events === null ? (
        <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
      ) : (
        <Table
          head={[t('audit.time'), t('audit.actor'), t('audit.action'), t('audit.resource'), t('audit.details')]}
          isEmpty={events.length === 0}
          empty={t('audit.empty')}
        >
          {events.map((event) => (
            <tr key={event.id}>
              <Cell className="whitespace-nowrap text-muted-foreground">{formatDate(event.createdAt)}</Cell>
              <Cell className="font-mono text-xs break-all">{event.actorId}</Cell>
              <Cell className="font-mono text-xs">
                {event.action}
                {typeof event.metadata?.breakGlassBindingId === 'string' ? (
                  <span className="mt-1 block font-sans text-warning">{t('audit.breakGlass')}</span>
                ) : null}
              </Cell>
              <Cell className="text-xs">
                {event.resourceType}
                <span className="block font-mono text-muted-foreground break-all">{event.resourceId}</span>
              </Cell>
              <Cell className="max-w-sm">
                {Object.keys(event.metadata ?? {}).length > 0 ? (
                  <code className="block whitespace-pre-wrap break-all text-xs text-muted-foreground">{JSON.stringify(event.metadata)}</code>
                ) : (
                  t('common.none')
                )}
              </Cell>
            </tr>
          ))}
        </Table>
      )}
    </Section>
  );
}
