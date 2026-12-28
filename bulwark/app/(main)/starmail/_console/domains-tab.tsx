'use client';

import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { can, request, type Identity } from '@/lib/starmail/client';
import { verificationRecord, type DnsRecord as MailRecord, type DnsRecordsMeta, type Domain, type Tenant } from '@/lib/starmail/types';
import type { MessageKey } from '@/lib/starmail/messages';
import { cn } from '@/lib/cn';
import { Cell, CopyValue, Field, Modal, Section, StatusBadge, Table, TRANSITIONAL, useAction, useDateFormat, useNotice, usePolling, useText } from './shared';

export function DomainsTab({ identity, tenant }: { identity: Identity; tenant: Tenant }) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const notice = useNotice();
  const [domains, setDomains] = useState<Domain[] | null>(null);
  const [adding, setAdding] = useState(false);
  const [showing, setShowing] = useState<Domain | null>(null);
  const [records, setRecords] = useState<Domain | null>(null);
  const { busy, run } = useAction();
  const manage = can(identity, tenant.id, 'manage_domains') && tenant.status === 'active';

  const load = useCallback(async () => {
    const result = await run(() => request<Domain[]>('GET', `/tenants/${tenant.id}/domains`));
    if (result) setDomains(result.data);
  }, [run, tenant.id]);

  useEffect(() => {
    void load();
  }, [load]);
  usePolling(load, !!domains?.some((domain) => TRANSITIONAL.has(domain.status)));

  const verify = async (domain: Domain) => {
    const result = await run(() => request('POST', `/tenants/${tenant.id}/domains/${domain.id}/verify`, { version: domain.version }), () => void load());
    if (result) {
      notice('info', t('common.queued'));
      await load();
    }
  };

  return (
    <Section
      title={t('tab.domains')}
      actions={
        manage ? (
          <Button size="sm" onClick={() => setAdding(true)}>
            {t('domains.add')}
          </Button>
        ) : null
      }
    >
      {domains === null ? (
        <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
      ) : (
        <Table
          head={[t('domains.name'), t('domains.status'), t('domains.lastChecked'), t('common.actions')]}
          isEmpty={domains.length === 0}
          empty={t('domains.empty')}
        >
          {domains.map((domain) => (
            <tr key={domain.id}>
              <Cell className="font-medium">{domain.name}</Cell>
              <Cell><StatusBadge status={domain.status} /></Cell>
              <Cell className="text-muted-foreground">{formatDate(domain.lastCheckedAt)}</Cell>
              <Cell>
                <div className="flex flex-wrap justify-end gap-2">
                {domain.status === 'pending_verification' || domain.status === 'failed' ? (
                  <Button variant="outline" size="xs" onClick={() => setShowing(domain)}>
                    {t('domains.show')}
                  </Button>
                ) : null}
                {domain.status === 'active' ? (
                  <Button variant="outline" size="xs" onClick={() => setRecords(domain)} data-dns-records={domain.name}>
                    {t('domains.records')}
                  </Button>
                ) : null}
                {manage && (domain.status === 'pending_verification' || domain.status === 'failed') ? (
                  <Button variant="outline" size="xs" onClick={() => void verify(domain)} disabled={busy}>
                    {t('domains.verify')}
                  </Button>
                ) : null}
                </div>
              </Cell>
            </tr>
          ))}
        </Table>
      )}
      <AddDomain
        open={adding}
        tenant={tenant}
        onClose={() => setAdding(false)}
        onAdded={(domain) => {
          setAdding(false);
          setShowing(domain);
          void load();
        }}
      />
      <DnsRecord domain={showing} onClose={() => setShowing(null)} />
      <MailRecords tenant={tenant} domain={records} onClose={() => setRecords(null)} />
    </Section>
  );
}

function AddDomain({ open, tenant, onClose, onAdded }: { open: boolean; tenant: Tenant; onClose: () => void; onAdded: (domain: Domain) => void }) {
  const { t } = useText();
  const [name, setName] = useState('');
  const [key, setKey] = useState(() => crypto.randomUUID());
  const { busy, run } = useAction();

  useEffect(() => {
    if (open) {
      setName('');
      setKey(crypto.randomUUID());
    }
  }, [open]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    const result = await run(() => request<Domain>('POST', `/tenants/${tenant.id}/domains`, { body: { name: name.trim() }, idempotencyKey: key }));
    if (result) onAdded(result.data);
  };

  return (
    <Modal open={open} title={t('domains.add')} onClose={onClose}>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <Field id="domain-name" label={t('domains.name')}>
          <Input
            id="domain-name"
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="mail.example.com"
            required
            maxLength={253}
            spellCheck={false}
            autoComplete="off"
          />
        </Field>
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button type="submit" disabled={busy}>
            {busy ? t('common.working') : t('common.create')}
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function DnsRecord({ domain, onClose }: { domain: Domain | null; onClose: () => void }) {
  const { t } = useText();
  const record = domain ? verificationRecord(domain) : null;
  return (
    <Modal
      open={domain !== null}
      title={t('domains.dnsTitle')}
      onClose={onClose}
      footer={<Button onClick={onClose}>{t('common.close')}</Button>}
    >
      {record ? (
        <div className="flex flex-col gap-3 text-sm">
          <div>
            <p className="mb-1 font-medium">{t('domains.dnsType')}</p>
            <code className="rounded bg-muted px-2 py-1 text-xs">{record.type}</code>
          </div>
          <div>
            <p className="mb-1 font-medium">{t('domains.dnsName')}</p>
            <CopyValue value={record.name} />
          </div>
          <div>
            <p className="mb-1 font-medium">{t('domains.dnsValue')}</p>
            <CopyValue value={record.value} />
          </div>
          <p className="text-xs text-muted-foreground">{t('domains.dnsHelp')}</p>
        </div>
      ) : null}
    </Modal>
  );
}

const RECORD_TONE: Record<NonNullable<MailRecord['status']>, string> = {
  ok: 'bg-success/15 text-success',
  missing: 'bg-destructive/15 text-destructive',
  mismatch: 'bg-warning/15 text-warning',
  error: 'bg-warning/15 text-warning',
  unchecked: 'bg-muted text-muted-foreground',
};

/** Every record a domain publishes so mail reaches its cell and leaves it authenticated. */
function MailRecords({ tenant, domain, onClose }: { tenant: Tenant; domain: Domain | null; onClose: () => void }) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const [records, setRecords] = useState<MailRecord[] | null>(null);
  const [meta, setMeta] = useState<DnsRecordsMeta | null>(null);
  const { busy, run } = useAction();

  const load = useCallback(
    async (check: boolean) => {
      if (!domain) return;
      const result = await run(() =>
        request<MailRecord[]>('GET', `/tenants/${tenant.id}/domains/${domain.id}/dns-records${check ? '?check=true' : ''}`),
      );
      if (result) {
        setRecords(result.data);
        setMeta(result.meta as DnsRecordsMeta | null);
      }
    },
    [domain, run, tenant.id],
  );

  useEffect(() => {
    setRecords(null);
    setMeta(null);
    if (domain) void load(false);
  }, [domain, load]);

  return (
    <Modal
      open={domain !== null}
      title={domain ? t('domains.recordsTitle', { name: domain.name }) : ''}
      onClose={onClose}
      footer={
        <>
          <Button variant="outline" onClick={() => void load(true)} disabled={busy || records === null} data-dns-check>
            {busy ? t('common.working') : t('domains.check')}
          </Button>
          <Button onClick={onClose}>{t('common.close')}</Button>
        </>
      }
    >
      <div className="flex flex-col gap-3 text-sm">
        <p className="text-muted-foreground">{t('domains.recordsIntro')}</p>
        {meta && !meta.mailHostname ? <p className="text-xs text-warning">{t('domains.recordsNoHost')}</p> : null}
        {records && !records.some((record) => record.purpose === 'dkim') ? (
          <p className="text-xs text-warning">{t('domains.recordsNoDkim')}</p>
        ) : null}
        {meta?.checkedAt ? (
          <p className="text-xs text-muted-foreground">{t('domains.checkedAt', { date: formatDate(meta.checkedAt) })}</p>
        ) : null}
        {records === null ? (
          <p className="text-muted-foreground">{t('app.loading')}</p>
        ) : (
          <ul className="flex max-h-[60vh] flex-col gap-3 overflow-y-auto pr-1">
            {records.map((record) => (
              <li key={`${record.purpose}-${record.name}`} className="rounded-md border border-border p-3" data-dns-record={record.purpose}>
                <div className="mb-2 flex flex-wrap items-center gap-2">
                  <span className="font-medium">{t(`domains.purpose.${record.purpose}` as MessageKey)}</span>
                  <code className="rounded bg-muted px-1.5 py-0.5 text-xs">{record.type}</code>
                  {record.priority !== undefined ? (
                    <span className="text-xs text-muted-foreground">
                      {t('domains.priority')} {record.priority}
                    </span>
                  ) : null}
                  {record.status ? (
                    <span
                      className={cn('ml-auto rounded-full px-2 py-0.5 text-xs font-medium', RECORD_TONE[record.status])}
                      data-dns-status={record.status}
                    >
                      {t(`domains.record.${record.status}` as MessageKey)}
                    </span>
                  ) : null}
                </div>
                <p className="mb-1 text-xs text-muted-foreground">{t('domains.dnsName')}</p>
                <CopyValue value={record.name} />
                <p className="mt-2 mb-1 text-xs text-muted-foreground">{t('domains.dnsValue')}</p>
                <CopyValue value={record.value} />
              </li>
            ))}
          </ul>
        )}
      </div>
    </Modal>
  );
}
