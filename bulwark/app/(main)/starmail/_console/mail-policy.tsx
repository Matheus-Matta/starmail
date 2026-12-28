'use client';

import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { can, request, type Identity } from '@/lib/starmail/client';
import type { MessageKey } from '@/lib/starmail/messages';
import type { MailPolicy, MailPolicyState, Tenant } from '@/lib/starmail/types';
import { Field, Section, useAction, useNotice, usePolling, useText } from './shared';

const MIB = 1024 * 1024;

type Draft = Record<keyof MailPolicy, string>;

/** Fields in console units (MiB for the size). */
const FIELDS: Array<{ key: keyof MailPolicy; label: MessageKey; scale: number }> = [
  { key: 'maxMessageBytes', label: 'policy.maxMessage', scale: MIB },
  { key: 'maxRecipients', label: 'policy.maxRecipients', scale: 1 },
  { key: 'sendRatePerHour', label: 'policy.sendRate', scale: 1 },
  { key: 'trashRetentionDays', label: 'policy.trashRetention', scale: 1 },
];

function toDraft(policy: MailPolicy): Draft {
  const draft = {} as Draft;
  for (const field of FIELDS) draft[field.key] = String(Math.round((policy[field.key] / field.scale) * 100) / 100);
  return draft;
}

/**
 * The tenant's mail policy. Tenant administrators (manage_policy) choose
 * values within the plan's limits; a value equal to the plan default is not
 * stored, so the tenant follows later default changes.
 */
export function MailPolicySection({ identity, tenant, onSaved }: { identity: Identity; tenant: Tenant; onSaved: () => Promise<void> }) {
  const { t } = useText();
  const notice = useNotice();
  const [state, setState] = useState<{ policy: MailPolicyState; version: number } | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const { busy, run } = useAction();
  const editable = can(identity, tenant.id, 'manage_policy') && tenant.status !== 'deleting' && tenant.status !== 'deleted';

  const load = useCallback(async () => {
    try {
      const result = await request<MailPolicyState>('GET', `/tenants/${tenant.id}/mail-policy`);
      setState({ policy: result.data, version: result.version ?? tenant.version });
      setDraft((current) => current ?? toDraft(result.data.effective));
    } catch {
      setState(null);
    }
  }, [tenant.id, tenant.version]);

  useEffect(() => {
    void load();
  }, [load]);
  usePolling(load, !!state && !state.policy.applied && tenant.status === 'active', 3000);

  const submit = async (overrides: Partial<MailPolicy>) => {
    if (!state) return;
    const result = await run(
      () => request<MailPolicyState>('PUT', `/tenants/${tenant.id}/mail-policy`, { body: overrides, version: state.version }),
      () => void load(),
    );
    if (result) {
      setState({ policy: result.data, version: result.version ?? state.version });
      setDraft(toDraft(result.data.effective));
      notice('info', t('policy.saved'));
      await onSaved();
    }
  };

  const save = (event: React.FormEvent) => {
    event.preventDefault();
    if (!state || !draft) return;
    const overrides: Partial<MailPolicy> = {};
    for (const field of FIELDS) {
      const value = Math.round(Number(draft[field.key]) * field.scale);
      if (value !== state.policy.defaults[field.key]) overrides[field.key] = value;
    }
    void submit(overrides);
  };

  if (!state || !draft) return null;
  const { policy } = state;
  const shown = (key: keyof MailPolicy, value: number) => (key === 'maxMessageBytes' ? `${Math.round((value / MIB) * 100) / 100} MiB` : String(value));
  const status = policy.applied
    ? { text: t('policy.applied'), tone: 'text-success' }
    : tenant.status === 'suspended'
      ? { text: t('policy.onResume'), tone: 'text-warning' }
      : { text: t('policy.pending'), tone: 'text-info' };

  return (
    <Section title={t('policy.title')}>
      <form onSubmit={save} className="grid gap-3 sm:grid-cols-2">
        {FIELDS.map((field) => (
          <Field
            key={field.key}
            id={`policy-${field.key}`}
            label={t(field.label)}
            help={t('policy.limits', { default: shown(field.key, policy.defaults[field.key]), max: shown(field.key, policy.limits[field.key]) })}
          >
            <Input
              id={`policy-${field.key}`}
              type="number"
              inputMode="numeric"
              step="1"
              min={policy.minimum[field.key] / field.scale}
              max={policy.limits[field.key] / field.scale}
              value={draft[field.key]}
              onChange={(event) => {
                const value = event.target.value;
                setDraft((current) => (current ? { ...current, [field.key]: value } : current));
              }}
              disabled={!editable}
              required
            />
          </Field>
        ))}
        <p className={`text-xs sm:col-span-2 ${status.tone}`} role="status">
          {status.text}
        </p>
        {editable ? (
          <div className="flex flex-wrap items-end justify-end gap-2 sm:col-span-2">
            <Button type="button" variant="outline" size="sm" disabled={busy || Object.keys(policy.overrides).length === 0} onClick={() => void submit({})}>
              {t('policy.reset')}
            </Button>
            <Button type="submit" size="sm" disabled={busy}>
              {busy ? t('common.working') : t('policy.save')}
            </Button>
          </div>
        ) : null}
      </form>
    </Section>
  );
}
