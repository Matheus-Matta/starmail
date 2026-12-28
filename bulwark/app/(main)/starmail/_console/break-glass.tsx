'use client';

import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { breakGlassOn, request, type Identity } from '@/lib/starmail/client';
import type { MessageKey } from '@/lib/starmail/messages';
import { BREAK_GLASS_MINUTES, TENANT_ROLES, type RoleBinding } from '@/lib/starmail/types';
import { ConfirmModal, Field, Section, SelectInput, useAction, useDateFormat, useNotice, useText } from './shared';

const REASON_MIN = 10;
const REASON_MAX = 500;

/**
 * Shown to platform support staff on a tenant they cannot read: opens a
 * time-bound binding for themselves, with a reason the tenant will see.
 */
export function BreakGlassRequest({ tenantId, onOpened }: { tenantId: string; onOpened: () => Promise<void> }) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const notice = useNotice();
  const [role, setRole] = useState<string>('tenant_auditor');
  const [minutes, setMinutes] = useState<number>(30);
  const [reason, setReason] = useState('');
  const [key] = useState(() => crypto.randomUUID());
  const { busy, run } = useAction();
  const trimmed = reason.trim();
  const valid = trimmed.length >= REASON_MIN && trimmed.length <= REASON_MAX;

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    const result = await run(() =>
      request<RoleBinding>('POST', `/tenants/${tenantId}/break-glass`, {
        body: { role, durationMinutes: minutes, reason: trimmed },
        idempotencyKey: key,
      }),
    );
    if (result) {
      notice('info', t('breakGlass.opened', { time: formatDate(result.data.expiresAt) }));
      await onOpened();
    }
  };

  const durationLabel = (value: number) =>
    value < 60 ? t('breakGlass.minutes', { minutes: value }) : t('breakGlass.hours', { hours: value / 60 });

  return (
    <Section title={t('breakGlass.title')}>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <p className="rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm">{t('breakGlass.intro')}</p>
        <div className="grid gap-3 md:grid-cols-2">
          <Field id="break-glass-role" label={t('breakGlass.role')} help={t(`role.${role}.help` as MessageKey)}>
            <SelectInput id="break-glass-role" value={role} onChange={(event) => setRole(event.target.value)}>
              {TENANT_ROLES.map((value) => (
                <option key={value} value={value}>
                  {t(`role.${value}` as MessageKey)}
                </option>
              ))}
            </SelectInput>
          </Field>
          <Field id="break-glass-duration" label={t('breakGlass.duration')}>
            <SelectInput id="break-glass-duration" value={minutes} onChange={(event) => setMinutes(Number(event.target.value))}>
              {BREAK_GLASS_MINUTES.map((value) => (
                <option key={value} value={value}>
                  {durationLabel(value)}
                </option>
              ))}
            </SelectInput>
          </Field>
        </div>
        <Field id="break-glass-reason" label={t('breakGlass.reason')} help={t('breakGlass.reasonHelp')}>
          <textarea
            id="break-glass-reason"
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            required
            minLength={REASON_MIN}
            maxLength={REASON_MAX}
            rows={3}
            className="rounded-md border border-input bg-background px-3 py-2 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          />
        </Field>
        <Button type="submit" className="self-start" disabled={busy || !valid}>
          {busy ? t('common.working') : t('breakGlass.open')}
        </Button>
      </form>
    </Section>
  );
}

/** Ends one of the actor's own break-glass sessions. */
function useEndBreakGlass(onEnded: () => Promise<void>) {
  const { t } = useText();
  const notice = useNotice();
  const { busy, run } = useAction();
  const end = async (bindingId: string) => {
    const result = await run(() => request<RoleBinding>('DELETE', `/role-bindings/${bindingId}`));
    if (result) {
      notice('info', t('breakGlass.ended'));
      await onEnded();
    }
  };
  return { busy, end };
}

/** Warning strip on a tenant the actor reaches through break-glass. */
export function BreakGlassBanner({ identity, tenantId, onEnded }: { identity: Identity; tenantId: string; onEnded: () => Promise<void> }) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const session = breakGlassOn(identity, tenantId);
  const [confirming, setConfirming] = useState(false);
  const { busy, end } = useEndBreakGlass(onEnded);
  if (!session) return null;

  return (
    <div role="status" className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-warning/50 bg-warning/10 px-4 py-3 text-sm">
      <span>{t('breakGlass.active', { role: t(`role.${session.role}` as MessageKey), time: formatDate(session.expiresAt) })}</span>
      <Button variant="outline" size="sm" disabled={busy} onClick={() => setConfirming(true)}>
        {t('breakGlass.end')}
      </Button>
      <ConfirmModal
        open={confirming}
        title={t('breakGlass.end')}
        message={t('breakGlass.active', { role: t(`role.${session.role}` as MessageKey), time: formatDate(session.expiresAt) })}
        confirmLabel={t('breakGlass.end')}
        busy={busy}
        onConfirm={() => {
          setConfirming(false);
          void end(session.bindingId);
        }}
        onClose={() => setConfirming(false)}
      />
    </div>
  );
}

/** The actor's open sessions, on the console home page. */
export function BreakGlassSessions({
  identity,
  tenantNames,
  onOpen,
  onEnded,
}: {
  identity: Identity;
  tenantNames: Map<string, string>;
  onOpen: (tenantId: string) => void;
  onEnded: () => Promise<void>;
}) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const { busy, end } = useEndBreakGlass(onEnded);
  const sessions = identity.tenants.flatMap((entry) => (entry.breakGlass ? [{ tenantId: entry.tenantId, ...entry.breakGlass }] : []));
  if (sessions.length === 0) return null;

  return (
    <Section title={t('breakGlass.activeList')}>
      <ul className="flex flex-col gap-2">
        {sessions.map((session) => (
          <li key={session.bindingId} className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-warning/50 bg-warning/10 px-3 py-2 text-sm">
            <button type="button" className="text-left font-medium hover:underline" onClick={() => onOpen(session.tenantId)}>
              {tenantNames.get(session.tenantId) ?? session.tenantId}
            </button>
            <span className="text-muted-foreground">
              {t(`role.${session.role}` as MessageKey)} · {t('breakGlass.until', { time: formatDate(session.expiresAt) })}
            </span>
            <Button variant="outline" size="xs" disabled={busy} onClick={() => void end(session.bindingId)}>
              {t('breakGlass.end')}
            </Button>
          </li>
        ))}
      </ul>
    </Section>
  );
}
