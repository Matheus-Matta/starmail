'use client';

import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { can, request, type Identity } from '@/lib/starmail/client';
import type { SsoConfig, SsoState, Tenant } from '@/lib/starmail/types';
import { Field, Section, useAction, useNotice, usePolling, useText } from './shared';

interface Draft {
  enabled: boolean;
  issuerUrl: string;
  clientId: string;
  audiences: string;
  usernameClaim: string;
  requireScopes: boolean;
}

function toDraft(config: SsoConfig): Draft {
  return {
    enabled: config.enabled,
    issuerUrl: config.issuerUrl ?? '',
    clientId: config.clientId ?? '',
    audiences: config.audiences.join('\n'),
    usernameClaim: config.usernameClaim,
    requireScopes: config.requireScopes,
  };
}

function toConfig(draft: Draft): SsoConfig {
  return {
    enabled: draft.enabled,
    issuerUrl: draft.issuerUrl.trim() || null,
    clientId: draft.clientId.trim() || null,
    audiences: draft.audiences
      .split('\n')
      .map((line) => line.trim())
      .filter(Boolean),
    usernameClaim: draft.usernameClaim.trim() || 'email',
    requireScopes: draft.requireScopes,
  };
}

/**
 * The tenant's single sign-on. Everyone who reads the tenant sees it;
 * tenant administrators (manage_sso) change it. The cell loads the
 * provider when the change is applied: if it cannot, it keeps its previous
 * configuration and the reason is shown here.
 */
export function SsoSection({ identity, tenant, onSaved }: { identity: Identity; tenant: Tenant; onSaved: () => Promise<void> }) {
  const { t } = useText();
  const notice = useNotice();
  const [state, setState] = useState<{ sso: SsoState; version: number } | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const { busy, run } = useAction();
  const editable = can(identity, tenant.id, 'manage_sso') && tenant.status !== 'deleting' && tenant.status !== 'deleted';

  const load = useCallback(async () => {
    try {
      const result = await request<SsoState>('GET', `/tenants/${tenant.id}/sso`);
      setState({ sso: result.data, version: result.version ?? tenant.version });
      setDraft((current) => current ?? toDraft(result.data.config));
    } catch {
      setState(null);
    }
  }, [tenant.id, tenant.version]);

  useEffect(() => {
    void load();
  }, [load]);
  const waiting = !!state && !state.sso.applied && state.sso.applyStatus !== 'failed' && tenant.status === 'active';
  usePolling(load, waiting, 3000);

  const save = async (event: React.FormEvent) => {
    event.preventDefault();
    if (!state || !draft) return;
    const result = await run(
      () => request<SsoState>('PUT', `/tenants/${tenant.id}/sso`, { body: toConfig(draft), version: state.version }),
      () => void load(),
    );
    if (result) {
      setState({ sso: result.data, version: result.version ?? state.version });
      setDraft(toDraft(result.data.config));
      notice('info', t('sso.saved'));
      await onSaved();
    }
  };

  if (!state || !draft) return null;
  const { sso } = state;
  const update = (patch: Partial<Draft>) => setDraft((current) => (current ? { ...current, ...patch } : current));
  const status = sso.applied
    ? sso.config.enabled
      ? { text: t('sso.applied'), tone: 'text-success' }
      : { text: t('sso.off'), tone: 'text-muted-foreground' }
    : sso.applyStatus === 'failed'
      ? { text: t('sso.failed', { error: sso.lastError ?? '' }), tone: 'text-destructive' }
      : tenant.status === 'suspended'
        ? { text: t('sso.onResume'), tone: 'text-warning' }
        : { text: t('sso.pending'), tone: 'text-info' };

  return (
    <Section title={t('sso.title')}>
      <form onSubmit={(event) => void save(event)} className="grid gap-3 sm:grid-cols-2">
        <p className="text-sm text-muted-foreground sm:col-span-2">{t('sso.intro')}</p>
        <label className="flex items-center gap-2 text-sm font-medium sm:col-span-2">
          <input type="checkbox" checked={draft.enabled} onChange={(event) => update({ enabled: event.target.checked })} disabled={!editable} />
          {t('sso.enabled')}
        </label>
        <Field id="sso-issuer" label={t('sso.issuer')} help={t('sso.issuerHelp')}>
          <Input
            id="sso-issuer"
            type="url"
            value={draft.issuerUrl}
            onChange={(event) => update({ issuerUrl: event.target.value })}
            disabled={!editable}
            required={draft.enabled}
            maxLength={512}
            autoComplete="off"
            spellCheck={false}
          />
        </Field>
        <Field id="sso-client" label={t('sso.clientId')} help={t('sso.clientIdHelp')}>
          <Input
            id="sso-client"
            value={draft.clientId}
            onChange={(event) => update({ clientId: event.target.value })}
            disabled={!editable}
            required={draft.enabled}
            maxLength={255}
            autoComplete="off"
            spellCheck={false}
          />
        </Field>
        <Field id="sso-audiences" label={t('sso.audiences')} help={t('sso.audiencesHelp')}>
          <textarea
            id="sso-audiences"
            className="min-h-16 rounded-md border border-input bg-background px-3 py-2 text-sm"
            value={draft.audiences}
            onChange={(event) => update({ audiences: event.target.value })}
            disabled={!editable}
            rows={2}
            spellCheck={false}
          />
        </Field>
        <Field id="sso-claim" label={t('sso.usernameClaim')}>
          <Input
            id="sso-claim"
            value={draft.usernameClaim}
            onChange={(event) => update({ usernameClaim: event.target.value })}
            disabled={!editable}
            maxLength={64}
            autoComplete="off"
            spellCheck={false}
          />
        </Field>
        <label className="flex items-center gap-2 text-sm sm:col-span-2">
          <input type="checkbox" checked={draft.requireScopes} onChange={(event) => update({ requireScopes: event.target.checked })} disabled={!editable} />
          {t('sso.requireScopes')}
        </label>
        <p className={`text-xs sm:col-span-2 ${status.tone}`} role="status">
          {status.text}
        </p>
        {editable ? (
          <div className="flex justify-end sm:col-span-2">
            <Button type="submit" size="sm" disabled={busy}>
              {busy ? t('common.working') : t('sso.save')}
            </Button>
          </div>
        ) : null}
      </form>
    </Section>
  );
}
