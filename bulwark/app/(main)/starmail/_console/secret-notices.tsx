'use client';

import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { can, request, type Identity } from '@/lib/starmail/client';
import type { SecretNotices } from '@/lib/starmail/types';
import { useDateFormat, usePolling, useText } from './shared';

/** A root rotation lasts days at most: checking every five minutes is enough. */
const REFRESH_MS = 5 * 60_000;
/** Items named in the banner; the tabs list the rest. */
const SHOWN = 5;

/**
 * Shown above a tenant's tabs while webhook secrets or SCIM tokens issued
 * under an earlier derivation root remain: what to rotate, and where. Shown
 * only when something must be done; errors leave it hidden, since the
 * tabs themselves still work.
 */
export function SecretNoticesBanner({
  identity,
  tenantId,
  onOpen,
}: {
  identity: Identity;
  tenantId: string;
  onOpen: (tab: 'webhooks' | 'scim') => void;
}) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const [notices, setNotices] = useState<SecretNotices | null>(null);

  const load = useCallback(async () => {
    try {
      setNotices((await request<SecretNotices>('GET', `/tenants/${tenantId}/secret-notices`)).data);
    } catch {
      setNotices(null);
    }
  }, [tenantId]);

  useEffect(() => {
    void load();
  }, [load]);
  usePolling(load, true, REFRESH_MS);

  if (!notices?.actionRequired) return null;
  const webhooks = notices.webhookEndpoints;
  const tokens = notices.scimTokens;
  const retired = [...(webhooks ?? []), ...(tokens ?? [])].some((item) => item.reason === 'retired_root');
  const listed = webhooks !== null || tokens !== null;
  const stopped = (reason: string) =>
    reason === 'retired_root' ? <span className="ml-1 font-medium text-destructive">({t('secretNotice.stopped')})</span> : null;

  return (
    <div
      role="alert"
      data-secret-notices
      className={retired ? 'rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm' : 'rounded-md border border-warning/40 bg-warning/10 px-3 py-2 text-sm'}
    >
      <p className="font-medium">{t('secretNotice.title')}</p>
      <p className="mt-1">{retired ? t('secretNotice.introRetired') : t('secretNotice.intro')}</p>
      {notices.rotation?.reason === 'compromise' && !retired ? (
        <p data-compromise className="mt-1 font-medium text-destructive">
          {t('secretNotice.compromise')}
        </p>
      ) : null}
      {notices.rotation ? (
        <p className="mt-1 text-xs text-muted-foreground">
          {t('secretNotice.since', { time: formatDate(notices.rotation.rotatedAt) })}
          {notices.rotation.retireBy && !retired ? (
            <span data-retire-by className="ml-1 font-medium text-foreground">
              {t('secretNotice.deadline', { time: formatDate(notices.rotation.retireBy) })}
            </span>
          ) : null}
        </p>
      ) : null}
      {listed ? (
        <ul className="mt-2 list-disc pl-5">
          {(webhooks ?? []).slice(0, SHOWN).map((item) => (
            <li key={item.id} data-webhook={item.id}>
              {t('secretNotice.webhook', { url: item.url })}
              {stopped(item.reason)}
            </li>
          ))}
          {(tokens ?? []).slice(0, SHOWN).map((item) => (
            <li key={item.id} data-scim-token={item.id}>
              {t('secretNotice.token', { description: item.description ?? item.id, time: formatDate(item.expiresAt) })}
              {stopped(item.reason)}
            </li>
          ))}
          {(webhooks?.length ?? 0) > SHOWN ? <li>{t('secretNotice.more', { count: notices.counts.webhookEndpoints - SHOWN })}</li> : null}
          {(tokens?.length ?? 0) > SHOWN ? <li>{t('secretNotice.more', { count: notices.counts.scimTokens - SHOWN })}</li> : null}
        </ul>
      ) : (
        <p className="mt-1">
          {t('secretNotice.counts', { webhooks: notices.counts.webhookEndpoints, tokens: notices.counts.scimTokens })}
        </p>
      )}
      <div className="mt-2 flex flex-wrap gap-2">
        {notices.counts.webhookEndpoints > 0 && can(identity, tenantId, 'view_audit') ? (
          <Button variant="outline" size="sm" onClick={() => onOpen('webhooks')}>
            {t('secretNotice.openWebhooks')}
          </Button>
        ) : null}
        {notices.counts.scimTokens > 0 && can(identity, tenantId, 'manage_scim') ? (
          <Button variant="outline" size="sm" onClick={() => onOpen('scim')}>
            {t('secretNotice.openScim')}
          </Button>
        ) : null}
      </div>
    </div>
  );
}
