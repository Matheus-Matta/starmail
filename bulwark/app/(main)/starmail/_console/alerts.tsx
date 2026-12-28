'use client';

import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/cn';
import { request } from '@/lib/starmail/client';
import type { MessageKey } from '@/lib/starmail/messages';
import type { AlertSeverity, PlatformAlert, TenantAlert } from '@/lib/starmail/types';
import { Cell, Section, StatusBadge, Table, useAction, useDateFormat, usePolling, useText } from './shared';

const SEVERITY_TONE: Record<AlertSeverity, string> = {
  critical: 'bg-destructive/15 text-destructive',
  warning: 'bg-warning/15 text-warning',
  info: 'bg-info/15 text-info',
};

/** Alerts change as Prometheus evaluates them: refresh every minute. */
const REFRESH_MS = 60_000;

function SeverityBadge({ severity }: { severity: AlertSeverity }) {
  const { t } = useText();
  return (
    <span className={cn('inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium whitespace-nowrap', SEVERITY_TONE[severity] ?? SEVERITY_TONE.warning)}>
      {t(`severity.${severity}` as MessageKey)}
    </span>
  );
}

function AlertText({ alert }: { alert: TenantAlert }) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <span className="font-medium">{alert.summary ?? alert.name}</span>
      {alert.description ? <span className="text-xs text-muted-foreground whitespace-pre-line">{alert.description}</span> : null}
      {alert.summary ? <span className="font-mono text-[11px] text-muted-foreground">{alert.name}</span> : null}
    </div>
  );
}

function When({ alert }: { alert: TenantAlert }) {
  const { t } = useText();
  const formatDate = useDateFormat();
  return (
    <div className="flex flex-col gap-0.5 text-muted-foreground">
      <span>{formatDate(alert.startsAt)}</span>
      {alert.resolvedAt ? <span className="text-xs">{t('alert.resolvedAt', { time: formatDate(alert.resolvedAt) })}</span> : null}
    </div>
  );
}

/** The tenant-facing alerts of one tenant, in its overview. */
export function TenantAlerts({ tenantId }: { tenantId: string }) {
  const { t } = useText();
  const [alerts, setAlerts] = useState<TenantAlert[] | null>(null);
  const [showResolved, setShowResolved] = useState(false);
  const { busy, run } = useAction();

  const load = useCallback(async () => {
    const status = showResolved ? 'all' : 'firing';
    const result = await run(() => request<TenantAlert[]>('GET', `/tenants/${tenantId}/alerts?status=${status}&limit=50`));
    if (result) setAlerts(result.data);
  }, [run, tenantId, showResolved]);

  useEffect(() => {
    void load();
  }, [load]);
  usePolling(load, true, REFRESH_MS);

  const firing = alerts?.filter((alert) => alert.status === 'firing').length ?? 0;
  return (
    <Section
      title={firing > 0 ? `${t('alert.title')} · ${t('alert.firingCount', { count: firing })}` : t('alert.title')}
      actions={
        <>
          <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <input type="checkbox" checked={showResolved} onChange={(event) => setShowResolved(event.target.checked)} />
            {t('alert.showResolved')}
          </label>
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={busy}>
            {t('app.refresh')}
          </Button>
        </>
      }
    >
      <p className="mb-3 text-xs text-muted-foreground">{t('alert.intro')}</p>
      {alerts === null ? (
        <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
      ) : (
        <Table
          head={[t('alert.severity'), t('alert.alert'), t('alert.status'), t('alert.since')]}
          isEmpty={alerts.length === 0}
          empty={showResolved ? t('alert.noneAtAll') : t('alert.none')}
        >
          {alerts.map((alert) => (
            <tr key={alert.id} data-alert={alert.name}>
              <Cell><SeverityBadge severity={alert.severity} /></Cell>
              <Cell><AlertText alert={alert} /></Cell>
              <Cell><StatusBadge status={alert.status} /></Cell>
              <Cell><When alert={alert} /></Cell>
            </tr>
          ))}
        </Table>
      )}
    </Section>
  );
}

/** Every alert, for platform administrators, above the tenant list. */
export function PlatformAlerts({ tenantNames, onOpen }: { tenantNames: Map<string, string>; onOpen: (id: string) => void }) {
  const { t } = useText();
  const [alerts, setAlerts] = useState<PlatformAlert[] | null>(null);
  const [showResolved, setShowResolved] = useState(false);
  const { busy, run } = useAction();

  const load = useCallback(async () => {
    const status = showResolved ? 'all' : 'firing';
    const result = await run(() => request<PlatformAlert[]>('GET', `/alerts?status=${status}&limit=100`));
    if (result) setAlerts(result.data);
  }, [run, showResolved]);

  useEffect(() => {
    void load();
  }, [load]);
  usePolling(load, true, REFRESH_MS);

  const firing = alerts?.filter((alert) => alert.status === 'firing').length ?? 0;
  return (
    <Section
      title={firing > 0 ? `${t('alert.platformTitle')} · ${t('alert.firingCount', { count: firing })}` : t('alert.platformTitle')}
      actions={
        <>
          <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <input type="checkbox" checked={showResolved} onChange={(event) => setShowResolved(event.target.checked)} />
            {t('alert.showResolved')}
          </label>
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={busy}>
            {t('app.refresh')}
          </Button>
        </>
      }
    >
      <p className="mb-3 text-xs text-muted-foreground">{t('alert.platformIntro')}</p>
      {alerts === null ? (
        <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
      ) : (
        <Table
          head={[t('alert.severity'), t('alert.alert'), t('alert.tenant'), t('alert.audience'), t('alert.status'), t('alert.since')]}
          isEmpty={alerts.length === 0}
          empty={showResolved ? t('alert.noneAtAll') : t('alert.none')}
        >
          {alerts.map((alert) => (
            <tr key={alert.id} data-alert={alert.name}>
              <Cell><SeverityBadge severity={alert.severity} /></Cell>
              <Cell><AlertText alert={alert} /></Cell>
              <Cell>
                {alert.tenantId ? (
                  <button type="button" className="text-left text-primary underline-offset-2 hover:underline" onClick={() => onOpen(alert.tenantId!)}>
                    {tenantNames.get(alert.tenantId) ?? alert.labels.tenant ?? alert.tenantId}
                  </button>
                ) : (
                  <span className="text-muted-foreground">{t('common.none')}</span>
                )}
              </Cell>
              <Cell className="text-muted-foreground">{t(`alert.audience.${alert.audience}` as MessageKey)}</Cell>
              <Cell><StatusBadge status={alert.status} /></Cell>
              <Cell><When alert={alert} /></Cell>
            </tr>
          ))}
        </Table>
      )}
    </Section>
  );
}
