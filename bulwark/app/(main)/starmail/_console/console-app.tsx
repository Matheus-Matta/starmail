'use client';

import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { withBasePath } from '@/lib/browser-navigation';
import { breakGlassOn, loadSession, request, signInWithToken, signOut, type Identity, type SessionState } from '@/lib/starmail/client';
import type { MessageKey } from '@/lib/starmail/messages';
import { PLANS, type Tenant } from '@/lib/starmail/types';
import {
  Cell,
  describeError,
  Field,
  Modal,
  NoticeProvider,
  Section,
  SelectInput,
  StatusBadge,
  Table,
  TextProvider,
  TRANSITIONAL,
  useAction,
  useDateFormat,
  useNotice,
  usePolling,
  useText,
} from './shared';
import { TenantView } from './tenant-view';
import { BreakGlassSessions } from './break-glass';
import { PlatformAlerts } from './alerts';

export function ConsoleApp() {
  return (
    <TextProvider>
      <NoticeProvider>
        <Console />
      </NoticeProvider>
    </TextProvider>
  );
}

/** ?tenant=<id>&tab=<tab> keeps the open tenant across reloads and in links. */
function readLocation(): { tenant: string | null; tab: string | null } {
  const params = new URLSearchParams(window.location.search);
  return { tenant: params.get('tenant'), tab: params.get('tab') };
}

function writeLocation(tenant: string | null, tab: string | null) {
  const url = new URL(window.location.href);
  url.searchParams.delete('signin_error');
  if (tenant) url.searchParams.set('tenant', tenant);
  else url.searchParams.delete('tenant');
  if (tenant && tab) url.searchParams.set('tab', tab);
  else url.searchParams.delete('tab');
  window.history.replaceState(null, '', url);
}

function Console() {
  const { t } = useText();
  const [session, setSession] = useState<SessionState | null>(null);
  const [location, setLocation] = useState<{ tenant: string | null; tab: string | null }>({ tenant: null, tab: null });

  const refreshSession = useCallback(async () => {
    try {
      setSession(await loadSession());
    } catch {
      setSession({ identity: null, signIn: { oidc: false, token: false }, problem: 'unreachable', expired: false });
    }
  }, []);

  useEffect(() => {
    setLocation(readLocation());
    void refreshSession();
  }, [refreshSession]);

  const navigate = useCallback((tenant: string | null, tab: string | null = null) => {
    writeLocation(tenant, tab);
    setLocation({ tenant, tab });
  }, []);

  if (!session) return <Shell><p className="text-sm text-muted-foreground">{t('app.loading')}</p></Shell>;
  if (session.problem) {
    const key: MessageKey = session.problem === 'disabled' ? 'app.disabled' : session.problem === 'misconfigured' ? 'app.misconfigured' : 'app.unreachable';
    return (
      <Shell>
        <p className="rounded-md border border-border bg-card p-4 text-sm">{t(key)}</p>
      </Shell>
    );
  }
  if (!session.identity) return <Shell><SignIn session={session} onSignedIn={refreshSession} /></Shell>;

  const identity = session.identity;
  return (
    <Shell
      identity={identity}
      onSignOut={async () => {
        await signOut();
        navigate(null);
        await refreshSession();
      }}
    >
      {location.tenant ? (
        <TenantView
          key={location.tenant}
          identity={identity}
          tenantId={location.tenant}
          tab={location.tab}
          onTab={(tab) => navigate(location.tenant, tab)}
          onBack={() => navigate(null)}
          onSessionLost={refreshSession}
          onIdentityChanged={refreshSession}
        />
      ) : (
        <TenantList
          identity={identity}
          onOpen={(id) => navigate(id, 'overview')}
          onSessionLost={refreshSession}
          onIdentityChanged={refreshSession}
        />
      )}
    </Shell>
  );
}

function Shell({ children, identity, onSignOut }: { children: React.ReactNode; identity?: Identity; onSignOut?: () => void }) {
  const { t } = useText();
  return (
    <div className="min-h-dvh bg-background text-foreground">
      <header className="border-b border-border bg-card">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-3">
          <div>
            <h1 className="text-lg font-semibold">{t('app.title')}</h1>
            <p className="text-xs text-muted-foreground">{t('app.subtitle')}</p>
          </div>
          {identity ? (
            <div className="flex items-center gap-3 text-sm">
              <span className="text-muted-foreground">
                {t('app.signedInAs', { actor: identity.actorId })}
                {identity.platformAdmin ? ` · ${t('app.platformAdmin')}` : ''}
                {identity.platformSupport ? ` · ${t('app.platformSupport')}` : ''}
              </span>
              <Button variant="outline" size="sm" onClick={onSignOut}>
                {t('app.signOut')}
              </Button>
            </div>
          ) : null}
        </div>
      </header>
      <main className="mx-auto flex max-w-6xl flex-col gap-4 px-4 py-6">{children}</main>
    </div>
  );
}

const SIGN_IN_ERRORS = new Set([
  'invalid_token', 'idp_refused', 'idp_unavailable', 'invalid_state', 'not_authorized', 'sign_in_failed', 'oidc_disabled', 'session_expired',
]);

function SignIn({ session, onSignedIn }: { session: SessionState; onSignedIn: () => Promise<void> }) {
  const { t } = useText();
  const [token, setToken] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    const code = new URLSearchParams(window.location.search).get('signin_error') ?? (session.expired ? 'session_expired' : null);
    if (code && SIGN_IN_ERRORS.has(code)) setError(t(`signIn.error.${code}` as MessageKey));
  }, [session.expired, t]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await signInWithToken(token.trim());
      setToken('');
      writeLocation(null, null);
      await onSignedIn();
    } catch (failure) {
      setError(describeError(t, failure));
    } finally {
      setBusy(false);
    }
  };

  const { oidc, token: tokenAllowed } = session.signIn;
  return (
    <div className="mx-auto flex w-full max-w-md flex-col gap-4 rounded-lg border border-border bg-card p-6">
      <h2 className="text-lg font-semibold">{t('signIn.title')}</h2>
      {error ? <p role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">{error}</p> : null}
      {oidc ? (
        <Button onClick={() => window.location.assign(withBasePath('/api/starmail/oidc/start'))}>{t('signIn.sso')}</Button>
      ) : null}
      {tokenAllowed ? (
        <form onSubmit={submit} className="flex flex-col gap-3">
          <Field id="starmail-token" label={t('signIn.tokenLabel')} help={t('signIn.tokenHelp')}>
            <Input
              id="starmail-token"
              type="password"
              value={token}
              onChange={(event) => setToken(event.target.value)}
              autoComplete="off"
              spellCheck={false}
              required
              minLength={16}
            />
          </Field>
          <Button type="submit" variant={oidc ? 'outline' : 'default'} disabled={busy || token.trim().length < 16}>
            {busy ? t('common.working') : t('signIn.tokenSubmit')}
          </Button>
        </form>
      ) : null}
      {!oidc && !tokenAllowed ? <p className="text-sm text-muted-foreground">{t('signIn.none')}</p> : null}
    </div>
  );
}

function TenantList({
  identity,
  onOpen,
  onSessionLost,
  onIdentityChanged,
}: {
  identity: Identity;
  onOpen: (id: string) => void;
  onSessionLost: () => void;
  onIdentityChanged: () => Promise<void>;
}) {
  const { t } = useText();
  const formatDate = useDateFormat();
  const notice = useNotice();
  const [tenants, setTenants] = useState<Tenant[] | null>(null);
  const [creating, setCreating] = useState(false);
  const { busy, run } = useAction();

  const load = useCallback(async () => {
    const result = await run(() => request<Tenant[]>('GET', '/tenants?limit=200'), (error) => {
      if ((error as { status?: number }).status === 401) onSessionLost();
    });
    if (result) setTenants(result.data);
  }, [run, onSessionLost]);

  useEffect(() => {
    void load();
  }, [load]);
  usePolling(load, !!tenants?.some((tenant) => TRANSITIONAL.has(tenant.status)));

  const visible = tenants?.filter((tenant) => tenant.status !== 'deleted') ?? [];
  const names = new Map((tenants ?? []).map((tenant) => [tenant.id, tenant.displayName]));
  return (
    <div className="flex flex-col gap-4">
      <BreakGlassSessions identity={identity} tenantNames={names} onOpen={onOpen} onEnded={onIdentityChanged} />
      {identity.platformAdmin ? <PlatformAlerts tenantNames={names} onOpen={onOpen} /> : null}
      <Section
        title={t('tenants.title')}
        actions={
          <>
            <Button variant="outline" size="sm" onClick={() => void load()} disabled={busy}>
              {t('app.refresh')}
            </Button>
            {identity.platformAdmin ? (
              <Button size="sm" onClick={() => setCreating(true)}>
                {t('tenants.create')}
              </Button>
            ) : null}
          </>
        }
      >
        {tenants === null ? (
          <p className="text-sm text-muted-foreground">{t('app.loading')}</p>
        ) : (
          <Table
            head={[t('tenants.displayName'), t('tenants.slug'), t('tenants.plan'), t('tenants.status'), t('tenants.created'), '']}
            isEmpty={visible.length === 0}
            empty={identity.platformAdmin ? t('tenants.empty') : t('tenants.emptyNoAccess')}
          >
            {visible.map((tenant) => (
              <tr key={tenant.id}>
                <Cell className="font-medium">
                  {tenant.displayName}
                  {breakGlassOn(identity, tenant.id) ? (
                    <span className="ml-2 rounded-full bg-warning/15 px-2 py-0.5 text-xs font-normal text-warning">{t('breakGlass.badge')}</span>
                  ) : null}
                </Cell>
                <Cell className="font-mono text-xs">{tenant.slug}</Cell>
                <Cell>{t(`plan.${tenant.plan}` as MessageKey)}</Cell>
                <Cell><StatusBadge status={tenant.status} /></Cell>
                <Cell className="text-muted-foreground">{formatDate(tenant.createdAt)}</Cell>
                <Cell className="text-right">
                  <Button variant="outline" size="xs" onClick={() => onOpen(tenant.id)}>
                    {t('tenants.open')}
                  </Button>
                </Cell>
              </tr>
            ))}
          </Table>
        )}
        <CreateTenant
          open={creating}
          onClose={() => setCreating(false)}
          onCreated={(tenant) => {
            setCreating(false);
            notice('info', t('common.queued'));
            onOpen(tenant.id);
          }}
        />
      </Section>
    </div>
  );
}

function CreateTenant({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: (tenant: Tenant) => void }) {
  const { t } = useText();
  const [slug, setSlug] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [plan, setPlan] = useState<string>('standard');
  const [key, setKey] = useState(() => crypto.randomUUID());
  const { busy, run } = useAction();

  useEffect(() => {
    if (open) {
      setSlug('');
      setDisplayName('');
      setPlan('standard');
      // One key per opened form: a double click or retry of the same form is the same request.
      setKey(crypto.randomUUID());
    }
  }, [open]);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    const result = await run(() =>
      request<Tenant>('POST', '/tenants', { body: { slug: slug.trim(), displayName: displayName.trim(), plan }, idempotencyKey: key }),
    );
    if (result) onCreated(result.data);
  };

  return (
    <Modal open={open} title={t('tenants.create')} onClose={onClose}>
      <form onSubmit={submit} className="flex flex-col gap-3">
        <Field id="tenant-display" label={t('tenants.displayName')}>
          <Input id="tenant-display" value={displayName} onChange={(event) => setDisplayName(event.target.value)} required maxLength={120} />
        </Field>
        <Field id="tenant-slug" label={t('tenants.slug')} help={t('tenants.slugHelp')}>
          <Input
            id="tenant-slug"
            value={slug}
            onChange={(event) => setSlug(event.target.value.toLowerCase())}
            required
            pattern="[a-z0-9][a-z0-9\-]{1,61}[a-z0-9]"
            maxLength={63}
            spellCheck={false}
            autoComplete="off"
          />
        </Field>
        <Field id="tenant-plan" label={t('tenants.plan')}>
          <SelectInput id="tenant-plan" value={plan} onChange={(event) => setPlan(event.target.value)}>
            {PLANS.map((value) => (
              <option key={value} value={value}>
                {t(`plan.${value}` as MessageKey)}
              </option>
            ))}
          </SelectInput>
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
