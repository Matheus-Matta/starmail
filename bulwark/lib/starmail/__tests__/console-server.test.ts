// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NextRequest, NextResponse } from 'next/server';

process.env.SESSION_SECRET = 'starmail-console-test-secret-'.padEnd(48, 'x');

import { encryptPayload } from '@/lib/auth/crypto';
import { readConsoleConfig } from '@/lib/starmail/config';
import { callControlPlane, controlPlaneRoute, fetchIdentity, MAX_RESPONSE_BYTES, UpstreamError } from '@/lib/starmail/control-plane';
import { authorizationUrl, exchangeCode, pkceChallenge } from '@/lib/starmail/oidc';
import { clearSession, readSession, SESSION_COOKIE, setPending, setSession, takePending } from '@/lib/starmail/session';
import { CATALOGS, pickLocale, translator } from '@/lib/starmail/messages';

const TENANT = '0190f3a2-7b1c-7d3e-8f00-112233445566';
const OTHER = '0190f3a2-7b1c-7d3e-8f00-665544332211';

describe('controlPlaneRoute', () => {
  const none = new URLSearchParams();

  it('maps the console operations onto the control plane', () => {
    expect(controlPlaneRoute('GET', ['me'], none)).toEqual({ ok: true, path: '/v1/me', search: '', file: false });
    expect(controlPlaneRoute('POST', ['tenants', TENANT, 'mailboxes', OTHER, 'rotate-credentials'], none)).toMatchObject({
      ok: true,
      path: `/v1/tenants/${TENANT}/mailboxes/${OTHER}/rotate-credentials`,
    });
    expect(controlPlaneRoute('DELETE', ['role-bindings', TENANT.toUpperCase()], none)).toMatchObject({ ok: true, path: `/v1/role-bindings/${TENANT}` });
    expect(controlPlaneRoute('GET', ['tenants', TENANT, 'domains', OTHER, 'dns-records'], new URLSearchParams('check=true&x=1'))).toEqual({
      ok: true,
      path: `/v1/tenants/${TENANT}/domains/${OTHER}/dns-records`,
      search: '?check=true',
      file: false,
    });
    expect(controlPlaneRoute('POST', ['tenants', TENANT, 'domains', OTHER, 'dns-records'], none)).toEqual({ ok: false, status: 405 });
    expect(controlPlaneRoute('GET', ['tenants', TENANT, 'secret-notices'], none)).toEqual({
      ok: true,
      path: `/v1/tenants/${TENANT}/secret-notices`,
      search: '',
      file: false,
    });
    expect(controlPlaneRoute('POST', ['tenants', TENANT, 'secret-notices'], none)).toEqual({ ok: false, status: 405 });
    for (const method of ['GET', 'PUT']) {
      expect(controlPlaneRoute(method, ['tenants', TENANT, 'security-contacts'], none)).toEqual({
        ok: true,
        path: `/v1/tenants/${TENANT}/security-contacts`,
        search: '',
        file: false,
      });
    }
    expect(controlPlaneRoute('DELETE', ['tenants', TENANT, 'security-contacts'], none)).toEqual({ ok: false, status: 405 });
    // A data subject's request: one address passes, nothing else does.
    expect(controlPlaneRoute('GET', ['tenants', TENANT, 'personal-data'], new URLSearchParams({ address: 'ana.silva+x@acme.example' }))).toEqual({
      ok: true,
      path: `/v1/tenants/${TENANT}/personal-data`,
      search: '?address=ana.silva%2Bx%40acme.example',
      file: false,
    });
    for (const bad of ['not-an-address', 'a@b&x=1', 'a b@acme.example', '<a>@acme.example']) {
      expect(controlPlaneRoute('GET', ['tenants', TENANT, 'personal-data'], new URLSearchParams({ address: bad }))).toEqual({ ok: false, status: 400 });
    }
    expect(controlPlaneRoute('POST', ['tenants', TENANT, 'personal-data'], none)).toEqual({ ok: false, status: 405 });
    // `address` is dropped on routes that do not take it.
    expect(controlPlaneRoute('GET', ['tenants', TENANT, 'secret-notices'], new URLSearchParams({ address: 'ana@acme.example' }))).toMatchObject({ ok: true, search: '' });
  });

  it('refuses anything else', () => {
    expect(controlPlaneRoute('GET', ['tenants', '..', 'health'], none)).toEqual({ ok: false, status: 404 });
    expect(controlPlaneRoute('GET', ['tenants', 'not-a-uuid'], none)).toEqual({ ok: false, status: 404 });
    expect(controlPlaneRoute('GET', ['tenants', `${TENANT}/../../x`], none)).toEqual({ ok: false, status: 404 });
    expect(controlPlaneRoute('GET', ['openapi.yaml'], none)).toEqual({ ok: false, status: 404 });
    expect(controlPlaneRoute('GET', [], none)).toEqual({ ok: false, status: 404 });
    expect(controlPlaneRoute('DELETE', ['tenants'], none)).toEqual({ ok: false, status: 405 });
    expect(controlPlaneRoute('PUT', ['me'], none)).toEqual({ ok: false, status: 405 });
    expect(controlPlaneRoute('PUT', ['tenants', TENANT, 'branding'], none)).toMatchObject({ ok: true, path: `/v1/tenants/${TENANT}/branding` });
    expect(controlPlaneRoute('GET', ['tenants', TENANT, 'branding'], none)).toEqual({ ok: false, status: 405 });
    expect(controlPlaneRoute('POST', ['tenants', TENANT, 'break-glass'], none)).toMatchObject({ ok: true, path: `/v1/tenants/${TENANT}/break-glass` });
    expect(controlPlaneRoute('DELETE', ['tenants', TENANT, 'break-glass'], none)).toEqual({ ok: false, status: 405 });
  });

  it('allows the SCIM token operations, and nothing else on them', () => {
    expect(controlPlaneRoute('GET', ['tenants', TENANT, 'scim-tokens'], none)).toMatchObject({ ok: true });
    expect(controlPlaneRoute('POST', ['tenants', TENANT, 'scim-tokens'], none)).toMatchObject({ ok: true });
    expect(controlPlaneRoute('DELETE', ['tenants', TENANT, 'scim-tokens', OTHER], none)).toMatchObject({ ok: true, path: `/v1/tenants/${TENANT}/scim-tokens/${OTHER}` });
    expect(controlPlaneRoute('GET', ['tenants', TENANT, 'scim-tokens', OTHER], none)).toEqual({ ok: false, status: 405 });
    expect(controlPlaneRoute('PUT', ['tenants', TENANT, 'scim-tokens', OTHER], none)).toEqual({ ok: false, status: 405 });
  });

  it('allows reading and changing the mail policy', () => {
    for (const method of ['GET', 'PUT']) {
      expect(controlPlaneRoute(method, ['tenants', TENANT, 'mail-policy'], none)).toMatchObject({ ok: true, path: `/v1/tenants/${TENANT}/mail-policy` });
    }
    expect(controlPlaneRoute('POST', ['tenants', TENANT, 'mail-policy'], none)).toEqual({ ok: false, status: 405 });
  });

  it('allows reading and changing single sign-on', () => {
    for (const method of ['GET', 'PUT']) {
      expect(controlPlaneRoute(method, ['tenants', TENANT, 'sso'], none)).toMatchObject({ ok: true, path: `/v1/tenants/${TENANT}/sso` });
    }
    expect(controlPlaneRoute('DELETE', ['tenants', TENANT, 'sso'], none)).toEqual({ ok: false, status: 405 });
  });

  it('allows the backup and legal hold operations, and nothing else on them', () => {
    const ok = (method: string, segments: string[]) => expect(controlPlaneRoute(method, segments, none)).toMatchObject({ ok: true, path: `/v1/${segments.join('/')}` });
    ok('GET', ['tenants', TENANT, 'backup-policy']);
    ok('PUT', ['tenants', TENANT, 'backup-policy']);
    ok('GET', ['tenants', TENANT, 'backups']);
    ok('POST', ['tenants', TENANT, 'backups']);
    ok('GET', ['tenants', TENANT, 'backups', OTHER]);
    ok('DELETE', ['tenants', TENANT, 'backups', OTHER]);
    ok('POST', ['tenants', TENANT, 'backups', OTHER, 'restore']);
    ok('GET', ['tenants', TENANT, 'legal-holds']);
    ok('POST', ['tenants', TENANT, 'legal-holds']);
    ok('POST', ['tenants', TENANT, 'legal-holds', OTHER, 'release']);
    expect(controlPlaneRoute('PUT', ['tenants', TENANT, 'backups', OTHER], none)).toEqual({ ok: false, status: 405 });
    expect(controlPlaneRoute('DELETE', ['tenants', TENANT, 'legal-holds', OTHER], none)).toEqual({ ok: false, status: 404 });
    expect(controlPlaneRoute('POST', ['tenants', TENANT, 'backups', 'not-a-uuid', 'restore'], none)).toEqual({ ok: false, status: 404 });
    const listed = controlPlaneRoute('GET', ['tenants', TENANT, 'backups'], new URLSearchParams('includeDeleted=true&limit=100&evil=1'));
    expect(listed).toMatchObject({ ok: true, search: '?includeDeleted=true&limit=100' });
  });

  it('allows reading alerts, never the Alertmanager receiver', () => {
    const listed = controlPlaneRoute('GET', ['alerts'], new URLSearchParams(`status=firing&audience=tenant&tenantId=${TENANT}&limit=100&labels=x`));
    expect(listed).toEqual({ ok: true, path: '/v1/alerts', search: `?status=firing&audience=tenant&tenantId=${TENANT}&limit=100`, file: false });
    expect(controlPlaneRoute('GET', ['tenants', TENANT, 'alerts'], new URLSearchParams('status=all'))).toMatchObject({
      ok: true,
      path: `/v1/tenants/${TENANT}/alerts`,
      search: '?status=all',
    });
    expect(controlPlaneRoute('POST', ['alerts'], none)).toEqual({ ok: false, status: 405 });
    expect(controlPlaneRoute('POST', ['alerts', 'alertmanager'], none)).toEqual({ ok: false, status: 404 });
    expect(controlPlaneRoute('POST', ['tenants', TENANT, 'alerts'], none)).toEqual({ ok: false, status: 405 });
  });

  it('allows the webhook operations and the signed audit export', () => {
    const hook = ['tenants', TENANT, 'webhooks', OTHER];
    expect(controlPlaneRoute('POST', ['tenants', TENANT, 'webhooks'], none)).toMatchObject({ ok: true, file: false });
    for (const method of ['GET', 'PUT', 'DELETE']) expect(controlPlaneRoute(method, hook, none)).toMatchObject({ ok: true });
    expect(controlPlaneRoute('POST', hook, none)).toEqual({ ok: false, status: 405 });
    expect(controlPlaneRoute('POST', [...hook, 'rotate-secret'], none)).toMatchObject({ ok: true });
    expect(controlPlaneRoute('POST', [...hook, 'test'], none)).toMatchObject({ ok: true });
    expect(controlPlaneRoute('GET', [...hook, 'deliveries'], new URLSearchParams('limit=50'))).toMatchObject({ ok: true, search: '?limit=50' });
    expect(controlPlaneRoute('POST', [...hook, 'deliveries', TENANT, 'retry'], none)).toMatchObject({ ok: true });
    expect(controlPlaneRoute('POST', [...hook, 'deliveries', 'x', 'retry'], none)).toEqual({ ok: false, status: 404 });
    expect(controlPlaneRoute('GET', ['tenants', TENANT, 'audit-export'], new URLSearchParams(`after=${OTHER}`))).toEqual({
      ok: true,
      path: `/v1/tenants/${TENANT}/audit-export`,
      search: `?after=${OTHER}`,
      file: true,
    });
    expect(controlPlaneRoute('POST', ['tenants', TENANT, 'audit-export'], none)).toEqual({ ok: false, status: 405 });
    expect(controlPlaneRoute('GET', ['audit-export', 'keys'], none)).toEqual({ ok: false, status: 404 });
  });

  it('allows bulk import (CSV or JSON), the CSV export and mail migrations', () => {
    const imports = controlPlaneRoute('POST', ['tenants', TENANT, 'mailbox-imports'], new URLSearchParams('dryRun=true&onExisting=skip&x=1'));
    expect(imports).toEqual({ ok: true, path: `/v1/tenants/${TENANT}/mailbox-imports`, search: '?dryRun=true&onExisting=skip', file: false, upload: true });
    expect(controlPlaneRoute('GET', ['tenants', TENANT, 'mailbox-imports'], none)).toEqual({ ok: false, status: 405 });
    expect(controlPlaneRoute('GET', ['tenants', TENANT, 'mailbox-export'], new URLSearchParams('format=csv'))).toEqual({
      ok: true,
      path: `/v1/tenants/${TENANT}/mailbox-export`,
      search: '?format=csv',
      file: true,
    });
    // Only the import route takes a large or CSV body.
    expect(controlPlaneRoute('POST', ['tenants', TENANT, 'mailboxes'], none)).not.toHaveProperty('upload');
    const migrations = ['tenants', TENANT, 'migrations'];
    expect(controlPlaneRoute('POST', migrations, none)).toMatchObject({ ok: true, file: false });
    expect(controlPlaneRoute('GET', migrations, new URLSearchParams(`mailboxId=${OTHER}`))).toMatchObject({ ok: true, search: `?mailboxId=${OTHER}` });
    expect(controlPlaneRoute('GET', [...migrations, OTHER], none)).toMatchObject({ ok: true });
    expect(controlPlaneRoute('DELETE', [...migrations, OTHER], none)).toEqual({ ok: false, status: 405 });
    expect(controlPlaneRoute('POST', [...migrations, OTHER, 'cancel'], none)).toMatchObject({ ok: true });
    expect(controlPlaneRoute('POST', [...migrations, OTHER, 'retry'], none)).toMatchObject({ ok: true });
    expect(controlPlaneRoute('POST', [...migrations, 'x', 'retry'], none)).toEqual({ ok: false, status: 404 });
  });

  it('passes only known query parameters, once each', () => {
    const params = new URLSearchParams({ tenantId: TENANT, limit: '50', debug: 'true' });
    expect(controlPlaneRoute('GET', ['jobs'], params)).toEqual({ ok: true, path: '/v1/jobs', search: `?tenantId=${TENANT}&limit=50`, file: false });
    expect(controlPlaneRoute('GET', ['jobs'], new URLSearchParams('tenantId=a&tenantId=b'))).toEqual({ ok: false, status: 400 });
    expect(controlPlaneRoute('GET', ['jobs'], new URLSearchParams('tenantId=a%26b%3Dc'))).toEqual({ ok: false, status: 400 });
  });
});

describe('callControlPlane', () => {
  afterEach(() => vi.unstubAllGlobals());
  const base = new URL('http://control-plane.internal:8080');

  it('sends the bearer token and passes ETag back', async () => {
    const fetchMock = vi.fn(async () => new Response('{"data":{}}', { status: 200, headers: { etag: '"4"', 'set-cookie': 'x=y' } }));
    vi.stubGlobal('fetch', fetchMock);
    const result = await callControlPlane(base, 'secret-token', 'POST', `/v1/tenants/${TENANT}/suspend`, {
      body: '{}',
      headers: { 'if-match': '"3"' },
    });
    expect(result).toEqual({ status: 200, body: '{"data":{}}', headers: { etag: '"4"' } });
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe(`http://control-plane.internal:8080/v1/tenants/${TENANT}/suspend`);
    expect(init.redirect).toBe('manual');
    expect(init.headers).toMatchObject({ authorization: 'Bearer secret-token', 'if-match': '"3"', 'content-type': 'application/json' });
  });

  it('passes a signed export through as a file, and nothing else', async () => {
    const ndjson = { 'content-type': 'application/x-ndjson; charset=utf-8', 'content-disposition': 'attachment; filename="starmail-audit-acme-20261226T000000Z.ndjson"' };
    vi.stubGlobal('fetch', vi.fn(async () => new Response('{"type":"header"}\n', { status: 200, headers: ndjson })));
    await expect(callControlPlane(base, 't', 'GET', `/v1/tenants/${TENANT}/audit-export`, { file: true })).resolves.toMatchObject({
      file: { contentType: 'application/x-ndjson; charset=utf-8', disposition: ndjson['content-disposition'] },
    });
    // A file route answering with an odd name gets a fixed one; a JSON route never becomes a file.
    vi.stubGlobal('fetch', vi.fn(async () => new Response('x', { headers: { ...ndjson, 'content-disposition': 'attachment; filename="../../evil.html"' } })));
    const renamed = await callControlPlane(base, 't', 'GET', '/v1/x', { file: true });
    expect(renamed.file?.disposition).toBe('attachment; filename="starmail-audit.ndjson"');
    vi.stubGlobal('fetch', vi.fn(async () => new Response('x', { headers: ndjson })));
    expect((await callControlPlane(base, 't', 'GET', '/v1/me')).file).toBeUndefined();
    vi.stubGlobal('fetch', vi.fn(async () => new Response('{"error":{}}', { status: 403, headers: ndjson })));
    expect((await callControlPlane(base, 't', 'GET', '/v1/x', { file: true })).file).toBeUndefined();
  });

  it('sends CSV bodies as CSV and passes a CSV export through as a file', async () => {
    const fetchMock = vi.fn(async () => new Response('{"data":{}}', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    await callControlPlane(base, 't', 'POST', `/v1/tenants/${TENANT}/mailbox-imports`, { body: 'address\na@b.c\n', contentType: 'text/csv' });
    const [, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(init.headers).toMatchObject({ 'content-type': 'text/csv; charset=utf-8' });
    expect(init.body).toBe('address\na@b.c\n');

    const csv = { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="acme-mailboxes-20261227.csv"' };
    vi.stubGlobal('fetch', vi.fn(async () => new Response('address\r\n', { status: 200, headers: csv })));
    await expect(callControlPlane(base, 't', 'GET', `/v1/tenants/${TENANT}/mailbox-export`, { file: true })).resolves.toMatchObject({
      file: { contentType: 'text/csv; charset=utf-8', disposition: csv['content-disposition'] },
    });
    vi.stubGlobal('fetch', vi.fn(async () => new Response('x', { headers: { ...csv, 'content-disposition': 'inline; filename="x.html"' } })));
    expect((await callControlPlane(base, 't', 'GET', '/v1/x', { file: true })).file?.disposition).toBe('attachment; filename="starmail-mailboxes.csv"');
    // CSV from a JSON route is never handed over as a file.
    vi.stubGlobal('fetch', vi.fn(async () => new Response('x', { headers: csv })));
    expect((await callControlPlane(base, 't', 'GET', '/v1/x')).file).toBeUndefined();
  });

  it('refuses redirects and oversized answers', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => new Response(null, { status: 302, headers: { location: 'http://elsewhere/' } })));
    await expect(callControlPlane(base, 't', 'GET', '/v1/me')).rejects.toBeInstanceOf(UpstreamError);
    vi.stubGlobal('fetch', vi.fn(async () => new Response('x'.repeat(MAX_RESPONSE_BYTES + 1))));
    await expect(callControlPlane(base, 't', 'GET', '/v1/me')).rejects.toThrow('too large');
  });

  it('reads the identity, and null for a refused token', async () => {
    const me = { actorId: 'oidc|a', platformAdmin: false, tenants: [] };
    vi.stubGlobal('fetch', vi.fn(async () => Response.json({ data: me })));
    await expect(fetchIdentity(base, 't')).resolves.toEqual(me);
    vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', { status: 401 })));
    await expect(fetchIdentity(base, 't')).resolves.toBeNull();
    vi.stubGlobal('fetch', vi.fn(async () => new Response('{}', { status: 500 })));
    await expect(fetchIdentity(base, 't')).rejects.toBeInstanceOf(UpstreamError);
  });
});

describe('readConsoleConfig', () => {
  it('is off without a control-plane URL', () => {
    expect(readConsoleConfig({} as NodeJS.ProcessEnv)).toBeNull();
  });

  it('allows token sign-in by default only without OIDC', () => {
    const dev = readConsoleConfig({ STARMAIL_CONTROL_PLANE_URL: 'http://cp:8080/' } as unknown as NodeJS.ProcessEnv)!;
    expect(dev.tokenSignIn).toBe(true);
    expect(dev.controlPlaneUrl.href).toBe('http://cp:8080/');
    const sso = readConsoleConfig({
      STARMAIL_CONTROL_PLANE_URL: 'https://cp.example',
      STARMAIL_CONSOLE_OIDC_ISSUER: 'https://idp.example/realms/starmail/',
      STARMAIL_CONSOLE_OIDC_CLIENT_ID: 'console',
      STARMAIL_CONSOLE_PUBLIC_URL: 'https://mail.example/webmail/',
    } as unknown as NodeJS.ProcessEnv)!;
    expect(sso.tokenSignIn).toBe(false);
    expect(sso.oidc).toMatchObject({ issuer: 'https://idp.example/realms/starmail', redirectUri: 'https://mail.example/webmail/api/starmail/oidc/callback' });
  });

  it('rejects unsafe or incomplete settings', () => {
    const base = { STARMAIL_CONTROL_PLANE_URL: 'https://cp.example' };
    const bad: Array<Record<string, string>> = [
      { STARMAIL_CONTROL_PLANE_URL: 'https://user:pass@cp.example' },
      { STARMAIL_CONTROL_PLANE_URL: 'file:///etc/passwd' },
      { ...base, STARMAIL_CONSOLE_OIDC_ISSUER: 'https://idp.example' },
      { ...base, STARMAIL_CONSOLE_OIDC_ISSUER: 'https://idp.example', STARMAIL_CONSOLE_OIDC_CLIENT_ID: 'c' },
      { ...base, STARMAIL_CONSOLE_OIDC_ISSUER: 'http://idp.example', STARMAIL_CONSOLE_OIDC_CLIENT_ID: 'c', STARMAIL_CONSOLE_PUBLIC_URL: 'https://m', NODE_ENV: 'production' },
      { ...base, STARMAIL_CONSOLE_TOKEN_SIGNIN: 'yes' },
      { ...base, STARMAIL_CONSOLE_SESSION_HOURS: '48' },
    ];
    for (const env of bad) expect(() => readConsoleConfig(env as unknown as NodeJS.ProcessEnv), JSON.stringify(env)).toThrow();
  });
});

describe('console session cookie', () => {
  const request = (cookie?: string) =>
    new NextRequest('https://mail.example/api/starmail/session', { headers: cookie ? { cookie } : {} });
  const cookieOf = (response: NextResponse, name: string) => response.cookies.get(name);

  it('seals the token, scoped and strict, and reads it back', () => {
    const response = NextResponse.json({});
    setSession(response, request(), 'bearer-value', 'token', 3600);
    const cookie = cookieOf(response, SESSION_COOKIE)!;
    expect(cookie.value).not.toContain('bearer-value');
    expect(cookie).toMatchObject({ httpOnly: true, sameSite: 'strict', path: '/api/starmail', maxAge: 3600 });
    expect(readSession(request(`${SESSION_COOKIE}=${cookie.value}`))).toMatchObject({ token: 'bearer-value', via: 'token' });
  });

  it('refuses expired, foreign-purpose and tampered cookies', () => {
    const expired = encryptPayload({ t: 'x', exp: Math.floor(Date.now() / 1000) - 1, via: 'token' }, 'starmail-console');
    expect(readSession(request(`${SESSION_COOKIE}=${expired}`))).toBeNull();
    const foreign = encryptPayload({ t: 'x', exp: Math.floor(Date.now() / 1000) + 60, via: 'token' }, 'session-context');
    expect(readSession(request(`${SESSION_COOKIE}=${foreign}`))).toBeNull();
    expect(readSession(request(`${SESSION_COOKIE}=bm90LWEtcmVhbC1ibG9i`))).toBeNull();
  });

  it('clears the cookie', () => {
    const response = NextResponse.json({});
    clearSession(response, request());
    expect(cookieOf(response, SESSION_COOKIE)).toMatchObject({ value: '', maxAge: 0 });
  });

  it('consumes the pending OIDC state once', () => {
    const started = NextResponse.json({});
    setPending(started, request(), { state: 's', nonce: 'n', verifier: 'v' });
    const pending = cookieOf(started, 'starmail_oidc')!;
    expect(pending).toMatchObject({ sameSite: 'lax', path: '/api/starmail/oidc' });
    const callback = NextResponse.json({});
    expect(takePending(request(`starmail_oidc=${pending.value}`), callback)).toMatchObject({ state: 's', nonce: 'n', verifier: 'v' });
    expect(cookieOf(callback, 'starmail_oidc')).toMatchObject({ value: '', maxAge: 0 });
  });
});

describe('console OIDC', () => {
  afterEach(() => vi.unstubAllGlobals());
  const config = { issuer: 'https://idp.example', clientId: 'console', scopes: 'openid', redirectUri: 'https://mail.example/api/starmail/oidc/callback' };
  const discovery = { issuer: 'https://idp.example', authorization_endpoint: 'https://idp.example/auth', token_endpoint: 'https://idp.example/token' };
  const jwt = (claims: Record<string, unknown>) =>
    ['e30', Buffer.from(JSON.stringify(claims)).toString('base64url'), 'sig'].join('.');

  it('uses S256 PKCE', () => {
    // BASE64URL(SHA256(verifier)) without padding, computed independently (Python hashlib).
    expect(pkceChallenge('dBjftJeZ4CVP-mJ92K27uhbUJU1p1r_wW1gFWFOEjXk')).toBe('ngF5GsXcbwljx6u133FFr3Xht9xooA_DuaX_3QwODtc');
    const url = new URL(authorizationUrl(discovery, config, config.redirectUri, { state: 's', nonce: 'n', verifier: 'v' }));
    expect(Object.fromEntries(url.searchParams)).toMatchObject({ response_type: 'code', code_challenge_method: 'S256', state: 's', nonce: 'n' });
  });

  it('accepts only an ID token for this client and nonce', async () => {
    const answer = (claims: Record<string, unknown>) =>
      vi.stubGlobal('fetch', vi.fn(async () => Response.json({ access_token: 'at', token_type: 'Bearer', expires_in: 300, id_token: jwt(claims) })));
    const pending = { nonce: 'n', verifier: 'v' };
    answer({ iss: 'https://idp.example', aud: ['console', 'other'], nonce: 'n' });
    await expect(exchangeCode(discovery, config, config.redirectUri, 'code', pending)).resolves.toEqual({ accessToken: 'at', expiresIn: 300 });
    answer({ iss: 'https://idp.example', aud: 'console', nonce: 'replayed' });
    await expect(exchangeCode(discovery, config, config.redirectUri, 'code', pending)).rejects.toThrow('nonce');
    answer({ iss: 'https://idp.example', aud: 'someone-else', nonce: 'n' });
    await expect(exchangeCode(discovery, config, config.redirectUri, 'code', pending)).rejects.toThrow('audience');
    answer({ iss: 'https://evil.example', aud: 'console', nonce: 'n' });
    await expect(exchangeCode(discovery, config, config.redirectUri, 'code', pending)).rejects.toThrow('issuer');
  });
});

describe('console catalog', () => {
  it('has every English key in Portuguese', () => {
    expect(Object.keys(CATALOGS.pt).sort()).toEqual(Object.keys(CATALOGS.en).sort());
    for (const [key, value] of Object.entries(CATALOGS.pt)) expect(value.trim(), key).not.toBe('');
  });

  it('keeps the same placeholders in both languages', () => {
    const names = (text: string) => [...text.matchAll(/\{(\w+)\}/g)].map((match) => match[1]).sort();
    for (const key of Object.keys(CATALOGS.en) as Array<keyof typeof CATALOGS.en>) {
      expect(names(CATALOGS.pt[key]), key).toEqual(names(CATALOGS.en[key]));
    }
  });

  it('picks Portuguese for any pt tag and fills placeholders', () => {
    expect(pickLocale(['pt-BR', 'en'])).toBe('pt');
    expect(pickLocale(['de-DE', 'pt-PT'])).toBe('pt');
    expect(pickLocale(['de'])).toBe('en');
    expect(translator('pt')('app.signedInAs', { actor: 'oidc|x' })).toBe('Conectado como oidc|x');
  });
});

beforeEach(() => {
  process.env.SESSION_SECRET = 'starmail-console-test-secret-'.padEnd(48, 'x');
});
