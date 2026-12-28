// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { encryptPayload } from '@/lib/auth/crypto';

const TENANT = '0190f3a2-7b1c-7d3e-8f00-112233445566';
const ME = { actorId: 'oidc|ops', platformAdmin: false, tenants: [{ tenantId: TENANT, roles: ['tenant_admin'], permissions: ['read_tenant'] }] };

function sessionCookie(token = 'cp-token-0123456789', seconds = 600) {
  const value = encryptPayload({ t: token, exp: Math.floor(Date.now() / 1000) + seconds, via: 'token' }, 'starmail-console');
  return `starmail_console=${value}`;
}

function req(url: string, init: { method?: string; headers?: Record<string, string>; body?: string } = {}) {
  return new NextRequest(`https://mail.example${url}`, init);
}

const proxyContext = (...path: string[]) => ({ params: Promise.resolve({ path }) });

let upstream: ReturnType<typeof vi.fn>;

beforeEach(() => {
  process.env.SESSION_SECRET = 'starmail-console-test-secret-'.padEnd(48, 'x');
  process.env.STARMAIL_CONTROL_PLANE_URL = 'http://control-plane:8080';
  delete process.env.STARMAIL_CONSOLE_OIDC_ISSUER;
  delete process.env.STARMAIL_CONSOLE_OIDC_CLIENT_ID;
  delete process.env.STARMAIL_CONSOLE_TOKEN_SIGNIN;
  upstream = vi.fn(async (url: string) => (String(url).endsWith('/v1/me') ? Response.json({ data: ME }) : Response.json({ data: [] }, { headers: { etag: '"7"' } })));
  vi.stubGlobal('fetch', upstream);
});

afterEach(() => {
  vi.unstubAllGlobals();
  delete process.env.STARMAIL_CONTROL_PLANE_URL;
});

describe('/api/starmail/v1/[...path]', () => {
  const load = () => import('@/app/api/starmail/v1/[...path]/route');

  it('needs a console sign-in', async () => {
    const { GET } = await load();
    const response = await GET(req('/api/starmail/v1/tenants'), proxyContext('tenants'));
    expect(response.status).toBe(401);
    expect(upstream).not.toHaveBeenCalled();
  });

  it('forwards known operations with the sealed token', async () => {
    const { GET } = await load();
    const response = await GET(
      req(`/api/starmail/v1/jobs?tenantId=${TENANT}&x=1`, { headers: { cookie: sessionCookie('the-real-token-0001') } }),
      proxyContext('jobs'),
    );
    expect(response.status).toBe(200);
    expect(response.headers.get('etag')).toBe('"7"');
    expect(response.headers.get('cache-control')).toBe('no-store');
    const [url, init] = upstream.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`http://control-plane:8080/v1/jobs?tenantId=${TENANT}`);
    expect((init.headers as Record<string, string>).authorization).toBe('Bearer the-real-token-0001');
  });

  it('refuses unknown paths without calling the control plane', async () => {
    const { GET } = await load();
    const response = await GET(req('/api/starmail/v1/health/ready', { headers: { cookie: sessionCookie() } }), proxyContext('health', 'ready'));
    expect(response.status).toBe(404);
    expect(upstream).not.toHaveBeenCalled();
  });

  it('requires the console header and same origin on mutations', async () => {
    const { POST } = await load();
    const path = ['tenants', TENANT, 'suspend'];
    const url = `/api/starmail/v1/${path.join('/')}`;
    const noHeader = await POST(req(url, { method: 'POST', headers: { cookie: sessionCookie() } }), proxyContext(...path));
    expect(noHeader.status).toBe(403);
    const crossSite = await POST(
      req(url, { method: 'POST', headers: { cookie: sessionCookie(), 'x-starmail-console': '1', 'sec-fetch-site': 'cross-site' } }),
      proxyContext(...path),
    );
    expect(crossSite.status).toBe(403);
    expect(upstream).not.toHaveBeenCalled();

    const ok = await POST(
      req(url, {
        method: 'POST',
        headers: { cookie: sessionCookie(), 'x-starmail-console': '1', 'sec-fetch-site': 'same-origin', 'if-match': '"3"', 'idempotency-key': 'k-1', 'x-other': 'dropped', 'x-forwarded-for': '203.0.113.7' },
      }),
      proxyContext(...path),
    );
    expect(ok.status).toBe(200);
    const headers = (upstream.mock.calls[0] as [string, RequestInit])[1].headers as Record<string, string>;
    expect(headers).toMatchObject({ 'if-match': '"3"', 'idempotency-key': 'k-1' });
    expect(headers['x-other']).toBeUndefined();
    // The client's address goes on, for the control plane's per-address budget.
    expect(headers['X-Forwarded-For']).toBe('203.0.113.7');
  });

  it('rejects non-JSON and oversized bodies', async () => {
    const { POST } = await load();
    const headers = { cookie: sessionCookie(), 'x-starmail-console': '1', 'content-type': 'application/json' };
    const bad = await POST(req('/api/starmail/v1/tenants', { method: 'POST', headers, body: 'slug=x' }), proxyContext('tenants'));
    expect(bad.status).toBe(400);
    const big = await POST(req('/api/starmail/v1/tenants', { method: 'POST', headers, body: JSON.stringify({ x: 'a'.repeat(70_000) }) }), proxyContext('tenants'));
    expect(big.status).toBe(413);
    expect(upstream).not.toHaveBeenCalled();
  });

  it('takes a CSV file, up to 2 MB, only on the import route', async () => {
    const { POST } = await load();
    const csvHeaders = { cookie: sessionCookie(), 'x-starmail-console': '1', 'content-type': 'text/csv; charset=utf-8', 'idempotency-key': 'k-csv' };
    const path = ['tenants', TENANT, 'mailbox-imports'];
    const csv = 'address,password\n' + 'ann@example.com,Long-Enough-Passw0rd\n'.repeat(2000);
    const ok = await POST(req(`/api/starmail/v1/${path.join('/')}?dryRun=true`, { method: 'POST', headers: csvHeaders, body: csv }), proxyContext(...path));
    expect(ok.status).toBe(200);
    const [url, init] = upstream.mock.calls[0] as [string, RequestInit];
    expect(url).toBe(`http://control-plane:8080/v1/tenants/${TENANT}/mailbox-imports?dryRun=true`);
    expect((init.headers as Record<string, string>)['content-type']).toBe('text/csv; charset=utf-8');
    expect(init.body).toBe(csv);

    const tooBig = await POST(req(`/api/starmail/v1/${path.join('/')}`, { method: 'POST', headers: csvHeaders, body: 'a'.repeat(2 * 1024 * 1024 + 1) }), proxyContext(...path));
    expect(tooBig.status).toBe(413);
    // Elsewhere a CSV body is not JSON, and is refused.
    const elsewhere = await POST(req(`/api/starmail/v1/tenants/${TENANT}/mailboxes`, { method: 'POST', headers: csvHeaders, body: 'address\n' }), proxyContext('tenants', TENANT, 'mailboxes'));
    expect(elsewhere.status).toBe(400);
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('answers 404 when the console is not configured', async () => {
    delete process.env.STARMAIL_CONTROL_PLANE_URL;
    const { GET } = await load();
    const response = await GET(req('/api/starmail/v1/me', { headers: { cookie: sessionCookie() } }), proxyContext('me'));
    expect(response.status).toBe(404);
  });
});

describe('/api/starmail/session', () => {
  const load = () => import('@/app/api/starmail/session/route');

  it('reports sign-in options when signed out', async () => {
    const { GET } = await load();
    const response = await GET(req('/api/starmail/session'));
    expect(response.status).toBe(401);
    expect(await response.json()).toMatchObject({ meta: { signIn: { oidc: false, token: true } } });
  });

  it('signs in with a token the control plane accepts, and never echoes it', async () => {
    const { POST, GET } = await load();
    const response = await POST(req('/api/starmail/session', { method: 'POST', body: JSON.stringify({ token: 'valid-control-plane-token' }) }));
    expect(response.status).toBe(200);
    const text = await response.clone().text();
    expect(text).not.toContain('valid-control-plane-token');
    const cookie = response.cookies.get('starmail_console')!;
    expect(cookie.httpOnly).toBe(true);

    const me = await GET(req('/api/starmail/session', { headers: { cookie: `starmail_console=${cookie.value}` } }));
    expect(me.status).toBe(200);
    expect(await me.json()).toMatchObject({ data: { actorId: 'oidc|ops', via: 'token' } });
  });

  it('refuses tokens the control plane rejects, and token sign-in when turned off', async () => {
    upstream.mockImplementation(async () => new Response('{}', { status: 401 }));
    const { POST } = await load();
    const refused = await POST(req('/api/starmail/session', { method: 'POST', body: JSON.stringify({ token: 'not-accepted-token-000' }) }));
    expect(refused.status).toBe(401);
    expect(refused.cookies.get('starmail_console')).toBeUndefined();

    process.env.STARMAIL_CONSOLE_TOKEN_SIGNIN = 'false';
    const off = await POST(req('/api/starmail/session', { method: 'POST', body: JSON.stringify({ token: 'valid-control-plane-token' }) }));
    expect(off.status).toBe(403);
  });

  it('drops a cookie whose token the control plane no longer accepts', async () => {
    upstream.mockImplementation(async () => new Response('{}', { status: 401 }));
    const { GET } = await load();
    const response = await GET(req('/api/starmail/session', { headers: { cookie: sessionCookie() } }));
    expect(response.status).toBe(401);
    expect(response.cookies.get('starmail_console')).toMatchObject({ value: '', maxAge: 0 });
  });
});
