// @vitest-environment node
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { NextRequest } from 'next/server';

// The sign-in form's server lookup asks the StarMail control plane first and
// falls back to the usual lookup for domains no tenant signs in with.

const hoisted = vi.hoisted(() => ({ generic: vi.fn(async (_email: string) => 'https://generic.example' as string | null) }));

vi.mock('@/lib/admin/config-manager', () => ({
  configManager: { ensureLoaded: async () => {}, get: (key: string, fallback?: unknown) => (key === 'allowCustomJmapEndpoint' ? true : fallback) },
}));
vi.mock('@/lib/auth/verify-budget', () => ({ createFailureBudget: () => ({ reserve: async () => true }) }));
vi.mock('@/lib/security/same-origin', () => ({ rejectCrossOriginRequest: () => null }));
vi.mock('@/lib/auth/discover-mail-server', () => ({ discoverMailServer: hoisted.generic }));

const fetchMock = vi.fn();

function lookup(email: string) {
  return new NextRequest('https://webmail.example/api/auth/discover-server', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email }),
  });
}

async function answer(email: string) {
  const { POST } = await import('@/app/api/auth/discover-server/route');
  const response = await POST(lookup(email));
  return { status: response.status, body: (await response.json()) as { serverUrl: string | null } };
}

describe('discover-server with StarMail login discovery', () => {
  // Compiling the route on a cold run can take longer than one test's budget.
  beforeAll(async () => {
    await import('@/app/api/auth/discover-server/route');
  }, 60_000);

  beforeEach(() => {
    vi.stubEnv('STARMAIL_LOGIN_DISCOVERY', 'true');
    vi.stubEnv('STARMAIL_CONTROL_PLANE_URL', 'http://control-plane:8088');
    vi.stubGlobal('fetch', fetchMock);
    hoisted.generic.mockClear();
    fetchMock.mockReset();
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it('answers the tenant cell without the usual lookup', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ data: { domain: 'acme.example', serverUrl: 'https://acme.mail.example.com' } }), { status: 200 }));
    await expect(answer('alice@acme.example')).resolves.toEqual({ status: 200, body: { serverUrl: 'https://acme.mail.example.com' } });
    expect(fetchMock.mock.calls[0][0]).toBe('http://control-plane:8088/v1/login-discovery?domain=acme.example');
    expect(hoisted.generic).not.toHaveBeenCalled();
  });

  it('names the sign-in of a tenant that uses SSO by its server id', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({
      data: { domain: 'acme.example', serverUrl: 'https://acme.mail.example.com', sso: { issuer: 'https://login.acme.example', clientId: 'acme-mail' } },
    }), { status: 200 }));
    await expect(answer('alice@acme.example')).resolves.toEqual({
      status: 200,
      body: { serverUrl: 'https://acme.mail.example.com', ssoServerId: 'starmail:acme.example' },
    });
  });

  it('falls back to the usual lookup for other domains', async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ error: { code: 'not_found' } }), { status: 404 }));
    await expect(answer('bob@elsewhere.example')).resolves.toEqual({ status: 200, body: { serverUrl: 'https://generic.example' } });
    expect(hoisted.generic).toHaveBeenCalledWith('bob@elsewhere.example');
  });

  it('does not ask the control plane when discovery is off', async () => {
    vi.stubEnv('STARMAIL_LOGIN_DISCOVERY', '');
    await expect(answer('alice@acme.example')).resolves.toEqual({ status: 200, body: { serverUrl: 'https://generic.example' } });
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
