// @vitest-environment node
import { afterEach, describe, expect, it, vi } from 'vitest';
import { discoverStarmailTenant } from '../login-discovery';
import {
  cachedStarmailServer,
  clearStarmailServerCache,
  isStarmailServerId,
  resolveStarmailServer,
  starmailServerDomain,
  starmailServerId,
} from '../sso-servers';

const ON = { STARMAIL_LOGIN_DISCOVERY: 'true', STARMAIL_CONTROL_PLANE_URL: 'http://control-plane:8088/', NODE_ENV: 'production' } as unknown as NodeJS.ProcessEnv;
const SSO = { issuer: 'https://login.acme.example/realms/acme', clientId: 'starmail-mail' };

function answering(status: number, body: unknown) {
  return vi.fn(async (_url: string, _init: RequestInit) => new Response(JSON.stringify(body), { status }));
}

function tenant(sso: unknown, domain = 'acme.example') {
  return answering(200, { data: { domain, serverUrl: 'https://acme.mail.example.com', sso } });
}

afterEach(() => clearStarmailServerCache());

describe('StarMail tenant sign-in discovery', () => {
  it('names the provider of a tenant that uses SSO', async () => {
    await expect(discoverStarmailTenant('alice@acme.example', { env: ON, fetch: tenant(SSO) })).resolves.toEqual({
      domain: 'acme.example',
      serverUrl: 'https://acme.mail.example.com',
      sso: SSO,
    });
    await expect(discoverStarmailTenant('alice@acme.example', { env: ON, fetch: tenant(null) })).resolves.toMatchObject({ sso: null });
  });

  it('drops a provider that is not a plain https issuer with a client', async () => {
    for (const sso of [
      { issuer: 'http://login.acme.example', clientId: 'c' },
      { issuer: 'https://user:pw@login.acme.example', clientId: 'c' },
      { issuer: 'https://login.acme.example/?x=1', clientId: 'c' },
      { issuer: 'not a url', clientId: 'c' },
      { issuer: 'https://login.acme.example', clientId: 'has space' },
      { issuer: 'https://login.acme.example', clientId: '' },
      { issuer: 'https://login.acme.example' },
      'https://login.acme.example',
    ]) {
      await expect(discoverStarmailTenant('a@acme.example', { env: ON, fetch: tenant(sso) })).resolves.toMatchObject({ sso: null });
    }
  });

  it('takes an http issuer outside production only', async () => {
    const sso = { issuer: 'http://127.0.0.1:9000', clientId: 'c' };
    const dev = { ...ON, NODE_ENV: 'development' } as unknown as NodeJS.ProcessEnv;
    await expect(discoverStarmailTenant('a@acme.example', { env: dev, fetch: tenant(sso) })).resolves.toMatchObject({ sso });
  });
});

describe('StarMail sign-in servers', () => {
  it('keys a tenant by its domain, never colliding with configured ids', () => {
    expect(starmailServerId('Acme.Example')).toBe('starmail:acme.example');
    expect(starmailServerDomain('starmail:acme.example')).toBe('acme.example');
    for (const id of ['acme', 'starmail:', 'starmail:-bad.example', 'starmail:no_tld', 'starmail:a b.example', 'starmail:ACME.example', null, undefined]) {
      expect(isStarmailServerId(id)).toBe(false);
    }
  });

  it('resolves a tenant that uses SSO to its cell, provider and client', async () => {
    const fetch = tenant(SSO);
    const entry = await resolveStarmailServer('starmail:acme.example', { env: ON, fetch }, 1000);
    expect(entry).toEqual({
      id: 'starmail:acme.example',
      label: 'acme.example',
      url: 'https://acme.mail.example.com',
      oauth: { clientId: 'starmail-mail', issuerUrl: SSO.issuer },
    });
    expect(fetch.mock.calls[0][0]).toBe('http://control-plane:8088/v1/login-discovery?domain=acme.example');
    expect(cachedStarmailServer('starmail:acme.example', 2000)).toEqual(entry);
  });

  it('does not resolve a tenant without SSO, or an id that is not a tenant\'s', async () => {
    await expect(resolveStarmailServer('starmail:acme.example', { env: ON, fetch: tenant(null) }, 1000)).resolves.toBeNull();
    expect(cachedStarmailServer('starmail:acme.example', 1000)).toBeUndefined();
    const fetch = tenant(SSO);
    await expect(resolveStarmailServer('main', { env: ON, fetch })).resolves.toBeNull();
    expect(fetch).not.toHaveBeenCalled();
  });

  it('asks again after a few minutes, and follows a tenant that turned SSO off', async () => {
    const on = tenant(SSO);
    await resolveStarmailServer('starmail:acme.example', { env: ON, fetch: on }, 0);
    await resolveStarmailServer('starmail:acme.example', { env: ON, fetch: on }, 60_000);
    expect(on).toHaveBeenCalledTimes(1);
    const off = tenant(null);
    await expect(resolveStarmailServer('starmail:acme.example', { env: ON, fetch: off }, 6 * 60_000)).resolves.toBeNull();
    expect(off).toHaveBeenCalledTimes(1);
    expect(cachedStarmailServer('starmail:acme.example', 6 * 60_000)).toBeUndefined();
  });

  it('rides out an unreachable control plane for a day with the last answer', async () => {
    await resolveStarmailServer('starmail:acme.example', { env: ON, fetch: tenant(SSO) }, 0);
    const down = vi.fn(async () => {
      throw new Error('unreachable');
    });
    const hour = 60 * 60_000;
    await expect(resolveStarmailServer('starmail:acme.example', { env: ON, fetch: down }, hour)).resolves.toMatchObject({ url: 'https://acme.mail.example.com' });
    await expect(resolveStarmailServer('starmail:acme.example', { env: ON, fetch: down }, 25 * hour)).resolves.toBeNull();
    expect(cachedStarmailServer('starmail:acme.example', 25 * hour)).toBeUndefined();
  });

  it('answers another domain for no tenant', async () => {
    const fetch = answering(200, { data: { domain: 'other.example', serverUrl: 'https://x.example', sso: SSO } });
    await expect(resolveStarmailServer('starmail:acme.example', { env: ON, fetch })).resolves.toBeNull();
  });
});
