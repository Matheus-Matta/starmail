// @vitest-environment node
import { describe, expect, it, vi } from 'vitest';
import { discoverStarmailServer, starmailDiscoveryBase } from '../login-discovery';

const ON = { STARMAIL_LOGIN_DISCOVERY: 'true', STARMAIL_CONTROL_PLANE_URL: 'http://control-plane:8088/', NODE_ENV: 'production' } as unknown as NodeJS.ProcessEnv;

function answering(status: number, body: unknown) {
  return vi.fn(async (_url: string, _init: RequestInit) => new Response(typeof body === 'string' ? body : JSON.stringify(body), { status }));
}

function found(serverUrl: unknown, domain = 'acme.example') {
  return answering(200, { data: { domain, serverUrl, tenant: { displayName: 'Acme' } } });
}

describe('StarMail login discovery', () => {
  it('is off unless enabled with a control-plane URL', () => {
    expect(starmailDiscoveryBase({} as NodeJS.ProcessEnv)).toBeNull();
    expect(starmailDiscoveryBase({ STARMAIL_CONTROL_PLANE_URL: 'http://cp:8088' } as unknown as NodeJS.ProcessEnv)).toBeNull();
    expect(starmailDiscoveryBase({ STARMAIL_LOGIN_DISCOVERY: 'true' } as unknown as NodeJS.ProcessEnv)).toBeNull();
    expect(starmailDiscoveryBase({ STARMAIL_LOGIN_DISCOVERY: 'true', STARMAIL_CONTROL_PLANE_URL: 'not a url' } as unknown as NodeJS.ProcessEnv)).toBeNull();
    expect(starmailDiscoveryBase(ON)?.href).toBe('http://control-plane:8088/');
  });

  it('asks the control plane for the domain only and returns the cell origin', async () => {
    const fetch = found('https://acme.mail.example.com');
    await expect(discoverStarmailServer('Alice@Acme.Example', { env: ON, fetch })).resolves.toBe('https://acme.mail.example.com');
    expect(fetch).toHaveBeenCalledTimes(1);
    const [url, init] = fetch.mock.calls[0];
    expect(url).toBe('http://control-plane:8088/v1/login-discovery?domain=acme.example');
    expect(url).not.toContain('alice');
    expect(init.redirect).toBe('error');
    expect(init.method).toBe('GET');
  });

  it('sends internationalised domains in ASCII form', async () => {
    const fetch = found('https://b.mail.example.com', 'xn--bcher-kva.example');
    await expect(discoverStarmailServer('anna@bücher.example', { env: ON, fetch })).resolves.toBe('https://b.mail.example.com');
    expect(fetch.mock.calls[0][0]).toContain('domain=xn--bcher-kva.example');
  });

  it('keeps a base path of the control-plane URL', async () => {
    const fetch = found('https://acme.mail.example.com');
    await discoverStarmailServer('a@acme.example', { env: { ...ON, STARMAIL_CONTROL_PLANE_URL: 'https://ops.example.com/starmail/' }, fetch });
    expect(fetch.mock.calls[0][0]).toBe('https://ops.example.com/starmail/v1/login-discovery?domain=acme.example');
  });

  it('falls back (null) when the domain is unknown or the control plane fails', async () => {
    const cases: [string, ReturnType<typeof answering>][] = [
      ['not found', answering(404, { error: { code: 'not_found' } })],
      ['server error', answering(500, 'oops')],
      ['not JSON', answering(200, '<html>')],
      ['no data', answering(200, {})],
      ['another domain', found('https://acme.mail.example.com', 'other.example')],
      ['too large', answering(200, 'x'.repeat(70 * 1024))],
    ];
    for (const [name, fetch] of cases) {
      await expect(discoverStarmailServer('a@acme.example', { env: ON, fetch }), name).resolves.toBeNull();
    }
    const failing = vi.fn(async () => { throw new Error('ECONNREFUSED'); });
    await expect(discoverStarmailServer('a@acme.example', { env: ON, fetch: failing })).resolves.toBeNull();
  });

  it('refuses server URLs that are not bare origins, and http in production', async () => {
    for (const bad of ['http://acme.mail.example.com', 'https://u:p@acme.mail.example.com', 'https://acme.mail.example.com/jmap', 'https://acme.mail.example.com?x=1', 'javascript:alert(1)', 42, null]) {
      await expect(discoverStarmailServer('a@acme.example', { env: ON, fetch: found(bad) }), String(bad)).resolves.toBeNull();
    }
    const dev = { ...ON, NODE_ENV: 'development' } as NodeJS.ProcessEnv;
    await expect(discoverStarmailServer('a@acme.example', { env: dev, fetch: found('http://127.0.0.1:49153') })).resolves.toBe('http://127.0.0.1:49153');
  });

  it('does not ask when discovery is off or the address has no domain', async () => {
    const fetch = found('https://acme.mail.example.com');
    await expect(discoverStarmailServer('a@acme.example', { env: { ...ON, STARMAIL_LOGIN_DISCOVERY: 'false' }, fetch })).resolves.toBeNull();
    await expect(discoverStarmailServer('no-domain', { env: ON, fetch })).resolves.toBeNull();
    expect(fetch).not.toHaveBeenCalled();
  });
});
