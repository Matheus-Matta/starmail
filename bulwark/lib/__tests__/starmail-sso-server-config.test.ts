import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

vi.mock('@/lib/logger', () => ({
  logger: { warn: vi.fn(), error: vi.fn(), debug: vi.fn(), info: vi.fn() },
}));

vi.mock('@/lib/read-file-env', () => ({
  readFileEnv: () => '',
}));

vi.mock('@/lib/admin/config-manager', () => ({
  configManager: {
    get: (key: string, def: unknown) => (key === 'jmapServers' ? [{ id: 'main', label: 'Main', url: 'https://mx.example.com' }] : def),
    ensureLoaded: async () => {},
  },
}));

import { getClientSecret, getRequiredConfig } from '@/lib/oauth/token-exchange';
import { clearStarmailServerCache, resolveStarmailServer } from '@/lib/starmail/sso-servers';

const ON = { STARMAIL_LOGIN_DISCOVERY: 'true', STARMAIL_CONTROL_PLANE_URL: 'http://control-plane:8088/', NODE_ENV: 'production' } as unknown as NodeJS.ProcessEnv;

describe('StarMail tenant sign-in configuration', () => {
  beforeEach(() => {
    vi.stubEnv('JMAP_SERVER_URL', 'https://mx.example.com');
    vi.stubEnv('OAUTH_CLIENT_ID', 'global-client');
    vi.stubEnv('OAUTH_ISSUER_URL', 'https://idp.example.com');
    vi.stubEnv('OAUTH_CLIENT_SECRET', 'global-secret');
    clearStarmailServerCache();
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    clearStarmailServerCache();
  });

  it('never falls back to the global provider for a tenant that was not resolved', () => {
    expect(() => getRequiredConfig('starmail:acme.example')).toThrow(/not resolved/);
    expect(getClientSecret('starmail:acme.example')).toBe('');
  });

  it('uses the tenant\'s provider, client and cell once resolved, without the global secret', async () => {
    const fetch = vi.fn(async () => Response.json({
      data: { domain: 'acme.example', serverUrl: 'https://acme.mail.example.com', sso: { issuer: 'https://login.acme.example/realms/acme', clientId: 'acme-mail' } },
    }));
    await resolveStarmailServer('starmail:acme.example', { env: ON, fetch });
    expect(getRequiredConfig('starmail:acme.example')).toMatchObject({
      clientId: 'acme-mail',
      serverUrl: 'https://acme.mail.example.com',
      discoveryUrl: 'https://login.acme.example/realms/acme',
      serverId: 'starmail:acme.example',
      resource: undefined,
    });
    expect(getClientSecret('starmail:acme.example')).toBe('');
    expect(getClientSecret('main')).toBe('global-secret');
  });
});
