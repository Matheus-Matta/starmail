/**
 * StarMail login discovery for the sign-in form: asks the control plane which
 * tenant cell an address's domain signs in at (GET /v1/login-discovery).
 *
 * Off unless STARMAIL_LOGIN_DISCOVERY=true and STARMAIL_CONTROL_PLANE_URL is
 * set. It feeds the existing server lookup (app/api/auth/discover-server),
 * which only runs when the form lets people name a server
 * (ALLOW_CUSTOM_JMAP_ENDPOINT); the address found is then checked like any
 * server a user names, so cells must be reachable at a public address.
 *
 * The control plane is admin-configured and usually on a private network, so
 * it is asked with the plain fetch, without following redirects. Only the
 * domain is sent, never the whole address.
 */

import { emailDomain } from '@/lib/auth/mail-server-address';
import { readConsoleConfig } from './config';

const TIMEOUT_MS = 3000;
const MAX_BYTES = 64 * 1024;

export interface StarmailDiscoveryDeps {
  env: NodeJS.ProcessEnv;
  fetch: (url: string, init: RequestInit) => Promise<Response>;
}

const defaultDeps: StarmailDiscoveryDeps = { env: process.env, fetch: (url, init) => fetch(url, init) };

/** The control plane to ask, or null when StarMail login discovery is off or misconfigured. */
export function starmailDiscoveryBase(env: NodeJS.ProcessEnv): URL | null {
  if (env.STARMAIL_LOGIN_DISCOVERY?.trim() !== 'true') return null;
  try {
    return readConsoleConfig(env)?.controlPlaneUrl ?? null;
  } catch {
    return null;
  }
}

/** A server URL from the control plane, reduced to its origin; null when it is not a usable one. */
function serverOrigin(raw: unknown, env: NodeJS.ProcessEnv): string | null {
  if (typeof raw !== 'string' || raw.length > 2048) return null;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  const httpAllowed = env.NODE_ENV !== 'production';
  if (url.protocol !== 'https:' && !(httpAllowed && url.protocol === 'http:')) return null;
  if (url.username || url.password || url.search || url.hash || (url.pathname !== '/' && url.pathname !== '')) return null;
  return url.origin;
}

/** A tenant's OpenID provider, as login discovery names it. */
export interface StarmailSso {
  issuer: string;
  clientId: string;
}

/** Where a domain's tenant signs in: its cell and, when the tenant uses SSO, its provider. */
export interface StarmailTenantSignIn {
  domain: string;
  serverUrl: string;
  sso: StarmailSso | null;
}

const VISIBLE_ASCII = /^[!-~]{1,255}$/;

/** The provider named by discovery, or null when there is none or it is not usable. */
function ssoOf(raw: unknown, env: NodeJS.ProcessEnv): StarmailSso | null {
  if (!raw || typeof raw !== 'object') return null;
  const { issuer, clientId } = raw as { issuer?: unknown; clientId?: unknown };
  if (typeof issuer !== 'string' || issuer.length > 512 || typeof clientId !== 'string' || !VISIBLE_ASCII.test(clientId)) return null;
  let url: URL;
  try {
    url = new URL(issuer);
  } catch {
    return null;
  }
  const httpAllowed = env.NODE_ENV !== 'production';
  if (url.protocol !== 'https:' && !(httpAllowed && url.protocol === 'http:')) return null;
  if (url.username || url.password || url.search || url.hash) return null;
  return { issuer, clientId };
}

/** Where an address's domain signs in, according to the control plane (discoverStarmailDomain). */
export function discoverStarmailTenant(address: string, deps: StarmailDiscoveryDeps = defaultDeps): Promise<StarmailTenantSignIn | null> {
  const domain = emailDomain(address);
  return domain ? discoverStarmailDomain(domain, deps) : Promise.resolve(null);
}

/**
 * Where a domain signs in, according to the control plane. Null when
 * discovery is off, the domain is not a StarMail tenant's, or the control
 * plane did not answer.
 */
export async function discoverStarmailDomain(domain: string, deps: StarmailDiscoveryDeps = defaultDeps): Promise<StarmailTenantSignIn | null> {
  const base = starmailDiscoveryBase(deps.env);
  if (!base || !domain) return null;
  const url = new URL(`${base.pathname.replace(/\/+$/, '')}/v1/login-discovery`, base);
  url.searchParams.set('domain', domain);
  let response: Response;
  try {
    response = await deps.fetch(url.toString(), {
      method: 'GET',
      headers: { Accept: 'application/json' },
      redirect: 'error',
      cache: 'no-store',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch {
    return null;
  }
  if (response.status !== 200) return null;
  const text = await response.text().catch(() => '');
  if (!text || text.length > MAX_BYTES) return null;
  try {
    const body = JSON.parse(text) as { data?: { domain?: unknown; serverUrl?: unknown; sso?: unknown } };
    if (body?.data?.domain !== domain) return null;
    const serverUrl = serverOrigin(body.data.serverUrl, deps.env);
    if (!serverUrl) return null;
    return { domain, serverUrl, sso: ssoOf(body.data.sso, deps.env) };
  } catch {
    return null;
  }
}

/**
 * The cell an address signs in at, according to the control plane. Null when
 * discovery is off, the domain is not a StarMail tenant's, or the control
 * plane did not answer: the caller then falls back to the usual lookup.
 */
export async function discoverStarmailServer(address: string, deps: StarmailDiscoveryDeps = defaultDeps): Promise<string | null> {
  return (await discoverStarmailTenant(address, deps))?.serverUrl ?? null;
}
