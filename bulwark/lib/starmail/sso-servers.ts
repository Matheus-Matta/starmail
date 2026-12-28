/**
 * StarMail tenants that sign in through their own OpenID provider, as sign-in
 * servers of this instance.
 *
 * Bulwark keys a provider sign-in by a server id (an entry of `jmapServers`):
 * the id goes into the pending sign-in, the refresh-token cookies and their
 * sealed stamp, and every route resolves the provider, the client and the mail
 * server from it. A StarMail tenant's provider is configured in the control
 * plane, not here, so it gets a virtual id instead, `starmail:<domain>`. The
 * provider, its client and the tenant's cell are always looked up from that
 * domain through login discovery (lib/starmail/login-discovery.ts), on this
 * server: nothing a browser sends names a provider.
 *
 * The sign-in routes are async and resolve the id first
 * (resolveStarmailServer); the synchronous configuration helpers
 * (lib/oauth/token-exchange.ts) then read the cached answer
 * (cachedStarmailServer). A tenant that turned SSO off, or whose domain is no
 * longer a tenant's, stops resolving, and its sign-ins stop renewing.
 */

import type { JmapServerEntry } from '@/lib/admin/jmap-servers';
import { discoverStarmailDomain, type StarmailDiscoveryDeps } from './login-discovery';

export const STARMAIL_SERVER_PREFIX = 'starmail:';

/** How long an answer is used before discovery is asked again. */
const FRESH_MS = 5 * 60 * 1000;
/** How long an answer still serves while the control plane does not answer at all. */
const STALE_MS = 24 * 60 * 60 * 1000;
const MAX_ENTRIES = 1000;
const DOMAIN = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

interface Cached {
  entry: JmapServerEntry | null;
  at: number;
}

const cache = new Map<string, Cached>();

/** The virtual server id of a tenant domain. */
export function starmailServerId(domain: string): string {
  return `${STARMAIL_SERVER_PREFIX}${domain.toLowerCase()}`;
}

/** The domain a StarMail server id names, or null when it is not one. */
export function starmailServerDomain(serverId: string | null | undefined): string | null {
  if (typeof serverId !== 'string' || !serverId.startsWith(STARMAIL_SERVER_PREFIX)) return null;
  const domain = serverId.slice(STARMAIL_SERVER_PREFIX.length);
  return DOMAIN.test(domain) ? domain : null;
}

export function isStarmailServerId(serverId: string | null | undefined): serverId is string {
  return starmailServerDomain(serverId) !== null;
}

function remember(serverId: string, entry: JmapServerEntry | null, now: number): void {
  if (!cache.has(serverId) && cache.size >= MAX_ENTRIES) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(serverId, { entry, at: now });
}

/**
 * The tenant's sign-in server, asking the control plane when the cached answer
 * is older than a few minutes. Null when the id is not a StarMail one, the
 * domain's tenant does not sign in through a provider, or the control plane
 * cannot be reached and no recent answer is cached.
 */
export async function resolveStarmailServer(
  serverId: string | null | undefined,
  deps?: StarmailDiscoveryDeps,
  now: number = Date.now(),
): Promise<JmapServerEntry | null> {
  const domain = starmailServerDomain(serverId);
  if (!domain || !serverId) return null;
  const cached = cache.get(serverId);
  if (cached && now - cached.at < FRESH_MS) return cached.entry;
  const found = await discoverStarmailDomain(domain, deps);
  if (found === null) {
    // No answer: the domain is no tenant's, discovery is off, or the control
    // plane is unreachable. Only the last is worth riding out, and the two
    // look the same from here, so a positive answer serves a while longer.
    if (cached?.entry && now - cached.at < STALE_MS) return cached.entry;
    remember(serverId, null, now);
    return null;
  }
  const entry: JmapServerEntry | null = found.sso
    ? { id: serverId, label: domain, url: found.serverUrl, oauth: { clientId: found.sso.clientId, issuerUrl: found.sso.issuer } }
    : null;
  remember(serverId, entry, now);
  return entry;
}

/** The last answer for a StarMail server id, for the synchronous configuration helpers. */
export function cachedStarmailServer(serverId: string | null | undefined, now: number = Date.now()): JmapServerEntry | undefined {
  if (!isStarmailServerId(serverId)) return undefined;
  const cached = cache.get(serverId);
  if (!cached?.entry || now - cached.at >= STALE_MS) return undefined;
  return cached.entry;
}

/** Test hook. */
export function clearStarmailServerCache(): void {
  cache.clear();
}
