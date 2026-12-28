import { createHash, randomBytes } from 'crypto';
import type { ConsoleOidcConfig } from '@/lib/starmail/config';

/**
 * Authorization-code sign-in with PKCE for the StarMail console. The
 * resulting access token is the one the control plane validates (issuer,
 * audience, signature, expiry); MFA is the identity provider's to enforce.
 *
 * The ID token is read only to check `iss`, `aud` and the `nonce`. It comes
 * straight from the token endpoint over TLS, which OpenID Connect Core
 * 3.1.3.7 accepts in place of a signature check for this purpose.
 */

interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
}

const TIMEOUT_MS = 10_000;
const DISCOVERY_TTL_MS = 10 * 60 * 1000;
let cached: { issuer: string; at: number; value: Discovery } | null = null;

export class OidcError extends Error {}

const base64url = (bytes: Buffer) => bytes.toString('base64url');

export function randomToken(): string {
  return base64url(randomBytes(32));
}

export function pkceChallenge(verifier: string): string {
  return base64url(createHash('sha256').update(verifier).digest());
}

function endpoint(raw: unknown, issuer: URL, name: string): string {
  if (typeof raw !== 'string') throw new OidcError(`discovery has no ${name}`);
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new OidcError(`discovery ${name} is not a URL`);
  }
  // An http issuer is only accepted outside production (config.ts); its
  // endpoints may then be http too, never weaker than the issuer itself.
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && issuer.protocol === 'http:')) {
    throw new OidcError(`discovery ${name} must use https`);
  }
  return url.href;
}

export async function discover(config: ConsoleOidcConfig): Promise<Discovery> {
  if (cached && cached.issuer === config.issuer && Date.now() - cached.at < DISCOVERY_TTL_MS) return cached.value;
  const issuer = new URL(config.issuer);
  const response = await fetch(`${config.issuer}/.well-known/openid-configuration`, {
    redirect: 'error',
    cache: 'no-store',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!response.ok) throw new OidcError(`discovery answered ${response.status}`);
  const document = (await response.json()) as Record<string, unknown>;
  if (typeof document.issuer !== 'string' || document.issuer.replace(/\/+$/, '') !== config.issuer) {
    throw new OidcError('discovery issuer does not match STARMAIL_CONSOLE_OIDC_ISSUER');
  }
  const value: Discovery = {
    issuer: document.issuer,
    authorization_endpoint: endpoint(document.authorization_endpoint, issuer, 'authorization_endpoint'),
    token_endpoint: endpoint(document.token_endpoint, issuer, 'token_endpoint'),
  };
  cached = { issuer: config.issuer, at: Date.now(), value };
  return value;
}

export function authorizationUrl(
  discovery: Discovery,
  config: ConsoleOidcConfig,
  redirectUri: string,
  pending: { state: string; nonce: string; verifier: string },
): string {
  const url = new URL(discovery.authorization_endpoint);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', config.clientId);
  url.searchParams.set('redirect_uri', redirectUri);
  url.searchParams.set('scope', config.scopes);
  url.searchParams.set('state', pending.state);
  url.searchParams.set('nonce', pending.nonce);
  url.searchParams.set('code_challenge', pkceChallenge(pending.verifier));
  url.searchParams.set('code_challenge_method', 'S256');
  if (config.audience) url.searchParams.set('audience', config.audience);
  return url.href;
}

function decodeJwtPayload(token: string): Record<string, unknown> {
  const parts = token.split('.');
  if (parts.length !== 3) throw new OidcError('id_token is not a JWT');
  try {
    return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as Record<string, unknown>;
  } catch {
    throw new OidcError('id_token payload is not JSON');
  }
}

export interface TokenResult {
  accessToken: string;
  /** Seconds the access token stays valid, when the provider says. */
  expiresIn: number | null;
}

export async function exchangeCode(
  discovery: Discovery,
  config: ConsoleOidcConfig,
  redirectUri: string,
  code: string,
  pending: { nonce: string; verifier: string },
): Promise<TokenResult> {
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
    code_verifier: pending.verifier,
    client_id: config.clientId,
  });
  const headers: Record<string, string> = {
    'content-type': 'application/x-www-form-urlencoded',
    accept: 'application/json',
  };
  if (config.clientSecret) {
    const basic = `${encodeURIComponent(config.clientId)}:${encodeURIComponent(config.clientSecret)}`;
    headers.authorization = `Basic ${Buffer.from(basic).toString('base64')}`;
  }
  const response = await fetch(discovery.token_endpoint, {
    method: 'POST',
    headers,
    body: form.toString(),
    redirect: 'error',
    cache: 'no-store',
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!response.ok) throw new OidcError(`token endpoint answered ${response.status}`);
  const body = (await response.json()) as Record<string, unknown>;
  if (typeof body.access_token !== 'string' || !body.access_token) throw new OidcError('no access_token in token response');
  if (typeof body.token_type === 'string' && body.token_type.toLowerCase() !== 'bearer') {
    throw new OidcError('token_type is not Bearer');
  }
  if (typeof body.id_token !== 'string') throw new OidcError('no id_token in token response');
  const claims = decodeJwtPayload(body.id_token);
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (claims.iss !== discovery.issuer) throw new OidcError('id_token issuer mismatch');
  if (!audiences.includes(config.clientId)) throw new OidcError('id_token audience mismatch');
  if (claims.nonce !== pending.nonce) throw new OidcError('id_token nonce mismatch');
  const expiresIn = typeof body.expires_in === 'number' && body.expires_in > 0 ? Math.floor(body.expires_in) : null;
  return { accessToken: body.access_token, expiresIn };
}

export function resetDiscoveryCacheForTests(): void {
  cached = null;
}
