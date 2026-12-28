/**
 * Server-side settings of the StarMail console (/starmail): where the
 * control plane lives and how operators sign in to it. Everything here is
 * read from the environment on the server; none of it reaches the browser.
 *
 *   STARMAIL_CONTROL_PLANE_URL        base URL of the control-plane API (required)
 *   STARMAIL_CONSOLE_OIDC_ISSUER      OIDC issuer whose access tokens the control plane accepts
 *   STARMAIL_CONSOLE_OIDC_CLIENT_ID   public or confidential client registered for the console
 *   STARMAIL_CONSOLE_OIDC_CLIENT_SECRET  optional, for a confidential client
 *   STARMAIL_CONSOLE_OIDC_SCOPES      default "openid"; add the scope that yields the control-plane audience
 *   STARMAIL_CONSOLE_OIDC_AUDIENCE    optional `audience` parameter for IdPs that need it
 *   STARMAIL_CONSOLE_PUBLIC_URL       the webmail's public URL (origin plus any base path),
 *                                     required with OIDC: the redirect URI is
 *                                     <url>/api/starmail/oidc/callback,
 *                                     never derived from the request's Host header
 *   STARMAIL_CONSOLE_TOKEN_SIGNIN     "true"/"false": allow pasting a bearer token. Defaults to
 *                                     true only when no OIDC issuer is configured (development).
 *   STARMAIL_CONSOLE_SESSION_HOURS    maximum console session length, 1-24, default 8
 */

export interface ConsoleOidcConfig {
  issuer: string;
  clientId: string;
  clientSecret?: string;
  scopes: string;
  audience?: string;
  redirectUri: string;
}

export interface ConsoleConfig {
  controlPlaneUrl: URL;
  oidc: ConsoleOidcConfig | null;
  tokenSignIn: boolean;
  sessionSeconds: number;
}

export class ConsoleConfigError extends Error {}

function httpUrl(name: string, raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ConsoleConfigError(`${name} is not a valid URL`);
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new ConsoleConfigError(`${name} must use http or https`);
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new ConsoleConfigError(`${name} must not contain credentials, a query or a fragment`);
  }
  return url;
}

function flag(name: string, raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw.trim() === '') return fallback;
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  throw new ConsoleConfigError(`${name} must be "true" or "false"`);
}

/**
 * The console's configuration, or null when the console is not set up
 * (no control-plane URL). Throws on a configuration that is set but wrong,
 * so a typo never silently turns a protection off.
 */
export function readConsoleConfig(env: NodeJS.ProcessEnv = process.env): ConsoleConfig | null {
  const base = env.STARMAIL_CONTROL_PLANE_URL?.trim();
  if (!base) return null;
  const controlPlaneUrl = httpUrl('STARMAIL_CONTROL_PLANE_URL', base.replace(/\/+$/, ''));

  const issuer = env.STARMAIL_CONSOLE_OIDC_ISSUER?.trim();
  const clientId = env.STARMAIL_CONSOLE_OIDC_CLIENT_ID?.trim();
  let oidc: ConsoleOidcConfig | null = null;
  if (issuer || clientId) {
    if (!issuer || !clientId) {
      throw new ConsoleConfigError('STARMAIL_CONSOLE_OIDC_ISSUER and STARMAIL_CONSOLE_OIDC_CLIENT_ID must be set together');
    }
    const issuerUrl = httpUrl('STARMAIL_CONSOLE_OIDC_ISSUER', issuer);
    if (issuerUrl.protocol !== 'https:' && env.NODE_ENV === 'production') {
      throw new ConsoleConfigError('STARMAIL_CONSOLE_OIDC_ISSUER must use https in production');
    }
    const scopes = env.STARMAIL_CONSOLE_OIDC_SCOPES?.trim() || 'openid';
    if (!scopes.split(/\s+/).includes('openid')) {
      throw new ConsoleConfigError('STARMAIL_CONSOLE_OIDC_SCOPES must include openid');
    }
    const publicRaw = env.STARMAIL_CONSOLE_PUBLIC_URL?.trim();
    if (!publicRaw) {
      throw new ConsoleConfigError('STARMAIL_CONSOLE_PUBLIC_URL is required when the console uses OIDC');
    }
    const publicUrl = httpUrl('STARMAIL_CONSOLE_PUBLIC_URL', publicRaw.replace(/\/+$/, ''));
    const basePath = publicUrl.pathname.replace(/\/+$/, '');
    oidc = {
      redirectUri: `${publicUrl.origin}${basePath}/api/starmail/oidc/callback`,
      issuer: issuer.replace(/\/+$/, ''),
      clientId,
      clientSecret: env.STARMAIL_CONSOLE_OIDC_CLIENT_SECRET?.trim() || undefined,
      scopes,
      audience: env.STARMAIL_CONSOLE_OIDC_AUDIENCE?.trim() || undefined,
    };
  }

  const hoursRaw = env.STARMAIL_CONSOLE_SESSION_HOURS?.trim();
  const hours = hoursRaw ? Number(hoursRaw) : 8;
  if (!Number.isInteger(hours) || hours < 1 || hours > 24) {
    throw new ConsoleConfigError('STARMAIL_CONSOLE_SESSION_HOURS must be an integer from 1 to 24');
  }

  return {
    controlPlaneUrl,
    oidc,
    tokenSignIn: flag('STARMAIL_CONSOLE_TOKEN_SIGNIN', env.STARMAIL_CONSOLE_TOKEN_SIGNIN, oidc === null),
    sessionSeconds: hours * 3600,
  };
}
