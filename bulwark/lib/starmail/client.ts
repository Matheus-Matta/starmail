import { withBasePath } from '@/lib/browser-navigation';
import type { BreakGlassSession, ConsoleIdentity } from './control-plane';

/**
 * The console page's calls. They go to the webmail's own /api/starmail
 * routes; the control-plane token is added on the server.
 */

export class ConsoleApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details: Record<string, unknown> | null = null,
  ) {
    super(message);
  }
}

export interface ApiResult<T> {
  data: T;
  meta: Record<string, unknown> | null;
  /** The resource version from the ETag, when the response carries one. */
  version: number | null;
  /** The whole response body, for top-level fields such as a one-time `secret`. */
  body: Record<string, unknown> | null;
}

export interface CallOptions {
  body?: unknown;
  /** Sends If-Match with this version. */
  version?: number;
  /** Mutations get a fresh idempotency key unless one is given (a retry of the same action). */
  idempotencyKey?: string;
  /** Sends this text as a CSV file instead of a JSON body. */
  csv?: string;
}

export function newIdempotencyKey(): string {
  return crypto.randomUUID();
}

async function parse(response: Response): Promise<Record<string, unknown> | null> {
  const text = await response.text();
  if (!text) return null;
  try {
    return JSON.parse(text) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export function errorFrom(status: number, body: Record<string, unknown> | null): ConsoleApiError {
  const error = (body?.error ?? null) as { code?: unknown; message?: unknown; details?: unknown } | null;
  return new ConsoleApiError(
    status,
    typeof error?.code === 'string' ? error.code : `http_${status}`,
    typeof error?.message === 'string' ? error.message : `HTTP ${status}`,
    error?.details && typeof error.details === 'object' ? (error.details as Record<string, unknown>) : null,
  );
}

export async function request<T>(
  method: 'GET' | 'POST' | 'PUT' | 'DELETE',
  path: string,
  options: CallOptions = {},
): Promise<ApiResult<T>> {
  const headers: Record<string, string> = { accept: 'application/json' };
  if (method !== 'GET') {
    headers['x-starmail-console'] = '1';
    headers['idempotency-key'] = options.idempotencyKey ?? newIdempotencyKey();
  }
  if (options.version !== undefined) headers['if-match'] = `"${options.version}"`;
  if (options.csv !== undefined) headers['content-type'] = 'text/csv; charset=utf-8';
  else if (options.body !== undefined) headers['content-type'] = 'application/json';

  const response = await fetch(withBasePath(`/api/starmail/v1${path}`), {
    method,
    headers,
    body: options.csv !== undefined ? options.csv : options.body === undefined ? undefined : JSON.stringify(options.body),
    credentials: 'same-origin',
    cache: 'no-store',
  });
  const body = await parse(response);
  if (!response.ok) throw errorFrom(response.status, body);
  const etag = response.headers.get('etag');
  const version = etag ? Number(etag.replace(/^W\//, '').replace(/"/g, '')) : NaN;
  return {
    data: (body?.data ?? null) as T,
    meta: (body?.meta ?? null) as Record<string, unknown> | null,
    version: Number.isFinite(version) ? version : null,
    body,
  };
}

/**
 * GET a file (such as a signed audit export) and hand it to the browser as a
 * download. Resolves to its text, so the caller can read it too.
 */
export async function download(path: string, fallbackName: string): Promise<string> {
  const response = await fetch(withBasePath(`/api/starmail/v1${path}`), { credentials: 'same-origin', cache: 'no-store' });
  if (!response.ok) throw errorFrom(response.status, await parse(response));
  const blob = await response.blob();
  const disposition = response.headers.get('content-disposition') ?? '';
  const name = /filename="([^"]+)"/.exec(disposition)?.[1] ?? fallbackName;
  const url = URL.createObjectURL(blob);
  try {
    const link = document.createElement('a');
    link.href = url;
    link.download = name;
    link.rel = 'noopener';
    document.body.append(link);
    link.click();
    link.remove();
  } finally {
    // Give the browser a moment to start the download before revoking.
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  }
  return blob.text();
}

export interface Identity extends ConsoleIdentity {
  via?: 'oidc' | 'token';
  expiresAt?: string;
}

/** The actor's open break-glass session on a tenant, if any. */
export function breakGlassOn(identity: Identity, tenantId: string): BreakGlassSession | null {
  return identity.tenants.find((entry) => entry.tenantId === tenantId)?.breakGlass ?? null;
}

export interface SessionState {
  identity: Identity | null;
  signIn: { oidc: boolean; token: boolean };
  /** Set when the console itself is off or broken. */
  problem: 'disabled' | 'misconfigured' | 'unreachable' | null;
  expired: boolean;
}

export async function loadSession(): Promise<SessionState> {
  const response = await fetch(withBasePath('/api/starmail/session'), { credentials: 'same-origin', cache: 'no-store' });
  const body = await parse(response);
  const meta = (body?.meta ?? null) as { signIn?: { oidc: boolean; token: boolean } } | null;
  const signIn = meta?.signIn ?? { oidc: false, token: false };
  const code = ((body?.error ?? null) as { code?: string } | null)?.code;
  if (response.ok) return { identity: body?.data as Identity, signIn, problem: null, expired: false };
  if (code === 'console_disabled') return { identity: null, signIn, problem: 'disabled', expired: false };
  if (code === 'console_misconfigured') return { identity: null, signIn, problem: 'misconfigured', expired: false };
  if (response.status === 502) return { identity: null, signIn, problem: 'unreachable', expired: false };
  return { identity: null, signIn, problem: null, expired: code === 'session_expired' };
}

export async function signInWithToken(token: string): Promise<void> {
  const response = await fetch(withBasePath('/api/starmail/session'), {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ token }),
    credentials: 'same-origin',
  });
  if (!response.ok) throw errorFrom(response.status, await parse(response));
}

export async function signOut(): Promise<void> {
  await fetch(withBasePath('/api/starmail/session'), { method: 'DELETE', credentials: 'same-origin' });
}

/** The permissions the actor holds on a tenant (platform admins hold all). */
export function can(identity: Identity, tenantId: string, permission: string): boolean {
  if (identity.platformAdmin) return true;
  return identity.tenants.some((entry) => entry.tenantId === tenantId && entry.permissions.includes(permission));
}

const UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return '—';
  let value = bytes;
  let unit = 0;
  while (Math.abs(value) >= 1024 && unit < UNITS.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${unit === 0 ? value : value.toFixed(value >= 10 ? 0 : 1)} ${UNITS[unit]}`;
}

export const GIB = 1024 ** 3;

/** A random password from an unambiguous alphabet, 20 characters (about 115 bits). */
export function generatePassword(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.!';
  const bytes = new Uint8Array(20);
  const out: string[] = [];
  while (out.length < 20) {
    crypto.getRandomValues(bytes);
    for (const byte of bytes) {
      // Rejection sampling keeps every character equally likely.
      if (byte < 256 - (256 % alphabet.length) && out.length < 20) out.push(alphabet[byte % alphabet.length]);
    }
  }
  return out.join('');
}
