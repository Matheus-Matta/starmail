import type { NextRequest, NextResponse } from 'next/server';
import { decryptPayload, encryptPayload } from '@/lib/auth/crypto';
import { secureCookieFlag } from '@/lib/security/request-protocol';
import { getPathPrefix } from '@/lib/browser-navigation';

/**
 * The StarMail console's sign-in: the operator's control-plane bearer token,
 * sealed with the webmail's session key (purpose-bound, so no other sealed
 * blob of the webmail opens as one) in an httpOnly cookie that only the
 * console's own API routes receive. Page script never sees the token.
 *
 * SameSite=Strict: the cookie is only ever needed by same-origin fetches
 * from the console page. The control plane still checks the token itself on
 * every request; this cookie grants nothing the token does not.
 */
export const SESSION_COOKIE = 'starmail_console';
export const PENDING_COOKIE = 'starmail_oidc';
/** Cookie paths follow the deployment's base path, like every other URL. */
const sessionPath = () => `${getPathPrefix()}/api/starmail`;
const pendingPath = () => `${getPathPrefix()}/api/starmail/oidc`;
const PENDING_SECONDS = 600;

export type SignInMethod = 'oidc' | 'token';

export interface ConsoleSession {
  token: string;
  /** Unix seconds after which the cookie no longer opens. */
  exp: number;
  via: SignInMethod;
}

export interface PendingSignIn {
  state: string;
  nonce: string;
  verifier: string;
  exp: number;
}

const now = () => Math.floor(Date.now() / 1000);

export function readSession(request: NextRequest): ConsoleSession | null {
  const raw = request.cookies.get(SESSION_COOKIE)?.value;
  if (!raw) return null;
  let payload: Record<string, unknown> | null;
  try {
    payload = decryptPayload(raw, 'starmail-console');
  } catch {
    return null;
  }
  if (!payload) return null;
  const { t, exp, via } = payload;
  if (typeof t !== 'string' || !t || typeof exp !== 'number' || exp <= now()) return null;
  if (via !== 'oidc' && via !== 'token') return null;
  return { token: t, exp, via };
}

export function setSession(
  response: NextResponse,
  request: NextRequest,
  token: string,
  via: SignInMethod,
  maxSeconds: number,
): void {
  const exp = now() + maxSeconds;
  response.cookies.set(SESSION_COOKIE, encryptPayload({ t: token, exp, via }, 'starmail-console'), {
    httpOnly: true,
    secure: secureCookieFlag(request),
    sameSite: 'strict',
    path: sessionPath(),
    maxAge: maxSeconds,
  });
}

export function clearSession(response: NextResponse, request: NextRequest): void {
  response.cookies.set(SESSION_COOKIE, '', {
    httpOnly: true,
    secure: secureCookieFlag(request),
    sameSite: 'strict',
    path: sessionPath(),
    maxAge: 0,
  });
}

/**
 * The OIDC round trip comes back as a top-level navigation from the
 * identity provider, which a Strict cookie would not accompany: this one is
 * Lax, lives ten minutes and is scoped to the callback path.
 */
export function setPending(response: NextResponse, request: NextRequest, pending: Omit<PendingSignIn, 'exp'>): void {
  response.cookies.set(PENDING_COOKIE, encryptPayload({ ...pending, exp: now() + PENDING_SECONDS }, 'starmail-oidc-pending'), {
    httpOnly: true,
    secure: secureCookieFlag(request),
    sameSite: 'lax',
    path: pendingPath(),
    maxAge: PENDING_SECONDS,
  });
}

export function takePending(request: NextRequest, response: NextResponse): PendingSignIn | null {
  const raw = request.cookies.get(PENDING_COOKIE)?.value;
  response.cookies.set(PENDING_COOKIE, '', {
    httpOnly: true,
    secure: secureCookieFlag(request),
    sameSite: 'lax',
    path: pendingPath(),
    maxAge: 0,
  });
  if (!raw) return null;
  let payload: Record<string, unknown> | null;
  try {
    payload = decryptPayload(raw, 'starmail-oidc-pending');
  } catch {
    return null;
  }
  if (!payload) return null;
  const { state, nonce, verifier, exp } = payload;
  if (typeof state !== 'string' || typeof nonce !== 'string' || typeof verifier !== 'string') return null;
  if (typeof exp !== 'number' || exp <= now()) return null;
  return { state, nonce, verifier, exp };
}
