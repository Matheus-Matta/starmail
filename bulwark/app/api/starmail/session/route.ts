import { NextRequest, NextResponse } from 'next/server';
import { logger } from '@/lib/logger';
import { rejectCrossOriginRequest } from '@/lib/security/same-origin';
import { fetchIdentity, UpstreamError } from '@/lib/starmail/control-plane';
import { clearSession, readSession, setSession } from '@/lib/starmail/session';
import { consoleError, loadConsoleConfig, NO_STORE } from '@/lib/starmail/responses';
import type { ConsoleConfig } from '@/lib/starmail/config';

const MAX_TOKEN_LENGTH = 8192;

function signInOptions(config: ConsoleConfig) {
  return { oidc: config.oidc !== null, token: config.tokenSignIn };
}

function unreachable(error: unknown): NextResponse {
  logger.warn('StarMail control plane unreachable', {
    error: error instanceof Error ? error.message : 'unknown',
  });
  return consoleError(502, 'control_plane_unreachable', 'The control plane could not be reached.');
}

/** GET /api/starmail/session - who is signed in to the console, and how one can sign in. */
export async function GET(request: NextRequest) {
  const loaded = loadConsoleConfig();
  if ('response' in loaded) return loaded.response;
  const { config } = loaded;
  const meta = { signIn: signInOptions(config) };

  const session = readSession(request);
  if (!session) {
    return NextResponse.json({ error: { code: 'signed_out', message: 'Not signed in.' }, meta }, { status: 401, headers: NO_STORE });
  }
  try {
    const identity = await fetchIdentity(config.controlPlaneUrl, session.token);
    if (!identity) {
      // Expired or revoked upstream: drop the cookie too.
      const response = NextResponse.json(
        { error: { code: 'session_expired', message: 'The sign-in is no longer valid.' }, meta },
        { status: 401, headers: NO_STORE },
      );
      clearSession(response, request);
      return response;
    }
    return NextResponse.json(
      { data: { ...identity, via: session.via, expiresAt: new Date(session.exp * 1000).toISOString() }, meta },
      { headers: NO_STORE },
    );
  } catch (error) {
    if (error instanceof UpstreamError || error instanceof SyntaxError) return unreachable(error);
    throw error;
  }
}

/** POST /api/starmail/session - sign in with a control-plane bearer token (development and break-glass). */
export async function POST(request: NextRequest) {
  const refused = rejectCrossOriginRequest(request);
  if (refused) return refused;
  const loaded = loadConsoleConfig();
  if ('response' in loaded) return loaded.response;
  const { config } = loaded;
  if (!config.tokenSignIn) {
    return consoleError(403, 'token_sign_in_disabled', 'Token sign-in is turned off; use single sign-on.');
  }

  let token: unknown;
  try {
    token = ((await request.json()) as { token?: unknown } | null)?.token;
  } catch {
    return consoleError(400, 'invalid_body', 'The body must be JSON with a token.');
  }
  if (typeof token !== 'string' || token.length < 16 || token.length > MAX_TOKEN_LENGTH || /\s/.test(token)) {
    return consoleError(400, 'invalid_token', 'The token is malformed.');
  }

  try {
    const identity = await fetchIdentity(config.controlPlaneUrl, token);
    if (!identity) return consoleError(401, 'invalid_token', 'The control plane did not accept this token.');
    const response = NextResponse.json({ data: { ...identity, via: 'token' } }, { headers: NO_STORE });
    setSession(response, request, token, 'token', config.sessionSeconds);
    return response;
  } catch (error) {
    if (error instanceof UpstreamError || error instanceof SyntaxError) return unreachable(error);
    throw error;
  }
}

/** DELETE /api/starmail/session - sign out of the console. */
export async function DELETE(request: NextRequest) {
  const refused = rejectCrossOriginRequest(request);
  if (refused) return refused;
  const response = new NextResponse(null, { status: 204, headers: NO_STORE });
  clearSession(response, request);
  return response;
}
