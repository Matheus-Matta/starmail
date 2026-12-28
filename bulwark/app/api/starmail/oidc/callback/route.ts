import { NextRequest, NextResponse } from 'next/server';
import { logger } from '@/lib/logger';
import { fetchIdentity } from '@/lib/starmail/control-plane';
import { discover, exchangeCode } from '@/lib/starmail/oidc';
import { loadConsoleConfig, NO_STORE } from '@/lib/starmail/responses';
import { setSession, takePending } from '@/lib/starmail/session';
import { withBasePath } from '@/lib/browser-navigation';

function back(request: NextRequest, error?: string): NextResponse {
  const target = error ? `/starmail?signin_error=${encodeURIComponent(error)}` : '/starmail';
  return NextResponse.redirect(new URL(withBasePath(target), request.url), { headers: NO_STORE });
}

/**
 * GET /api/starmail/oidc/callback - finish the sign-in. The state must match
 * the one sealed in this browser's pending cookie, which is consumed either
 * way, so a code can neither be injected from another browser nor replayed.
 */
export async function GET(request: NextRequest) {
  const loaded = loadConsoleConfig();
  if ('response' in loaded) return loaded.response;
  const { config } = loaded;
  const { oidc } = config;
  if (!oidc) return back(request, 'oidc_disabled');

  const params = request.nextUrl.searchParams;
  const probe = NextResponse.next();
  const pending = takePending(request, probe);
  const finish = (response: NextResponse) => {
    // Carry the cleared pending cookie onto whatever response is sent.
    for (const cookie of probe.cookies.getAll()) response.cookies.set(cookie);
    return response;
  };

  if (params.get('error')) return finish(back(request, 'idp_refused'));
  const code = params.get('code');
  const state = params.get('state');
  if (!pending || !code || !state || state !== pending.state || code.length > 4096) {
    return finish(back(request, 'invalid_state'));
  }

  try {
    const discovery = await discover(oidc);
    const tokens = await exchangeCode(discovery, oidc, oidc.redirectUri, code, pending);
    const identity = await fetchIdentity(config.controlPlaneUrl, tokens.accessToken);
    if (!identity) return finish(back(request, 'not_authorized'));
    const lifetime = Math.max(60, Math.min(config.sessionSeconds, tokens.expiresIn ?? config.sessionSeconds));
    const response = back(request);
    setSession(response, request, tokens.accessToken, 'oidc', lifetime);
    return finish(response);
  } catch (error) {
    logger.warn('StarMail console OIDC sign-in failed', { error: error instanceof Error ? error.message : 'unknown' });
    return finish(back(request, 'sign_in_failed'));
  }
}
