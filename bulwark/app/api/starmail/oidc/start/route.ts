import { NextRequest, NextResponse } from 'next/server';
import { logger } from '@/lib/logger';
import { authorizationUrl, discover, randomToken } from '@/lib/starmail/oidc';
import { loadConsoleConfig, NO_STORE } from '@/lib/starmail/responses';
import { setPending } from '@/lib/starmail/session';
import { withBasePath } from '@/lib/browser-navigation';

/** GET /api/starmail/oidc/start - send the operator to the identity provider. */
export async function GET(request: NextRequest) {
  const loaded = loadConsoleConfig();
  if ('response' in loaded) return loaded.response;
  const { oidc } = loaded.config;
  if (!oidc) return NextResponse.redirect(new URL(withBasePath('/starmail?signin_error=oidc_disabled'), request.url), { headers: NO_STORE });

  try {
    const discovery = await discover(oidc);
    const pending = { state: randomToken(), nonce: randomToken(), verifier: randomToken() };
    const response = NextResponse.redirect(authorizationUrl(discovery, oidc, oidc.redirectUri, pending), { headers: NO_STORE });
    setPending(response, request, pending);
    return response;
  } catch (error) {
    logger.warn('StarMail console OIDC discovery failed', { error: error instanceof Error ? error.message : 'unknown' });
    return NextResponse.redirect(new URL(withBasePath('/starmail?signin_error=idp_unavailable'), request.url), { headers: NO_STORE });
  }
}
