import { NextRequest, NextResponse } from 'next/server';
import { getClientIP } from '@/lib/admin/session';
import { forwardedClientHeaders } from '@/lib/auth/client-address';
import { logger } from '@/lib/logger';
import { rejectCrossOriginRequest } from '@/lib/security/same-origin';
import {
  callControlPlane,
  controlPlaneRoute,
  FORWARDED_REQUEST_HEADERS,
  MAX_REQUEST_BYTES,
  MAX_UPLOAD_BYTES,
  UpstreamError,
  type HttpMethod,
} from '@/lib/starmail/control-plane';
import { consoleError, loadConsoleConfig, NO_STORE } from '@/lib/starmail/responses';
import { readSession } from '@/lib/starmail/session';

type Context = { params: Promise<{ path: string[] }> };

/**
 * /api/starmail/v1/<path> - the console's way to the control plane. Only the
 * operations in lib/starmail/control-plane.ts pass; the operator's token is
 * added here from the sealed console cookie and never reaches page script.
 * Authorization stays with the control plane, which checks every request.
 */
async function forward(request: NextRequest, context: Context, method: HttpMethod): Promise<NextResponse> {
  if (method !== 'GET') {
    const refused = rejectCrossOriginRequest(request);
    if (refused) return refused;
    // A custom header forces a CORS preflight on any cross-site attempt that
    // got past the origin check, on top of the Strict cookie.
    if (request.headers.get('x-starmail-console') !== '1') {
      return consoleError(403, 'console_header_required', 'Requests must come from the StarMail console.');
    }
  }
  const loaded = loadConsoleConfig();
  if ('response' in loaded) return loaded.response;
  const { config } = loaded;

  const session = readSession(request);
  if (!session) return consoleError(401, 'signed_out', 'Sign in to the StarMail console first.');

  const { path } = await context.params;
  const route = controlPlaneRoute(method, path, request.nextUrl.searchParams);
  if (!route.ok) {
    const messages = { 400: 'Invalid query parameters.', 404: 'Unknown console operation.', 405: 'Method not allowed.' } as const;
    return consoleError(route.status, 'console_route_refused', messages[route.status]);
  }

  let body: string | undefined;
  let contentType: 'application/json' | 'text/csv' = 'application/json';
  if (method === 'POST' || method === 'PUT') {
    // Bulk imports may send a larger body, and may send it as CSV.
    const limit = route.upload ? MAX_UPLOAD_BYTES : MAX_REQUEST_BYTES;
    const csv = route.upload === true && (request.headers.get('content-type') ?? '').toLowerCase().startsWith('text/csv');
    const declared = Number(request.headers.get('content-length') ?? '0');
    if (declared > limit) return consoleError(413, 'body_too_large', 'The request body is too large.');
    const text = await request.text();
    if (Buffer.byteLength(text) > limit) return consoleError(413, 'body_too_large', 'The request body is too large.');
    if (text) {
      if (csv) {
        contentType = 'text/csv';
      } else {
        try {
          JSON.parse(text);
        } catch {
          return consoleError(400, 'invalid_body', 'The request body must be JSON.');
        }
      }
      body = text;
    }
  }

  // The control plane budgets requests per client address; it trusts this
  // header only from the addresses in STARMAIL_TRUSTED_PROXIES.
  const headers: Record<string, string> = { ...forwardedClientHeaders(getClientIP(request)) };
  for (const name of FORWARDED_REQUEST_HEADERS) {
    const value = request.headers.get(name);
    if (value && value.length <= 256) headers[name] = value;
  }

  try {
    const upstream = await callControlPlane(config.controlPlaneUrl, session.token, method, `${route.path}${route.search}`, {
      body,
      contentType,
      headers,
      file: route.file,
    });
    return new NextResponse(upstream.body || null, {
      status: upstream.status,
      headers: {
        ...NO_STORE,
        ...upstream.headers,
        ...(upstream.file
          ? { 'Content-Type': upstream.file.contentType, 'Content-Disposition': upstream.file.disposition }
          : { 'Content-Type': 'application/json; charset=utf-8' }),
        'X-Content-Type-Options': 'nosniff',
      },
    });
  } catch (error) {
    if (!(error instanceof UpstreamError)) throw error;
    logger.warn('StarMail control-plane request failed', { path: route.path, error: error.message });
    return consoleError(502, 'control_plane_unreachable', 'The control plane could not be reached.');
  }
}

export const GET = (request: NextRequest, context: Context) => forward(request, context, 'GET');
export const POST = (request: NextRequest, context: Context) => forward(request, context, 'POST');
export const PUT = (request: NextRequest, context: Context) => forward(request, context, 'PUT');
export const DELETE = (request: NextRequest, context: Context) => forward(request, context, 'DELETE');
