/**
 * The console's server-side link to the StarMail control plane. The browser
 * talks only to /api/starmail/v1/...; the route maps the path through
 * `controlPlaneRoute`, which knows every control-plane operation the console
 * uses and nothing else, and forwards it with the operator's bearer token.
 * A path outside the list never leaves the server.
 */

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE';

interface RouteRule {
  /** Literal segments, or `:id` for a UUID. */
  pattern: readonly string[];
  methods: readonly HttpMethod[];
  /** The response is a file (signed NDJSON or CSV), passed through as such. */
  file?: boolean;
  /** The request may be a CSV file (or JSON) of up to MAX_UPLOAD_BYTES. */
  upload?: boolean;
  /** Takes an `address` query parameter (one e-mail address). */
  address?: boolean;
}

const RULES: readonly RouteRule[] = [
  { pattern: ['me'], methods: ['GET'] },
  { pattern: ['tenants'], methods: ['GET', 'POST'] },
  { pattern: ['tenants', ':id'], methods: ['GET', 'DELETE'] },
  { pattern: ['tenants', ':id', 'cell'], methods: ['GET'] },
  { pattern: ['tenants', ':id', 'suspend'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'resume'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'rotate-credentials'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'quota'], methods: ['GET', 'PUT'] },
  { pattern: ['tenants', ':id', 'usage'], methods: ['GET'] },
  { pattern: ['tenants', ':id', 'branding'], methods: ['PUT'] },
  { pattern: ['tenants', ':id', 'mail-policy'], methods: ['GET', 'PUT'] },
  { pattern: ['tenants', ':id', 'sso'], methods: ['GET', 'PUT'] },
  { pattern: ['tenants', ':id', 'backup-policy'], methods: ['GET', 'PUT'] },
  { pattern: ['tenants', ':id', 'backups'], methods: ['GET', 'POST'] },
  { pattern: ['tenants', ':id', 'backups', ':id'], methods: ['GET', 'DELETE'] },
  { pattern: ['tenants', ':id', 'backups', ':id', 'restore'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'legal-holds'], methods: ['GET', 'POST'] },
  { pattern: ['tenants', ':id', 'legal-holds', ':id', 'release'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'alerts'], methods: ['GET'] },
  { pattern: ['tenants', ':id', 'break-glass'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'domains'], methods: ['GET', 'POST'] },
  { pattern: ['tenants', ':id', 'domains', ':id'], methods: ['GET'] },
  { pattern: ['tenants', ':id', 'domains', ':id', 'verify'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'domains', ':id', 'dns-records'], methods: ['GET'] },
  { pattern: ['tenants', ':id', 'mailboxes'], methods: ['GET', 'POST'] },
  { pattern: ['tenants', ':id', 'mailboxes', ':id'], methods: ['GET', 'DELETE'] },
  { pattern: ['tenants', ':id', 'mailboxes', ':id', 'disable'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'mailboxes', ':id', 'enable'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'mailboxes', ':id', 'rotate-credentials'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'mailbox-imports'], methods: ['POST'], upload: true },
  { pattern: ['tenants', ':id', 'mailbox-export'], methods: ['GET'], file: true },
  { pattern: ['tenants', ':id', 'migrations'], methods: ['GET', 'POST'] },
  { pattern: ['tenants', ':id', 'migrations', ':id'], methods: ['GET'] },
  { pattern: ['tenants', ':id', 'migrations', ':id', 'cancel'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'migrations', ':id', 'retry'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'webhooks'], methods: ['GET', 'POST'] },
  { pattern: ['tenants', ':id', 'scim-tokens'], methods: ['GET', 'POST'] },
  { pattern: ['tenants', ':id', 'scim-tokens', ':id'], methods: ['DELETE'] },
  { pattern: ['tenants', ':id', 'secret-notices'], methods: ['GET'] },
  { pattern: ['tenants', ':id', 'security-contacts'], methods: ['GET', 'PUT'] },
  { pattern: ['tenants', ':id', 'personal-data'], methods: ['GET'], address: true },
  { pattern: ['tenants', ':id', 'webhooks', ':id'], methods: ['GET', 'PUT', 'DELETE'] },
  { pattern: ['tenants', ':id', 'webhooks', ':id', 'rotate-secret'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'webhooks', ':id', 'test'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'webhooks', ':id', 'deliveries'], methods: ['GET'] },
  { pattern: ['tenants', ':id', 'webhooks', ':id', 'deliveries', ':id', 'retry'], methods: ['POST'] },
  { pattern: ['tenants', ':id', 'audit-export'], methods: ['GET'], file: true },
  { pattern: ['alerts'], methods: ['GET'] },
  { pattern: ['jobs'], methods: ['GET'] },
  { pattern: ['audit-events'], methods: ['GET'] },
  { pattern: ['role-bindings'], methods: ['GET', 'POST'] },
  { pattern: ['role-bindings', ':id'], methods: ['DELETE'] },
];

/** Query parameters the control plane reads; anything else is dropped. */
const QUERY_KEYS = new Set([
  'tenantId', 'limit', 'offset', 'after', 'includeDeleted', 'active', 'status', 'audience',
  'dryRun', 'onExisting', 'format', 'mailboxId', 'check',
]);
const QUERY_VALUE = /^[0-9A-Za-z-]{1,64}$/;
/**
 * `address`, only on the rules that take one (a data subject's request):
 * one e-mail address, nothing that could split the query.
 */
const QUERY_ADDRESS = /^[A-Za-z0-9.!#$%'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,189}$/;

export type RouteMatch =
  | { ok: true; path: string; search: string; file: boolean; upload?: true }
  | { ok: false; status: 404 | 405 | 400 };

/**
 * Map the console's request onto a control-plane path. `segments` are the
 * already-decoded path segments after /api/starmail/v1/.
 */
export function controlPlaneRoute(method: string, segments: readonly string[], params: URLSearchParams): RouteMatch {
  const rule = RULES.find((candidate) =>
    candidate.pattern.length === segments.length &&
    candidate.pattern.every((part, index) => (part === ':id' ? UUID.test(segments[index]) : part === segments[index])),
  );
  if (!rule) return { ok: false, status: 404 };
  if (!(rule.methods as readonly string[]).includes(method)) return { ok: false, status: 405 };

  const query = new URLSearchParams();
  for (const [key, value] of params) {
    if (key === 'address' && rule.address) {
      if (query.has(key) || !QUERY_ADDRESS.test(value)) return { ok: false, status: 400 };
      query.set(key, value);
      continue;
    }
    if (!QUERY_KEYS.has(key)) continue;
    if (query.has(key) || !QUERY_VALUE.test(value)) return { ok: false, status: 400 };
    query.set(key, value);
  }
  const search = query.toString();
  return {
    ok: true,
    path: `/v1/${segments.map((part) => part.toLowerCase()).join('/')}`,
    search: search ? `?${search}` : '',
    file: rule.file === true,
    ...(rule.upload ? { upload: true as const } : {}),
  };
}

/** Request headers passed through to the control plane. */
export const FORWARDED_REQUEST_HEADERS = ['idempotency-key', 'if-match'] as const;
/** Response headers passed back to the console. */
export const FORWARDED_RESPONSE_HEADERS = ['etag', 'x-request-id'] as const;

export const MAX_REQUEST_BYTES = 64 * 1024;
/** Bulk imports: up to 1,000 mailboxes as CSV or JSON. */
export const MAX_UPLOAD_BYTES = 2 * 1024 * 1024;
export const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
/** Signed audit exports: up to 5,000 events per part. */
export const MAX_FILE_BYTES = 16 * 1024 * 1024;
const FILE_NAME = /^attachment; filename="[A-Za-z0-9._-]{1,128}"$/;
const TIMEOUT_MS = 15_000;

export interface UpstreamResult {
  status: number;
  body: string;
  headers: Record<string, string>;
  /** Set for a successful file response: its content type and download name. */
  file?: { contentType: string; disposition: string };
}

export class UpstreamError extends Error {}

async function readCapped(response: Response, limit: number): Promise<string> {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel();
      throw new UpstreamError('control-plane response too large');
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

/** One request to the control plane with the operator's token. */
export async function callControlPlane(
  base: URL,
  token: string,
  method: HttpMethod,
  pathAndQuery: string,
  options: { body?: string; contentType?: 'application/json' | 'text/csv'; headers?: Record<string, string>; file?: boolean } = {},
): Promise<UpstreamResult> {
  const headers: Record<string, string> = {
    authorization: `Bearer ${token}`,
    accept: options.file ? 'application/x-ndjson, text/csv, application/json' : 'application/json',
    ...options.headers,
  };
  if (options.body !== undefined) headers['content-type'] = options.contentType === 'text/csv' ? 'text/csv; charset=utf-8' : 'application/json';
  let response: Response;
  try {
    response = await fetch(`${base.href.replace(/\/+$/, '')}${pathAndQuery}`, {
      method,
      headers,
      body: options.body,
      redirect: 'manual',
      cache: 'no-store',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (error) {
    throw new UpstreamError(error instanceof Error ? error.message : 'control plane unreachable');
  }
  if (response.status >= 300 && response.status < 400) {
    throw new UpstreamError('control plane answered with a redirect');
  }
  const body = await readCapped(response, options.file ? MAX_FILE_BYTES : MAX_RESPONSE_BYTES);
  const passed: Record<string, string> = {};
  for (const name of FORWARDED_RESPONSE_HEADERS) {
    const value = response.headers.get(name);
    if (value) passed[name] = value;
  }
  // Only an NDJSON or CSV answer to a file route is passed on as a file,
  // with a download name of plain characters; anything else is JSON.
  const contentType = response.headers.get('content-type') ?? '';
  const disposition = response.headers.get('content-disposition') ?? '';
  const kind = contentType.startsWith('application/x-ndjson') ? 'ndjson' : contentType.startsWith('text/csv') ? 'csv' : null;
  const file =
    options.file && response.ok && kind
      ? {
          contentType: kind === 'ndjson' ? 'application/x-ndjson; charset=utf-8' : 'text/csv; charset=utf-8',
          disposition: FILE_NAME.test(disposition)
            ? disposition
            : `attachment; filename="${kind === 'ndjson' ? 'starmail-audit.ndjson' : 'starmail-mailboxes.csv'}"`,
        }
      : undefined;
  return { status: response.status, body, headers: passed, file };
}

export interface BreakGlassSession {
  bindingId: string;
  role: string;
  expiresAt: string;
}

export interface ConsoleIdentity {
  actorId: string;
  platformAdmin: boolean;
  /** May list tenants and open break-glass access; nothing more by itself. */
  platformSupport?: boolean;
  tenants: Array<{ tenantId: string; roles: string[]; permissions: string[]; breakGlass?: BreakGlassSession | null }>;
}

/**
 * Who the token belongs to, per the control plane, or null when the control
 * plane refuses it (401/403). Other failures throw.
 */
export async function fetchIdentity(base: URL, token: string): Promise<ConsoleIdentity | null> {
  const result = await callControlPlane(base, token, 'GET', '/v1/me');
  if (result.status === 401 || result.status === 403) return null;
  if (result.status !== 200) throw new UpstreamError(`control plane answered ${result.status} to /v1/me`);
  const parsed: unknown = JSON.parse(result.body);
  const data = (parsed as { data?: ConsoleIdentity }).data;
  if (!data || typeof data.actorId !== 'string' || typeof data.platformAdmin !== 'boolean' || !Array.isArray(data.tenants)) {
    throw new UpstreamError('unexpected /v1/me response');
  }
  return data;
}
