// Netlify Functions v2 entry point: runs the Express API (server.ts) natively
// with Web Request/Response and Netlify Blobs auto-injected runtime context.
//
// Why Functions v2 instead of Lambda v1 compat (`connectLambda`):
//   In @netlify/blobs, `connectLambda(event)` omits `uncachedEdgeURL`, so calling
//   `getStore({ consistency: 'strong' })` always throws `BlobsConsistencyError`.
//   Functions v2 injects the full `globalThis.netlifyBlobsContext` (including
//   `uncachedEdgeURL`) automatically for every request.
//
// Persisted blobs:
//   1. encryption-key  (stable ENCRYPTION_KEY across cold starts)
//   2. panel-db.json   (owner account, admins, users, servers, plans, settings)
//   3. sessions.json   (active login sessions across reloads and containers)
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getStore } from '@netlify/blobs';
import serverless from 'serverless-http';

const DATA_DIR = '/tmp/panel-data';
process.env.PANEL_DATA_DIR = DATA_DIR;
process.env.BACKUP_DIR ||= path.join(DATA_DIR, 'backups');
process.env.PANEL_API_ONLY = '1';
process.env.SERVERLESS = 'true';
process.env.NODE_ENV ||= 'production';

const STORE_NAME = 'panel-data';
const FILES = ['panel-db.json', 'sessions.json'] as const;
type PersistedFile = (typeof FILES)[number];

type BlobsStore = ReturnType<typeof getStore>;
type StoreModule = typeof import('../../server/store.ts');
type ServerlessHandler = ReturnType<typeof serverless>;

interface BlobsRuntimeContext {
  siteID?: string;
  token?: string;
  edgeURL?: string;
  uncachedEdgeURL?: string;
  apiURL?: string;
}

interface LambdaV2Response {
  statusCode?: number;
  headers?: Record<string, string | number | boolean | undefined>;
  multiValueHeaders?: Record<string, Array<string | number | boolean>>;
  cookies?: string[];
  body?: string;
  isBase64Encoded?: boolean;
}

interface NetlifyV2Context {
  ip?: string;
  [key: string]: unknown;
}

const BINARY_CONTENT_TYPES = [
  'application/zip',
  'application/x-zip-compressed',
  'application/gzip',
  'application/x-gzip',
  'application/octet-stream',
  'application/pdf',
  'image/*',
  'audio/*',
  'video/*',
  'font/*',
];

const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

let initialized: Promise<{
  handler: ServerlessHandler;
  storeMod: StoreModule;
}> | null = null;

const lastSynced = new Map<PersistedFile, string>();
const pendingWrites = new Map<PersistedFile, string>();
let currentBlobs: BlobsStore | null = null;
let currentBlobsAvailable = false;
let currentBlobsError: string | null = null;
let currentHttpMethod = 'GET';
let requestChain: Promise<unknown> = Promise.resolve();

function readBlobsEnvContext(): BlobsRuntimeContext {
  const g = globalThis as { netlifyBlobsContext?: unknown };
  const raw =
    (typeof g.netlifyBlobsContext === 'string' && g.netlifyBlobsContext) ||
    (typeof process.env.NETLIFY_BLOBS_CONTEXT === 'string' &&
      process.env.NETLIFY_BLOBS_CONTEXT) ||
    '';
  if (!raw) return {};
  try {
    const decoded = Buffer.from(raw, 'base64').toString('utf8');
    const parsed = JSON.parse(decoded);
    return parsed && typeof parsed === 'object' ? (parsed as BlobsRuntimeContext) : {};
  } catch {
    return {};
  }
}

function formatBlobsError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  const name = err instanceof Error ? err.name : 'Error';
  // Strip any bearer tokens or signed URL query strings before exposing diagnostics.
  const sanitized = raw
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
    .replace(/([?&](?:token|sig|signature|x-amz-[^=]+)=)[^&\s]+/gi, '$1[REDACTED]')
    .slice(0, 220);

  if (name === 'MissingBlobsEnvironmentError' || /not been configured to use Netlify Blobs/i.test(raw)) {
    return 'missing_context: окружение Netlify Blobs не передано в функцию';
  }
  if (name === 'BlobsConsistencyError' || /uncachedEdgeURL/i.test(raw)) {
    return 'missing_uncached_edge_url: отсутствует uncachedEdgeURL для strong consistency';
  }
  return `${name}: ${sanitized}`;
}

function resolveBlobsStore(forceConsistency?: 'strong' | 'eventual'): BlobsStore {
  const ctx = readBlobsEnvContext();
  if (ctx.siteID && ctx.token) {
    // Use strong consistency when direct API or uncachedEdgeURL is available;
    // gracefully downgrade to eventual if a legacy edge context lacks uncachedEdgeURL.
    const useStrong =
      forceConsistency === 'eventual'
        ? false
        : forceConsistency === 'strong'
          ? true
          : !ctx.edgeURL || Boolean(ctx.uncachedEdgeURL);
    return getStore({
      name: STORE_NAME,
      consistency: useStrong ? 'strong' : 'eventual',
    });
  }

  // Fallback for sites providing explicit Netlify API credentials via env vars.
  const manualSiteID =
    process.env.NETLIFY_SITE_ID?.trim() || process.env.SITE_ID?.trim() || '';
  const manualToken =
    process.env.NETLIFY_BLOBS_TOKEN?.trim() || process.env.NETLIFY_AUTH_TOKEN?.trim() || '';
  if (manualSiteID && manualToken) {
    return getStore({
      name: STORE_NAME,
      siteID: manualSiteID,
      token: manualToken,
      consistency: forceConsistency || 'strong',
    });
  }

  // Final attempt in case the runtime injects context through another hook.
  return getStore({ name: STORE_NAME, consistency: forceConsistency || 'strong' });
}

function isConsistencyError(err: unknown): boolean {
  const name = err instanceof Error ? err.name : '';
  const msg = err instanceof Error ? err.message : String(err);
  return name === 'BlobsConsistencyError' || /uncachedEdgeURL/i.test(msg);
}

async function setBlobWithRetry(blobs: BlobsStore, file: PersistedFile, payload: string) {
  try {
    await blobs.set(file, payload);
  } catch (err) {
    if (isConsistencyError(err)) {
      const fallback = resolveBlobsStore('eventual');
      currentBlobs = fallback;
      await fallback.set(file, payload);
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 120));
    await blobs.set(file, payload);
  }
}

function writeAtomicLocal(file: PersistedFile, content: string) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const target = path.join(DATA_DIR, file);
  const tmp = `${target}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmp, content, { mode: 0o600 });
  fs.renameSync(tmp, target);
}

function dbJsonHasOwnerPassword(payload: string): boolean {
  try {
    const parsed = JSON.parse(payload) as {
      admin?: { passwordHash?: string | null; passwordSalt?: string | null };
      admins?: Array<{ role?: string; passwordHash?: string | null; passwordSalt?: string | null }>;
    };
    const owner = Array.isArray(parsed.admins)
      ? parsed.admins.find((a) => a.role === 'owner') || parsed.admins[0]
      : undefined;
    if (owner?.passwordHash && owner?.passwordSalt) return true;
    if (parsed.admin?.passwordHash && parsed.admin?.passwordSalt) return true;
    return false;
  } catch {
    return false;
  }
}

async function ensureEncryptionKey(blobs: BlobsStore) {
  if (process.env.ENCRYPTION_KEY?.trim()) return;
  let key = await blobs.get('encryption-key', { type: 'text' });
  if (!key) {
    key = crypto.randomBytes(32).toString('base64');
    await blobs.set('encryption-key', key, { onlyIfNew: true });
    key = (await blobs.get('encryption-key', { type: 'text' })) || key;
  }
  process.env.ENCRYPTION_KEY = key;
}

async function syncFromBlobs(blobs: BlobsStore, storeMod: StoreModule): Promise<void> {
  const results = await Promise.all(
    FILES.map(async (file) => ({
      file,
      content: await blobs.get(file, { type: 'text' }),
    }))
  );

  let changed = false;
  for (const { file, content } of results) {
    if (typeof content !== 'string' || !content) continue;
    if (lastSynced.get(file) !== content) {
      writeAtomicLocal(file, content);
      lastSynced.set(file, content);
      changed = true;
    }
  }

  if (changed) {
    storeMod.reloadStoreFromDisk();
  }
}

async function flushPendingWrites(
  opts?: { force?: boolean; httpMethod?: string }
): Promise<{ ok: boolean; mode: 'local' | 'blobs' | 'ephemeral'; error?: string }> {
  if (!currentBlobsAvailable || !currentBlobs) {
    if (pendingWrites.size > 0 && opts?.force) {
      return {
        ok: false,
        mode: 'ephemeral',
        error:
          currentBlobsError || 'Netlify Blobs недоступен для этого запуска функции.',
      };
    }
    return { ok: true, mode: 'ephemeral', error: currentBlobsError || undefined };
  }

  if (pendingWrites.size === 0) {
    return { ok: true, mode: 'blobs' };
  }

  const blobs = currentBlobs;
  const entries = Array.from(pendingWrites.entries());
  pendingWrites.clear();

  const method = (opts?.httpMethod || currentHttpMethod || 'GET').toUpperCase();
  const isReadMethod = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';
  const errors: string[] = [];

  await Promise.all(
    entries.map(async ([file, payload]) => {
      if (file === 'panel-db.json') {
        const existing = lastSynced.get('panel-db.json');
        const incomingHasPw = dbJsonHasOwnerPassword(payload);
        // Never let a read-only request or cold blank DB overwrite a configured owner account.
        if (existing && dbJsonHasOwnerPassword(existing) && !incomingHasPw) {
          return;
        }
        if (isReadMethod && !incomingHasPw && !opts?.force) {
          return;
        }
      }
      try {
        await setBlobWithRetry(blobs, file, payload);
        // Only mark as synced AFTER Netlify Blobs confirms durable write.
        lastSynced.set(file, payload);
      } catch (err) {
        const msg = formatBlobsError(err);
        console.error(`[netlify-blobs] Failed to persist ${file}:`, msg);
        errors.push(`${file}: ${msg}`);
      }
    })
  );

  if (errors.length > 0) {
    const joined = errors.join('; ');
    currentBlobsError = joined;
    return { ok: false, mode: 'blobs', error: joined };
  }
  return { ok: true, mode: 'blobs' };
}

async function initRuntime(blobs: BlobsStore | null) {
  if (!initialized) {
    initialized = (async () => {
      fs.mkdirSync(DATA_DIR, { recursive: true });
      if (blobs) {
        try {
          await ensureEncryptionKey(blobs);
        } catch (err) {
          console.error('[netlify-blobs] Unable to load encryption key at init:', formatBlobsError(err));
        }
      }

      // Dynamic imports guarantee PANEL_DATA_DIR, SERVERLESS, and ENCRYPTION_KEY are set before store.ts loads.
      const storeMod = await import('../../server/store.ts');
      storeMod.setPersistHook((file, payload) => {
        pendingWrites.set(file, payload);
      });
      storeMod.setPersistenceAdapter({
        getMode: () => (currentBlobsAvailable && currentBlobs ? 'blobs' : 'ephemeral'),
        getError: () => (currentBlobsAvailable && currentBlobs ? null : currentBlobsError),
        syncBeforeRequest: async () => {
          // Already synced before invoking serverlessHandler.
        },
        flush: (opts) => flushPendingWrites(opts),
      });

      const { app } = await import('../../server.ts');
      const handler = serverless(app, {
        basePath: '/.netlify/functions/api',
        binary: BINARY_CONTENT_TYPES,
      });
      return { handler, storeMod };
    })().catch((err) => {
      initialized = null;
      throw err;
    });
  }
  return initialized;
}

function isTextContentType(contentType: string): boolean {
  const ct = contentType.toLowerCase();
  if (!ct) return true;
  return (
    ct.startsWith('text/') ||
    ct.includes('json') ||
    ct.includes('x-www-form-urlencoded') ||
    ct.includes('xml') ||
    ct.includes('javascript')
  );
}

async function requestToLambdaEvent(req: Request, context?: NetlifyV2Context) {
  const url = new URL(req.url);
  const method = req.method.toUpperCase();
  const fnPrefix = '/.netlify/functions/api';

  let rawPath = url.pathname || '/';
  if (rawPath === fnPrefix) {
    rawPath = '/';
  } else if (rawPath.startsWith(`${fnPrefix}/`)) {
    rawPath = rawPath.slice(fnPrefix.length);
  }
  if (!rawPath.startsWith('/')) {
    rawPath = `/${rawPath}`;
  }
  if (rawPath.startsWith('/auth/')) {
    rawPath = `/api${rawPath}`;
  }

  const rawQueryString = url.search.startsWith('?') ? url.search.slice(1) : '';
  const headers: Record<string, string> = {};
  req.headers.forEach((value, key) => {
    headers[key.toLowerCase()] = value;
  });
  if (!headers.host) {
    headers.host = url.host;
  }
  if (!headers['x-forwarded-proto']) {
    headers['x-forwarded-proto'] = url.protocol.replace(':', '');
  }
  const sourceIp =
    (typeof context?.ip === 'string' && context.ip) ||
    headers['x-nf-client-connection-ip'] ||
    headers['x-forwarded-for']?.split(',')[0]?.trim() ||
    '127.0.0.1';
  if (!headers['x-forwarded-for']) {
    headers['x-forwarded-for'] = sourceIp;
  }

  const cookieHeader = req.headers.get('cookie') || '';
  const cookies = cookieHeader
    ? cookieHeader
        .split(';')
        .map((c) => c.trim())
        .filter(Boolean)
    : [];

  let body: string | undefined;
  let isBase64Encoded = false;
  if (method !== 'GET' && method !== 'HEAD') {
    const ab = await req.arrayBuffer();
    if (ab.byteLength > 0) {
      const buf = Buffer.from(ab);
      if (isTextContentType(headers['content-type'] || '')) {
        body = buf.toString('utf8');
        isBase64Encoded = false;
      } else {
        body = buf.toString('base64');
        isBase64Encoded = true;
      }
    }
  }

  return {
    version: '2.0',
    routeKey: '$default',
    rawPath,
    rawQueryString,
    cookies,
    headers,
    requestContext: {
      http: {
        method,
        path: rawPath,
        protocol: 'HTTP/1.1',
        sourceIp,
        userAgent: headers['user-agent'] || '',
      },
      timeEpoch: Date.now(),
    },
    body,
    isBase64Encoded,
  };
}

function lambdaResponseToWebResponse(
  result: LambdaV2Response | undefined,
  method: string
): Response {
  const status = typeof result?.statusCode === 'number' ? result.statusCode : 500;
  const responseHeaders = new Headers();

  if (result?.headers) {
    for (const [k, v] of Object.entries(result.headers)) {
      if (v === undefined) continue;
      if (k.toLowerCase() === 'set-cookie') {
        responseHeaders.append('set-cookie', String(v));
      } else {
        responseHeaders.set(k, String(v));
      }
    }
  }

  if (result?.multiValueHeaders) {
    for (const [k, values] of Object.entries(result.multiValueHeaders)) {
      if (!Array.isArray(values)) continue;
      for (const v of values) {
        responseHeaders.append(k, String(v));
      }
    }
  }

  if (Array.isArray(result?.cookies)) {
    for (const cookie of result.cookies) {
      responseHeaders.append('set-cookie', cookie);
    }
  }

  if (method === 'HEAD' || NULL_BODY_STATUSES.has(status)) {
    return new Response(null, { status, headers: responseHeaders });
  }

  if (typeof result?.body === 'string') {
    if (result.isBase64Encoded) {
      const buf = Buffer.from(result.body, 'base64');
      return new Response(buf, { status, headers: responseHeaders });
    }
    return new Response(result.body, { status, headers: responseHeaders });
  }

  return new Response(null, { status, headers: responseHeaders });
}

export default async function netlifyV2Handler(
  req: Request,
  context?: NetlifyV2Context
): Promise<Response> {
  const run = async (): Promise<Response> => {
    let blobsAvailable = false;
    let blobs: BlobsStore | null = null;
    let blobsError: string | null = null;

    try {
      blobs = resolveBlobsStore();
      blobsAvailable = true;
    } catch (err) {
      blobsError = formatBlobsError(err);
      console.warn('[netlify-blobs] Blobs context unavailable:', blobsError);
    }

    currentBlobs = blobs;
    currentBlobsAvailable = blobsAvailable;
    currentBlobsError = blobsError;
    currentHttpMethod = req.method.toUpperCase();

    const { handler: serverlessHandler, storeMod } = await initRuntime(blobs);

    if (blobsAvailable && blobs) {
      try {
        await ensureEncryptionKey(blobs);
        await syncFromBlobs(blobs, storeMod);
      } catch (err) {
        if (isConsistencyError(err)) {
          try {
            const fallbackBlobs = resolveBlobsStore('eventual');
            blobs = fallbackBlobs;
            currentBlobs = fallbackBlobs;
            await ensureEncryptionKey(fallbackBlobs);
            await syncFromBlobs(fallbackBlobs, storeMod);
            currentBlobsAvailable = true;
            currentBlobsError = null;
          } catch (retryErr) {
            const msg = formatBlobsError(retryErr);
            console.error('[netlify-blobs] Fallback eventual sync failed:', msg);
            currentBlobsAvailable = false;
            currentBlobsError = msg;
          }
        } else {
          const msg = formatBlobsError(err);
          console.error('[netlify-blobs] Sync before request failed:', msg);
          // Mark Blobs degraded for this request so setup won't pretend persistence succeeded.
          currentBlobsAvailable = false;
          currentBlobsError = msg;
        }
      }
    }

    pendingWrites.clear();
    const lambdaEvent = await requestToLambdaEvent(req, context);
    const lambdaResult = (await serverlessHandler(
      lambdaEvent,
      (context || {}) as Record<string, unknown>
    )) as LambdaV2Response;

    if (currentBlobsAvailable && currentBlobs) {
      await flushPendingWrites({ httpMethod: currentHttpMethod });
    } else {
      pendingWrites.clear();
    }

    return lambdaResponseToWebResponse(lambdaResult, currentHttpMethod);
  };

  // Serialize requests inside the same warm container so sync/flush never interleave.
  const task = requestChain.then(run, run);
  requestChain = task.catch(() => undefined);
  return task;
}

export const config = {
  path: ['/api', '/api/*', '/sub/*', '/redeem/*', '/status'],
};
