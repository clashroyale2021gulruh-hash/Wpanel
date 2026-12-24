// Netlify Functions entry point: runs the Express API (server.ts) via serverless-http.
// Owner accounts, sessions, and the encryption key live in Netlify Database so a
// successful setup is readable on the next request even after a cold start.
// Netlify Blobs remains a fallback when the database client cannot connect.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { connectLambda, getStore } from '@netlify/blobs';
import serverless from 'serverless-http';
import {
  durableStoreError,
  durableStoreReady,
  markDurableUnavailable,
  readEncryptionKey,
  readPanelPayload,
  readSessions,
  replaceSessions,
  writeEncryptionKeyIfMissing,
  writePanelPayload,
} from '../../server/durableStore.ts';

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

interface LambdaLikeEvent {
  httpMethod?: string;
  requestContext?: { http?: { method?: string } };
  blobs?: string;
  headers?: Record<string, string>;
  [key: string]: unknown;
}

let initialized: Promise<{
  handler: ServerlessHandler;
  storeMod: StoreModule;
}> | null = null;

const lastSynced = new Map<PersistedFile, string>();
const pendingWrites = new Map<PersistedFile, string>();
let currentBlobs: BlobsStore | null = null;
let currentBlobsAvailable = false;
let currentDatabaseAvailable = false;
let currentHttpMethod = 'GET';
let requestChain: Promise<unknown> = Promise.resolve();

function getBlobsStore(): BlobsStore {
  return getStore({ name: STORE_NAME, consistency: 'strong' });
}

function normalizeEventHeaders(event: LambdaLikeEvent): Record<string, string> {
  const out: Record<string, string> = {};
  if (event && event.headers && typeof event.headers === 'object') {
    for (const [k, v] of Object.entries(event.headers)) {
      if (typeof v === 'string') {
        out[k.toLowerCase()] = v;
      }
    }
  }
  return out;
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

async function ensureEncryptionKey(blobs: BlobsStore | null) {
  if (process.env.ENCRYPTION_KEY?.trim()) return;
  if (currentDatabaseAvailable) {
    let key = await readEncryptionKey();
    if (!key) {
      key = await writeEncryptionKeyIfMissing(crypto.randomBytes(32).toString('base64'));
    }
    process.env.ENCRYPTION_KEY = key;
    return;
  }
  if (!blobs) return;
  let key = await blobs.get('encryption-key', { type: 'text' });
  if (!key) {
    key = crypto.randomBytes(32).toString('base64');
    await blobs.set('encryption-key', key);
    key = (await blobs.get('encryption-key', { type: 'text' })) || key;
  }
  process.env.ENCRYPTION_KEY = key;
}

async function syncFromDatabase(storeMod: StoreModule): Promise<void> {
  const [panel, sessions] = await Promise.all([readPanelPayload(), readSessions()]);
  let changed = false;
  if (typeof panel === 'string' && panel && lastSynced.get('panel-db.json') !== panel) {
    writeAtomicLocal('panel-db.json', panel);
    lastSynced.set('panel-db.json', panel);
    changed = true;
  }
  const sessionsPayload = JSON.stringify(
    sessions.map((row) => {
      try {
        return JSON.parse(row.payload) as unknown;
      } catch {
        return null;
      }
    }).filter(Boolean),
    null,
    2
  );
  if (sessions.length > 0 && lastSynced.get('sessions.json') !== sessionsPayload) {
    writeAtomicLocal('sessions.json', sessionsPayload);
    lastSynced.set('sessions.json', sessionsPayload);
    changed = true;
  }
  if (changed) storeMod.reloadStoreFromDisk();
}

async function flushToDatabase(opts?: { force?: boolean; httpMethod?: string }): Promise<{ ok: boolean; error?: string }> {
  const errors: string[] = [];
  const panel = pendingWrites.get('panel-db.json');
  const sessions = pendingWrites.get('sessions.json');
  if (panel) {
    const existing = lastSynced.get('panel-db.json');
    const incomingHasPw = dbJsonHasOwnerPassword(panel);
    const method = (opts?.httpMethod || currentHttpMethod || 'GET').toUpperCase();
    const isReadMethod = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';
    const wouldEraseOwner = Boolean(existing && dbJsonHasOwnerPassword(existing) && !incomingHasPw);
    const skipBlankRead = isReadMethod && !incomingHasPw && !opts?.force;
    if (wouldEraseOwner || skipBlankRead) {
      pendingWrites.delete('panel-db.json');
    } else {
      try {
        await writePanelPayload(panel);
        lastSynced.set('panel-db.json', panel);
        pendingWrites.delete('panel-db.json');
      } catch (err) {
        errors.push(`panel-db.json: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
  }
  if (sessions) {
    try {
      const parsed = JSON.parse(sessions) as Array<{ tokenHash?: string; expiresAt?: number }>;
      const rows = Array.isArray(parsed)
        ? parsed
            .filter((row) => typeof row.tokenHash === 'string' && typeof row.expiresAt === 'number')
            .map((row) => ({
              tokenHash: row.tokenHash as string,
              payload: JSON.stringify(row),
              expiresAt: new Date(row.expiresAt as number),
            }))
        : [];
      await replaceSessions(rows);
      lastSynced.set('sessions.json', sessions);
      pendingWrites.delete('sessions.json');
    } catch (err) {
      errors.push(`sessions.json: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  if (errors.length > 0) return { ok: false, error: errors.join('; ') };
  return { ok: true };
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
): Promise<{ ok: boolean; mode: 'local' | 'blobs' | 'database' | 'ephemeral'; error?: string }> {
  if (currentDatabaseAvailable) {
    if (pendingWrites.size === 0) return { ok: true, mode: 'database' };
    const result = await flushToDatabase(opts);
    if (!result.ok) {
      return { ok: false, mode: 'database', error: result.error || durableStoreError() };
    }
    return { ok: true, mode: 'database' };
  }

  if (!currentBlobsAvailable || !currentBlobs) {
    if (pendingWrites.size > 0 && opts?.force) {
      return {
        ok: false,
        mode: 'ephemeral',
        error: 'Постоянное хранилище недоступно для этого запуска функции.',
      };
    }
    return { ok: true, mode: 'ephemeral' };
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
        await blobs.set(file, payload);
        // Only mark as synced AFTER Netlify Blobs confirms durable write.
        lastSynced.set(file, payload);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.error(`[netlify-blobs] Failed to persist ${file}:`, err);
        errors.push(`${file}: ${msg}`);
      }
    })
  );

  if (errors.length > 0) {
    return { ok: false, mode: 'blobs', error: errors.join('; ') };
  }
  return { ok: true, mode: 'blobs' };
}

async function initRuntime(blobs: BlobsStore | null) {
  if (!initialized) {
    initialized = (async () => {
      fs.mkdirSync(DATA_DIR, { recursive: true });
      try {
        await ensureEncryptionKey(blobs);
      } catch (err) {
        console.error('[panel] Unable to load encryption key:', err);
      }

      // Dynamic imports guarantee PANEL_DATA_DIR, SERVERLESS, and ENCRYPTION_KEY are set before store.ts loads.
      const storeMod = await import('../../server/store.ts');
      storeMod.setPersistHook((file, payload) => {
        pendingWrites.set(file, payload);
      });
      storeMod.setPersistenceAdapter({
        getMode: () =>
          currentDatabaseAvailable
            ? 'database'
            : currentBlobsAvailable && currentBlobs
              ? 'blobs'
              : 'ephemeral',
        syncBeforeRequest: async () => {
          // Already synced before invoking serverlessHandler.
        },
        flush: (opts) => flushPendingWrites(opts),
      });

      const { app } = await import('../../server.ts');
      const handler = serverless(app, {
        basePath: '/.netlify/functions/api',
      });
      return { handler, storeMod };
    })().catch((err) => {
      initialized = null;
      throw err;
    });
  }
  return initialized;
}

function normalizeNetlifyEvent(event: LambdaLikeEvent): LambdaLikeEvent {
  const fnPrefix = '/.netlify/functions/api';
  const httpMethod = String(
    event?.httpMethod || event?.requestContext?.http?.method || 'GET'
  ).toUpperCase();
  const rawPathCandidate =
    typeof event?.path === 'string' && event.path
      ? event.path
      : typeof (event as { rawPath?: unknown })?.rawPath === 'string'
        ? String((event as { rawPath?: string }).rawPath)
        : typeof (event?.requestContext?.http as { path?: unknown } | undefined)?.path === 'string'
          ? String((event.requestContext?.http as { path?: string }).path)
          : '';

  if (!rawPathCandidate) {
    return { ...event, httpMethod };
  }

  let normalizedPath = rawPathCandidate;
  if (normalizedPath === fnPrefix) {
    normalizedPath = '/';
  } else if (normalizedPath.startsWith(`${fnPrefix}/`)) {
    normalizedPath = normalizedPath.slice(fnPrefix.length);
  }
  if (!normalizedPath.startsWith('/')) {
    normalizedPath = `/${normalizedPath}`;
  }

  // If a caller hit /.netlify/functions/api/auth/* directly without the /api prefix, restore it.
  if (normalizedPath.startsWith('/auth/')) {
    normalizedPath = `/api${normalizedPath}`;
  }

  return {
    ...event,
    httpMethod,
    path: normalizedPath,
  };
}

export const handler = async (event: LambdaLikeEvent, context: Record<string, unknown>) => {
  const run = async () => {
    let blobsAvailable = false;
    let blobs: BlobsStore | null = null;
    try {
      if (event && typeof event.blobs === 'string') {
        const normalizedHeaders = normalizeEventHeaders(event);
        connectLambda({ blobs: event.blobs, headers: normalizedHeaders });
      }
      blobs = getBlobsStore();
      blobsAvailable = true;
    } catch (err) {
      console.warn('[netlify-blobs] Blobs context unavailable for this invocation:', err);
    }

    currentBlobs = blobs;
    currentBlobsAvailable = blobsAvailable;
    try {
      currentDatabaseAvailable = await durableStoreReady();
    } catch (err) {
      markDurableUnavailable(err);
      currentDatabaseAvailable = false;
    }
    const normalizedEvent = normalizeNetlifyEvent(event);
    currentHttpMethod = String(normalizedEvent.httpMethod || 'GET').toUpperCase();

    const { handler: serverlessHandler, storeMod } = await initRuntime(blobs);

    try {
      await ensureEncryptionKey(currentDatabaseAvailable ? null : blobs);
      if (currentDatabaseAvailable) {
        await syncFromDatabase(storeMod);
      } else if (blobsAvailable && blobs) {
        await syncFromBlobs(blobs, storeMod);
      }
    } catch (err) {
      console.error('[panel] Sync before request failed:', err);
      if (currentDatabaseAvailable) {
        markDurableUnavailable(err);
        currentDatabaseAvailable = false;
      } else {
        currentBlobsAvailable = false;
      }
    }

    pendingWrites.clear();
    const response = await serverlessHandler(normalizedEvent, context);

    if (currentDatabaseAvailable || (currentBlobsAvailable && currentBlobs)) {
      const flushed = await flushPendingWrites({ httpMethod: currentHttpMethod });
      if (!flushed.ok) {
        console.error('[panel] Flush after request failed:', flushed.error);
      }
    } else {
      pendingWrites.clear();
    }

    return response;
  };

  // Serialize requests inside the same warm container so sync/flush never interleave.
  const task = requestChain.then(run, run);
  requestChain = task.catch(() => undefined);
  return task;
};
