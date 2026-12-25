// Netlify Server entry: runs the existing Express API (server.ts) on Netlify.
// Uses lazy Netlify Blobs initialization (strong consistency when supported,
// graceful eventual fallback if uncachedEdgeURL is absent, manual env fallback
// for NETLIFY_SITE_ID + NETLIFY_BLOBS_TOKEN) with per-request sync and awaited
// flushes so multiple containers never serve stale setup/login state.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getStore } from '@netlify/blobs';
import { getContext, onShutdown, type Config } from '@netlify/server';

const DATA_DIR = '/tmp/panel-data';
process.env.PANEL_DATA_DIR = DATA_DIR;
process.env.BACKUP_DIR ||= path.join(DATA_DIR, 'backups');
process.env.PANEL_API_ONLY = '1';
process.env.NODE_ENV ||= 'production';

const STORE_NAME = 'panel-data';
const FILES = ['panel-db.json', 'sessions.json'] as const;
type PersistedFile = (typeof FILES)[number];

interface BlobsRuntimeContext {
  siteID?: string;
  token?: string;
  edgeURL?: string;
  uncachedEdgeURL?: string;
}

let store: ReturnType<typeof getStore> | null = null;
let blobsAvailable = false;
let blobsError: string | null = null;

function readBlobsEnvContext(): BlobsRuntimeContext {
  const g = globalThis as { netlifyBlobsContext?: unknown };
  const raw =
    (typeof g.netlifyBlobsContext === 'string' && g.netlifyBlobsContext) ||
    (typeof process.env.NETLIFY_BLOBS_CONTEXT === 'string' &&
      process.env.NETLIFY_BLOBS_CONTEXT) ||
    '';
  if (!raw) return {};
  try {
    const parsed = JSON.parse(Buffer.from(raw, 'base64').toString('utf8'));
    return parsed && typeof parsed === 'object' ? (parsed as BlobsRuntimeContext) : {};
  } catch {
    return {};
  }
}

function formatBlobsError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  const name = err instanceof Error ? err.name : 'Error';
  const sanitized = raw
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
    .replace(/([?&](?:token|sig|signature|x-amz-[^=]+)=)[^&\s]+/gi, '$1[REDACTED]')
    .slice(0, 220);

  if (name === 'MissingBlobsEnvironmentError' || /not been configured to use Netlify Blobs/i.test(raw)) {
    return 'missing_context: окружение Netlify Blobs не передано в сервер';
  }
  if (name === 'BlobsConsistencyError' || /uncachedEdgeURL/i.test(raw)) {
    return 'missing_uncached_edge_url: отсутствует uncachedEdgeURL для strong consistency';
  }
  return `${name}: ${sanitized}`;
}

function isConsistencyError(err: unknown): boolean {
  const name = err instanceof Error ? err.name : '';
  const msg = err instanceof Error ? err.message : String(err);
  return name === 'BlobsConsistencyError' || /uncachedEdgeURL/i.test(msg);
}

function ensureStore(forceConsistency?: 'strong' | 'eventual'): ReturnType<typeof getStore> | null {
  if (!forceConsistency && store && blobsAvailable) return store;
  try {
    const ctx = readBlobsEnvContext();
    if (ctx.siteID && ctx.token) {
      const useStrong =
        forceConsistency === 'eventual'
          ? false
          : forceConsistency === 'strong'
            ? true
            : !ctx.edgeURL || Boolean(ctx.uncachedEdgeURL);
      store = getStore({
        name: STORE_NAME,
        consistency: useStrong ? 'strong' : 'eventual',
      });
      blobsAvailable = true;
      blobsError = null;
      return store;
    }

    const manualSiteID =
      process.env.NETLIFY_SITE_ID?.trim() || process.env.SITE_ID?.trim() || '';
    const manualToken =
      process.env.NETLIFY_BLOBS_TOKEN?.trim() || process.env.NETLIFY_AUTH_TOKEN?.trim() || '';
    if (manualSiteID && manualToken) {
      store = getStore({
        name: STORE_NAME,
        siteID: manualSiteID,
        token: manualToken,
        consistency: forceConsistency || 'strong',
      });
      blobsAvailable = true;
      blobsError = null;
      return store;
    }

    store = getStore({ name: STORE_NAME, consistency: forceConsistency || 'strong' });
    blobsAvailable = true;
    blobsError = null;
    return store;
  } catch (err) {
    store = null;
    blobsAvailable = false;
    blobsError = formatBlobsError(err);
    console.warn('[netlify-server] Netlify Blobs unavailable:', blobsError);
    return null;
  }
}

const initialStore = ensureStore();

const lastSynced = new Map<PersistedFile, string>();
const pendingWrites = new Map<PersistedFile, string>();
let syncChain: Promise<unknown> = Promise.resolve();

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
    return Boolean(
      (owner?.passwordHash && owner?.passwordSalt) ||
        (parsed.admin?.passwordHash && parsed.admin?.passwordSalt)
    );
  } catch {
    return false;
  }
}

async function ensureEncryptionKey(activeStore: ReturnType<typeof getStore>) {
  if (process.env.ENCRYPTION_KEY?.trim()) return;
  let key = await activeStore.get('encryption-key', { type: 'text' });
  if (!key) {
    key = crypto.randomBytes(32).toString('base64');
    await activeStore.set('encryption-key', key, { onlyIfNew: true });
    key = (await activeStore.get('encryption-key', { type: 'text' })) || key;
  }
  process.env.ENCRYPTION_KEY = key;
}

// Initial hydration before server.ts loads store.ts
fs.mkdirSync(DATA_DIR, { recursive: true });
if (initialStore) {
  try {
    await ensureEncryptionKey(initialStore);
    for (const file of FILES) {
      const content = await initialStore.get(file, { type: 'text' });
      if (typeof content === 'string' && content) {
        writeAtomicLocal(file, content);
        lastSynced.set(file, content);
      }
    }
  } catch (err) {
    blobsAvailable = false;
    blobsError = formatBlobsError(err);
    console.error('[netlify-server] Initial Blobs hydration failed:', blobsError);
  }
}

const storeMod = await import('../../server/store.ts');

async function syncFromBlobs(): Promise<void> {
  const task = syncChain.then(async () => {
    const activeStore = ensureStore();
    if (!activeStore) return;
    try {
      await ensureEncryptionKey(activeStore);
      const results = await Promise.all(
        FILES.map(async (file) => ({
          file,
          content: await activeStore.get(file, { type: 'text' }),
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
    } catch (err) {
      if (isConsistencyError(err)) {
        const fallback = ensureStore('eventual');
        if (fallback) {
          try {
            await ensureEncryptionKey(fallback);
            const results = await Promise.all(
              FILES.map(async (file) => ({
                file,
                content: await fallback.get(file, { type: 'text' }),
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
            if (changed) storeMod.reloadStoreFromDisk();
            return;
          } catch (retryErr) {
            blobsAvailable = false;
            blobsError = formatBlobsError(retryErr);
            console.error('[netlify-server] Fallback eventual sync failed:', blobsError);
            return;
          }
        }
      }
      blobsAvailable = false;
      blobsError = formatBlobsError(err);
      console.error('[netlify-server] Per-request Blobs sync failed:', blobsError);
    }
  });
  syncChain = task.catch(() => undefined);
  await task;
}

async function flushPendingWrites(opts?: {
  force?: boolean;
  httpMethod?: string;
}): Promise<{ ok: boolean; mode: 'local' | 'blobs' | 'ephemeral'; error?: string }> {
  const activeStore = ensureStore();
  if (!activeStore) {
    if (pendingWrites.size > 0 && opts?.force) {
      return {
        ok: false,
        mode: 'ephemeral',
        error: blobsError || 'Netlify Blobs недоступен в текущем окружении.',
      };
    }
    return { ok: true, mode: 'ephemeral', error: blobsError || undefined };
  }

  const run = async () => {
    if (pendingWrites.size === 0) return { ok: true, mode: 'blobs' as const };
    const entries = Array.from(pendingWrites.entries());
    pendingWrites.clear();

    const method = (opts?.httpMethod || 'POST').toUpperCase();
    const isReadMethod = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';
    const errors: string[] = [];

    for (const [file, payload] of entries) {
      if (file === 'panel-db.json') {
        const existing = lastSynced.get('panel-db.json');
        const incomingHasPw = dbJsonHasOwnerPassword(payload);
        if (existing && dbJsonHasOwnerPassword(existing) && !incomingHasPw) {
          continue;
        }
        if (isReadMethod && !incomingHasPw && !opts?.force) {
          continue;
        }
      }
      try {
        await activeStore.set(file, payload);
        lastSynced.set(file, payload);
      } catch (err) {
        const msg = formatBlobsError(err);
        console.error(`[netlify-server] Failed to persist ${file}:`, msg);
        errors.push(`${file}: ${msg}`);
      }
    }

    if (errors.length > 0) {
      blobsError = errors.join('; ');
      return { ok: false, mode: 'blobs' as const, error: blobsError };
    }
    return { ok: true, mode: 'blobs' as const };
  };

  const task = syncChain.then(run, run);
  syncChain = task.catch(() => undefined);
  return task;
}

storeMod.setPersistHook((file, payload) => {
  pendingWrites.set(file, payload);
  const bg = syncChain.then(async () => {
    const activeStore = ensureStore();
    if (!activeStore || !pendingWrites.has(file)) return;
    if (file === 'panel-db.json') {
      const existing = lastSynced.get('panel-db.json');
      if (existing && dbJsonHasOwnerPassword(existing) && !dbJsonHasOwnerPassword(payload)) {
        return;
      }
    }
    const snapshot = pendingWrites.get(file);
    if (!snapshot) return;
    try {
      await activeStore.set(file, snapshot);
      if (pendingWrites.get(file) === snapshot) {
        pendingWrites.delete(file);
      }
      lastSynced.set(file, snapshot);
    } catch (err) {
      blobsError = formatBlobsError(err);
      console.error(`[netlify-server] Background persist failed for ${file}:`, blobsError);
    }
  });
  syncChain = bg.catch(() => undefined);
  try {
    getContext().waitUntil(bg);
  } catch {
    // Outside request context (startup/shutdown)
  }
});

storeMod.setPersistenceAdapter({
  getMode: () => (store && blobsAvailable ? 'blobs' : 'ephemeral'),
  getError: () => (store && blobsAvailable ? null : blobsError),
  syncBeforeRequest: syncFromBlobs,
  flush: flushPendingWrites,
});

onShutdown(async ({ drained }) => {
  await drained;
  await flushPendingWrites({ force: true });
});

// Starts Express and listens on process.env.PORT.
await import('../../server.ts');

export const config: Config = {
  path: ['/api/*', '/sub/*', '/redeem/*', '/status'],
};
