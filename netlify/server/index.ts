// Netlify Server entry: runs the existing Express API (server.ts) on Netlify.
// Uses strong-consistency Netlify Blobs with per-request sync + awaited flushes
// so multiple serverless containers never serve stale setup/login state.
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

let store: ReturnType<typeof getStore> | null = null;
let blobsAvailable = false;
try {
  store = getStore({ name: STORE_NAME, consistency: 'strong' });
  blobsAvailable = true;
} catch (err) {
  console.warn('[netlify-server] Netlify Blobs unavailable at startup:', err);
}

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

async function ensureEncryptionKey() {
  if (!store || !blobsAvailable || process.env.ENCRYPTION_KEY?.trim()) return;
  let key = await store.get('encryption-key', { type: 'text' });
  if (!key) {
    key = crypto.randomBytes(32).toString('base64');
    await store.set('encryption-key', key, { onlyIfNew: true });
    key = (await store.get('encryption-key', { type: 'text' })) || key;
  }
  process.env.ENCRYPTION_KEY = key;
}

// Initial hydration before server.ts loads store.ts
fs.mkdirSync(DATA_DIR, { recursive: true });
if (store && blobsAvailable) {
  try {
    await ensureEncryptionKey();
    for (const file of FILES) {
      const content = await store.get(file, { type: 'text' });
      if (typeof content === 'string' && content) {
        writeAtomicLocal(file, content);
        lastSynced.set(file, content);
      }
    }
  } catch (err) {
    console.error('[netlify-server] Initial Blobs hydration failed:', err);
  }
}

const storeMod = await import('../../server/store.ts');

async function syncFromBlobs(): Promise<void> {
  if (!store || !blobsAvailable) return;
  const task = syncChain.then(async () => {
    try {
      await ensureEncryptionKey();
      const results = await Promise.all(
        FILES.map(async (file) => ({
          file,
          content: await store!.get(file, { type: 'text' }),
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
      console.error('[netlify-server] Per-request Blobs sync failed:', err);
    }
  });
  syncChain = task.catch(() => undefined);
  await task;
}

async function flushPendingWrites(opts?: {
  force?: boolean;
  httpMethod?: string;
}): Promise<{ ok: boolean; mode: 'local' | 'blobs' | 'ephemeral'; error?: string }> {
  if (!store || !blobsAvailable) {
    if (pendingWrites.size > 0 && opts?.force) {
      return {
        ok: false,
        mode: 'ephemeral',
        error: 'Netlify Blobs недоступен в текущем окружении.',
      };
    }
    return { ok: true, mode: 'ephemeral' };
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
        await store!.set(file, payload);
        lastSynced.set(file, payload);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        console.error(`[netlify-server] Failed to persist ${file}:`, err);
        errors.push(`${file}: ${msg}`);
      }
    }

    if (errors.length > 0) {
      return { ok: false, mode: 'blobs' as const, error: errors.join('; ') };
    }
    return { ok: true, mode: 'blobs' as const };
  };

  const task = syncChain.then(run, run);
  syncChain = task.catch(() => undefined);
  return task;
}

storeMod.setPersistHook((file, payload) => {
  pendingWrites.set(file, payload);
  // Queue background upload only for non-auth routes; auth routes await flushPersistence() explicitly.
  const bg = syncChain.then(async () => {
    if (!store || !blobsAvailable || !pendingWrites.has(file)) return;
    if (file === 'panel-db.json') {
      const existing = lastSynced.get('panel-db.json');
      if (existing && dbJsonHasOwnerPassword(existing) && !dbJsonHasOwnerPassword(payload)) {
        return;
      }
    }
    const snapshot = pendingWrites.get(file);
    if (!snapshot) return;
    try {
      await store.set(file, snapshot);
      if (pendingWrites.get(file) === snapshot) {
        pendingWrites.delete(file);
      }
      lastSynced.set(file, snapshot);
    } catch (err) {
      console.error(`[netlify-server] Background persist failed for ${file}:`, err);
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
