// Netlify Functions entry point: runs the Express API (server.ts) via serverless-http.
// Local disk in /tmp is ephemeral on AWS Lambda/Netlify Functions and multiple containers
// can serve requests simultaneously. We use strong-consistency Netlify Blobs for:
//   1. encryption-key  (stable ENCRYPTION_KEY across cold starts)
//   2. panel-db.json   (owner account, admins, users, servers, plans, settings)
//   3. sessions.json   (active login sessions across reloads and containers)
// Every invocation syncs from Blobs before handling the request and awaits all writes
// to Blobs before returning the HTTP response so no state is ever lost on freeze.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { connectLambda, getStore } from '@netlify/blobs';
import serverless from 'serverless-http';

const DATA_DIR = '/tmp/panel-data';
process.env.PANEL_DATA_DIR = DATA_DIR;
process.env.BACKUP_DIR ||= path.join(DATA_DIR, 'backups');
process.env.PANEL_API_ONLY = '1';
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
let requestChain: Promise<unknown> = Promise.resolve();

function getBlobsStore(): BlobsStore {
  return getStore({ name: STORE_NAME, consistency: 'strong' });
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

async function flushPendingWrites(blobs: BlobsStore, httpMethod: string): Promise<void> {
  if (pendingWrites.size === 0) return;
  const entries = Array.from(pendingWrites.entries());
  pendingWrites.clear();

  const isReadMethod = httpMethod === 'GET' || httpMethod === 'HEAD' || httpMethod === 'OPTIONS';
  const tasks: Array<Promise<unknown>> = [];

  for (const [file, payload] of entries) {
    if (file === 'panel-db.json') {
      const existing = lastSynced.get('panel-db.json');
      const incomingHasPw = dbJsonHasOwnerPassword(payload);
      // Never let a read-only request or cold blank DB overwrite a configured owner account.
      if (existing && dbJsonHasOwnerPassword(existing) && !incomingHasPw) {
        continue;
      }
      if (isReadMethod && !incomingHasPw) {
        continue;
      }
    }
    lastSynced.set(file, payload);
    tasks.push(
      blobs.set(file, payload).catch((err) => {
        console.error(`[netlify-blobs] Failed to persist ${file}:`, err);
      })
    );
  }

  await Promise.all(tasks);
}

async function initRuntime(blobs: BlobsStore | null) {
  if (!initialized) {
    initialized = (async () => {
      fs.mkdirSync(DATA_DIR, { recursive: true });
      if (blobs) {
        try {
          await ensureEncryptionKey(blobs);
        } catch (err) {
          console.error('[netlify-blobs] Unable to load encryption key from Blobs:', err);
        }
      }

      // Dynamic imports guarantee PANEL_DATA_DIR and ENCRYPTION_KEY are set before store.ts loads.
      const storeMod = await import('../../server/store.ts');
      storeMod.setPersistHook((file, payload) => {
        pendingWrites.set(file, payload);
      });

      const { app } = await import('../../server.ts');
      const handler = serverless(app);
      return { handler, storeMod };
    })().catch((err) => {
      initialized = null;
      throw err;
    });
  }
  return initialized;
}

export const handler = async (event: LambdaLikeEvent, context: Record<string, unknown>) => {
  const run = async () => {
    let blobsAvailable = false;
    let blobs: BlobsStore | null = null;
    try {
      if (event && typeof event.blobs === 'string') {
        connectLambda(event as unknown as Parameters<typeof connectLambda>[0]);
      }
      blobs = getBlobsStore();
      blobsAvailable = true;
    } catch (err) {
      console.warn('[netlify-blobs] Blobs context unavailable for this invocation:', err);
    }

    const { handler: serverlessHandler, storeMod } = await initRuntime(blobs);

    if (blobsAvailable && blobs) {
      try {
        await ensureEncryptionKey(blobs);
        await syncFromBlobs(blobs, storeMod);
      } catch (err) {
        console.error('[netlify-blobs] Sync before request failed:', err);
      }
    }

    pendingWrites.clear();
    const httpMethod = String(
      event?.httpMethod || event?.requestContext?.http?.method || 'GET'
    ).toUpperCase();

    const response = await serverlessHandler(event, context);

    if (blobsAvailable && blobs) {
      await flushPendingWrites(blobs, httpMethod);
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
