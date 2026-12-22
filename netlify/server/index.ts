// Netlify Server entry: runs the existing Express API (server.ts) on Netlify.
// This is the only backend on Netlify, so every request sees the same accounts.
//
// The app keeps its state in memory and in /tmp, both of which are lost when the
// instance stops. Netlify Blobs is the source of truth: state is loaded before
// the first request is served, re-checked before later ones, and every write of
// the panel database / sessions is mirrored back.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import path from 'node:path';
import { getStore } from '@netlify/blobs';
import { getContext, onShutdown, type Config } from '@netlify/server';

const DATA_DIR = '/tmp/panel-data';
process.env.PANEL_DATA_DIR = DATA_DIR;
process.env.BACKUP_DIR ||= path.join(DATA_DIR, 'backups');
process.env.PANEL_VPS_DIR ||= path.resolve(import.meta.dirname, '../../vps-deploy');
process.env.PANEL_API_ONLY = '1';
// server.ts must not open its own port or start timers: this file serves requests.
process.env.SERVERLESS = 'true';
process.env.NODE_ENV ||= 'production';

const FILES = ['panel-db.json', 'sessions.json'] as const;
type PersistedFile = (typeof FILES)[number];

// Env variables above must be set before these modules load.
const { reloadStoreFromDisk, setPersistHook } = await import('../../server/store.ts');
const { app } = await import('../../server.ts');

let blobs: ReturnType<typeof getStore> | null = null;
let loaded = false;
let hasPersistedOwner = false;
let activeRequests = 0;
let syncing: Promise<void> | null = null;
let flushing: Promise<void> | null = null;
const etags = new Map<PersistedFile, string>();
const pendingWrites = new Map<PersistedFile, string>();

function dbJsonHasOwnerPassword(payload: string): boolean {
  try {
    const parsed = JSON.parse(payload) as {
      admins?: Array<{ role?: string; passwordHash?: string | null; passwordSalt?: string | null }>;
    };
    const owner = parsed.admins?.find((a) => a.role === 'owner');
    return Boolean(owner?.passwordHash && owner?.passwordSalt);
  } catch {
    return false;
  }
}

function openBlobs() {
  // Deploy Previews get their own data so that testing never touches the live panel.
  const isProduction = getContext().deploy.context === 'production';
  return getStore({ name: isProduction ? 'panel-data' : 'panel-data-preview', consistency: 'strong' });
}

// Secrets at rest need a stable key across restarts. When ENCRYPTION_KEY is not
// configured, generate one once and keep it in Blobs.
async function ensureEncryptionKey(store: ReturnType<typeof getStore>) {
  if (process.env.ENCRYPTION_KEY?.trim()) return;
  let key = await store.get('encryption-key', { type: 'text' });
  if (!key) {
    await store.set('encryption-key', crypto.randomBytes(32).toString('base64'), { onlyIfNew: true });
    key = await store.get('encryption-key', { type: 'text' });
  }
  if (!key) throw new Error('Encryption key could not be stored in Netlify Blobs');
  process.env.ENCRYPTION_KEY = key;
}

async function loadState() {
  blobs ??= openBlobs();
  const store = blobs;
  await ensureEncryptionKey(store);

  const results = await Promise.all(
    FILES.map(async (file) => ({
      file,
      result: await store.getWithMetadata(file, { type: 'text', etag: etags.get(file) }),
    }))
  );

  let changed = false;
  for (const { file, result } of results) {
    // `data` is empty when the stored version is the one already in memory.
    if (!result?.data) continue;
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(path.join(DATA_DIR, file), result.data, { mode: 0o600 });
    if (result.etag) etags.set(file, result.etag);
    if (file === 'panel-db.json') hasPersistedOwner = dbJsonHasOwnerPassword(result.data);
    changed = true;
  }
  if (changed) reloadStoreFromDisk();
  loaded = true;
}

async function syncState() {
  if (syncing) return syncing;
  if (pendingWrites.size > 0) void flushWrites();
  // Memory is newer than Blobs while a write is on its way, and state must not be
  // swapped underneath a request that is already running.
  if (loaded && (activeRequests > 0 || flushing)) return;
  syncing = loadState().finally(() => {
    syncing = null;
  });
  return syncing;
}

function flushWrites(): Promise<void> {
  flushing ??= (async () => {
    // Let all synchronous saves of the current request collapse into one upload.
    await new Promise((resolve) => setImmediate(resolve));
    while (blobs && pendingWrites.size > 0) {
      const [file, payload] = pendingWrites.entries().next().value!;
      pendingWrites.delete(file);
      try {
        const { etag } = await blobs.set(file, payload);
        if (etag) etags.set(file, etag);
      } catch (err) {
        console.error(`Failed to persist ${file}, retrying on the next request:`, err);
        if (!pendingWrites.has(file)) pendingWrites.set(file, payload);
        return;
      }
    }
  })().finally(() => {
    flushing = null;
  });
  return flushing;
}

setPersistHook((file, payload) => {
  if (!blobs) return;
  if (file === 'panel-db.json') {
    const hasOwner = dbJsonHasOwnerPassword(payload);
    if (hasPersistedOwner && !hasOwner) {
      console.error('Refused to overwrite a configured owner account with an empty database');
      return;
    }
    hasPersistedOwner = hasOwner;
  }
  pendingWrites.set(file, payload);
  const task = flushWrites();
  try {
    getContext().waitUntil(task);
  } catch {
    // Outside of a request; the shutdown hook flushes what is left.
  }
});

async function handleRequest(req: IncomingMessage, res: ServerResponse) {
  try {
    await syncState();
  } catch (err) {
    console.error('Failed to load panel state from Netlify Blobs:', err);
    // Without the stored state the panel would look brand new and offer to create
    // an owner again, so refuse the request instead.
    if (!loaded) {
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.setHeader('Retry-After', '5');
      res.end(JSON.stringify({ error: 'Хранилище данных временно недоступно. Повторите через несколько секунд.' }));
      return;
    }
  }
  activeRequests++;
  res.once('close', () => {
    activeRequests--;
  });
  app(req, res);
}

onShutdown(async ({ drained }) => {
  await drained;
  await flushing;
  if (pendingWrites.size > 0) await flushWrites();
});

export default createServer((req, res) => void handleRequest(req, res));

export const config: Config = {
  path: ['/api/*', '/sub/*', '/redeem/*', '/status'],
  includedFiles: ['../../vps-deploy/**'],
  // State lives in memory, so two instances side by side would overwrite each other.
  scale: { max: 1 },
};
