// Netlify Server entry: runs the existing Express API (server.ts) on Netlify.
// The local data directory lives in /tmp (the only writable path) and every
// write of the panel database / sessions is mirrored into Netlify Blobs so the
// state survives restarts, deploys and scale-to-zero.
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

const store = getStore({ name: 'panel-data', consistency: 'strong' });
const FILES = ['panel-db.json', 'sessions.json'] as const;

// Secrets at rest need a stable key across restarts. When ENCRYPTION_KEY is not
// configured, generate one once and keep it in Blobs.
if (!process.env.ENCRYPTION_KEY?.trim()) {
  let key = await store.get('encryption-key', { type: 'text' });
  if (!key) {
    key = crypto.randomBytes(32).toString('base64');
    await store.set('encryption-key', key, { onlyIfNew: true });
    key = (await store.get('encryption-key', { type: 'text' })) || key;
  }
  process.env.ENCRYPTION_KEY = key;
}

// Restore persisted state into the local data directory before the app loads it.
fs.mkdirSync(DATA_DIR, { recursive: true });
for (const file of FILES) {
  const content = await store.get(file, { type: 'text' });
  if (content) {
    fs.writeFileSync(path.join(DATA_DIR, file), content, { mode: 0o600 });
  }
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
    return Boolean((owner?.passwordHash && owner?.passwordSalt) || (parsed.admin?.passwordHash && parsed.admin?.passwordSalt));
  } catch {
    return false;
  }
}

let hasPersistedOwner = false;
try {
  const existing = fs.readFileSync(path.join(DATA_DIR, 'panel-db.json'), 'utf8');
  hasPersistedOwner = dbJsonHasOwnerPassword(existing);
} catch {
  hasPersistedOwner = false;
}

// Serialize uploads so the latest write always wins.
let queue: Promise<unknown> = Promise.resolve();
const { setPersistHook } = await import('../../server/store.ts');
setPersistHook((file, payload) => {
  if (file === 'panel-db.json') {
    const incomingHasPw = dbJsonHasOwnerPassword(payload);
    if (hasPersistedOwner && !incomingHasPw) return;
    if (incomingHasPw) hasPersistedOwner = true;
  }
  const task = queue.then(() => store.set(file, payload)).catch((err) => {
    console.error(`Failed to persist ${file}:`, err);
  });
  queue = task;
  try {
    getContext().waitUntil(task);
  } catch {
    // Outside of a request (e.g. during startup); the shutdown hook awaits the queue.
  }
});

onShutdown(async ({ drained }) => {
  await drained;
  await queue;
});

// Starts Express and listens on process.env.PORT.
await import('../../server.ts');

export const config: Config = {
  path: ['/api/*', '/sub/*', '/redeem/*', '/status'],
};
