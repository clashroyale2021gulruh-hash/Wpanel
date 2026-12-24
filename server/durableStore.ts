/**
 * Durable panel storage on Netlify Database (Postgres).
 * Blobs is not used: owner accounts and sessions must survive cold starts
 * and be readable immediately after a write.
 */
import { eq } from "drizzle-orm";
import { db } from "../db/index.js";
import { panelSecrets, panelSessions, panelState } from "../db/schema.js";

const STATE_ID = "panel";
const KEY_ID = "encryption-key";

export interface DurableSessionRow {
  tokenHash: string;
  payload: string;
  expiresAt: Date;
}

let available: boolean | null = null;
let lastError = "";

export function durableStoreError(): string {
  return lastError;
}

export async function durableStoreReady(): Promise<boolean> {
  if (available === true) return true;
  if (available === false && !process.env.NETLIFY_DB_URL && !process.env.NETLIFY) {
    return false;
  }
  try {
    await db.select({ id: panelState.id }).from(panelState).limit(1);
    available = true;
    lastError = "";
    return true;
  } catch (err) {
    available = false;
    lastError = err instanceof Error ? err.message : String(err);
    return false;
  }
}

export function markDurableUnavailable(err: unknown) {
  available = false;
  lastError = err instanceof Error ? err.message : String(err);
}

export async function readPanelPayload(): Promise<string | null> {
  const rows = await db
    .select({ payload: panelState.payload })
    .from(panelState)
    .where(eq(panelState.id, STATE_ID))
    .limit(1);
  return rows[0]?.payload ?? null;
}

export async function writePanelPayload(payload: string): Promise<void> {
  const now = new Date();
  await db
    .insert(panelState)
    .values({ id: STATE_ID, payload, updatedAt: now })
    .onConflictDoUpdate({
      target: panelState.id,
      set: { payload, updatedAt: now },
    });
}

export async function readSessions(): Promise<DurableSessionRow[]> {
  const now = new Date();
  const rows = await db.select().from(panelSessions);
  return rows.filter((row) => row.expiresAt.getTime() > now.getTime());
}

export async function replaceSessions(rows: DurableSessionRow[]): Promise<void> {
  await db.delete(panelSessions);
  if (rows.length === 0) return;
  await db.insert(panelSessions).values(
    rows.map((row) => ({
      tokenHash: row.tokenHash,
      payload: row.payload,
      expiresAt: row.expiresAt,
    }))
  );
}

export async function readEncryptionKey(): Promise<string | null> {
  const rows = await db
    .select({ value: panelSecrets.value })
    .from(panelSecrets)
    .where(eq(panelSecrets.id, KEY_ID))
    .limit(1);
  return rows[0]?.value ?? null;
}

export async function writeEncryptionKeyIfMissing(value: string): Promise<string> {
  await db.insert(panelSecrets).values({ id: KEY_ID, value }).onConflictDoNothing();
  return (await readEncryptionKey()) || value;
}
