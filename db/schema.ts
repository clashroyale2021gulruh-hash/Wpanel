import { pgTable, text, timestamp } from "drizzle-orm/pg-core";

/** Whole panel document (admins, users, servers, settings). One row. */
export const panelState = pgTable("panel_state", {
  id: text().primaryKey(),
  payload: text().notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).defaultNow().notNull(),
});

/** Active login sessions, keyed by the hash of the session token. */
export const panelSessions = pgTable("panel_sessions", {
  tokenHash: text("token_hash").primaryKey(),
  payload: text().notNull(),
  expiresAt: timestamp("expires_at", { withTimezone: true }).notNull(),
});

/** Stable AES key used when ENCRYPTION_KEY is not set on the site. */
export const panelSecrets = pgTable("panel_secrets", {
  id: text().primaryKey(),
  value: text().notNull(),
});
