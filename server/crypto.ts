import crypto from 'node:crypto';

const PREFIX = 'enc:v1:';
const ALGORITHM = 'aes-256-gcm';

let ephemeralFallbackKey: Buffer | null = null;
let warnedMissingKey = false;

export function isEncryptionEnvConfigured(): boolean {
  return Boolean(process.env.ENCRYPTION_KEY && process.env.ENCRYPTION_KEY.trim().length > 0);
}

function getKey(): Buffer {
  const envKey = process.env.ENCRYPTION_KEY?.trim();
  if (envKey) {
    return crypto.createHash('sha256').update(envKey, 'utf8').digest();
  }
  if (!ephemeralFallbackKey) {
    ephemeralFallbackKey = crypto.randomBytes(32);
    if (!warnedMissingKey) {
      warnedMissingKey = true;
      console.warn(
        '[security] ENCRYPTION_KEY is not set. Using an ephemeral in-memory key for this session. Set ENCRYPTION_KEY in .env for persistent encryption across restarts.'
      );
    }
  }
  return ephemeralFallbackKey;
}

export function isEncryptedValue(value: string | null | undefined): boolean {
  return typeof value === 'string' && value.startsWith(PREFIX);
}

export function encryptSecret(plaintext: string): string {
  if (!plaintext) return '';
  if (plaintext.startsWith(PREFIX)) return plaintext;
  const key = getKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${PREFIX}${iv.toString('base64url')}.${authTag.toString('base64url')}.${encrypted.toString('base64url')}`;
}

export function decryptSecret(stored: string | null | undefined): string {
  if (!stored) return '';
  if (!stored.startsWith(PREFIX)) {
    // Legacy plaintext migration support
    return stored;
  }
  try {
    const body = stored.slice(PREFIX.length);
    const [ivB64, tagB64, dataB64] = body.split('.');
    if (!ivB64 || !tagB64 || !dataB64) return '';
    const key = getKey();
    const iv = Buffer.from(ivB64, 'base64url');
    const authTag = Buffer.from(tagB64, 'base64url');
    const ciphertext = Buffer.from(dataB64, 'base64url');
    const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return decrypted.toString('utf8');
  } catch {
    // Key rotated or ephemeral key changed between restarts
    return '';
  }
}

export function maskSecret(value: string | null | undefined): string {
  if (!value) return 'Not set';
  if (value.startsWith(PREFIX)) {
    return 'Encrypted (AES-256-GCM)';
  }
  if (value.length <= 10) return '••••••••';
  return `${value.slice(0, 6)}••••••${value.slice(-4)}`;
}

export function generateStrongPassword(length = 18): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_';
  const bytes = crypto.randomBytes(length);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

const BACKUP_PREFIX = 'enc:bak:v1:';

export function getBackupKeySource(): 'BACKUP_ENCRYPTION_KEY' | 'ENCRYPTION_KEY' | 'ephemeral' {
  if (process.env.BACKUP_ENCRYPTION_KEY?.trim()) return 'BACKUP_ENCRYPTION_KEY';
  if (process.env.ENCRYPTION_KEY?.trim()) return 'ENCRYPTION_KEY';
  return 'ephemeral';
}

export function isBackupEncryptionEnvConfigured(): boolean {
  return getBackupKeySource() !== 'ephemeral';
}

function getBackupKey(overrideKey?: string): Buffer {
  if (overrideKey && overrideKey.trim().length > 0) {
    return crypto.createHash('sha256').update(overrideKey.trim(), 'utf8').digest();
  }
  const envBackupKey = process.env.BACKUP_ENCRYPTION_KEY?.trim();
  if (envBackupKey) {
    return crypto.createHash('sha256').update(envBackupKey, 'utf8').digest();
  }
  return getKey();
}

export function encryptBackupPayload(plaintext: string, overrideKey?: string): string {
  const key = getBackupKey(overrideKey);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${BACKUP_PREFIX}${iv.toString('base64url')}.${authTag.toString('base64url')}.${encrypted.toString('base64url')}`;
}

export function decryptBackupPayload(envelope: string, overrideKey?: string): string {
  if (!envelope || !envelope.startsWith(BACKUP_PREFIX)) {
    throw new Error('Invalid backup envelope format.');
  }
  const body = envelope.slice(BACKUP_PREFIX.length);
  const parts = body.split('.');
  if (parts.length !== 3) {
    throw new Error('Corrupted backup envelope structure.');
  }
  const [ivB64, tagB64, dataB64] = parts;
  const key = getBackupKey(overrideKey);
  const iv = Buffer.from(ivB64, 'base64url');
  const authTag = Buffer.from(tagB64, 'base64url');
  const ciphertext = Buffer.from(dataB64, 'base64url');
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv);
  decipher.setAuthTag(authTag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString('utf8');
}

/**
 * Redacts sensitive tokens, keys, passwords, and raw private keys before writing logs or alerts.
 */
export function redactSecrets(input: string): string {
  if (!input) return '';
  let out = String(input);
  const envSecrets = [
    process.env.ENCRYPTION_KEY,
    process.env.BACKUP_ENCRYPTION_KEY,
    process.env.SESSION_SECRET,
    process.env.ADMIN_PASSWORD,
    process.env.BACKUP_S3_SECRET_KEY,
    process.env.BACKUP_S3_ACCESS_KEY,
  ];
  for (const s of envSecrets) {
    if (s && s.trim().length >= 6) {
      out = out.split(s.trim()).join('[REDACTED]');
    }
  }
  out = out
    .replace(/enc:(?:bak:)?v1:[A-Za-z0-9_.-]+/g, '[ENCRYPTED_BLOB]')
    .replace(/("privateKey"\s*:\s*")[^"]+(")/gi, '$1[REDACTED]$2')
    .replace(/("password"\s*:\s*")[^"]+(")/gi, '$1[REDACTED]$2');
  return out;
}
