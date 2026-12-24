import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import type { BackupRecord, BackupRemoteStatus, BackupRemoteTarget, BackupTrigger } from '../src/types.ts';
import {
  decryptBackupPayload,
  encryptBackupPayload,
  getBackupKeySource,
  isBackupEncryptionEnvConfigured,
  redactSecrets,
} from './crypto.ts';
import { sha256Hex, validateXrayConfig } from './xrayCore.ts';

export interface BackupArchivePayload {
  manifest: {
    version: 1;
    createdAt: string;
    trigger: BackupTrigger;
    serverIds: string[];
    serverConfigCount: number;
    dbSchemaVersion: number;
  };
  db: Record<string, unknown>;
  configs: Record<string, string>; // serverId -> JSON string
}

export function getBackupConfig() {
  const isServerless =
    process.env.NETLIFY === 'true' ||
    process.env.SERVERLESS === 'true' ||
    Boolean(process.env.AWS_LAMBDA_FUNCTION_NAME);
  const baseDataDir =
    process.env.PANEL_DATA_DIR?.trim() ||
    process.env.DATA_DIR?.trim() ||
    (isServerless ? path.join(os.tmpdir(), 'vpn-panel-data') : path.join(process.cwd(), 'data'));
  const dir = path.resolve(process.env.BACKUP_DIR?.trim() || path.join(baseDataDir, 'backups'));
  const retentionRaw = Number(process.env.BACKUP_RETENTION_COUNT || 14);
  const retentionCount = Number.isFinite(retentionRaw) && retentionRaw >= 1 ? Math.floor(retentionRaw) : 14;
  const scheduleRaw = Number(process.env.BACKUP_SCHEDULE_HOURS || 24);
  const scheduleHours = Number.isFinite(scheduleRaw) && scheduleRaw >= 1 ? Math.floor(scheduleRaw) : 24;
  const remoteRaw = (process.env.BACKUP_REMOTE_TYPE || 'none').trim().toLowerCase();
  const remoteTarget: BackupRemoteTarget =
    remoteRaw === 's3' ? 's3' : remoteRaw === 'sftp' ? 'sftp' : 'none';

  const s3Configured = Boolean(
    process.env.BACKUP_S3_ENDPOINT?.trim() &&
      process.env.BACKUP_S3_BUCKET?.trim() &&
      process.env.BACKUP_S3_ACCESS_KEY?.trim() &&
      process.env.BACKUP_S3_SECRET_KEY?.trim()
  );
  const sftpConfigured = Boolean(
    process.env.BACKUP_SFTP_HOST?.trim() &&
      process.env.BACKUP_SFTP_USER?.trim() &&
      process.env.BACKUP_SFTP_KEY_PATH?.trim()
  );

  return {
    dir,
    retentionCount,
    scheduleHours,
    remoteTarget,
    remoteConfigured: remoteTarget === 's3' ? s3Configured : remoteTarget === 'sftp' ? sftpConfigured : false,
    encryptionConfigured: isBackupEncryptionEnvConfigured(),
    encryptionSource: getBackupKeySource(),
  };
}

export function ensureBackupDir(dir = getBackupConfig().dir): string {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

/**
 * Strictly guards against path traversal when reading, downloading, or deleting backup files.
 */
export function resolveSafeBackupPath(fileName: string, dir = getBackupConfig().dir): string {
  const base = path.basename(fileName);
  if (!base || base !== fileName || !/^[a-zA-Z0-9._-]+\.enc$/.test(base)) {
    throw new Error('Invalid backup filename.');
  }
  const resolvedDir = path.resolve(dir);
  const resolvedTarget = path.resolve(resolvedDir, base);
  if (!resolvedTarget.startsWith(`${resolvedDir}${path.sep}`)) {
    throw new Error('Backup path outside allowed directory.');
  }
  return resolvedTarget;
}

export function createEncryptedBackupArchive(params: {
  trigger: BackupTrigger;
  dbSnapshot: Record<string, unknown>;
  serverConfigs: Record<string, string>;
  backupDir?: string;
  encryptionKeyOverride?: string;
}): { record: BackupRecord; filePath: string } {
  const cfg = getBackupConfig();
  const dir = ensureBackupDir(params.backupDir || cfg.dir);
  const nowIso = new Date().toISOString();
  const stamp = nowIso.replace(/[:.]/g, '-');
  const id = `bk-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`;
  const fileName = `xray-backup-${stamp}-${crypto.randomBytes(2).toString('hex')}.enc`;
  const filePath = resolveSafeBackupPath(fileName, dir);

  const payload: BackupArchivePayload = {
    manifest: {
      version: 1,
      createdAt: nowIso,
      trigger: params.trigger,
      serverIds: Object.keys(params.serverConfigs),
      serverConfigCount: Object.keys(params.serverConfigs).length,
      dbSchemaVersion: Number((params.dbSnapshot as { schemaVersion?: number }).schemaVersion || 4),
    },
    db: params.dbSnapshot,
    configs: params.serverConfigs,
  };

  const envelope = encryptBackupPayload(JSON.stringify(payload), params.encryptionKeyOverride);
  const buf = Buffer.from(envelope, 'utf8');
  const tmpPath = path.join(dir, `.${fileName}.tmp`);
  fs.writeFileSync(tmpPath, buf, { mode: 0o600 });
  fs.renameSync(tmpPath, filePath);

  const record: BackupRecord = {
    id,
    createdAt: nowIso,
    trigger: params.trigger,
    fileName,
    sizeBytes: buf.byteLength,
    sha256: sha256Hex(envelope),
    encrypted: true,
    includesDb: true,
    serverConfigCount: Object.keys(params.serverConfigs).length,
    remoteTarget: cfg.remoteTarget,
    remoteStatus: 'local_only',
    remoteError: null,
    status: 'ok',
    errorMessage: null,
  };

  return { record, filePath };
}

/**
 * Retains only the newest `retentionCount` backups, removing older local archive files safely.
 */
export function rotateBackups(
  records: BackupRecord[],
  retentionCount = getBackupConfig().retentionCount,
  backupDir = getBackupConfig().dir
): { kept: BackupRecord[]; deleted: BackupRecord[] } {
  const limit = Math.max(1, Math.floor(retentionCount));
  const sorted = [...records].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  const kept = sorted.slice(0, limit);
  const deleted = sorted.slice(limit);

  for (const old of deleted) {
    try {
      const target = resolveSafeBackupPath(old.fileName, backupDir);
      if (fs.existsSync(target)) fs.unlinkSync(target);
    } catch {
      // Ignore already-removed or invalid path during rotation
    }
  }
  return { kept, deleted };
}

export function decryptAndValidateBackup(params: {
  filePath: string;
  expectedSha256?: string;
  encryptionKeyOverride?: string;
}): {
  valid: boolean;
  archive?: BackupArchivePayload;
  errors: string[];
  validationMode: 'binary' | 'schema';
} {
  const errors: string[] = [];
  let validationMode: 'binary' | 'schema' = 'schema';

  let rawEnvelope: string;
  try {
    rawEnvelope = fs.readFileSync(params.filePath, 'utf8');
  } catch {
    return { valid: false, errors: ['Backup archive file could not be read.'], validationMode };
  }

  if (params.expectedSha256 && sha256Hex(rawEnvelope) !== params.expectedSha256) {
    return {
      valid: false,
      errors: ['Backup checksum mismatch (archive may be corrupted or modified).'],
      validationMode,
    };
  }

  let parsed: BackupArchivePayload;
  try {
    const plaintext = decryptBackupPayload(rawEnvelope, params.encryptionKeyOverride);
    parsed = JSON.parse(plaintext) as BackupArchivePayload;
  } catch {
    return {
      valid: false,
      errors: ['Failed to decrypt backup archive. Check BACKUP_ENCRYPTION_KEY / ENCRYPTION_KEY.'],
      validationMode,
    };
  }

  if (!parsed?.manifest || !parsed?.db || typeof parsed.db !== 'object' || !parsed?.configs) {
    return { valid: false, errors: ['Backup archive manifest or database snapshot is missing.'], validationMode };
  }

  if (!Array.isArray((parsed.db as { users?: unknown }).users)) {
    errors.push('Database snapshot is missing the users collection.');
  }

  for (const [serverId, cfgJson] of Object.entries(parsed.configs)) {
    try {
      const cfgObj = JSON.parse(cfgJson);
      const res = validateXrayConfig(cfgObj);
      validationMode = res.mode;
      if (!res.valid) {
        errors.push(`Server ${serverId} config invalid: ${res.errors.join('; ')}`);
      }
    } catch {
      errors.push(`Server ${serverId} config is not valid JSON.`);
    }
  }

  return { valid: errors.length === 0, archive: errors.length === 0 ? parsed : undefined, errors, validationMode };
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest();
}

async function uploadToS3Compatible(
  filePath: string,
  fileName: string
): Promise<{ status: BackupRemoteStatus; error: string | null }> {
  const endpointRaw = process.env.BACKUP_S3_ENDPOINT?.trim() || '';
  const bucket = process.env.BACKUP_S3_BUCKET?.trim() || '';
  const region = process.env.BACKUP_S3_REGION?.trim() || 'auto';
  const prefix = (process.env.BACKUP_S3_PREFIX || 'xray-panel-backups').replace(/^\/+|\/+$/g, '');
  const accessKey = process.env.BACKUP_S3_ACCESS_KEY?.trim() || '';
  const secretKey = process.env.BACKUP_S3_SECRET_KEY?.trim() || '';

  if (!endpointRaw || !bucket || !accessKey || !secretKey) {
    return { status: 'local_only', error: null };
  }

  try {
    const endpoint = new URL(endpointRaw);
    const objectKey = prefix ? `${prefix}/${fileName}` : fileName;
    const pathName = `${endpoint.pathname.replace(/\/+$/, '')}/${bucket}/${objectKey}`.replace(/\/{2,}/g, '/');
    const url = `${endpoint.origin}${pathName}`;
    const body = fs.readFileSync(filePath);
    const payloadHash = crypto.createHash('sha256').update(body).digest('hex');

    const now = new Date();
    const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
    const dateStamp = amzDate.slice(0, 8);
    const host = endpoint.host;

    const canonicalHeaders = `host:${host}\nx-amz-content-sha256:${payloadHash}\nx-amz-date:${amzDate}\n`;
    const signedHeaders = 'host;x-amz-content-sha256;x-amz-date';
    const canonicalRequest = ['PUT', pathName, '', canonicalHeaders, signedHeaders, payloadHash].join('\n');
    const credentialScope = `${dateStamp}/${region}/s3/aws4_request`;
    const stringToSign = [
      'AWS4-HMAC-SHA256',
      amzDate,
      credentialScope,
      crypto.createHash('sha256').update(canonicalRequest, 'utf8').digest('hex'),
    ].join('\n');

    const kDate = hmacSha256(`AWS4${secretKey}`, dateStamp);
    const kRegion = hmacSha256(kDate, region);
    const kService = hmacSha256(kRegion, 's3');
    const kSigning = hmacSha256(kService, 'aws4_request');
    const signature = crypto.createHmac('sha256', kSigning).update(stringToSign, 'utf8').digest('hex');
    const authHeader = `AWS4-HMAC-SHA256 Credential=${accessKey}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

    const res = await fetch(url, {
      method: 'PUT',
      headers: {
        Host: host,
        'x-amz-date': amzDate,
        'x-amz-content-sha256': payloadHash,
        Authorization: authHeader,
        'Content-Type': 'application/octet-stream',
      },
      body,
      signal: AbortSignal.timeout(20000),
    });

    if (!res.ok) {
      return { status: 'failed', error: redactSecrets(`S3 upload returned HTTP ${res.status}`) };
    }
    return { status: 'uploaded', error: null };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'S3 upload failed';
    return { status: 'failed', error: redactSecrets(msg).slice(0, 180) };
  }
}

function uploadViaSftp(
  filePath: string,
  fileName: string
): { status: BackupRemoteStatus; error: string | null } {
  const host = process.env.BACKUP_SFTP_HOST?.trim() || '';
  const portNum = Number(process.env.BACKUP_SFTP_PORT || 22);
  const port = Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535 ? String(portNum) : '22';
  const user = process.env.BACKUP_SFTP_USER?.trim() || '';
  const keyPath = process.env.BACKUP_SFTP_KEY_PATH?.trim() || '';
  const remoteDir = (process.env.BACKUP_SFTP_REMOTE_DIR || '/backups/xray-panel').replace(/\/+$/, '');

  if (!host || !user || !keyPath) {
    return { status: 'local_only', error: null };
  }
  if (/[\r\n\0"']/.test(remoteDir) || /[\r\n\0"']/.test(filePath) || /[\r\n\0]/.test(host) || /[\r\n\0]/.test(user)) {
    return { status: 'failed', error: 'Invalid SFTP path or host characters.' };
  }

  const batchFile = path.join(os.tmpdir(), `xray-sftp-${crypto.randomBytes(6).toString('hex')}.batch`);
  try {
    const safeRemoteName = path.basename(fileName).replace(/[^a-zA-Z0-9._-]/g, '');
    const remotePath = `${remoteDir}/${safeRemoteName}`;
    fs.writeFileSync(batchFile, `put "${filePath}" "${remotePath}"\n`, { mode: 0o600 });
    execFileSync(
      'sftp',
      ['-i', keyPath, '-P', port, '-o', 'StrictHostKeyChecking=accept-new', '-o', 'BatchMode=yes', '-b', batchFile, `${user}@${host}`],
      { timeout: 25000, stdio: ['ignore', 'pipe', 'pipe'] }
    );
    return { status: 'uploaded', error: null };
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'SFTP upload failed';
    return { status: 'failed', error: redactSecrets(msg).slice(0, 180) };
  } finally {
    try {
      if (fs.existsSync(batchFile)) fs.unlinkSync(batchFile);
    } catch {
      // Ignore temp cleanup error
    }
  }
}

export async function uploadBackupToRemoteTarget(
  filePath: string,
  fileName: string
): Promise<{ target: BackupRemoteTarget; status: BackupRemoteStatus; error: string | null }> {
  const cfg = getBackupConfig();
  if (cfg.remoteTarget === 's3') {
    const r = await uploadToS3Compatible(filePath, fileName);
    return { target: 's3', status: r.status, error: r.error };
  }
  if (cfg.remoteTarget === 'sftp') {
    const r = uploadViaSftp(filePath, fileName);
    return { target: 'sftp', status: r.status, error: r.error };
  }
  return { target: 'none', status: 'local_only', error: null };
}
