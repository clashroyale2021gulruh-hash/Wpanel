import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import express, { type NextFunction, type Request, type Response } from 'express';
import QRCode from 'qrcode';
import { z } from 'zod';
import type {
  AccessSquad,
  AdminAccount,
  AdminRole,
  BackupsOverview,
  BackupTrigger,
  ConfigBackup,
  ProtocolType,
  SafeSettings,
  TrafficResetStrategy,
  VpnUser,
} from './src/types.ts';
import {
  addAudit,
  appendLog,
  applyScheduledTrafficResets,
  authenticateAdmin,
  checkLoginRateLimit,
  clearFailedLogins,
  createSession,
  getAdminById,
  getAdminByUsername,
  getAdminUsername,
  getOrCreateSubscription,
  getOwnerAdmin,
  getPaths,
  getServerShareClient,
  hashPassword,
  isEnvPasswordConfigured,
  loadDb,
  needsAdminSetup,
  recordFailedLogin,
  replaceDbStateForRestore,
  removeSubscriptionDevice,
  resetSubscriptionDevices,
  revokeAllSessionsForAdmin,
  revokeSession,
  revokeUserSubscriptionToken,
  rotateServerShareCredentials,
  rotateUserSubscriptionToken,
  runServerHealthCheck,
  runTrafficSyncAndEnforcement,
  sampleCpuPercent,
  saveDb,
  serverToPanelSettings,
  serverToSsOptions,
  serverToSubTarget,
  serverToTrojanOptions,
  serverToVmessOptions,
  syncConfigForServer,
  toSafeAdmin,
  toSafeServer,
  toSubscriptionInfo,
  verifyPassword,
  verifySession,
  writeAppliedConfigFile,
  type StoredAdmin,
  type StoredServer,
} from './server/store.ts';
import { getLocalHostMetrics, probeTcpPort } from './server/serverProbe.ts';
import { registerSubscriptionDevice, resolveDeviceIdentity } from './server/deviceLimit.ts';
import {
  decryptSecret,
  encryptSecret,
  generateStrongPassword,
  isEncryptionEnvConfigured,
  maskSecret,
  redactSecrets,
} from './server/crypto.ts';
import {
  createEncryptedBackupArchive,
  decryptAndValidateBackup,
  getBackupConfig,
  resolveSafeBackupPath,
  rotateBackups,
  uploadBackupToRemoteTarget,
} from './server/backups.ts';
import {
  canAdminAccessServer,
  canAdminAccessUser,
  checkAdminLimitsForUserCreate,
  checkAdminLimitsForUserUpdate,
} from './server/policies.ts';
import {
  buildAllProtocolLinks,
  buildClashYaml,
  buildHappAddDeepLink,
  buildHappHeaders,
  buildHappRoutingDeepLink,
  buildHappSubscriptionBody,
  buildLinesBase64,
  buildSingboxJson,
  buildUserHysteria2Links,
  buildUserShadowsocksLinks,
  buildUserTrojanLinks,
  buildUserVlessLinks,
  buildUserVmessLinks,
  buildVlessSubscriptionBase64,
  type HappMetaOptions,
} from './server/subscriptions.ts';
import {
  buildHysteria2ServerYaml,
  buildXrayConfig,
  defaultRoutingSettings,
  defaultWarpSettings,
  detectXrayBinary,
  generateHysteriaPassword,
  generateRealityKeypair,
  generateShadowsocks2022Key,
  generateShortId,
  generateTrojanPassword,
  getUserStatus,
  isUserEligibleForConfig,
  sha256Hex,
  validateXrayConfig,
} from './server/xrayCore.ts';
import { renderPublicSubPage } from './server/subPage.ts';
import { buildVpsBundleZip, listVpsBundleFiles } from './server/vpsBundle.ts';

const PORT = Number(process.env.PORT || 3000);
const SESSION_COOKIE_NAME = 'xray_panel_session';

const app = express();
app.set('trust proxy', 1);
app.set('etag', false);
app.use(express.json({ limit: '1mb' }));

// Security headers (iframe-compatible: no X-Frame-Options)
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Prevent browser/proxy caching of dynamic API data (fixes stale lists after reload)
app.use('/api', (_req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  next();
});

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (!key) continue;
    try {
      result[key] = decodeURIComponent(val);
    } catch {
      result[key] = val;
    }
  }
  return result;
}

function getClientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.ip || req.socket.remoteAddress || 'unknown';
}

function getSessionTokenFromRequest(req: Request): string | null {
  const authHeader = req.headers.authorization;
  if (typeof authHeader === 'string' && authHeader.toLowerCase().startsWith('bearer ')) {
    const bearer = authHeader.slice(7).trim();
    if (bearer) return bearer;
  }
  const cookies = parseCookies(req.headers.cookie);
  return cookies[SESSION_COOKIE_NAME] || null;
}

function isHttpsRequest(req: Request): boolean {
  const xfProto = req.headers['x-forwarded-proto'];
  if (typeof xfProto === 'string' && xfProto.trim()) {
    return xfProto.split(',')[0].trim().toLowerCase() === 'https';
  }
  return req.secure || req.protocol === 'https';
}

function setSessionCookie(req: Request, res: Response, token: string, maxAgeSeconds: number) {
  const https = isHttpsRequest(req);
  const cookie = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    'Path=/',
    'HttpOnly',
    ...(https ? ['Secure', 'SameSite=None', 'Partitioned'] : ['SameSite=Lax']),
    `Max-Age=${maxAgeSeconds}`,
  ].join('; ');
  res.setHeader('Set-Cookie', cookie);
}

function clearSessionCookie(req: Request, res: Response) {
  const https = isHttpsRequest(req);
  const cookie = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    ...(https ? ['Secure', 'SameSite=None', 'Partitioned'] : ['SameSite=Lax']),
    'Max-Age=0',
  ].join('; ');
  res.setHeader('Set-Cookie', cookie);
}

function verifyCsrfProtection(req: Request, res: Response, next: NextFunction) {
  const method = req.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    next();
    return;
  }
  if (req.headers['x-requested-with'] === 'XrayPanel') {
    next();
    return;
  }
  const origin = req.headers.origin;
  const host = (req.headers['x-forwarded-host'] as string | undefined) || req.headers.host;
  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      if (originHost === host.split(',')[0].trim()) {
        next();
        return;
      }
    } catch {
      // Invalid origin URL
    }
  }
  res.status(403).json({ error: 'Cross-site request blocked. Missing required request header.' });
}

interface AuthedRequest extends Request {
  adminRecord?: StoredAdmin;
  adminAccount?: AdminAccount;
  adminUser?: string;
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const token = getSessionTokenFromRequest(req);
  const session = verifySession(token);
  if (!session) {
    res.status(401).json({ error: 'Требуется вход в панель.' });
    return;
  }
  const admin = getAdminById(session.adminId);
  if (!admin || !admin.enabled) {
    res.status(401).json({ error: 'Сессия истекла или аккаунт отключён.' });
    return;
  }
  req.adminRecord = admin;
  req.adminAccount = toSafeAdmin(admin);
  req.adminUser = admin.username;

  // Enforce forced password change on first login (never trap env-managed owner)
  const effectiveMustChange = admin.mustChangePassword && !(admin.role === 'owner' && isEnvPasswordConfigured());
  if (
    effectiveMustChange &&
    req.path !== '/auth/change-password' &&
    req.path !== '/auth/status' &&
    req.path !== '/auth/logout'
  ) {
    res.status(403).json({
      error: 'Необходимо сменить временный пароль перед работой с панелью.',
      code: 'MUST_CHANGE_PASSWORD',
    });
    return;
  }
  next();
}

function requireOwner(req: AuthedRequest, res: Response, next: NextFunction) {
  if (req.adminRecord?.role !== 'owner') {
    res.status(403).json({ error: 'Owner permission required for this action.' });
    return;
  }
  next();
}

function resolvePublicBaseUrl(req: Request): string {
  const db = loadDb();
  if (db.settings.panelPublicUrl && db.settings.panelPublicUrl.trim()) {
    return db.settings.panelPublicUrl.trim().replace(/\/+$/, '');
  }
  if (process.env.APP_URL && process.env.APP_URL.startsWith('http')) {
    return process.env.APP_URL.replace(/\/+$/, '');
  }
  const proto = ((req.headers['x-forwarded-proto'] as string | undefined) || req.protocol || 'https').split(',')[0].trim();
  const host = ((req.headers['x-forwarded-host'] as string | undefined) || req.headers.host || `localhost:${PORT}`).split(',')[0].trim();
  return `${proto}://${host}`;
}

function toSafeSettings(): SafeSettings {
  const db = loadDb();
  const s = db.settings;
  const paths = getPaths();
  const { privateKey, warp, ...rest } = s;
  const safeWarp = {
    ...defaultWarpSettings(),
    ...(warp || {}),
    privateKey: '',
  };
  return {
    ...rest,
    routing: {
      ...defaultRoutingSettings(),
      ...(s.routing || {}),
      customRules: Array.isArray(s.routing?.customRules) ? s.routing.customRules : [],
    },
    warp: safeWarp,
    hasWarpPrivateKey: Boolean(warp?.privateKey?.trim()),
    hasPrivateKey: Boolean(privateKey),
    privateKeyPreview: maskSecret(privateKey),
    xrayBinaryAvailable: detectXrayBinary().available,
    configPath: paths.configPath,
    backupDir: paths.backupDir,
    encryptionEnvConfigured: isEncryptionEnvConfigured(),
  };
}

function serializeUserWithStatus(u: VpnUser, baseUrl: string) {
  const db = loadDb();
  const owner = db.admins.find((a) => a.id === u.ownerAdminId);
  const sub = getOrCreateSubscription(u);
  return {
    ...u,
    ownerUsername: owner?.username || 'admin',
    status: getUserStatus(u),
    usedBytes: u.uploadBytes + u.downloadBytes,
    subscription: toSubscriptionInfo(sub, u, baseUrl),
  };
}

function getActiveCountByServer(excludeUserId?: string): Map<string, number> {
  const db = loadDb();
  const now = new Date();
  const counts = new Map<string, number>();
  for (const srv of db.servers) counts.set(srv.id, 0);
  for (const u of db.users) {
    if (excludeUserId && u.id === excludeUserId) continue;
    if (!isUserEligibleForConfig(u, now)) continue;
    for (const sid of u.allowedServerIds) {
      counts.set(sid, (counts.get(sid) || 0) + 1);
    }
  }
  return counts;
}

function getServerMap(): Map<string, StoredServer> {
  const db = loadDb();
  return new Map(db.servers.map((s) => [s.id, s]));
}

function getPrimaryServer(): StoredServer | undefined {
  const db = loadDb();
  return db.servers.find((s) => s.isPrimary) || db.servers[0];
}

function auditActor(req: AuthedRequest) {
  return {
    actor: req.adminUser || 'admin',
    actorAdminId: req.adminRecord?.id || null,
    actorRole: (req.adminRecord?.role || 'admin') as AdminRole,
    ip: getClientIp(req),
  };
}

function syncAffectedServers(serverIds: string[], req: AuthedRequest) {
  const db = loadDb();
  const actor = auditActor(req);
  const uniqueIds = Array.from(new Set(serverIds));
  for (const sid of uniqueIds) {
    const srv = db.servers.find((s) => s.id === sid);
    if (srv && srv.enabled) {
      syncConfigForServer(srv, actor.actor, actor.actorAdminId, actor.actorRole, actor.ip);
    }
  }
}

// =========================================================================
// Validation Schemas
// =========================================================================

const setupPasswordSchema = z.object({
  username: z.string().trim().min(2).max(32).regex(/^[a-zA-Z0-9._-]+$/).optional(),
  password: z.string().min(8, 'Password must be at least 8 characters').max(128),
});

const loginSchema = z.object({
  username: z.string().trim().max(64).optional(),
  password: z.string().min(1, 'Password is required').max(128),
});

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1).max(128).optional(),
  newPassword: z.string().min(8, 'New password must be at least 8 characters').max(128),
});

const protocolEnum = z.enum(['vless-reality', 'vmess', 'trojan', 'shadowsocks', 'hysteria2']);
const resetStrategyEnum = z.enum(['no_reset', 'day', 'week', 'month']);

const createAdminSchema = z.object({
  username: z.string().trim().min(2).max(32).regex(/^[a-zA-Z0-9._-]+$/),
  role: z.enum(['owner', 'admin']).optional(),
  password: z.string().min(8).max(128).optional(),
  generatePassword: z.boolean().optional(),
  enabled: z.boolean().optional(),
  mustChangePassword: z.boolean().optional(),
  canManageAllUsers: z.boolean().optional(),
  maxUsers: z.union([z.number().int().min(0).max(100000), z.null()]).optional(),
  maxTotalTrafficGb: z.union([z.number().positive().max(1000000), z.null()]).optional(),
  allowedServerIds: z.array(z.string().min(1)).optional(),
  allowedProtocols: z.array(protocolEnum).min(1).optional(),
});

const updateAdminSchema = z.object({
  enabled: z.boolean().optional(),
  mustChangePassword: z.boolean().optional(),
  canManageAllUsers: z.boolean().optional(),
  password: z.string().min(8).max(128).optional(),
  generatePassword: z.boolean().optional(),
  maxUsers: z.union([z.number().int().min(0).max(100000), z.null()]).optional(),
  maxTotalTrafficGb: z.union([z.number().positive().max(1000000), z.null()]).optional(),
  allowedServerIds: z.array(z.string().min(1)).optional(),
  allowedProtocols: z.array(protocolEnum).min(1).optional(),
});

const createServerSchema = z.object({
  name: z.string().trim().min(2).max(64),
  address: z.string().trim().min(1).max(255),
  country: z.string().trim().min(2).max(8),
  port: z.number().int().min(1).max(65535),
  endpointUrl: z.string().trim().max(255).optional(),
  credentials: z.string().max(1024).optional(),
  sni: z.string().trim().min(1).max(255),
  serverNames: z.array(z.string().trim().min(1).max(255)).optional(),
  dest: z.string().trim().max(260).optional(),
  fingerprint: z.enum(['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', 'random']).optional(),
  flow: z.enum(['xtls-rprx-vision', '']).optional(),
  networkType: z.enum(['tcp', 'grpc', 'ws']).optional(),
  shortIds: z.array(z.string().trim().regex(/^[0-9a-f]{0,16}$/i)).min(1).max(8).optional(),
  maxUsers: z.union([z.number().int().min(1).max(100000), z.null()]).optional(),
  maxMonthlyTrafficGb: z.union([z.number().positive().max(10000000), z.null()]).optional(),
  enabled: z.boolean().optional(),
  ssEnabled: z.boolean().optional(),
  ssPort: z.number().int().min(1).max(65535).optional(),
  ssCipher: z
    .enum(['2022-blake3-aes-256-gcm', '2022-blake3-aes-128-gcm', '2022-blake3-chacha20-poly1305'])
    .optional(),
  hy2Enabled: z.boolean().optional(),
  hy2Port: z.number().int().min(1).max(65535).optional(),
  hy2Sni: z.string().trim().min(1).max(255).optional(),
  hy2Insecure: z.boolean().optional(),
  hy2ObfsPassword: z.string().max(128).optional(),
  vmessEnabled: z.boolean().optional(),
  vmessPort: z.number().int().min(1).max(65535).optional(),
  vmessNetwork: z.enum(['ws', 'tcp']).optional(),
  vmessSecurity: z.enum(['auto', 'aes-128-gcm', 'chacha20-poly1305', 'none']).optional(),
  vmessPath: z.string().trim().min(1).max(128).optional(),
  vmessHost: z.string().trim().max(255).optional(),
  vmessTls: z.boolean().optional(),
  trojanEnabled: z.boolean().optional(),
  trojanPort: z.number().int().min(1).max(65535).optional(),
  trojanSni: z.string().trim().max(255).optional(),
  trojanAllowInsecure: z.boolean().optional(),
  diskPercent: z.number().min(0).max(100).optional(),
  tlsCertExpiresAt: z.union([z.string().min(4).max(64), z.null()]).optional(),
  realityKeyExpiresAt: z.union([z.string().min(4).max(64), z.null()]).optional(),
});

const updateServerSchema = createServerSchema.partial();

const createUserSchema = z.object({
  name: z
    .string()
    .trim()
    .min(2, 'Name must be at least 2 characters')
    .max(48, 'Name must be 48 characters or fewer')
    .regex(/^[a-zA-Z0-9._-]+$/, 'Use letters, numbers, dots, underscores, or hyphens'),
  trafficLimitGb: z.union([z.number().positive().max(100000), z.null()]).optional(),
  expiresAt: z.union([z.string().regex(/^\d{4}-\d{2}-\d{2}$/), z.literal(''), z.null()]).optional(),
  notes: z.string().max(400).optional(),
  enabled: z.boolean().optional(),
  allowedServerIds: z.array(z.string().min(1)).optional(),
  protocol: protocolEnum.optional(),
  maxDevices: z.union([z.number().int().min(1).max(100), z.null()]).optional(),
  onHold: z.boolean().optional(),
  onHoldDays: z.union([z.number().int().min(1).max(3650), z.null()]).optional(),
  trafficResetStrategy: resetStrategyEnum.optional(),
  squadIds: z.array(z.string().min(1)).max(20).optional(),
});

const updateUserSchema = z.object({
  name: z.string().trim().min(2).max(48).regex(/^[a-zA-Z0-9._-]+$/).optional(),
  trafficLimitGb: z.union([z.number().positive().max(100000), z.null()]).optional(),
  expiresAt: z.union([z.string().regex(/^\d{4}-\d{2}-\d{2}$/), z.literal(''), z.null()]).optional(),
  notes: z.string().max(400).optional(),
  enabled: z.boolean().optional(),
  resetTraffic: z.boolean().optional(),
  regenerateUuid: z.boolean().optional(),
  allowedServerIds: z.array(z.string().min(1)).optional(),
  protocol: protocolEnum.optional(),
  maxDevices: z.union([z.number().int().min(1).max(100), z.null()]).optional(),
  onHold: z.boolean().optional(),
  onHoldDays: z.union([z.number().int().min(1).max(3650), z.null()]).optional(),
  trafficResetStrategy: resetStrategyEnum.optional(),
  squadIds: z.array(z.string().min(1)).max(20).optional(),
});

const bulkUserSchema = z.object({
  userIds: z.array(z.string().min(1)).min(1).max(200),
  action: z.enum(['disable', 'enable', 'extend_expiry', 'reset_traffic']),
  days: z.number().int().min(1).max(3650).optional(),
});

const updateSettingsSchema = z.object({
  serverAddress: z.string().trim().min(1).max(255).optional(),
  port: z.number().int().min(1).max(65535).optional(),
  sni: z.string().trim().min(1).max(255).optional(),
  serverNames: z.array(z.string().trim().min(1).max(255)).min(1).max(16).optional(),
  dest: z.string().trim().min(3).max(260).optional(),
  fingerprint: z.enum(['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', 'random']).optional(),
  flow: z.enum(['xtls-rprx-vision', '']).optional(),
  networkType: z.enum(['tcp', 'grpc', 'ws']).optional(),
  shortIds: z.array(z.string().trim().regex(/^[0-9a-f]{0,16}$/i)).min(1).max(8).optional(),
  statsApiPort: z.number().int().min(1024).max(65535).optional(),
  statsIntervalSeconds: z.number().int().min(30).max(3600).optional(),
  panelPublicUrl: z
    .string()
    .trim()
    .max(255)
    .refine((v) => v === '' || /^https?:\/\/.+/i.test(v), 'Public URL must start with http:// or https://')
    .optional(),
  xrayLogLevel: z.enum(['debug', 'info', 'warning', 'error', 'none']).optional(),
  subProfileTitle: z.string().trim().min(1).max(25).optional(),
  subUpdateIntervalHours: z.number().int().min(1).max(168).optional(),
  subSupportUrl: z
    .string()
    .trim()
    .max(255)
    .refine((v) => v === '' || /^https?:\/\/.+/i.test(v), 'Support URL must start with http:// or https://')
    .optional(),
  subWebPageUrl: z
    .string()
    .trim()
    .max(255)
    .refine((v) => v === '' || /^https?:\/\/.+/i.test(v), 'Web page URL must start with http:// or https://')
    .optional(),
  subAnnounceText: z.string().max(240).optional(),
  happRoutingPreset: z.enum(['balanced-ru', 'global-proxy', 'privacy-strict']).optional(),
  happEnableFragment: z.boolean().optional(),
  subRemarkTemplate: z.string().max(120).optional(),
  routing: z
    .object({
      blockBitTorrent: z.boolean(),
      blockPrivateIp: z.boolean(),
      blockAds: z.boolean(),
      blockQuic: z.boolean(),
      directRu: z.boolean(),
      customRules: z
        .array(
          z.object({
            id: z.string().min(1).max(64),
            enabled: z.boolean(),
            name: z.string().trim().min(1).max(64),
            matchType: z.enum(['domain', 'ip', 'protocol']),
            values: z.array(z.string().trim().min(1).max(128)).max(50),
            outboundTag: z.enum(['direct', 'block', 'warp']),
          })
        )
        .max(50),
    })
    .optional(),
  warp: z
    .object({
      enabled: z.boolean(),
      endpoint: z.string().trim().max(128),
      privateKey: z.string().trim().max(128).optional(),
      publicKey: z.string().trim().max(128),
      addresses: z.array(z.string().trim().min(1).max(64)).max(6),
      mtu: z.number().int().min(1000).max(1500),
    })
    .optional(),
});

const squadSchema = z.object({
  name: z.string().trim().min(2).max(64),
  description: z.string().trim().max(240).optional(),
  serverIds: z.array(z.string().min(1)).max(100),
  protocols: z.array(protocolEnum).min(1).max(5),
  defaultTrafficLimitGb: z.union([z.number().positive().max(100000), z.null()]).optional(),
  defaultMaxDevices: z.union([z.number().int().min(1).max(100), z.null()]).optional(),
  defaultResetStrategy: resetStrategyEnum.optional(),
  defaultOnHoldDays: z.union([z.number().int().min(1).max(3650), z.null()]).optional(),
});

// Initialize store on boot
loadDb();

// Reliability Helpers: Encrypted Backups
// =========================================================================

function buildServerConfigsSnapshot(now = new Date()): Record<string, string> {
  const db = loadDb();
  const configs: Record<string, string> = {};
  for (const srv of db.servers) {
    const existing = db.appliedConfigByServer[srv.id] || (srv.isPrimary ? db.appliedConfigJson : null);
    if (existing) {
      configs[srv.id] = existing;
      continue;
    }
    const eligibleUsers = db.users.filter(
      (u) => u.allowedServerIds.includes(srv.id) && isUserEligibleForConfig(u, now)
    );
    const cfgUsers = srv.shareEnabled ? [...eligibleUsers, getServerShareClient(srv)] : eligibleUsers;
    configs[srv.id] = JSON.stringify(
      buildXrayConfig(
        cfgUsers,
        serverToPanelSettings(srv, db.settings),
        now,
        serverToSsOptions(srv),
        serverToVmessOptions(srv),
        serverToTrojanOptions(srv)
      ),
      null,
      2
    );
  }
  return configs;
}

async function performFullEncryptedBackup(
  trigger: BackupTrigger,
  actor: { actor: string; actorAdminId: string | null; actorRole: AdminRole | 'system'; ip: string }
) {
  const db = loadDb();
  const cfg = getBackupConfig();
  const now = new Date();
  const serverConfigs = buildServerConfigsSnapshot(now);
  const { fullBackups: _omitFullBackups, ...dbSnapshot } = db;

  try {
    const { record, filePath } = createEncryptedBackupArchive({
      trigger,
      dbSnapshot: dbSnapshot as unknown as Record<string, unknown>,
      serverConfigs,
    });

    const uploadRes = await uploadBackupToRemoteTarget(filePath, record.fileName);
    record.remoteTarget = uploadRes.target;
    record.remoteStatus = uploadRes.status;
    record.remoteError = uploadRes.error;

    const { kept, deleted } = rotateBackups([record, ...db.fullBackups], cfg.retentionCount, cfg.dir);
    db.fullBackups = kept;
    saveDb();

    appendLog(
      uploadRes.status === 'failed' ? 'warning' : 'info',
      'backup',
      `Created encrypted ${trigger} backup ${record.fileName} (${record.serverConfigCount} server config(s), remote: ${record.remoteStatus}${deleted.length > 0 ? `, rotated ${deleted.length}` : ''})`
    );
    addAudit({
      ...actor,
      action: trigger === 'pre_restore' ? 'backup.pre_restore_created' : 'backup.created',
      target: record.fileName,
      objectType: 'backup_archive',
      objectId: record.id,
      detail: `Encrypted (${cfg.encryptionSource}) · ${record.serverConfigCount} config(s) · remote=${record.remoteStatus} · rotated=${deleted.length}`,
      outcome: uploadRes.status === 'failed' ? 'warning' : 'success',
    });

    return { ok: true as const, record, rotatedCount: deleted.length };
  } catch (err) {
    const safeMsg = redactSecrets(err instanceof Error ? err.message : 'Backup creation failed');
    appendLog('error', 'backup', `Backup failed (${trigger}): ${safeMsg}`);
    addAudit({
      ...actor,
      action: 'backup.failed',
      target: trigger,
      objectType: 'backup_archive',
      objectId: trigger,
      detail: safeMsg,
      outcome: 'failure',
    });
    return { ok: false as const, error: safeMsg };
  }
}

// Periodic background task: sync stats per server & enforce limits/expiry
let schedulerTimer: NodeJS.Timeout | null = null;
function startBackgroundScheduler() {
  if (schedulerTimer) clearInterval(schedulerTimer);
  const db = loadDb();
  const intervalMs = Math.max(30, db.settings.statsIntervalSeconds || 180) * 1000;
  schedulerTimer = setInterval(() => {
    try {
      runTrafficSyncAndEnforcement('scheduler', '127.0.0.1');
    } catch (err) {
      console.error('Background stats/expiry task failed:', redactSecrets(String(err)));
    }
  }, intervalMs);
}
// Long-running timers are skipped on hosted API-only mode (Netlify Server scales to zero)
if (!process.env.PANEL_API_ONLY) startBackgroundScheduler();

// Scheduled daily encrypted backup (skips immediate boot duplicate if recent backup exists)
let backupTimer: NodeJS.Timeout | null = null;
function startBackupScheduler() {
  if (backupTimer) clearInterval(backupTimer);
  const cfg = getBackupConfig();
  const intervalMs = cfg.scheduleHours * 3600 * 1000;
  backupTimer = setInterval(() => {
    const db = loadDb();
    const latest = db.fullBackups.find((b) => b.status === 'ok');
    const ageMs = latest ? Date.now() - Date.parse(latest.createdAt) : Number.POSITIVE_INFINITY;
    if (ageMs >= intervalMs * 0.9) {
      void performFullEncryptedBackup('scheduled', {
        actor: 'scheduler',
        actorAdminId: null,
        actorRole: 'system',
        ip: '127.0.0.1',
      });
    }
  }, Math.min(intervalMs, 3600 * 1000));
}
if (!process.env.PANEL_API_ONLY) startBackupScheduler();

// =========================================================================
// Public Routes (Auth Status, Setup, Login, Subscription Feed)
// =========================================================================

app.get('/api/auth/status', (req, res) => {
  const token = getSessionTokenFromRequest(req);
  const session = verifySession(token);
  const admin = session ? getAdminById(session.adminId) : undefined;
  const safe = admin ? toSafeAdmin(admin) : undefined;
  const envManaged = isEnvPasswordConfigured();
  const mustChangePassword = Boolean(
    safe?.mustChangePassword && !(safe.role === 'owner' && envManaged)
  );
  res.json({
    needsSetup: needsAdminSetup(),
    authenticated: Boolean(admin && admin.enabled),
    envManaged,
    adminId: safe?.id,
    adminUsername: safe?.username || getAdminUsername(),
    role: safe?.role,
    mustChangePassword,
    canManageAllUsers: safe?.canManageAllUsers || false,
    limits: safe?.limits,
    encryptionEnvConfigured: isEncryptionEnvConfigured(),
  });
});

app.post('/api/auth/setup', verifyCsrfProtection, (req, res) => {
  const ip = getClientIp(req);
  if (!needsAdminSetup()) {
    res.status(409).json({ error: 'Аккаунт владельца уже настроен.' });
    return;
  }
  const parsed = setupPasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Проверьте логин (латиница/цифры, 2–32 символа) и пароль (минимум 8 символов).' });
    return;
  }

  const db = loadDb();
  const owner = getOwnerAdmin();
  const { hash, salt } = hashPassword(parsed.data.password);
  const username = parsed.data.username || owner.username || 'admin';
  owner.username = username;
  owner.passwordHash = hash;
  owner.passwordSalt = salt;
  owner.mustChangePassword = false;
  owner.updatedAt = new Date().toISOString();
  db.admin = { username, passwordHash: hash, passwordSalt: salt, updatedAt: owner.updatedAt };
  saveDb();

  const { token, maxAgeSeconds } = createSession(owner, ip);
  setSessionCookie(req, res, token, maxAgeSeconds);
  addAudit({
    actor: username,
    actorAdminId: owner.id,
    actorRole: 'owner',
    action: 'auth.setup',
    target: username,
    objectType: 'admin',
    objectId: owner.id,
    detail: 'Initial owner password claimed and stored with scrypt hash',
    ip,
    outcome: 'success',
  });

  res.status(201).json({
    authenticated: true,
    needsSetup: false,
    adminUsername: username,
    role: 'owner',
    token,
  });
});

app.post('/api/auth/login', verifyCsrfProtection, (req, res) => {
  const ip = getClientIp(req);
  const rate = checkLoginRateLimit(ip);
  if (!rate.allowed) {
    res.setHeader('Retry-After', String(rate.retryAfterSeconds));
    addAudit({
      actor: 'anonymous',
      actorAdminId: null,
      actorRole: 'anonymous',
      action: 'auth.rate_limited',
      target: String(req.body?.username || 'admin'),
      objectType: 'auth',
      objectId: ip,
      detail: `Blocked login attempt after repeated failures (retry in ${rate.retryAfterSeconds}s)`,
      ip,
      outcome: 'warning',
    });
    res.status(429).json({
      error: `Слишком много неудачных попыток. Повторите через ${rate.retryAfterSeconds} сек.`,
      retryAfterSeconds: rate.retryAfterSeconds,
    });
    return;
  }

  if (needsAdminSetup()) {
    res.status(409).json({ error: 'Сначала создайте аккаунт владельца.' });
    return;
  }

  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Введите пароль.' });
    return;
  }

  const matchedAdmin = authenticateAdmin(parsed.data.username, parsed.data.password);
  if (!matchedAdmin) {
    recordFailedLogin(ip);
    addAudit({
      actor: parsed.data.username || 'anonymous',
      actorAdminId: null,
      actorRole: 'anonymous',
      action: 'auth.login_failed',
      target: parsed.data.username || 'admin',
      objectType: 'auth',
      objectId: ip,
      detail: 'Invalid credentials or disabled admin account',
      ip,
      outcome: 'failure',
    });
    res.status(401).json({ error: 'Неверный логин или пароль (либо аккаунт отключён).' });
    return;
  }

  clearFailedLogins(ip);
  const { token, maxAgeSeconds } = createSession(matchedAdmin, ip);
  setSessionCookie(req, res, token, maxAgeSeconds);
  const safe = toSafeAdmin(matchedAdmin);
  const envManaged = isEnvPasswordConfigured();
  const mustChangePassword = Boolean(
    safe.mustChangePassword && !(safe.role === 'owner' && envManaged)
  );
  addAudit({
    actor: matchedAdmin.username,
    actorAdminId: matchedAdmin.id,
    actorRole: matchedAdmin.role,
    action: 'auth.login',
    target: matchedAdmin.username,
    objectType: 'admin',
    objectId: matchedAdmin.id,
    detail: mustChangePassword ? 'Login succeeded (password change required)' : 'Admin session created',
    ip,
    outcome: 'success',
  });

  res.json({
    authenticated: true,
    adminId: safe.id,
    adminUsername: safe.username,
    role: safe.role,
    mustChangePassword,
    canManageAllUsers: safe.canManageAllUsers,
    limits: safe.limits,
    token,
  });
});

app.post('/api/auth/logout', verifyCsrfProtection, (req, res) => {
  const token = getSessionTokenFromRequest(req);
  const session = verifySession(token);
  const ip = getClientIp(req);
  revokeSession(token);
  clearSessionCookie(req, res);
  if (session) {
    addAudit({
      actor: session.username,
      actorAdminId: session.adminId,
      actorRole: session.role,
      action: 'auth.logout',
      target: session.username,
      objectType: 'admin',
      objectId: session.adminId,
      detail: 'Admin session revoked',
      ip,
      outcome: 'success',
    });
  }
  res.json({ ok: true });
});

function buildHappMetaForUser(user: VpnUser, baseUrl: string): HappMetaOptions {
  const db = loadDb();
  const s = db.settings;
  const limitBytes = user.trafficLimitGb ? Math.round(user.trafficLimitGb * 1024 ** 3) : 0;
  const expireEpoch = user.expiresAt ? Math.floor(Date.parse(`${user.expiresAt}T23:59:59Z`) / 1000) : 0;
  return {
    profileTitle: s.subProfileTitle || 'Xray Reality VPN',
    updateIntervalHours: s.subUpdateIntervalHours || 6,
    supportUrl: s.subSupportUrl || '',
    webPageUrl: s.subWebPageUrl || `${baseUrl}/sub/${user.subToken}`,
    announceText: s.subAnnounceText || '',
    routingPreset: s.happRoutingPreset || 'balanced-ru',
    enableFragment: s.happEnableFragment !== false,
    uploadBytes: user.uploadBytes,
    downloadBytes: user.downloadBytes,
    totalBytes: limitBytes,
    expireEpoch,
    remarkTemplate: s.subRemarkTemplate || '',
  };
}

function findUserBySubToken(token: string): VpnUser | undefined {
  if (!token || token.length < 16) return undefined;
  const db = loadDb();
  return db.users.find((u) => {
    const a = Buffer.from(u.subToken);
    const b = Buffer.from(token);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  });
}

function findServerByShareToken(token: string): StoredServer | undefined {
  if (!token || token.length < 16) return undefined;
  const db = loadDb();
  return db.servers.find((s) => {
    if (!s.shareToken) return false;
    const a = Buffer.from(s.shareToken);
    const b = Buffer.from(token);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  });
}

function buildHappMetaForServer(srv: StoredServer, baseUrl: string): HappMetaOptions {
  const db = loadDb();
  const s = db.settings;
  const titleBase = `${srv.country} · ${srv.name}`.slice(0, 25);
  return {
    profileTitle: titleBase || s.subProfileTitle || 'Xray Reality VPN',
    updateIntervalHours: s.subUpdateIntervalHours || 6,
    supportUrl: s.subSupportUrl || '',
    webPageUrl: s.subWebPageUrl || `${baseUrl}/sub/server/${srv.shareToken}`,
    announceText: s.subAnnounceText || '',
    routingPreset: s.happRoutingPreset || 'balanced-ru',
    enableFragment: s.happEnableFragment !== false,
    uploadBytes: 0,
    downloadBytes: 0,
    totalBytes: 0,
    expireEpoch: 0,
    remarkTemplate: s.subRemarkTemplate || '',
  };
}

async function buildServerSharePayload(srv: StoredServer, baseUrl: string) {
  const target = serverToSubTarget(srv);
  const shareClient = getServerShareClient(srv);
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const subscriptionUrl = `${cleanBase}/api/sub/server/${srv.shareToken}`;
  const subPageUrl = `${cleanBase}/sub/server/${srv.shareToken}`;
  const happMeta = buildHappMetaForServer(srv, cleanBase);
  const tpl = happMeta.remarkTemplate;
  const vlessLinks = buildUserVlessLinks(shareClient, [target], tpl);
  const vmessLinks = buildUserVmessLinks(shareClient, [target], tpl);
  const trojanLinks = buildUserTrojanLinks(shareClient, [target], tpl);
  const ssLinks = buildUserShadowsocksLinks(shareClient, [target], tpl);
  const hy2Links = buildUserHysteria2Links(shareClient, [target], tpl);
  const allLinks = buildAllProtocolLinks(shareClient, [target], tpl);
  const primaryLink =
    vlessLinks[0]?.link ||
    vmessLinks[0]?.link ||
    trojanLinks[0]?.link ||
    ssLinks[0]?.link ||
    hy2Links[0]?.link ||
    subscriptionUrl;

  const [qrDataUrl, nodeQrDataUrl] = await Promise.all([
    QRCode.toDataURL(subscriptionUrl, {
      width: 280,
      margin: 2,
      color: { dark: '#0f172a', light: '#f8fafc' },
      errorCorrectionLevel: 'M',
    }),
    QRCode.toDataURL(primaryLink, {
      width: 280,
      margin: 2,
      color: { dark: '#0f172a', light: '#f8fafc' },
      errorCorrectionLevel: 'M',
    }),
  ]);

  return {
    serverId: srv.id,
    serverName: srv.name,
    country: srv.country,
    address: srv.address,
    port: srv.port,
    shareEnabled: srv.shareEnabled !== false,
    shareTokenPreview: `${srv.shareToken.slice(0, 6)}••••${srv.shareToken.slice(-4)}`,
    subscriptionUrl,
    subPageUrl,
    happDeepLink: buildHappAddDeepLink(`${subscriptionUrl}?format=happ`),
    happRoutingDeepLink: buildHappRoutingDeepLink(happMeta.routingPreset),
    happSubscriptionText: buildHappSubscriptionBody(shareClient, [target], happMeta),
    vlessLink: vlessLinks[0]?.link || '',
    vmessLink: vmessLinks[0]?.link || null,
    trojanLink: trojanLinks[0]?.link || null,
    ssLink: ssLinks[0]?.link || null,
    hy2Link: hy2Links[0]?.link || null,
    allLinks,
    clashYaml: buildClashYaml(shareClient, [target], tpl),
    singboxJson: buildSingboxJson(shareClient, [target], tpl),
    qrDataUrl,
    nodeQrDataUrl,
  };
}

// Public branded subscription web portal for a specific server node
app.get('/sub/server/:token', async (req, res) => {
  const srv = findServerByShareToken(req.params.token);
  if (!srv) {
    res.status(404).type('text/plain').send('Server subscription not found');
    return;
  }
  if (!srv.enabled || srv.shareEnabled === false) {
    res.status(403).type('text/plain').send('Server subscription disabled');
    return;
  }
  const baseUrl = resolvePublicBaseUrl(req);
  const share = await buildServerSharePayload(srv, baseUrl);
  const happMeta = buildHappMetaForServer(srv, baseUrl);
  const html = renderPublicSubPage({
    profileTitle: happMeta.profileTitle,
    userName: `${srv.address}:${srv.port}`,
    status: 'active',
    onHold: false,
    onHoldDays: null,
    maxDevices: null,
    deviceCount: 0,
    uploadBytes: 0,
    downloadBytes: 0,
    trafficLimitGb: null,
    expiresAt: null,
    announceText: happMeta.announceText,
    supportUrl: happMeta.supportUrl,
    subscriptionUrl: share.subscriptionUrl,
    happDeepLink: share.happDeepLink,
    happRoutingDeepLink: share.happRoutingDeepLink,
    clashUrl: `${share.subscriptionUrl}?format=clash`,
    singboxUrl: `${share.subscriptionUrl}?format=singbox`,
    qrDataUrl: share.qrDataUrl,
    links: share.allLinks,
  });
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(html);
});

// Public unified subscription endpoint for a specific server node
app.get('/api/sub/server/:token', (req, res) => {
  const srv = findServerByShareToken(req.params.token);
  if (!srv) {
    res.status(404).type('text/plain').send('Server subscription not found');
    return;
  }
  if (!srv.enabled || srv.shareEnabled === false) {
    res.status(403).type('text/plain').send('Server subscription disabled');
    return;
  }
  const target = serverToSubTarget(srv);
  const shareClient = getServerShareClient(srv);
  const baseUrl = resolvePublicBaseUrl(req);
  const happMeta = buildHappMetaForServer(srv, baseUrl);
  const headers = buildHappHeaders(happMeta);
  for (const [k, v] of Object.entries(headers)) {
    res.setHeader(k, v);
  }
  const ua = (typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '').toLowerCase();
  const rawFmt = typeof req.query.format === 'string' ? req.query.format.toLowerCase() : '';
  const fmt = rawFmt || (ua.includes('happ') ? 'happ' : 'all');

  const tpl = happMeta.remarkTemplate;
  if (fmt === 'clash' || fmt === 'yaml' || fmt === 'mihomo') {
    res.setHeader('Content-Type', 'text/yaml; charset=utf-8');
    res.send(buildClashYaml(shareClient, [target], tpl));
    return;
  }
  if (fmt === 'singbox' || fmt === 'sing-box' || fmt === 'json') {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.send(buildSingboxJson(shareClient, [target], tpl));
    return;
  }
  if (fmt === 'happ') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(buildHappSubscriptionBody(shareClient, [target], happMeta));
    return;
  }
  if (fmt === 'vmess') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(buildLinesBase64(buildUserVmessLinks(shareClient, [target], tpl).map((x) => x.link)));
    return;
  }
  if (fmt === 'trojan') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(buildLinesBase64(buildUserTrojanLinks(shareClient, [target], tpl).map((x) => x.link)));
    return;
  }
  if (fmt === 'ss' || fmt === 'shadowsocks') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(buildLinesBase64(buildUserShadowsocksLinks(shareClient, [target], tpl).map((x) => x.link)));
    return;
  }
  if (fmt === 'hysteria2' || fmt === 'hy2' || fmt === 'hysteria') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(buildLinesBase64(buildUserHysteria2Links(shareClient, [target], tpl).map((x) => x.link)));
    return;
  }
  if (fmt === 'vless') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(buildLinesBase64(buildUserVlessLinks(shareClient, [target], tpl).map((x) => x.link)));
    return;
  }
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(buildLinesBase64(buildAllProtocolLinks(shareClient, [target], tpl).map((x) => x.link)));
});

// Public branded subscription web portal (one-tap Happ, v2rayNG, Clash, sing-box, Shadowrocket, Streisand)
app.get('/sub/:token', async (req, res) => {
  const user = findUserBySubToken(req.params.token);
  if (!user) {
    res.status(404).type('text/plain').send('Subscription not found');
    return;
  }
  const sub = getOrCreateSubscription(user);
  if (sub.revoked) {
    res.status(403).type('text/plain').send('Subscription revoked');
    return;
  }

  const db = loadDb();
  const allowedServers = db.servers
    .filter((s) => s.enabled && user.allowedServerIds.includes(s.id))
    .map(serverToSubTarget);
  const baseUrl = resolvePublicBaseUrl(req);
  const subscriptionUrl = `${baseUrl}/api/sub/${user.subToken}`;
  const happMeta = buildHappMetaForUser(user, baseUrl);
  const qrDataUrl = await QRCode.toDataURL(subscriptionUrl, {
    width: 240,
    margin: 2,
    color: { dark: '#0f172a', light: '#f8fafc' },
    errorCorrectionLevel: 'M',
  });

  const html = renderPublicSubPage({
    profileTitle: happMeta.profileTitle,
    userName: user.name,
    status: getUserStatus(user),
    onHold: Boolean(user.onHold),
    onHoldDays: user.onHoldDays ?? null,
    maxDevices: user.maxDevices ?? null,
    deviceCount: Array.isArray(sub.devices) ? sub.devices.length : 0,
    uploadBytes: user.uploadBytes,
    downloadBytes: user.downloadBytes,
    trafficLimitGb: user.trafficLimitGb,
    expiresAt: user.expiresAt,
    announceText: happMeta.announceText,
    supportUrl: happMeta.supportUrl,
    subscriptionUrl,
    happDeepLink: buildHappAddDeepLink(`${subscriptionUrl}?format=happ`),
    happRoutingDeepLink: buildHappRoutingDeepLink(happMeta.routingPreset),
    clashUrl: `${subscriptionUrl}?format=clash`,
    singboxUrl: `${subscriptionUrl}?format=singbox`,
    qrDataUrl,
    links: isUserEligibleForConfig(user) ? buildAllProtocolLinks(user, allowedServers) : [],
  });
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(html);
});

// Public unified subscription endpoint supporting ?format=all|vless|ss|hysteria2|happ|clash|singbox
app.get('/api/sub/:token', (req, res) => {
  const user = findUserBySubToken(req.params.token);
  if (!user) {
    res.status(404).type('text/plain').send('Subscription not found');
    return;
  }

  const sub = getOrCreateSubscription(user);
  if (sub.revoked) {
    res.status(403).type('text/plain').send('Subscription revoked');
    return;
  }
  if (!isUserEligibleForConfig(user)) {
    res.status(403).type('text/plain').send('Subscription inactive, expired, or over traffic limit');
    return;
  }

  const db = loadDb();
  const allowedServers = db.servers
    .filter((s) => s.enabled && user.allowedServerIds.includes(s.id))
    .map(serverToSubTarget);

  if (allowedServers.length === 0) {
    res.status(404).type('text/plain').send('No active servers assigned to this subscription');
    return;
  }

  const nowIso = new Date().toISOString();
  if (!Array.isArray(sub.devices)) sub.devices = [];

  // Enforce per-subscription HWID / fingerprint device limit
  const identity = resolveDeviceIdentity({
    hwidHeader: typeof req.headers['x-hwid'] === 'string' ? req.headers['x-hwid'] : null,
    deviceIdHeader: typeof req.headers['x-device-id'] === 'string' ? req.headers['x-device-id'] : null,
    queryDeviceId:
      typeof req.query.hwid === 'string'
        ? req.query.hwid
        : typeof req.query.device === 'string'
          ? req.query.device
          : null,
    deviceOsHeader: typeof req.headers['x-device-os'] === 'string' ? req.headers['x-device-os'] : null,
    deviceModelHeader: typeof req.headers['x-device-model'] === 'string' ? req.headers['x-device-model'] : null,
    userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : null,
    ip: getClientIp(req),
  });

  const devCheck = registerSubscriptionDevice(sub.devices, identity, user.maxDevices ?? null, nowIso);
  if (!devCheck.allowed) {
    addAudit({
      actor: user.name,
      actorAdminId: null,
      actorRole: 'anonymous',
      action: 'subscription.device_limit_hit',
      target: user.name,
      objectType: 'subscription',
      objectId: sub.id,
      detail: `Blocked new device (${identity.label}) — limit ${devCheck.currentCount}/${devCheck.maxDevices}`,
      ip: getClientIp(req),
      outcome: 'warning',
    });
    res.setHeader('X-Device-Limit', `${devCheck.currentCount}/${devCheck.maxDevices}`);
    res
      .status(403)
      .type('text/plain; charset=utf-8')
      .send(
        `Превышен лимит устройств (${devCheck.currentCount} / ${devCheck.maxDevices}). Отвяжите старое устройство в панели или обратитесь в поддержку.`
      );
    return;
  }

  // Activate on-hold user on first real fetch
  if (user.onHold && user.onHoldDays && user.onHoldDays > 0) {
    user.onHold = false;
    user.expiresAt = new Date(Date.now() + user.onHoldDays * 86400 * 1000).toISOString().slice(0, 10);
    user.updatedAt = nowIso;
  }

  // Record subscription fetch telemetry
  sub.lastFetchedAt = nowIso;
  sub.lastUserAgent = identity.userAgent;
  sub.fetchCount = (sub.fetchCount || 0) + 1;
  saveDb();

  if (user.maxDevices !== null && user.maxDevices > 0) {
    res.setHeader('X-Device-Limit', `${devCheck.currentCount}/${user.maxDevices}`);
  }

  const baseUrl = resolvePublicBaseUrl(req);
  const happMeta = buildHappMetaForUser(user, baseUrl);
  const headers = buildHappHeaders(happMeta);
  for (const [k, v] of Object.entries(headers)) {
    res.setHeader(k, v);
  }

  const ua = (sub.lastUserAgent || '').toLowerCase();
  const rawFmt = typeof req.query.format === 'string' ? req.query.format.toLowerCase() : '';
  const fmt = rawFmt || (ua.includes('happ') ? 'happ' : 'all');

  const tpl = happMeta.remarkTemplate;
  if (fmt === 'clash' || fmt === 'yaml' || fmt === 'mihomo') {
    res.setHeader('Content-Type', 'text/yaml; charset=utf-8');
    res.send(buildClashYaml(user, allowedServers, tpl));
    return;
  }
  if (fmt === 'singbox' || fmt === 'sing-box' || fmt === 'json') {
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.send(buildSingboxJson(user, allowedServers, tpl));
    return;
  }
  if (fmt === 'happ') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(buildHappSubscriptionBody(user, allowedServers, happMeta));
    return;
  }
  if (fmt === 'vmess') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(buildLinesBase64(buildUserVmessLinks(user, allowedServers, tpl).map((x) => x.link)));
    return;
  }
  if (fmt === 'trojan') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(buildLinesBase64(buildUserTrojanLinks(user, allowedServers, tpl).map((x) => x.link)));
    return;
  }
  if (fmt === 'ss' || fmt === 'shadowsocks') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(buildLinesBase64(buildUserShadowsocksLinks(user, allowedServers, tpl).map((x) => x.link)));
    return;
  }
  if (fmt === 'hysteria2' || fmt === 'hy2' || fmt === 'hysteria') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(buildLinesBase64(buildUserHysteria2Links(user, allowedServers, tpl).map((x) => x.link)));
    return;
  }
  if (fmt === 'vless') {
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(buildLinesBase64(buildUserVlessLinks(user, allowedServers, tpl).map((x) => x.link)));
    return;
  }
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(buildLinesBase64(buildAllProtocolLinks(user, allowedServers, tpl).map((x) => x.link)));
});

// =========================================================================
// Protected Admin API Middleware
// =========================================================================

app.use('/api', (req, res, next) => {
  if (
    req.path === '/auth/status' ||
    req.path === '/auth/setup' ||
    req.path === '/auth/login' ||
    req.path === '/auth/logout' ||
    req.path.startsWith('/sub/')
  ) {
    next();
    return;
  }
  requireAuth(req as AuthedRequest, res, next);
});

app.use('/api', verifyCsrfProtection);

app.post('/api/auth/change-password', (req: AuthedRequest, res) => {
  const parsed = changePasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Новый пароль должен содержать минимум 8 символов.' });
    return;
  }
  const db = loadDb();
  const admin = req.adminRecord!;
  if (admin.role === 'owner' && isEnvPasswordConfigured()) {
    res.status(400).json({
      error: 'Пароль владельца задан через переменную окружения ADMIN_PASSWORD — измените его в настройках сервера.',
    });
    return;
  }
  // If not forced first-login change, require current password
  if (!admin.mustChangePassword) {
    if (!parsed.data.currentPassword || !admin.passwordHash || !admin.passwordSalt) {
      res.status(400).json({ error: 'Введите текущий пароль.' });
      return;
    }
    if (!verifyPassword(parsed.data.currentPassword, admin.passwordHash, admin.passwordSalt)) {
      res.status(401).json({ error: 'Неверный текущий пароль.' });
      return;
    }
  }

  const { hash, salt } = hashPassword(parsed.data.newPassword);
  admin.passwordHash = hash;
  admin.passwordSalt = salt;
  admin.mustChangePassword = false;
  admin.updatedAt = new Date().toISOString();
  if (admin.role === 'owner') {
    db.admin = { username: admin.username, passwordHash: hash, passwordSalt: salt, updatedAt: admin.updatedAt };
  }
  saveDb();

  // Keep current session valid while revoking all other sessions for this admin
  revokeAllSessionsForAdmin(admin.id, getSessionTokenFromRequest(req));

  const actor = auditActor(req);
  addAudit({
    ...actor,
    action: 'auth.password_changed',
    target: admin.username,
    objectType: 'admin',
    objectId: admin.id,
    detail: 'Administrator updated password and cleared forced-change flag',
    outcome: 'success',
  });

  res.json({ ok: true, mustChangePassword: false });
});

// =========================================================================
// Dashboard
// =========================================================================

app.get('/api/dashboard', (req: AuthedRequest, res) => {
  const db = loadDb();
  const actor = req.adminAccount!;
  const now = new Date();
  const xrayInfo = detectXrayBinary();
  const primarySrv = getPrimaryServer();
  const generatedConfig = primarySrv
    ? JSON.stringify(
        buildXrayConfig(
          db.users.filter((u) => u.allowedServerIds.includes(primarySrv.id)),
          serverToPanelSettings(primarySrv, db.settings),
          now,
          serverToSsOptions(primarySrv),
          serverToVmessOptions(primarySrv),
          serverToTrojanOptions(primarySrv)
        ),
        null,
        2
      )
    : '';

  // Scope dashboard counts to visible users/servers for non-owner admins
  const visibleUsers = db.users.filter((u) => canAdminAccessUser(actor, u));
  const visibleServers = db.servers.filter((s) => canAdminAccessServer(actor, s.id));
  const activeCounts = getActiveCountByServer();

  const statuses = visibleUsers.map((u) => getUserStatus(u, now));
  const totalUpload = visibleUsers.reduce((acc, u) => acc + u.uploadBytes, 0);
  const totalDownload = visibleUsers.reduce((acc, u) => acc + u.downloadBytes, 0);
  const hostMetrics = getLocalHostMetrics(getPaths().dataDir);
  const recentActiveThreshold = now.getTime() - 20 * 60 * 1000;
  const onlineNow = visibleUsers.filter(
    (u) => isUserEligibleForConfig(u, now) && u.lastSeenAt && Date.parse(u.lastSeenAt) >= recentActiveThreshold
  ).length;

  const recentUsers = [...visibleUsers]
    .sort((a, b) => (b.lastSeenAt || '').localeCompare(a.lastSeenAt || ''))
    .slice(0, 6)
    .map((u) => ({
      id: u.id,
      name: u.name,
      status: getUserStatus(u, now),
      uploadBytes: u.uploadBytes,
      downloadBytes: u.downloadBytes,
      trafficLimitGb: u.trafficLimitGb,
      lastSeenAt: u.lastSeenAt,
      expiresAt: u.expiresAt,
    }));

  res.json({
    system: {
      cpuPercent: hostMetrics.cpuPercent,
      loadAvg1m: hostMetrics.loadAvg1m,
      loadAvg5m: hostMetrics.loadAvg5m,
      ramUsedBytes: hostMetrics.ramUsedBytes,
      ramTotalBytes: hostMetrics.ramTotalBytes,
      ramPercent: hostMetrics.ramPercent,
      diskPercent: hostMetrics.diskPercent,
      uptimeSeconds: hostMetrics.uptimeSeconds,
      hostname: os.hostname(),
      platform: `${os.type()} ${os.release()}`,
      networkRxBytesPerSec: 0,
      networkTxBytesPerSec: 0,
      metricsSource: 'local_host',
    },
    users: {
      total: visibleUsers.length,
      active: statuses.filter((s) => s === 'active').length,
      disabled: statuses.filter((s) => s === 'disabled').length,
      expired: statuses.filter((s) => s === 'expired').length,
      overLimit: statuses.filter((s) => s === 'over_limit').length,
      onlineNow,
    },
    traffic: {
      totalUploadBytes: totalUpload,
      totalDownloadBytes: totalDownload,
      totalBytes: totalUpload + totalDownload,
      series: db.trafficSeries,
    },
    servers: {
      total: visibleServers.length,
      healthy: visibleServers.filter((s) => s.healthStatus === 'healthy').length,
      degraded: visibleServers.filter((s) => s.healthStatus === 'degraded').length,
      unreachable: visibleServers.filter((s) => s.healthStatus === 'unreachable').length,
      list: visibleServers.map((s) => ({
        id: s.id,
        name: s.name,
        country: s.country,
        address: s.address,
        port: s.port,
        healthStatus: s.healthStatus,
        xrayRunning: s.xrayRunning,
        configValid: s.configValid,
        cpuPercent: typeof s.cpuPercent === 'number' ? s.cpuPercent : null,
        ramPercent: typeof s.ramPercent === 'number' ? s.ramPercent : null,
        diskPercent: typeof s.diskPercent === 'number' ? s.diskPercent : null,
        metricsSource: s.metricsSource || (s.isPrimary ? 'local_host' : 'unavailable'),
        latencyMs: typeof s.latencyMs === 'number' ? s.latencyMs : null,
        lastProbeError: s.lastProbeError ?? null,
        activeUserCount: activeCounts.get(s.id) || 0,
        maxUsers: s.maxUsers,
        monthlyUsedBytes: s.monthlyUsedBytes,
        maxMonthlyTrafficGb: s.maxMonthlyTrafficGb,
        tlsCertExpiresAt: s.tlsCertExpiresAt,
        realityKeyExpiresAt: s.realityKeyExpiresAt,
        lastCheckedAt: s.lastCheckedAt,
      })),
    },
    backups: (() => {
      const bkCfg = getBackupConfig();
      return {
        count: db.fullBackups.length,
        retention: bkCfg.retentionCount,
        lastBackupAt: db.fullBackups[0]?.createdAt || null,
        encryptionConfigured: bkCfg.encryptionConfigured,
      };
    })(),
    protocols: {
      vlessReality: visibleUsers.filter((u) => u.protocol === 'vless-reality').length,
      vmess: visibleUsers.filter((u) => u.protocol === 'vmess').length,
      trojan: visibleUsers.filter((u) => u.protocol === 'trojan').length,
      shadowsocks: visibleUsers.filter((u) => u.protocol === 'shadowsocks').length,
      hysteria2: visibleUsers.filter((u) => u.protocol === 'hysteria2').length,
    },
    xray: {
      binaryAvailable: xrayInfo.available,
      mode: xrayInfo.available ? 'live' : 'preview',
      version: xrayInfo.version,
      lastAppliedAt: primarySrv ? db.lastAppliedByServer[primarySrv.id] || db.lastAppliedAt : null,
      pendingChanges: primarySrv
        ? (db.appliedConfigByServer[primarySrv.id] || db.appliedConfigJson) !== generatedConfig
        : false,
      statsLastSyncedAt: db.statsLastSyncedAt,
      backupCount: db.backups.length,
      includedInConfig: primarySrv
        ? db.users.filter(
            (u) => u.allowedServerIds.includes(primarySrv.id) && isUserEligibleForConfig(u, now)
          ).length
        : 0,
    },
    recentUsers,
    recentAudits: db.audits
      .filter((a) => actor.role === 'owner' || a.actorAdminId === actor.id)
      .slice(0, 6),
  });
});

// =========================================================================
// Multi-Admin Management (Owner Only)
// =========================================================================

app.get('/api/admins', requireOwner, (_req, res) => {
  const db = loadDb();
  res.json({ admins: db.admins.map(toSafeAdmin) });
});

app.post('/api/admins', requireOwner, (req: AuthedRequest, res) => {
  const parsed = createAdminSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({
      error: 'Проверьте логин (латиница, цифры, . _ -, от 2 до 32 символов) и пароль (минимум 8 символов).',
    });
    return;
  }
  const db = loadDb();
  if (getAdminByUsername(parsed.data.username)) {
    res.status(409).json({ error: `Админ «${parsed.data.username}» уже существует.` });
    return;
  }

  let oneTimePassword: string | null = null;
  let plainPassword = parsed.data.password;
  if (!plainPassword || parsed.data.generatePassword) {
    plainPassword = generateStrongPassword(18);
    oneTimePassword = plainPassword;
  }

  const { hash, salt } = hashPassword(plainPassword);
  const nowIso = new Date().toISOString();
  const allowedServerIds =
    parsed.data.allowedServerIds === undefined
      ? db.servers.map((s) => s.id)
      : Array.from(new Set(parsed.data.allowedServerIds.filter((id) => db.servers.some((s) => s.id === id))));
  const newAdmin: StoredAdmin = {
    id: `adm-${crypto.randomUUID().slice(0, 8)}`,
    username: parsed.data.username,
    passwordHash: hash,
    passwordSalt: salt,
    role: parsed.data.role || 'admin',
    enabled: parsed.data.enabled ?? true,
    mustChangePassword: parsed.data.mustChangePassword ?? Boolean(oneTimePassword),
    canManageAllUsers: parsed.data.canManageAllUsers ?? false,
    maxUsers: parsed.data.maxUsers ?? null,
    maxTotalTrafficGb: parsed.data.maxTotalTrafficGb ?? null,
    allowedServerIds,
    allowedProtocols: parsed.data.allowedProtocols || ['vless-reality'],
    createdAt: nowIso,
    updatedAt: nowIso,
    lastLoginAt: null,
  };

  db.admins.push(newAdmin);
  saveDb();

  addAudit({
    ...auditActor(req),
    action: 'admin.created',
    target: newAdmin.username,
    objectType: 'admin',
    objectId: newAdmin.id,
    detail: `Role: ${newAdmin.role} · maxUsers: ${newAdmin.maxUsers ?? 'unlimited'} · maxTrafficGB: ${newAdmin.maxTotalTrafficGb ?? 'unlimited'} · protocols: ${newAdmin.allowedProtocols.join(',')}`,
    outcome: 'success',
  });

  res.status(201).json({
    admin: toSafeAdmin(newAdmin),
    oneTimePassword,
  });
});

app.patch('/api/admins/:id', requireOwner, (req: AuthedRequest, res) => {
  const parsed = updateAdminSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid admin update' });
    return;
  }
  const db = loadDb();
  const target = db.admins.find((a) => a.id === req.params.id);
  if (!target) {
    res.status(404).json({ error: 'Admin not found' });
    return;
  }

  let oneTimePassword: string | null = null;
  const changes: string[] = [];

  if (parsed.data.enabled !== undefined) {
    if (target.role === 'owner' && !parsed.data.enabled) {
      res.status(400).json({ error: 'Cannot disable the owner account.' });
      return;
    }
    target.enabled = parsed.data.enabled;
    if (!target.enabled) revokeAllSessionsForAdmin(target.id);
    changes.push(target.enabled ? 'enabled' : 'disabled');
  }
  if (parsed.data.mustChangePassword !== undefined) {
    target.mustChangePassword = parsed.data.mustChangePassword;
    changes.push(`mustChangePassword=${target.mustChangePassword}`);
  }
  if (parsed.data.canManageAllUsers !== undefined) {
    target.canManageAllUsers = parsed.data.canManageAllUsers;
    changes.push(`canManageAll=${target.canManageAllUsers}`);
  }
  if (parsed.data.maxUsers !== undefined) {
    target.maxUsers = parsed.data.maxUsers;
    changes.push(`maxUsers=${target.maxUsers ?? 'unlimited'}`);
  }
  if (parsed.data.maxTotalTrafficGb !== undefined) {
    target.maxTotalTrafficGb = parsed.data.maxTotalTrafficGb;
    changes.push(`maxTrafficGB=${target.maxTotalTrafficGb ?? 'unlimited'}`);
  }
  if (parsed.data.allowedServerIds !== undefined) {
    target.allowedServerIds = parsed.data.allowedServerIds.filter((id) =>
      db.servers.some((s) => s.id === id)
    );
    changes.push(`servers=${target.allowedServerIds.length}`);
  }
  if (parsed.data.allowedProtocols !== undefined) {
    target.allowedProtocols = parsed.data.allowedProtocols;
    changes.push(`protocols=${target.allowedProtocols.join(',')}`);
  }
  if (parsed.data.generatePassword || parsed.data.password) {
    if (target.role === 'owner' && isEnvPasswordConfigured()) {
      res.status(400).json({
        error: 'Пароль владельца управляется переменной окружения ADMIN_PASSWORD.',
      });
      return;
    }
  }
  if (parsed.data.generatePassword) {
    const generated = generateStrongPassword(18);
    const { hash, salt } = hashPassword(generated);
    target.passwordHash = hash;
    target.passwordSalt = salt;
    target.mustChangePassword = true;
    if (target.role === 'owner') {
      db.admin = { username: target.username, passwordHash: hash, passwordSalt: salt, updatedAt: new Date().toISOString() };
    }
    oneTimePassword = generated;
    revokeAllSessionsForAdmin(target.id);
    changes.push('password regenerated');
  } else if (parsed.data.password) {
    const { hash, salt } = hashPassword(parsed.data.password);
    target.passwordHash = hash;
    target.passwordSalt = salt;
    if (target.role === 'owner') {
      db.admin = { username: target.username, passwordHash: hash, passwordSalt: salt, updatedAt: new Date().toISOString() };
    }
    revokeAllSessionsForAdmin(target.id);
    changes.push('password reset');
  }

  target.updatedAt = new Date().toISOString();
  saveDb();

  addAudit({
    ...auditActor(req),
    action: 'admin.updated',
    target: target.username,
    objectType: 'admin',
    objectId: target.id,
    detail: changes.join(' · ') || 'No changes',
    outcome: 'success',
  });

  res.json({ admin: toSafeAdmin(target), oneTimePassword });
});

app.delete('/api/admins/:id', requireOwner, (req: AuthedRequest, res) => {
  const db = loadDb();
  const idx = db.admins.findIndex((a) => a.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'Admin not found' });
    return;
  }
  const target = db.admins[idx];
  if (target.role === 'owner') {
    res.status(400).json({ error: 'Cannot delete the owner account.' });
    return;
  }
  if (target.id === req.adminRecord?.id) {
    res.status(400).json({ error: 'Cannot delete your own active account.' });
    return;
  }

  // Reassign orphaned users to the owner so client access is preserved safely
  const owner = getOwnerAdmin();
  let reassigned = 0;
  for (const u of db.users) {
    if (u.ownerAdminId === target.id) {
      u.ownerAdminId = owner.id;
      reassigned++;
    }
  }
  revokeAllSessionsForAdmin(target.id);
  db.admins.splice(idx, 1);
  saveDb();

  addAudit({
    ...auditActor(req),
    action: 'admin.deleted',
    target: target.username,
    objectType: 'admin',
    objectId: target.id,
    detail: `Deleted admin (${reassigned} user(s) reassigned to ${owner.username})`,
    outcome: 'warning',
  });

  res.json({ ok: true, reassignedUsers: reassigned });
});

// =========================================================================
// Multi-Server Management
// =========================================================================

app.get('/api/servers', (req: AuthedRequest, res) => {
  const db = loadDb();
  const actor = req.adminAccount!;
  const baseUrl = resolvePublicBaseUrl(req);
  const visible = db.servers.filter((s) => canAdminAccessServer(actor, s.id));
  res.json({ servers: visible.map((s) => toSafeServer(s, baseUrl)) });
});

app.post('/api/servers', requireOwner, async (req: AuthedRequest, res) => {
  const parsed = createServerSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid server data' });
    return;
  }
  const db = loadDb();
  const nowIso = new Date().toISOString();
  const kp = generateRealityKeypair();
  const sid = parsed.data.shortIds?.[0] ? parsed.data.shortIds : [generateShortId(8)];
  const ssCipher = parsed.data.ssCipher || '2022-blake3-aes-256-gcm';

  const newServer: StoredServer = {
    id: `srv-${crypto.randomUUID().slice(0, 8)}`,
    name: parsed.data.name,
    address: parsed.data.address,
    country: parsed.data.country.toUpperCase(),
    port: parsed.data.port,
    endpointUrl: parsed.data.endpointUrl || '',
    credentialsEncrypted: parsed.data.credentials ? encryptSecret(parsed.data.credentials) : '',
    sni: parsed.data.sni,
    serverNames: parsed.data.serverNames?.length ? parsed.data.serverNames : [parsed.data.sni],
    dest: parsed.data.dest || `${parsed.data.sni}:443`,
    fingerprint: parsed.data.fingerprint || 'chrome',
    flow: parsed.data.flow ?? 'xtls-rprx-vision',
    networkType: parsed.data.networkType || 'tcp',
    publicKey: kp.publicKey,
    privateKeyEncrypted: encryptSecret(kp.privateKey),
    shortIds: sid,
    statsApiPort: 10085,
    maxUsers: parsed.data.maxUsers ?? null,
    maxMonthlyTrafficGb: parsed.data.maxMonthlyTrafficGb ?? null,
    monthlyUsedBytes: 0,
    enabled: parsed.data.enabled ?? true,
    isPrimary: db.servers.length === 0,
    healthStatus: 'unknown',
    xrayRunning: false,
    configValid: true,
    cpuPercent: null,
    ramPercent: null,
    metricsSource: 'unavailable',
    latencyMs: null,
    lastProbeError: null,
    lastCheckedAt: null,
    lastSyncedAt: null,
    ssEnabled: parsed.data.ssEnabled ?? true,
    ssPort: parsed.data.ssPort ?? 8388,
    ssCipher,
    ssServerKeyEncrypted: encryptSecret(generateShadowsocks2022Key(ssCipher)),
    hy2Enabled: parsed.data.hy2Enabled ?? true,
    hy2Port: parsed.data.hy2Port ?? 8443,
    hy2Sni: parsed.data.hy2Sni || parsed.data.sni,
    hy2Insecure: parsed.data.hy2Insecure ?? false,
    hy2ObfsPasswordEncrypted: encryptSecret(
      parsed.data.hy2ObfsPassword?.trim() || generateHysteriaPassword(18)
    ),
    vmessEnabled: parsed.data.vmessEnabled ?? false,
    vmessPort: parsed.data.vmessPort ?? 10086,
    vmessNetwork: parsed.data.vmessNetwork ?? 'ws',
    vmessSecurity: parsed.data.vmessSecurity ?? 'auto',
    vmessPath: parsed.data.vmessPath?.trim() || '/vmess',
    vmessHost: parsed.data.vmessHost?.trim() ?? parsed.data.sni,
    vmessTls: parsed.data.vmessTls ?? false,
    trojanEnabled: parsed.data.trojanEnabled ?? false,
    trojanPort: parsed.data.trojanPort ?? 8444,
    trojanSni: parsed.data.trojanSni?.trim() || parsed.data.sni,
    trojanAllowInsecure: parsed.data.trojanAllowInsecure ?? false,
    shareEnabled: true,
    shareToken: crypto.randomBytes(18).toString('base64url'),
    shareUuid: crypto.randomUUID(),
    shareSsPassword: generateShadowsocks2022Key(ssCipher),
    shareHy2Password: generateHysteriaPassword(18),
    shareTrojanPassword: generateTrojanPassword(20),
    diskPercent: parsed.data.diskPercent ?? null,
    tlsCertExpiresAt:
      parsed.data.tlsCertExpiresAt !== undefined
        ? parsed.data.tlsCertExpiresAt
        : new Date(Date.now() + 90 * 86400 * 1000).toISOString(),
    realityKeyRotatedAt: nowIso,
    realityKeyExpiresAt:
      parsed.data.realityKeyExpiresAt !== undefined
        ? parsed.data.realityKeyExpiresAt
        : new Date(Date.now() + 90 * 86400 * 1000).toISOString(),
    createdAt: nowIso,
    updatedAt: nowIso,
  };

  db.servers.push(newServer);
  const actor = auditActor(req);
  syncConfigForServer(newServer, actor.actor, actor.actorAdminId, actor.actorRole, actor.ip);
  await runServerHealthCheck(newServer);
  saveDb();

  addAudit({
    ...actor,
    action: 'server.created',
    target: newServer.name,
    objectType: 'server',
    objectId: newServer.id,
    detail: `${newServer.country} · ${newServer.address}:${newServer.port} · subscription share ready`,
    outcome: 'success',
  });

  const baseUrl = resolvePublicBaseUrl(req);
  const share = await buildServerSharePayload(newServer, baseUrl);
  res.status(201).json({ server: toSafeServer(newServer, baseUrl), share });
});

app.patch('/api/servers/:id', requireOwner, (req: AuthedRequest, res) => {
  const parsed = updateServerSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid server update' });
    return;
  }
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: 'Server not found' });
    return;
  }

  const d = parsed.data;
  if (d.name !== undefined) srv.name = d.name;
  if (d.address !== undefined) srv.address = d.address;
  if (d.country !== undefined) srv.country = d.country.toUpperCase();
  if (d.port !== undefined) srv.port = d.port;
  if (d.endpointUrl !== undefined) srv.endpointUrl = d.endpointUrl;
  if (d.credentials !== undefined && d.credentials.trim() !== '') {
    srv.credentialsEncrypted = encryptSecret(d.credentials.trim());
  }
  if (d.sni !== undefined) srv.sni = d.sni;
  if (d.serverNames !== undefined) srv.serverNames = d.serverNames;
  if (d.dest !== undefined) srv.dest = d.dest;
  if (d.fingerprint !== undefined) srv.fingerprint = d.fingerprint;
  if (d.flow !== undefined) srv.flow = d.flow;
  if (d.networkType !== undefined) srv.networkType = d.networkType;
  if (d.shortIds !== undefined) srv.shortIds = d.shortIds;
  if (d.maxUsers !== undefined) srv.maxUsers = d.maxUsers;
  if (d.maxMonthlyTrafficGb !== undefined) srv.maxMonthlyTrafficGb = d.maxMonthlyTrafficGb;
  if (d.enabled !== undefined) srv.enabled = d.enabled;
  if (d.ssEnabled !== undefined) srv.ssEnabled = d.ssEnabled;
  if (d.ssPort !== undefined) srv.ssPort = d.ssPort;
  if (d.ssCipher !== undefined && d.ssCipher !== srv.ssCipher) {
    srv.ssCipher = d.ssCipher;
    srv.ssServerKeyEncrypted = encryptSecret(generateShadowsocks2022Key(d.ssCipher));
  }
  if (d.hy2Enabled !== undefined) srv.hy2Enabled = d.hy2Enabled;
  if (d.hy2Port !== undefined) srv.hy2Port = d.hy2Port;
  if (d.hy2Sni !== undefined) srv.hy2Sni = d.hy2Sni;
  if (d.hy2Insecure !== undefined) srv.hy2Insecure = d.hy2Insecure;
  if (d.hy2ObfsPassword !== undefined && d.hy2ObfsPassword.trim() !== '') {
    srv.hy2ObfsPasswordEncrypted = encryptSecret(d.hy2ObfsPassword.trim());
  }
  if (d.vmessEnabled !== undefined) srv.vmessEnabled = d.vmessEnabled;
  if (d.vmessPort !== undefined) srv.vmessPort = d.vmessPort;
  if (d.vmessNetwork !== undefined) srv.vmessNetwork = d.vmessNetwork;
  if (d.vmessSecurity !== undefined) srv.vmessSecurity = d.vmessSecurity;
  if (d.vmessPath !== undefined) srv.vmessPath = d.vmessPath;
  if (d.vmessHost !== undefined) srv.vmessHost = d.vmessHost;
  if (d.vmessTls !== undefined) srv.vmessTls = d.vmessTls;
  if (d.trojanEnabled !== undefined) srv.trojanEnabled = d.trojanEnabled;
  if (d.trojanPort !== undefined) srv.trojanPort = d.trojanPort;
  if (d.trojanSni !== undefined) srv.trojanSni = d.trojanSni;
  if (d.trojanAllowInsecure !== undefined) srv.trojanAllowInsecure = d.trojanAllowInsecure;
  if (d.diskPercent !== undefined) srv.diskPercent = d.diskPercent;
  if (d.tlsCertExpiresAt !== undefined) srv.tlsCertExpiresAt = d.tlsCertExpiresAt;
  if (d.realityKeyExpiresAt !== undefined) srv.realityKeyExpiresAt = d.realityKeyExpiresAt;

  if (srv.isPrimary) {
    db.settings.serverAddress = srv.address;
    db.settings.port = srv.port;
    db.settings.sni = srv.sni;
    db.settings.serverNames = srv.serverNames;
    db.settings.dest = srv.dest;
    db.settings.fingerprint = srv.fingerprint;
    db.settings.flow = srv.flow;
    db.settings.networkType = srv.networkType;
    db.settings.shortIds = srv.shortIds;
  }

  srv.updatedAt = new Date().toISOString();
  saveDb();

  addAudit({
    ...auditActor(req),
    action: 'server.updated',
    target: srv.name,
    objectType: 'server',
    objectId: srv.id,
    detail: `Updated fields: ${Object.keys(d).filter((k) => k !== 'credentials').join(', ')}${d.credentials ? ' + credentials rotated' : ''}`,
    outcome: 'success',
  });

  res.json({ server: toSafeServer(srv, resolvePublicBaseUrl(req)) });
});

app.delete('/api/servers/:id', requireOwner, (req: AuthedRequest, res) => {
  const db = loadDb();
  const idx = db.servers.findIndex((s) => s.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'Server not found' });
    return;
  }
  const srv = db.servers[idx];
  db.servers.splice(idx, 1);
  if (srv.isPrimary && db.servers.length > 0) {
    db.servers[0].isPrimary = true;
  }
  // Remove server ID from users and admins
  for (const u of db.users) {
    u.allowedServerIds = u.allowedServerIds.filter((id) => id !== srv.id);
  }
  for (const a of db.admins) {
    a.allowedServerIds = a.allowedServerIds.filter((id) => id !== srv.id);
  }
  delete db.appliedConfigByServer[srv.id];
  delete db.lastAppliedByServer[srv.id];
  saveDb();

  addAudit({
    ...auditActor(req),
    action: 'server.deleted',
    target: srv.name,
    objectType: 'server',
    objectId: srv.id,
    detail: 'Removed server and detached it from users/admins',
    outcome: 'warning',
  });

  res.json({ ok: true });
});

app.post('/api/servers/:id/health-check', async (req: AuthedRequest, res) => {
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: 'Server not found' });
    return;
  }
  if (!canAdminAccessServer(req.adminAccount!, srv.id)) {
    res.status(403).json({ error: 'Not allowed to inspect this server.' });
    return;
  }
  await runServerHealthCheck(srv);
  const cpuTxt = srv.cpuPercent !== null ? `${srv.cpuPercent}%` : 'n/a';
  const ramTxt = srv.ramPercent !== null ? `${srv.ramPercent}%` : 'n/a';
  const pingTxt = srv.latencyMs !== null ? `${srv.latencyMs}ms` : 'n/a';
  addAudit({
    ...auditActor(req),
    action: 'server.health_check',
    target: srv.name,
    objectType: 'server',
    objectId: srv.id,
    detail: `Status: ${srv.healthStatus} · source=${srv.metricsSource} · CPU ${cpuTxt} · RAM ${ramTxt} · ping ${pingTxt}`,
    outcome: srv.healthStatus === 'healthy' ? 'success' : 'warning',
  });
  res.json({ server: toSafeServer(srv, resolvePublicBaseUrl(req)) });
});

app.post('/api/servers/:id/sync', (req: AuthedRequest, res) => {
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: 'Server not found' });
    return;
  }
  if (!canAdminAccessServer(req.adminAccount!, srv.id)) {
    res.status(403).json({ error: 'Not allowed to sync this server.' });
    return;
  }
  const actor = auditActor(req);
  const result = syncConfigForServer(srv, actor.actor, actor.actorAdminId, actor.actorRole, actor.ip);
  if (!result.ok) {
    res.status(400).json(result);
    return;
  }
  res.json({ ...result, server: toSafeServer(srv, resolvePublicBaseUrl(req)) });
});

app.post('/api/servers/:id/rotate-keys', requireOwner, (req: AuthedRequest, res) => {
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: 'Server not found' });
    return;
  }
  const kp = generateRealityKeypair();
  const sid = generateShortId(8);
  srv.publicKey = kp.publicKey;
  srv.privateKeyEncrypted = encryptSecret(kp.privateKey);
  srv.shortIds = [sid];
  const nowIso = new Date().toISOString();
  srv.realityKeyRotatedAt = nowIso;
  srv.realityKeyExpiresAt = new Date(Date.now() + 90 * 86400 * 1000).toISOString();
  srv.updatedAt = nowIso;
  if (srv.isPrimary) {
    db.settings.publicKey = kp.publicKey;
    db.settings.privateKey = kp.privateKey;
    db.settings.shortIds = [sid];
  }
  saveDb();

  addAudit({
    ...auditActor(req),
    action: 'server.keypair_rotated',
    target: srv.name,
    objectType: 'server',
    objectId: srv.id,
    detail: `Rotated encrypted X25519 keypair (${kp.method}) and shortId ${sid}`,
    outcome: 'warning',
  });
  res.json({ method: kp.method, server: toSafeServer(srv, resolvePublicBaseUrl(req)) });
});

app.get('/api/servers/:id/share', async (req: AuthedRequest, res) => {
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: 'Server not found' });
    return;
  }
  if (!canAdminAccessServer(req.adminAccount!, srv.id)) {
    res.status(403).json({ error: 'Not allowed to view this server subscription.' });
    return;
  }
  const share = await buildServerSharePayload(srv, resolvePublicBaseUrl(req));
  res.json(share);
});

app.post('/api/servers/:id/share/rotate', requireOwner, async (req: AuthedRequest, res) => {
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: 'Server not found' });
    return;
  }
  rotateServerShareCredentials(srv);
  const actor = auditActor(req);
  syncConfigForServer(srv, actor.actor, actor.actorAdminId, actor.actorRole, actor.ip);
  addAudit({
    ...actor,
    action: 'server.share_rotated',
    target: srv.name,
    objectType: 'server',
    objectId: srv.id,
    detail: 'Rotated server subscription token and client keys (old link disabled)',
    outcome: 'warning',
  });
  const baseUrl = resolvePublicBaseUrl(req);
  res.json({
    server: toSafeServer(srv, baseUrl),
    share: await buildServerSharePayload(srv, baseUrl),
  });
});

app.patch('/api/servers/:id/share', requireOwner, async (req: AuthedRequest, res) => {
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: 'Server not found' });
    return;
  }
  const enabledVal = typeof req.body?.enabled === 'boolean' ? req.body.enabled : null;
  if (enabledVal === null) {
    res.status(400).json({ error: 'Boolean "enabled" field is required.' });
    return;
  }
  srv.shareEnabled = enabledVal;
  srv.updatedAt = new Date().toISOString();
  saveDb();
  const actor = auditActor(req);
  syncConfigForServer(srv, actor.actor, actor.actorAdminId, actor.actorRole, actor.ip);
  addAudit({
    ...actor,
    action: 'server.share_toggled',
    target: srv.name,
    objectType: 'server',
    objectId: srv.id,
    detail: enabledVal ? 'Enabled server subscription link' : 'Disabled server subscription link',
    outcome: 'success',
  });
  const baseUrl = resolvePublicBaseUrl(req);
  res.json({
    server: toSafeServer(srv, baseUrl),
    share: await buildServerSharePayload(srv, baseUrl),
  });
});

app.get('/api/servers/:id/hysteria-config', (req: AuthedRequest, res) => {
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv) {
    res.status(404).json({ error: 'Server not found' });
    return;
  }
  if (!canAdminAccessServer(req.adminAccount!, srv.id)) {
    res.status(403).json({ error: 'Not allowed to inspect this server config.' });
    return;
  }
  const now = new Date();
  const users = db.users
    .filter((u) => u.allowedServerIds.includes(srv.id) && isUserEligibleForConfig(u, now))
    .map((u) => ({ name: u.name, password: u.hy2Password }));
  if (srv.shareEnabled !== false) {
    const shareClient = getServerShareClient(srv);
    users.push({ name: shareClient.name, password: shareClient.hy2Password });
  }
  const yaml = buildHysteria2ServerYaml({
    port: srv.hy2Port || 8443,
    sni: srv.hy2Sni || srv.sni,
    obfsPassword: srv.hy2ObfsPasswordEncrypted ? decryptSecret(srv.hy2ObfsPasswordEncrypted) : '',
    users,
  });
  res.json({ serverId: srv.id, serverName: srv.name, hysteria2Yaml: yaml });
});

app.post('/api/diagnostics/links', async (req: AuthedRequest, res) => {
  const db = loadDb();
  const actor = req.adminAccount!;
  const baseUrl = resolvePublicBaseUrl(req);
  const items: Array<{
    id: string;
    kind: 'server' | 'user' | 'protocol' | 'endpoint';
    title: string;
    url: string;
    ok: boolean;
    statusText: string;
    latencyMs?: number | null;
    detail?: string;
  }> = [];

  const visibleServers = db.servers.filter((s) => canAdminAccessServer(actor, s.id));
  await Promise.all(
    visibleServers.map(async (srv) => {
      const target = serverToSubTarget(srv);
      const shareClient = getServerShareClient(srv);
      const allLinks = buildAllProtocolLinks(shareClient, [target]);
      const clashYaml = buildClashYaml(shareClient, [target]);
      let singboxValid = false;
      try {
        const parsed = JSON.parse(buildSingboxJson(shareClient, [target])) as { outbounds?: unknown[] };
        singboxValid = Array.isArray(parsed.outbounds) && parsed.outbounds.length > 0;
      } catch {
        singboxValid = false;
      }
      const tcp = srv.enabled
        ? await probeTcpPort(srv.address, srv.port, 1800)
        : { reachable: false, latencyMs: null, error: 'Сервер выключен' };

      const serverSubUrl = `${baseUrl}/api/sub/server/${srv.shareToken}`;
      items.push({
        id: `srv-sub-${srv.id}`,
        kind: 'server',
        title: `Подписка сервера · ${srv.name}`,
        url: serverSubUrl,
        ok: srv.enabled && srv.shareEnabled !== false && allLinks.length > 0 && clashYaml.includes('proxies:') && singboxValid,
        statusText: !srv.enabled
          ? 'сервер выкл.'
          : srv.shareEnabled === false
            ? 'ссылка выкл.'
            : `${allLinks.length} протокол(а)`,
        latencyMs: tcp.latencyMs,
        detail: tcp.reachable
          ? `TCP ${srv.address}:${srv.port} доступен (${tcp.latencyMs} мс)`
          : tcp.error || `Порт ${srv.port} не ответил`,
      });

      const vlessLink = allLinks.find((l) => l.protocol === 'vless-reality')?.link || '';
      items.push({
        id: `srv-vless-${srv.id}`,
        kind: 'protocol',
        title: `VLESS-Reality · ${srv.name}`,
        url: `${srv.address}:${srv.port}`,
        ok: vlessLink.startsWith('vless://') && vlessLink.includes('security=reality') && vlessLink.includes('pbk='),
        statusText: vlessLink.startsWith('vless://') ? 'URI валиден' : 'ошибка URI',
        latencyMs: tcp.latencyMs,
        detail: `SNI ${srv.sni} · Clash/sing-box: ${clashYaml.includes('type: vless') && singboxValid ? 'OK' : 'ошибка'}`,
      });
      if (srv.vmessEnabled) {
        const vmessLink = allLinks.find((l) => l.protocol === 'vmess')?.link || '';
        items.push({
          id: `srv-vmess-${srv.id}`,
          kind: 'protocol',
          title: `VMess · ${srv.name}`,
          url: `${srv.address}:${srv.vmessPort || 10086}`,
          ok: vmessLink.startsWith('vmess://') && clashYaml.includes('type: vmess'),
          statusText: vmessLink.startsWith('vmess://') ? 'URI валиден' : 'ошибка URI',
          latencyMs: tcp.latencyMs,
          detail: `${(srv.vmessNetwork || 'ws').toUpperCase()}${srv.vmessTls ? ' + TLS' : ''} · path ${srv.vmessPath || '/vmess'}`,
        });
      }
      if (srv.trojanEnabled) {
        const trojanLink = allLinks.find((l) => l.protocol === 'trojan')?.link || '';
        items.push({
          id: `srv-trojan-${srv.id}`,
          kind: 'protocol',
          title: `Trojan · ${srv.name}`,
          url: `${srv.address}:${srv.trojanPort || 8444}`,
          ok: trojanLink.startsWith('trojan://') && clashYaml.includes('type: trojan'),
          statusText: trojanLink.startsWith('trojan://') ? 'URI валиден' : 'ошибка URI',
          latencyMs: tcp.latencyMs,
          detail: `TLS · SNI ${srv.trojanSni || srv.sni}`,
        });
      }
    })
  );

  const visibleUsers = db.users.filter((u) => canAdminAccessUser(actor, u)).slice(0, 20);
  for (const user of visibleUsers) {
    const sub = getOrCreateSubscription(user);
    const eligible = isUserEligibleForConfig(user);
    const assignedCount = db.servers.filter((s) => s.enabled && user.allowedServerIds.includes(s.id)).length;
    const url = `${baseUrl}/api/sub/${user.subToken}`;
    const ok = !sub.revoked && eligible && assignedCount > 0;
    items.push({
      id: `usr-sub-${user.id}`,
      kind: 'user',
      title: `Подписка · ${user.name}`,
      url,
      ok,
      statusText: sub.revoked
        ? 'отозвана'
        : !eligible
          ? getUserStatus(user)
          : assignedCount === 0
            ? 'нет серверов'
            : `${assignedCount} серв.`,
      detail: user.maxDevices
        ? `Устройства: ${(sub.devices || []).length} / ${user.maxDevices}`
        : `Запросов: ${sub.fetchCount}`,
    });
  }

  const okCount = items.filter((i) => i.ok).length;
  res.json({
    checkedAt: new Date().toISOString(),
    totalChecks: items.length,
    okCount,
    warningCount: items.length - okCount,
    items,
  });
});

// =========================================================================
// User Management (RBAC Scoped + Quotas + Bulk Actions + Cascade Delete)
// =========================================================================

app.get('/api/users', (req: AuthedRequest, res) => {
  const db = loadDb();
  const actor = req.adminAccount!;
  const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
  const statusFilter = typeof req.query.status === 'string' ? req.query.status : 'all';
  const baseUrl = resolvePublicBaseUrl(req);

  let list = db.users
    .filter((u) => canAdminAccessUser(actor, u))
    .map((u) => serializeUserWithStatus(u, baseUrl));

  if (statusFilter !== 'all') {
    list = list.filter((u) => u.status === statusFilter);
  }
  if (q) {
    list = list.filter(
      (u) =>
        u.name.toLowerCase().includes(q) ||
        u.uuid.toLowerCase().includes(q) ||
        u.notes.toLowerCase().includes(q) ||
        (u.ownerUsername || '').toLowerCase().includes(q)
    );
  }
  list.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  res.json({ users: list });
});

app.post('/api/users', (req: AuthedRequest, res) => {
  const parsed = createUserSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid user data' });
    return;
  }
  const db = loadDb();
  const actor = req.adminAccount!;
  if (db.users.some((u) => u.name.toLowerCase() === parsed.data.name.toLowerCase())) {
    res.status(409).json({ error: `A user named "${parsed.data.name}" already exists.` });
    return;
  }

  const primarySrvForDefault = getPrimaryServer();
  const defaultServers =
    actor.role === 'owner'
      ? primarySrvForDefault
        ? [primarySrvForDefault.id]
        : []
      : actor.limits.allowedServerIds.slice(0, 1);
  const allowedServerIds =
    parsed.data.allowedServerIds && parsed.data.allowedServerIds.length > 0
      ? Array.from(new Set(parsed.data.allowedServerIds))
      : defaultServers;
  const protocol: ProtocolType = parsed.data.protocol || 'vless-reality';
  const trafficLimitGb = parsed.data.trafficLimitGb ?? null;

  const ownedUsers = db.users.filter((u) => u.ownerAdminId === actor.id);
  const limitCheck = checkAdminLimitsForUserCreate(
    actor,
    ownedUsers,
    { trafficLimitGb, allowedServerIds, protocol },
    getServerMap(),
    getActiveCountByServer()
  );
  if (!limitCheck.allowed) {
    res.status(403).json({ error: limitCheck.error });
    return;
  }

  const nowIso = new Date().toISOString();
  const newUser: VpnUser = {
    id: crypto.randomUUID(),
    name: parsed.data.name,
    uuid: crypto.randomUUID(),
    subToken: crypto.randomBytes(18).toString('base64url'),
    enabled: parsed.data.enabled ?? true,
    trafficLimitGb,
    uploadBytes: 0,
    downloadBytes: 0,
    expiresAt: parsed.data.expiresAt ? parsed.data.expiresAt : null,
    notes: parsed.data.notes?.trim() || '',
    ownerAdminId: actor.id,
    allowedServerIds,
    protocol,
    ssPassword: generateShadowsocks2022Key('2022-blake3-aes-256-gcm'),
    hy2Password: generateHysteriaPassword(18),
    trojanPassword: generateTrojanPassword(20),
    maxDevices: parsed.data.maxDevices ?? null,
    onHold: Boolean(parsed.data.onHold),
    onHoldDays: parsed.data.onHold ? parsed.data.onHoldDays ?? 30 : null,
    trafficResetStrategy: parsed.data.trafficResetStrategy || 'no_reset',
    lastTrafficResetAt: nowIso,
    squadIds: Array.isArray(parsed.data.squadIds) ? Array.from(new Set(parsed.data.squadIds)) : [],
    createdAt: nowIso,
    updatedAt: nowIso,
    lastSeenAt: null,
    disabledReason: null,
  };

  db.users.unshift(newUser);
  getOrCreateSubscription(newUser);
  saveDb();

  // Trigger config sync for assigned servers
  syncAffectedServers(allowedServerIds, req);

  appendLog('info', 'panel', `Created user ${newUser.name} (${newUser.uuid}) on ${allowedServerIds.length} server(s)`);
  addAudit({
    ...auditActor(req),
    action: 'user.created',
    target: newUser.name,
    objectType: 'user',
    objectId: newUser.id,
    detail: `Limit: ${newUser.trafficLimitGb ? `${newUser.trafficLimitGb} GB` : 'unlimited'} · Expiry: ${newUser.expiresAt || 'never'} · Servers: ${allowedServerIds.length}`,
    outcome: 'success',
  });

  res.status(201).json({ user: serializeUserWithStatus(newUser, resolvePublicBaseUrl(req)) });
});

app.post('/api/users/bulk', (req: AuthedRequest, res) => {
  const parsed = bulkUserSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid bulk request' });
    return;
  }
  const db = loadDb();
  const actor = req.adminAccount!;
  const affectedServerIds: string[] = [];
  let updatedCount = 0;
  let skippedCount = 0;
  const nowIso = new Date().toISOString();

  for (const id of parsed.data.userIds) {
    const user = db.users.find((u) => u.id === id);
    if (!user || !canAdminAccessUser(actor, user)) {
      skippedCount++;
      continue;
    }

    if (parsed.data.action === 'disable') {
      user.enabled = false;
      user.disabledReason = 'Disabled in bulk action';
    } else if (parsed.data.action === 'enable') {
      user.enabled = true;
      user.disabledReason = null;
    } else if (parsed.data.action === 'reset_traffic') {
      user.uploadBytes = 0;
      user.downloadBytes = 0;
      user.disabledReason = null;
      for (const sid of user.allowedServerIds) {
        const key = `${user.id}:${sid}`;
        if (db.userServerTraffic[key]) {
          db.userServerTraffic[key] = { uploadBytes: 0, downloadBytes: 0, updatedAt: nowIso };
        }
      }
    } else if (parsed.data.action === 'extend_expiry') {
      const days = parsed.data.days || 30;
      const baseMs =
        user.expiresAt && Date.parse(`${user.expiresAt}T00:00:00Z`) > Date.now()
          ? Date.parse(`${user.expiresAt}T00:00:00Z`)
          : Date.now();
      user.expiresAt = new Date(baseMs + days * 86400 * 1000).toISOString().slice(0, 10);
    }

    user.updatedAt = nowIso;
    affectedServerIds.push(...user.allowedServerIds);
    updatedCount++;
  }

  saveDb();
  if (affectedServerIds.length > 0) syncAffectedServers(affectedServerIds, req);

  addAudit({
    ...auditActor(req),
    action: `users.bulk_${parsed.data.action}`,
    target: `${updatedCount} user(s)`,
    objectType: 'user_batch',
    objectId: parsed.data.action,
    detail: `Updated ${updatedCount}, skipped ${skippedCount}${parsed.data.days ? ` (+${parsed.data.days} days)` : ''}`,
    outcome: updatedCount > 0 ? 'success' : 'warning',
  });

  res.json({ ok: true, updatedCount, skippedCount });
});

app.patch('/api/users/:id', (req: AuthedRequest, res) => {
  const parsed = updateUserSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid update payload' });
    return;
  }
  const db = loadDb();
  const actor = req.adminAccount!;
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) {
    res.status(404).json({ error: 'User not found' });
    return;
  }
  if (!canAdminAccessUser(actor, user)) {
    res.status(403).json({ error: 'You do not have permission to edit this user.' });
    return;
  }

  const ownedUsers = db.users.filter((u) => u.ownerAdminId === user.ownerAdminId);
  const limitCheck = checkAdminLimitsForUserUpdate(
    actor,
    ownedUsers,
    user,
    {
      trafficLimitGb: parsed.data.trafficLimitGb,
      allowedServerIds: parsed.data.allowedServerIds,
      protocol: parsed.data.protocol,
    },
    getServerMap(),
    getActiveCountByServer(user.id)
  );
  if (!limitCheck.allowed) {
    res.status(403).json({ error: limitCheck.error });
    return;
  }

  if (
    parsed.data.name &&
    parsed.data.name.toLowerCase() !== user.name.toLowerCase() &&
    db.users.some((u) => u.id !== user.id && u.name.toLowerCase() === parsed.data.name!.toLowerCase())
  ) {
    res.status(409).json({ error: `A user named "${parsed.data.name}" already exists.` });
    return;
  }

  const affectedServers = new Set<string>(user.allowedServerIds);
  const changes: string[] = [];

  if (parsed.data.name !== undefined && parsed.data.name !== user.name) {
    changes.push(`renamed ${user.name} -> ${parsed.data.name}`);
    user.name = parsed.data.name;
  }
  if (parsed.data.trafficLimitGb !== undefined) {
    user.trafficLimitGb = parsed.data.trafficLimitGb;
    changes.push(`limit=${user.trafficLimitGb ? `${user.trafficLimitGb}GB` : 'unlimited'}`);
  }
  if (parsed.data.expiresAt !== undefined) {
    user.expiresAt = parsed.data.expiresAt ? parsed.data.expiresAt : null;
    changes.push(`expiry=${user.expiresAt || 'never'}`);
  }
  if (parsed.data.notes !== undefined) {
    user.notes = parsed.data.notes.trim();
    changes.push('notes updated');
  }
  if (parsed.data.allowedServerIds !== undefined) {
    const nextServers = Array.from(new Set(parsed.data.allowedServerIds));
    for (const sid of nextServers) affectedServers.add(sid);
    user.allowedServerIds = nextServers;
    changes.push(`servers=${nextServers.length}`);
  }
  if (parsed.data.protocol !== undefined) {
    user.protocol = parsed.data.protocol;
    changes.push(`protocol=${user.protocol}`);
  }
  if (parsed.data.maxDevices !== undefined) {
    user.maxDevices = parsed.data.maxDevices;
    changes.push(`maxDevices=${user.maxDevices ?? 'unlimited'}`);
  }
  if (parsed.data.onHold !== undefined) {
    user.onHold = parsed.data.onHold;
    if (!user.onHold) user.onHoldDays = null;
    changes.push(user.onHold ? 'onHold=true' : 'onHold=false');
  }
  if (parsed.data.onHoldDays !== undefined) {
    user.onHoldDays = user.onHold ? parsed.data.onHoldDays : null;
  }
  if (parsed.data.trafficResetStrategy !== undefined) {
    user.trafficResetStrategy = parsed.data.trafficResetStrategy as TrafficResetStrategy;
    changes.push(`resetStrategy=${user.trafficResetStrategy}`);
  }
  if (parsed.data.squadIds !== undefined) {
    user.squadIds = Array.from(new Set(parsed.data.squadIds));
    changes.push(`squads=${user.squadIds.length}`);
  }
  if (parsed.data.resetTraffic) {
    user.uploadBytes = 0;
    user.downloadBytes = 0;
    user.disabledReason = null;
    for (const sid of user.allowedServerIds) {
      db.userServerTraffic[`${user.id}:${sid}`] = {
        uploadBytes: 0,
        downloadBytes: 0,
        updatedAt: new Date().toISOString(),
      };
    }
    changes.push('traffic reset');
  }
  if (parsed.data.regenerateUuid) {
    user.uuid = crypto.randomUUID();
    user.ssPassword = generateShadowsocks2022Key('2022-blake3-aes-256-gcm');
    user.hy2Password = generateHysteriaPassword(18);
    rotateUserSubscriptionToken(user);
    changes.push('UUID, SS/Hy2 keys & subscription rotated');
  }
  if (parsed.data.enabled !== undefined && parsed.data.enabled !== user.enabled) {
    user.enabled = parsed.data.enabled;
    user.disabledReason = parsed.data.enabled ? null : 'Disabled by admin';
    changes.push(parsed.data.enabled ? 'enabled' : 'disabled');
  }

  user.updatedAt = new Date().toISOString();
  saveDb();
  syncAffectedServers(Array.from(affectedServers), req);

  addAudit({
    ...auditActor(req),
    action: 'user.updated',
    target: user.name,
    objectType: 'user',
    objectId: user.id,
    detail: changes.join(' · ') || 'No changes',
    outcome: 'success',
  });

  res.json({ user: serializeUserWithStatus(user, resolvePublicBaseUrl(req)) });
});

app.delete('/api/users/:id', (req: AuthedRequest, res) => {
  const db = loadDb();
  const actor = req.adminAccount!;
  const idx = db.users.findIndex((u) => u.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'User not found' });
    return;
  }
  const target = db.users[idx];
  if (!canAdminAccessUser(actor, target)) {
    res.status(403).json({ error: 'You do not have permission to delete this user.' });
    return;
  }

  const affectedServers = [...target.allowedServerIds];
  db.users.splice(idx, 1);

  // Cascade: revoke & remove subscription + per-server traffic records
  db.subscriptions = db.subscriptions.filter((s) => s.userId !== target.id);
  for (const key of Object.keys(db.userServerTraffic)) {
    if (key.startsWith(`${target.id}:`)) {
      delete db.userServerTraffic[key];
    }
  }
  saveDb();

  // Remove Xray clients from every assigned server
  syncAffectedServers(affectedServers, req);

  appendLog('info', 'panel', `Cascade deleted user ${target.name} from ${affectedServers.length} server(s) and revoked subscription`);
  addAudit({
    ...auditActor(req),
    action: 'user.deleted',
    target: target.name,
    objectType: 'user',
    objectId: target.id,
    detail: `Removed client UUID ${target.uuid} from ${affectedServers.length} server(s) and revoked subscription`,
    outcome: 'warning',
  });
  res.json({ ok: true, id: target.id, syncedServers: affectedServers.length });
});

app.get('/api/users/:id/config', async (req: AuthedRequest, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) {
    res.status(404).json({ error: 'User not found' });
    return;
  }
  if (!canAdminAccessUser(req.adminAccount!, user)) {
    res.status(403).json({ error: 'You do not have permission to view this user config.' });
    return;
  }

  const assignedTargets = db.servers
    .filter((s) => s.enabled && user.allowedServerIds.includes(s.id))
    .map(serverToSubTarget);
  const baseUrl = resolvePublicBaseUrl(req);
  const happMeta = buildHappMetaForUser(user, baseUrl);
  const tpl = happMeta.remarkTemplate;
  const vlessLinks = buildUserVlessLinks(user, assignedTargets, tpl);
  const vmessLinks = buildUserVmessLinks(user, assignedTargets, tpl);
  const trojanLinks = buildUserTrojanLinks(user, assignedTargets, tpl);
  const ssLinks = buildUserShadowsocksLinks(user, assignedTargets, tpl);
  const hy2Links = buildUserHysteria2Links(user, assignedTargets, tpl);
  const allLinks = buildAllProtocolLinks(user, assignedTargets, tpl);
  const primaryServer = db.servers.find((s) => s.enabled && user.allowedServerIds.includes(s.id)) || getPrimaryServer();
  const primaryTarget = assignedTargets[0] || (primaryServer ? serverToSubTarget(primaryServer) : null);
  const primaryLink =
    vlessLinks[0]?.link ||
    vmessLinks[0]?.link ||
    trojanLinks[0]?.link ||
    ssLinks[0]?.link ||
    hy2Links[0]?.link ||
    '';
  const sub = getOrCreateSubscription(user);
  const subscriptionUrl = `${baseUrl}/api/sub/${user.subToken}`;
  const subPageUrl = `${baseUrl}/sub/${user.subToken}`;
  const happDeepLink = buildHappAddDeepLink(`${subscriptionUrl}?format=happ`);
  const happRoutingDeepLink = buildHappRoutingDeepLink(happMeta.routingPreset);
  const happSubscriptionText = buildHappSubscriptionBody(user, assignedTargets, happMeta);

  const hy2Users = primaryServer
    ? db.users
        .filter((u) => u.allowedServerIds.includes(primaryServer.id) && isUserEligibleForConfig(u))
        .map((u) => ({ name: u.name, password: u.hy2Password }))
    : [];
  const hysteria2ServerYaml = primaryTarget
    ? buildHysteria2ServerYaml({
        port: primaryTarget.hy2Port,
        sni: primaryTarget.hy2Sni || primaryTarget.sni,
        obfsPassword: primaryTarget.hy2ObfsPassword,
        users: hy2Users,
      })
    : '# Добавьте хотя бы один сервер с Hysteria2';

  const [qrDataUrl, happQrDataUrl] = await Promise.all([
    QRCode.toDataURL(primaryLink || subscriptionUrl, {
      width: 280,
      margin: 2,
      color: { dark: '#0f172a', light: '#f8fafc' },
      errorCorrectionLevel: 'M',
    }),
    QRCode.toDataURL(subscriptionUrl, {
      width: 280,
      margin: 2,
      color: { dark: '#0f172a', light: '#f8fafc' },
      errorCorrectionLevel: 'M',
    }),
  ]);

  res.json({
    userId: user.id,
    name: user.name,
    uuid: user.uuid,
    ssPassword: user.ssPassword,
    hy2Password: user.hy2Password,
    trojanPassword: user.trojanPassword || '',
    maxDevices: user.maxDevices ?? null,
    onHold: Boolean(user.onHold),
    onHoldDays: user.onHoldDays ?? null,
    trafficResetStrategy: user.trafficResetStrategy || 'no_reset',
    vlessLink: primaryLink,
    vlessLinks,
    vmessLinks,
    trojanLinks,
    ssLinks,
    hy2Links,
    allLinks,
    subscriptionUrl,
    subPageUrl,
    happDeepLink,
    happRoutingDeepLink,
    happSubscriptionText,
    subscriptionRevoked: sub.revoked,
    clashYaml: buildClashYaml(user, assignedTargets, tpl),
    singboxJson: buildSingboxJson(user, assignedTargets, tpl),
    hysteria2ServerYaml,
    qrDataUrl,
    happQrDataUrl,
    eligible: isUserEligibleForConfig(user),
    status: getUserStatus(user),
    params: {
      address: primaryTarget?.address || '',
      port: primaryTarget?.port || 443,
      security: 'reality',
      pbk: primaryTarget?.publicKey || '',
      sid: primaryTarget?.shortIds[0] || '',
      sni: primaryTarget?.sni || '',
      fp: primaryTarget?.fingerprint || 'chrome',
      flow: primaryTarget?.flow ?? 'xtls-rprx-vision',
      type: primaryTarget?.networkType || 'tcp',
    },
  });
});

// =========================================================================
// Subscriptions Management
// =========================================================================

app.get('/api/subscriptions', (req: AuthedRequest, res) => {
  const db = loadDb();
  const actor = req.adminAccount!;
  const baseUrl = resolvePublicBaseUrl(req);
  const list = db.users
    .filter((u) => canAdminAccessUser(actor, u))
    .map((u) => {
      const sub = getOrCreateSubscription(u);
      return toSubscriptionInfo(sub, u, baseUrl);
    });
  res.json({ subscriptions: list });
});

app.post('/api/users/:id/subscription/rotate', (req: AuthedRequest, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) {
    res.status(404).json({ error: 'User not found' });
    return;
  }
  if (!canAdminAccessUser(req.adminAccount!, user)) {
    res.status(403).json({ error: 'You do not have permission to rotate this subscription.' });
    return;
  }
  const nextSub = rotateUserSubscriptionToken(user);
  addAudit({
    ...auditActor(req),
    action: 'subscription.rotated',
    target: user.name,
    objectType: 'subscription',
    objectId: nextSub.id,
    detail: 'Rotated subscription token (old URL invalidated)',
    outcome: 'warning',
  });
  res.json({ subscription: toSubscriptionInfo(nextSub, user, resolvePublicBaseUrl(req)) });
});

app.delete('/api/users/:id/subscription', (req: AuthedRequest, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) {
    res.status(404).json({ error: 'User not found' });
    return;
  }
  if (!canAdminAccessUser(req.adminAccount!, user)) {
    res.status(403).json({ error: 'You do not have permission to revoke this subscription.' });
    return;
  }
  const sub = revokeUserSubscriptionToken(user);
  addAudit({
    ...auditActor(req),
    action: 'subscription.revoked',
    target: user.name,
    objectType: 'subscription',
    objectId: sub.id,
    detail: 'Revoked subscription token; client can no longer fetch configs',
    outcome: 'warning',
  });
  res.json({ ok: true, subscription: toSubscriptionInfo(sub, user, resolvePublicBaseUrl(req)) });
});

app.delete('/api/users/:id/devices/:deviceId', (req: AuthedRequest, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) {
    res.status(404).json({ error: 'User not found' });
    return;
  }
  if (!canAdminAccessUser(req.adminAccount!, user)) {
    res.status(403).json({ error: 'You do not have permission to manage devices for this user.' });
    return;
  }
  const { removed, sub } = removeSubscriptionDevice(user, req.params.deviceId);
  if (!removed) {
    res.status(404).json({ error: 'Device not found' });
    return;
  }
  addAudit({
    ...auditActor(req),
    action: 'subscription.device_removed',
    target: user.name,
    objectType: 'subscription',
    objectId: sub.id,
    detail: `Removed bound device ${req.params.deviceId}`,
    outcome: 'success',
  });
  res.json({ ok: true, subscription: toSubscriptionInfo(sub, user, resolvePublicBaseUrl(req)) });
});

app.post('/api/users/:id/devices/reset', (req: AuthedRequest, res) => {
  const db = loadDb();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) {
    res.status(404).json({ error: 'User not found' });
    return;
  }
  if (!canAdminAccessUser(req.adminAccount!, user)) {
    res.status(403).json({ error: 'You do not have permission to reset devices for this user.' });
    return;
  }
  const { clearedCount, sub } = resetSubscriptionDevices(user);
  addAudit({
    ...auditActor(req),
    action: 'subscription.devices_reset',
    target: user.name,
    objectType: 'subscription',
    objectId: sub.id,
    detail: `Reset ${clearedCount} bound device(s) for subscription`,
    outcome: 'warning',
  });
  res.json({ ok: true, clearedCount, subscription: toSubscriptionInfo(sub, user, resolvePublicBaseUrl(req)) });
});

// =========================================================================
// Access Squads (Remnawave-style Internal Groups) & Scheduled Resets
// =========================================================================

app.post('/api/users/reset-due-traffic', requireOwner, (req: AuthedRequest, res) => {
  const resetUsers = applyScheduledTrafficResets(new Date(), getClientIp(req));
  res.json({ ok: true, resetCount: resetUsers.length, resetUsers });
});

app.get('/api/squads', (_req, res) => {
  const db = loadDb();
  const list = (db.squads || []).map((sq) => ({
    ...sq,
    memberCount: db.users.filter((u) => Array.isArray(u.squadIds) && u.squadIds.includes(sq.id)).length,
  }));
  res.json({ squads: list });
});

app.post('/api/squads', requireOwner, (req: AuthedRequest, res) => {
  const parsed = squadSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid squad payload' });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.squads)) db.squads = [];
  const nowIso = new Date().toISOString();
  const squad: AccessSquad = {
    id: `sq-${crypto.randomBytes(6).toString('hex')}`,
    name: parsed.data.name,
    description: parsed.data.description || '',
    serverIds: Array.from(new Set(parsed.data.serverIds)),
    protocols: Array.from(new Set(parsed.data.protocols)),
    defaultTrafficLimitGb: parsed.data.defaultTrafficLimitGb ?? null,
    defaultMaxDevices: parsed.data.defaultMaxDevices ?? null,
    defaultResetStrategy: parsed.data.defaultResetStrategy || 'no_reset',
    defaultOnHoldDays: parsed.data.defaultOnHoldDays ?? null,
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  db.squads.push(squad);
  saveDb();
  addAudit({
    ...auditActor(req),
    action: 'squad.created',
    target: squad.name,
    objectType: 'squad',
    objectId: squad.id,
    detail: `Servers: ${squad.serverIds.length} · Protocols: ${squad.protocols.join(',')}`,
    outcome: 'success',
  });
  res.status(201).json({ squad: { ...squad, memberCount: 0 } });
});

app.patch('/api/squads/:id', requireOwner, (req: AuthedRequest, res) => {
  const parsed = squadSchema.partial().safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid squad update' });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.squads)) db.squads = [];
  const sq = db.squads.find((item) => item.id === req.params.id);
  if (!sq) {
    res.status(404).json({ error: 'Squad not found' });
    return;
  }
  const d = parsed.data;
  if (d.name !== undefined) sq.name = d.name;
  if (d.description !== undefined) sq.description = d.description;
  if (d.serverIds !== undefined) sq.serverIds = Array.from(new Set(d.serverIds));
  if (d.protocols !== undefined) sq.protocols = Array.from(new Set(d.protocols));
  if (d.defaultTrafficLimitGb !== undefined) sq.defaultTrafficLimitGb = d.defaultTrafficLimitGb;
  if (d.defaultMaxDevices !== undefined) sq.defaultMaxDevices = d.defaultMaxDevices;
  if (d.defaultResetStrategy !== undefined) sq.defaultResetStrategy = d.defaultResetStrategy;
  if (d.defaultOnHoldDays !== undefined) sq.defaultOnHoldDays = d.defaultOnHoldDays;
  sq.updatedAt = new Date().toISOString();
  saveDb();
  const memberCount = db.users.filter((u) => Array.isArray(u.squadIds) && u.squadIds.includes(sq.id)).length;
  res.json({ squad: { ...sq, memberCount } });
});

app.delete('/api/squads/:id', requireOwner, (req: AuthedRequest, res) => {
  const db = loadDb();
  if (!Array.isArray(db.squads)) db.squads = [];
  const idx = db.squads.findIndex((item) => item.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'Squad not found' });
    return;
  }
  const [removed] = db.squads.splice(idx, 1);
  for (const user of db.users) {
    if (Array.isArray(user.squadIds)) {
      user.squadIds = user.squadIds.filter((id) => id !== removed.id);
    }
  }
  saveDb();
  addAudit({
    ...auditActor(req),
    action: 'squad.deleted',
    target: removed.name,
    objectType: 'squad',
    objectId: removed.id,
    detail: 'Squad deleted and detached from users',
    outcome: 'warning',
  });
  res.json({ ok: true });
});

// =========================================================================
// Settings & Xray Config (Per-Server Compatible)
// =========================================================================

app.get('/api/settings', (_req, res) => {
  res.json({ settings: toSafeSettings() });
});

app.patch('/api/settings', requireOwner, (req: AuthedRequest, res) => {
  const parsed = updateSettingsSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Invalid settings' });
    return;
  }
  const db = loadDb();
  const updates = parsed.data;
  const { warp: warpPatch, ...otherUpdates } = updates;
  Object.assign(db.settings, otherUpdates);
  if (warpPatch) {
    const prevWarp = { ...defaultWarpSettings(), ...(db.settings.warp || {}) };
    db.settings.warp = {
      ...prevWarp,
      ...warpPatch,
      privateKey:
        warpPatch.privateKey && warpPatch.privateKey.trim().length > 0
          ? warpPatch.privateKey.trim()
          : prevWarp.privateKey,
    };
  }

  // Keep primary server record synchronized with global Settings form if present
  const primary = getPrimaryServer();
  if (primary) {
    if (updates.serverAddress !== undefined) primary.address = updates.serverAddress;
    if (updates.port !== undefined) primary.port = updates.port;
    if (updates.sni !== undefined) primary.sni = updates.sni;
    if (updates.serverNames !== undefined) primary.serverNames = updates.serverNames;
    if (updates.dest !== undefined) primary.dest = updates.dest;
    if (updates.fingerprint !== undefined) primary.fingerprint = updates.fingerprint;
    if (updates.flow !== undefined) primary.flow = updates.flow;
    if (updates.networkType !== undefined) primary.networkType = updates.networkType;
    if (updates.shortIds !== undefined) primary.shortIds = updates.shortIds;
    if (updates.statsApiPort !== undefined) primary.statsApiPort = updates.statsApiPort;
    primary.updatedAt = new Date().toISOString();
  }
  saveDb();

  if (updates.statsIntervalSeconds !== undefined && !process.env.PANEL_API_ONLY) {
    startBackgroundScheduler();
  }

  addAudit({
    ...auditActor(req),
    action: 'settings.updated',
    target: 'xray-settings',
    objectType: 'settings',
    objectId: primary?.id || 'global',
    detail: `Updated fields: ${Object.keys(updates).join(', ')}`,
    outcome: 'success',
  });

  res.json({ settings: toSafeSettings() });
});

app.post('/api/settings/generate-keys', requireOwner, (req: AuthedRequest, res) => {
  const db = loadDb();
  const kp = generateRealityKeypair();
  const shortId = generateShortId(8);
  db.settings.privateKey = kp.privateKey;
  db.settings.publicKey = kp.publicKey;
  db.settings.shortIds = [shortId];

  const primary = getPrimaryServer();
  if (primary) {
    primary.privateKeyEncrypted = encryptSecret(kp.privateKey);
    primary.publicKey = kp.publicKey;
    primary.shortIds = [shortId];
    const rotNowIso = new Date().toISOString();
    primary.realityKeyRotatedAt = rotNowIso;
    primary.realityKeyExpiresAt = new Date(Date.now() + 90 * 86400 * 1000).toISOString();
    primary.updatedAt = rotNowIso;
  }
  saveDb();

  appendLog('info', 'panel', `Generated new X25519 Reality keypair (${kp.method}) and shortId ${shortId}`);
  addAudit({
    ...auditActor(req),
    action: 'settings.keypair_rotated',
    target: primary?.name || 'global-settings',
    objectType: 'server',
    objectId: primary?.id || 'global',
    detail: `Generated new encrypted X25519 keypair via ${kp.method} and shortId ${shortId}`,
    outcome: 'warning',
  });

  res.json({
    method: kp.method,
    publicKey: kp.publicKey,
    shortId,
    settings: toSafeSettings(),
  });
});

app.get('/api/xray/config', (req: AuthedRequest, res) => {
  const db = loadDb();
  const actor = req.adminAccount!;
  const serverId = typeof req.query.serverId === 'string' ? req.query.serverId : '';
  const visibleServers = db.servers.filter((s) => canAdminAccessServer(actor, s.id));
  let srv = serverId ? db.servers.find((s) => s.id === serverId) : undefined;
  if (srv && !canAdminAccessServer(actor, srv.id)) {
    res.status(403).json({ error: 'Нет доступа к конфигурации этого сервера.' });
    return;
  }
  if (!srv) {
    const primary = getPrimaryServer();
    srv = primary && canAdminAccessServer(actor, primary.id) ? primary : visibleServers[0];
  }
  if (!srv) {
    res.json({
      serverId: '',
      serverName: db.servers.length === 0 ? 'Нет серверов' : 'Нет доступных серверов',
      generatedConfig: '{}',
      appliedConfig: null,
      pendingChanges: false,
      includedUsers: [],
      excludedUsers: [],
      backups: db.backups.map(({ configJson: _omit, ...rest }) => rest),
      validation: {
        valid: true,
        mode: 'schema',
        errors: [],
        warnings: [
          db.servers.length === 0
            ? 'Серверы ещё не добавлены.'
            : 'Для вашего аккаунта не назначено ни одного сервера.',
        ],
      },
      xrayBinaryAvailable: detectXrayBinary().available,
      lastAppliedAt: null,
    });
    return;
  }

  const now = new Date();
  const assignedUsers = db.users.filter((u) => u.allowedServerIds.includes(srv.id));
  const cfgUsers = srv.shareEnabled !== false ? [...assignedUsers, getServerShareClient(srv)] : assignedUsers;
  const configObj = buildXrayConfig(
    cfgUsers,
    serverToPanelSettings(srv, db.settings),
    now,
    serverToSsOptions(srv),
    serverToVmessOptions(srv),
    serverToTrojanOptions(srv)
  );
  const generatedConfig = JSON.stringify(configObj, null, 2);
  const validation = validateXrayConfig(configObj);
  const includedUsers = assignedUsers
    .filter((u) => isUserEligibleForConfig(u, now))
    .map((u) => ({ id: u.id, name: u.name, uuid: u.uuid }));
  const excludedUsers = assignedUsers
    .filter((u) => !isUserEligibleForConfig(u, now))
    .map((u) => ({ id: u.id, name: u.name, reason: getUserStatus(u, now) }));

  const appliedConfig = db.appliedConfigByServer[srv.id] || (srv.isPrimary ? db.appliedConfigJson : null);

  res.json({
    serverId: srv.id,
    serverName: srv.name,
    generatedConfig,
    appliedConfig,
    pendingChanges: appliedConfig !== generatedConfig,
    includedUsers,
    excludedUsers,
    backups: db.backups.map(({ configJson: _omit, ...rest }) => rest),
    validation,
    xrayBinaryAvailable: detectXrayBinary().available,
    lastAppliedAt: db.lastAppliedByServer[srv.id] || db.lastAppliedAt,
  });
});

app.post('/api/xray/apply', (req: AuthedRequest, res) => {
  const db = loadDb();
  const serverId = typeof req.body?.serverId === 'string' ? req.body.serverId : '';
  const srv = db.servers.find((s) => s.id === serverId) || getPrimaryServer();
  if (!srv) {
    res.status(400).json({ error: 'Сначала добавьте хотя бы один сервер.' });
    return;
  }
  if (!canAdminAccessServer(req.adminAccount!, srv.id)) {
    res.status(403).json({ error: 'Not allowed to apply config to this server.' });
    return;
  }
  const actor = auditActor(req);
  const result = syncConfigForServer(srv, actor.actor, actor.actorAdminId, actor.actorRole, actor.ip);
  if (!result.ok) {
    res.status(400).json({ error: result.error, validation: result.validation });
    return;
  }
  res.json({
    ok: true,
    appliedAt: srv.lastSyncedAt,
    reloaded: false,
    message: `Validated and synced config for ${srv.name}.`,
    validation: result.validation,
  });
});

app.post('/api/xray/rollback/:backupId', requireOwner, (req: AuthedRequest, res) => {
  const db = loadDb();
  const backup = db.backups.find((b) => b.id === req.params.backupId);
  if (!backup) {
    res.status(404).json({ error: 'Backup snapshot not found.' });
    return;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(backup.configJson);
  } catch {
    res.status(400).json({ error: 'Backup snapshot contains invalid JSON.' });
    return;
  }
  const validation = validateXrayConfig(parsed);
  if (!validation.valid) {
    res.status(400).json({ error: 'Backup snapshot failed validation.', validation });
    return;
  }

  const targetSrv = (backup.serverId && db.servers.find((s) => s.id === backup.serverId)) || getPrimaryServer();
  if (!targetSrv) {
    res.status(400).json({ error: 'Сначала добавьте хотя бы один сервер.' });
    return;
  }
  const nowIso = new Date().toISOString();
  db.appliedConfigByServer[targetSrv.id] = backup.configJson;
  db.lastAppliedByServer[targetSrv.id] = nowIso;
  if (targetSrv.isPrimary) {
    writeAppliedConfigFile(backup.configJson);
    db.appliedConfigJson = backup.configJson;
    db.lastAppliedAt = nowIso;
  }
  saveDb();

  appendLog('warning', 'core', `Rolled back ${targetSrv.name} config to backup ${backup.id}`);
  addAudit({
    ...auditActor(req),
    action: 'xray.rollback',
    target: targetSrv.name,
    objectType: 'backup',
    objectId: backup.id,
    detail: `Restored backup from ${backup.createdAt} (${backup.sha256.slice(0, 12)})`,
    outcome: 'warning',
  });

  res.json({ ok: true, backupId: backup.id, validation });
});

app.post('/api/xray/sync-stats', (req: AuthedRequest, res) => {
  const result = runTrafficSyncAndEnforcement(req.adminUser || 'admin', getClientIp(req));
  res.json(result);
});

app.get('/api/xray/logs', (req, res) => {
  const db = loadDb();
  const linesParam = Math.max(10, Math.min(1000, Number(req.query.lines || 200)));
  const level = typeof req.query.level === 'string' ? req.query.level.toLowerCase() : 'all';
  const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';

  let filtered = db.logs;
  if (level !== 'all') {
    filtered = filtered.filter((l) => l.level === level);
  }
  if (q) {
    filtered = filtered.filter(
      (l) => l.message.toLowerCase().includes(q) || l.source.toLowerCase().includes(q)
    );
  }
  const sliced = filtered.slice(-linesParam).reverse();
  res.json({ lines: sliced, totalStored: db.logs.length });
});

app.get('/api/audit', (req: AuthedRequest, res) => {
  const db = loadDb();
  const actor = req.adminAccount!;
  const limit = Math.max(10, Math.min(500, Number(req.query.limit || 150)));
  const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
  const roleFilter = typeof req.query.role === 'string' ? req.query.role.toLowerCase() : 'all';

  let entries = db.audits;
  if (actor.role !== 'owner') {
    entries = entries.filter((e) => e.actorAdminId === actor.id);
  }
  if (roleFilter !== 'all') {
    entries = entries.filter((e) => (e.actorRole || 'system') === roleFilter);
  }
  if (q) {
    entries = entries.filter(
      (e) =>
        e.action.toLowerCase().includes(q) ||
        e.target.toLowerCase().includes(q) ||
        e.detail.toLowerCase().includes(q) ||
        e.actor.toLowerCase().includes(q) ||
        (e.objectType || '').toLowerCase().includes(q)
    );
  }
  res.json({ entries: entries.slice(0, limit) });
});

// =========================================================================
// Encrypted Backups & Restore (Owner Only)
// =========================================================================

app.get('/api/backups', requireOwner, (_req, res) => {
  const db = loadDb();
  const cfg = getBackupConfig();
  const overview: BackupsOverview = {
    backups: db.fullBackups,
    retentionCount: cfg.retentionCount,
    scheduleHours: cfg.scheduleHours,
    encryptionConfigured: cfg.encryptionConfigured,
    encryptionSource: cfg.encryptionSource,
    remoteTarget: cfg.remoteTarget,
    remoteConfigured: cfg.remoteConfigured,
    lastBackupAt: db.fullBackups[0]?.createdAt || null,
  };
  res.json(overview);
});

app.post('/api/backups', requireOwner, async (req: AuthedRequest, res) => {
  const result = await performFullEncryptedBackup('manual', auditActor(req));
  if (!result.ok) {
    res.status(500).json({ error: result.error });
    return;
  }
  res.status(201).json(result);
});

app.get('/api/backups/:id/download', requireOwner, (req: AuthedRequest, res) => {
  const db = loadDb();
  const rec = db.fullBackups.find((b) => b.id === req.params.id);
  if (!rec) {
    res.status(404).json({ error: 'Backup record not found.' });
    return;
  }
  let safePath: string;
  try {
    safePath = resolveSafeBackupPath(rec.fileName, getBackupConfig().dir);
  } catch {
    res.status(400).json({ error: 'Invalid backup archive path.' });
    return;
  }
  if (!fs.existsSync(safePath)) {
    res.status(404).json({ error: 'Backup archive file no longer exists on disk.' });
    return;
  }
  addAudit({
    ...auditActor(req),
    action: 'backup.downloaded',
    target: rec.fileName,
    objectType: 'backup_archive',
    objectId: rec.id,
    detail: 'Downloaded encrypted backup archive',
    outcome: 'success',
  });
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Content-Disposition', `attachment; filename="${rec.fileName}"`);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  fs.createReadStream(safePath).pipe(res);
});

app.post('/api/backups/:id/restore', requireOwner, async (req: AuthedRequest, res) => {
  const db = loadDb();
  const rec = db.fullBackups.find((b) => b.id === req.params.id);
  if (!rec) {
    res.status(404).json({ error: 'Backup record not found.' });
    return;
  }
  let safePath: string;
  try {
    safePath = resolveSafeBackupPath(rec.fileName, getBackupConfig().dir);
  } catch {
    res.status(400).json({ error: 'Invalid backup archive path.' });
    return;
  }
  if (!fs.existsSync(safePath)) {
    res.status(404).json({ error: 'Backup archive file missing from disk.' });
    return;
  }

  // Validate decryption, SHA-256 checksum, manifest, and every embedded Xray config BEFORE mutating state
  const check = decryptAndValidateBackup({ filePath: safePath, expectedSha256: rec.sha256 });
  if (!check.valid || !check.archive) {
    addAudit({
      ...auditActor(req),
      action: 'backup.restore_rejected',
      target: rec.fileName,
      objectType: 'backup_archive',
      objectId: rec.id,
      detail: check.errors.join('; ') || 'Validation failed before restore',
      outcome: 'failure',
    });
    res.status(400).json({
      error: check.errors[0] || 'Backup failed validation before restore.',
      errors: check.errors,
      validationMode: check.validationMode,
    });
    return;
  }

  // Snapshot current state as a safety pre-restore backup
  const prevStateSnapshot = JSON.parse(JSON.stringify(db));
  const safetyRes = await performFullEncryptedBackup('pre_restore', auditActor(req));
  if (!safetyRes.ok) {
    res.status(500).json({ error: `Aborted restore: could not create pre-restore safety backup (${safetyRes.error}).` });
    return;
  }

  try {
    const currentDb = loadDb();
    const preserved = {
      fullBackups: currentDb.fullBackups,
    };
    const nextDb = replaceDbStateForRestore(check.archive.db, preserved);

    // Apply validated server configs from archive
    for (const [sid, cfgJson] of Object.entries(check.archive.configs)) {
      nextDb.appliedConfigByServer[sid] = cfgJson;
      nextDb.lastAppliedByServer[sid] = new Date().toISOString();
      const srv = nextDb.servers.find((s) => s.id === sid);
      if (srv && srv.isPrimary) {
        nextDb.appliedConfigJson = cfgJson;
        nextDb.lastAppliedAt = new Date().toISOString();
        writeAppliedConfigFile(cfgJson);
      }
    }
    saveDb();

    appendLog(
      'warning',
      'backup',
      `Restored backup ${rec.fileName} (${Object.keys(check.archive.configs).length} config(s) validated via ${check.validationMode}); safety backup: ${safetyRes.record.fileName}`
    );
    addAudit({
      ...auditActor(req),
      action: 'backup.restored',
      target: rec.fileName,
      objectType: 'backup_archive',
      objectId: rec.id,
      detail: `Validated (${check.validationMode}) and restored DB + ${Object.keys(check.archive.configs).length} config(s). Pre-restore backup: ${safetyRes.record.id}`,
      outcome: 'warning',
    });

    res.json({
      ok: true,
      restoredBackupId: rec.id,
      safetyBackupId: safetyRes.record.id,
      validationMode: check.validationMode,
    });
  } catch (err) {
    // Roll back immediately to pre-restore snapshot
    const currentDb = loadDb();
    replaceDbStateForRestore(prevStateSnapshot, {
      fullBackups: currentDb.fullBackups,
    });
    const safeMsg = redactSecrets(err instanceof Error ? err.message : 'Restore failed and rolled back');
    res.status(500).json({ error: safeMsg });
  }
});

app.delete('/api/backups/:id', requireOwner, (req: AuthedRequest, res) => {
  const db = loadDb();
  const idx = db.fullBackups.findIndex((b) => b.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'Backup record not found.' });
    return;
  }
  const [removed] = db.fullBackups.splice(idx, 1);
  try {
    const safePath = resolveSafeBackupPath(removed.fileName, getBackupConfig().dir);
    if (fs.existsSync(safePath)) fs.unlinkSync(safePath);
  } catch {
    // Ignore missing or already-removed file
  }
  saveDb();

  addAudit({
    ...auditActor(req),
    action: 'backup.deleted',
    target: removed.fileName,
    objectType: 'backup_archive',
    objectId: removed.id,
    detail: 'Deleted encrypted backup archive from local storage',
    outcome: 'warning',
  });
  res.json({ ok: true, id: removed.id });
});

app.get('/api/export/vps-files', (_req, res) => {
  res.json({ files: listVpsBundleFiles() });
});

app.get('/api/export/python-repo', async (req: AuthedRequest, res) => {
  try {
    const zipBuffer = await buildVpsBundleZip();
    addAudit({
      ...auditActor(req),
      action: 'repo.exported',
      target: 'xray-reality-panel-vps.zip',
      objectType: 'bundle',
      objectId: 'vps-zip',
      detail: `Exported Python 3.12 + FastAPI + Alembic + Docker Compose VPS repo (${Math.round(zipBuffer.length / 1024)} KB)`,
      outcome: 'success',
    });
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="xray-reality-panel-vps.zip"');
    res.send(zipBuffer);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Failed to build VPS zip archive';
    res.status(500).json({ error: msg });
  }
});

// =========================================================================
// Vite Dev Middleware (development) / Static Dist (production)
// =========================================================================

async function startServer() {
  if (process.env.PANEL_API_ONLY) {
    // Frontend is served as static files by the hosting CDN; only the API runs here.
  } else if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexHtml = path.join(distDir, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(500).send('Frontend build not found.');
      }
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Xray Reality Control server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal startup error:', err);
  process.exit(1);
});
