import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import express, { type NextFunction, type Request, type Response } from 'express';
import QRCode from 'qrcode';
import { z } from 'zod';
import type {
  AccessSquad,
  AdminAccount,
  AdminPermissions,
  AdminRole,
  AnalyticsSummary,
  Announcement,
  AutomationRunResult,
  BackupsOverview,
  BackupTrigger,
  ConfigBackup,
  DrivePublishedLink,
  InviteCode,
  ProtocolType,
  SafeSettings,
  ServicePlan,
  SubProfile,
  TrafficResetStrategy,
  VpnUser,
  WebhookEventType,
} from './src/types.ts';
import {
  addAudit,
  appendLog,
  applyRenameTransform,
  applyScheduledTrafficResets,
  authenticateAdmin,
  checkLoginRateLimit,
  clearFailedLogins,
  createSession,
  flushPersistence,
  generateInviteCode,
  getAdminById,
  getAdminByUsername,
  getAdminUsername,
  getOrCreateSubscription,
  getOwnerAdmin,
  getPaths,
  getPersistenceError,
  getPersistenceMode,
  getServerShareClient,
  hashPassword,
  isEnvPasswordConfigured,
  isInviteRedeemable,
  listSessionsForAdmin,
  loadDb,
  needsAdminSetup,
  recordFailedLogin,
  replaceDbStateForRestore,
  removeSubscriptionDevice,
  resetSubscriptionDevices,
  revokeAllSessionsForAdmin,
  revokeSession,
  revokeSessionById,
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
  syncPersistenceBeforeRequest,
  toSafeAdmin,
  toSafeServer,
  toSafeSubSource,
  toSafeWebhook,
  toSubscriptionInfo,
  verifyPassword,
  verifySession,
  writeAppliedConfigFile,
  type StoredAdmin,
  type StoredServer,
  type StoredSubscriptionSource,
  type StoredWebhookRule,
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
  hasAdminPermission,
} from './server/policies.ts';
import { parseManyNodeUris, parseNodeUri, type ParsedNodeUri } from './server/nodeUriParser.ts';
import {
  computeNodeFingerprint,
  fetchAndParseSubscriptionUrl,
} from './server/subAggregator.ts';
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
  formatBytes,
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
import { renderRedeemPage } from './server/redeemPage.ts';
import {
  applySubProfileFilter,
  buildWebhookPayload,
  detectCountryFromName,
  maskWebhookUrl,
  parseBulkUsersInput,
  renderPublicStatusPage,
  renderStatusBadgeSvg,
  buildPanelDigestText,
  signWebhookBody,
  validateWebhookUrlAsync,
} from './server/v15Mega.ts';
import { buildVpsBundleZip, listVpsBundleFiles } from './server/vpsBundle.ts';

function readCliArg(flag: string): string | undefined {
  const idx = process.argv.indexOf(flag);
  if (idx !== -1 && typeof process.argv[idx + 1] === 'string') {
    return process.argv[idx + 1];
  }
  const eq = process.argv.find((a) => a.startsWith(`${flag}=`));
  return eq ? eq.slice(flag.length + 1) : undefined;
}

const cliPort = Number(readCliArg('--port'));
const PORT = Number.isFinite(cliPort) && cliPort > 0 ? cliPort : Number(process.env.PORT || 3000);
const HOST = readCliArg('--host') || '0.0.0.0';
const SESSION_COOKIE_NAME = 'xray_panel_session';

const IS_SERVERLESS =
  process.env.NETLIFY === 'true' ||
  process.env.SERVERLESS === 'true' ||
  Boolean(process.env.AWS_LAMBDA_FUNCTION_NAME);

const app = express();
app.set('trust proxy', 1);
app.set('etag', false);

// Strip Netlify Functions mount prefix when requests are routed via /.netlify/functions/api/*
app.use((req, _res, next) => {
  const fnPrefix = '/.netlify/functions/api';
  if (req.url === fnPrefix) {
    req.url = '/';
  } else if (req.url.startsWith(`${fnPrefix}?`)) {
    req.url = `/${req.url.slice(fnPrefix.length)}`;
  } else if (req.url.startsWith(`${fnPrefix}/`)) {
    req.url = req.url.slice(fnPrefix.length);
  }
  next();
});

// Sync serverless persistence (e.g. Netlify Blobs) before handling dynamic routes
app.use(['/api', '/sub', '/redeem', '/status'], (_req, _res, next) => {
  void syncPersistenceBeforeRequest().then(() => next(), () => next());
});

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
  return (
    db.servers.find((s) => s.nodeMode !== 'external' && s.isPrimary) ||
    db.servers.find((s) => s.nodeMode !== 'external')
  );
}

function detachRemovedServerIds(db: ReturnType<typeof loadDb>, removedIds: Set<string>) {
  if (removedIds.size === 0) return;
  for (const u of db.users) {
    u.allowedServerIds = u.allowedServerIds.filter((id) => !removedIds.has(id));
  }
  for (const a of db.admins) {
    a.allowedServerIds = a.allowedServerIds.filter((id) => !removedIds.has(id));
  }
  for (const p of db.plans || []) {
    p.serverIds = p.serverIds.filter((id) => !removedIds.has(id));
  }
  for (const sq of db.squads || []) {
    sq.serverIds = sq.serverIds.filter((id) => !removedIds.has(id));
  }
  for (const inv of db.invites || []) {
    inv.serverIds = inv.serverIds.filter((id) => !removedIds.has(id));
  }
  if (Array.isArray(db.driveLinks)) {
    db.driveLinks = db.driveLinks.filter(
      (item) => !(item.kind === 'server' && removedIds.has(item.targetId))
    );
  }
  for (const id of removedIds) {
    delete db.appliedConfigByServer[id];
    delete db.lastAppliedByServer[id];
  }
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

const protocolEnum = z.enum([
  'vless-reality',
  'vmess',
  'trojan',
  'shadowsocks',
  'hysteria2',
  'tuic',
  'wireguard',
  'socks',
  'http',
]);
const resetStrategyEnum = z.enum(['no_reset', 'day', 'week', 'month']);

const adminPermissionsSchema = z.object({
  canDeleteUsers: z.boolean().optional(),
  canResetTraffic: z.boolean().optional(),
  canManageSubscriptions: z.boolean().optional(),
  canSyncServers: z.boolean().optional(),
  canViewLogs: z.boolean().optional(),
  canViewAudit: z.boolean().optional(),
  canManageSquads: z.boolean().optional(),
  canImportNodes: z.boolean().optional(),
});

const createAdminSchema = z.object({
  username: z.string().trim().min(2).max(32).regex(/^[a-zA-Z0-9._-]+$/),
  role: z.enum(['owner', 'admin']).optional(),
  password: z.string().min(8).max(128).optional(),
  generatePassword: z.boolean().optional(),
  enabled: z.boolean().optional(),
  mustChangePassword: z.boolean().optional(),
  canManageAllUsers: z.boolean().optional(),
  permissions: adminPermissionsSchema.optional(),
  maxUsers: z.union([z.number().int().min(0).max(100000), z.null()]).optional(),
  maxTotalTrafficGb: z.union([z.number().positive().max(1000000), z.null()]).optional(),
  allowedServerIds: z.array(z.string().min(1)).optional(),
  allowedProtocols: z.array(protocolEnum).min(1).optional(),
});

const updateAdminSchema = z.object({
  enabled: z.boolean().optional(),
  mustChangePassword: z.boolean().optional(),
  canManageAllUsers: z.boolean().optional(),
  permissions: adminPermissionsSchema.optional(),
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
    .enum([
      '2022-blake3-aes-256-gcm',
      '2022-blake3-aes-128-gcm',
      '2022-blake3-chacha20-poly1305',
      'aes-256-gcm',
      'aes-128-gcm',
      'chacha20-poly1305',
    ])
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
  subTitle: z.union([z.string().trim().max(25), z.null()]).optional(),
  subUpdateIntervalHours: z.union([z.number().int().min(1).max(168), z.null()]).optional(),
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
  subTitle: z.union([z.string().trim().max(25), z.null()]).optional(),
  subUpdateIntervalHours: z.union([z.number().int().min(1).max(168), z.null()]).optional(),
  onHold: z.boolean().optional(),
  onHoldDays: z.union([z.number().int().min(1).max(3650), z.null()]).optional(),
  trafficResetStrategy: resetStrategyEnum.optional(),
  squadIds: z.array(z.string().min(1)).max(20).optional(),
});

const bulkUserSchema = z.object({
  userIds: z.array(z.string().min(1)).min(1).max(200),
  action: z.enum([
    'disable',
    'enable',
    'extend_expiry',
    'reset_traffic',
    'delete',
    'set_happ_interval',
    'apply_plan',
    'reset_devices',
  ]),
  days: z.number().int().min(1).max(3650).optional(),
  subUpdateIntervalHours: z.union([z.number().int().min(1).max(168), z.null()]).optional(),
  planId: z.string().trim().min(1).max(128).optional(),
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
  hideUnreachableInSub: z.boolean().optional(),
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
  branding: z
    .object({
      accentPreset: z.enum(['mint', 'cyan', 'violet', 'amber', 'rose']),
      logoGlyph: z.string().trim().min(1).max(2),
      footerText: z.string().max(120),
      showStatusLink: z.boolean(),
    })
    .optional(),
  maintenanceMode: z.boolean().optional(),
  maintenanceMessage: z.string().max(240).optional(),
  automation: z
    .object({
      expiringWarningDays: z.number().int().min(1).max(60),
      trafficAlertPercent: z.number().int().min(10).max(100),
      autoDisableUnreachableNodes: z.boolean(),
      nodeFailureThreshold: z.number().int().min(1).max(10).optional(),
      autoRecoverNodes: z.boolean().optional(),
      alertCooldownMinutes: z.number().int().min(5).max(1440).optional(),
      lastRunAt: z.string().nullable().optional(),
    })
    .optional(),
  welcomeMessageTemplate: z.string().max(600).optional(),
});

const squadSchema = z.object({
  name: z.string().trim().min(2).max(64),
  description: z.string().trim().max(240).optional(),
  serverIds: z.array(z.string().min(1)).max(100),
  protocols: z.array(protocolEnum).min(1).max(9),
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
if (!IS_SERVERLESS) {
  startBackgroundScheduler();
}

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
if (!IS_SERVERLESS) {
  startBackupScheduler();
}

// =========================================================================
// Public Routes (Auth Status, Setup, Login, Subscription Feed)
// =========================================================================

app.get('/api/health', (_req, res) => {
  const persistenceError = getPersistenceError();
  res.json({
    ok: true,
    runtime: IS_SERVERLESS ? 'serverless' : 'node',
    persistence: getPersistenceMode(),
    ...(persistenceError ? { persistenceError } : {}),
    timestamp: new Date().toISOString(),
  });
});

app.get('/api/auth/status', (req, res) => {
  const token = getSessionTokenFromRequest(req);
  const session = verifySession(token);
  const admin = session ? getAdminById(session.adminId) : undefined;
  const safe = admin ? toSafeAdmin(admin) : undefined;
  const envManaged = isEnvPasswordConfigured();
  const mustChangePassword = Boolean(
    safe?.mustChangePassword && !(safe.role === 'owner' && envManaged)
  );
  const persistenceError = getPersistenceError();
  res.json({
    needsSetup: needsAdminSetup(),
    authenticated: Boolean(admin && admin.enabled),
    envManaged,
    persistence: getPersistenceMode(),
    ...(persistenceError ? { persistenceError } : {}),
    adminId: safe?.id,
    adminUsername: safe?.username || getAdminUsername(),
    role: safe?.role,
    mustChangePassword,
    canManageAllUsers: safe?.canManageAllUsers || false,
    permissions: safe?.permissions,
    limits: safe?.limits,
    encryptionEnvConfigured: isEncryptionEnvConfigured(),
  });
});

app.post('/api/auth/setup', verifyCsrfProtection, async (req, res) => {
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
  const prevOwner = {
    username: owner.username,
    passwordHash: owner.passwordHash,
    passwordSalt: owner.passwordSalt,
    mustChangePassword: owner.mustChangePassword,
    updatedAt: owner.updatedAt,
  };
  const prevAdmin = { ...db.admin };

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

  const flushed = await flushPersistence({ force: true, httpMethod: 'POST' });
  if (!flushed.ok || (IS_SERVERLESS && flushed.mode === 'ephemeral')) {
    revokeSession(token);
    owner.username = prevOwner.username;
    owner.passwordHash = prevOwner.passwordHash;
    owner.passwordSalt = prevOwner.passwordSalt;
    owner.mustChangePassword = prevOwner.mustChangePassword;
    owner.updatedAt = prevOwner.updatedAt;
    db.admin = prevAdmin;
    saveDb();
    const detail = flushed.error || getPersistenceError() || undefined;
    res.status(503).json({
      error:
        'Не удалось постоянно сохранить аккаунт владельца в облачном хранилище (Netlify Blobs). Обновите деплой (Functions v2) или задайте ADMIN_USERNAME и ADMIN_PASSWORD в переменных окружения сайта.',
      code: 'PERSISTENCE_UNAVAILABLE',
      ...(detail ? { detail } : {}),
    });
    return;
  }

  setSessionCookie(req, res, token, maxAgeSeconds);
  res.status(201).json({
    authenticated: true,
    needsSetup: false,
    adminUsername: username,
    role: 'owner',
    persistence: flushed.mode,
    token,
  });
});

app.post('/api/auth/login', verifyCsrfProtection, async (req, res) => {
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
    res.status(409).json({
      error: 'Сначала создайте аккаунт владельца.',
      code: 'NEEDS_SETUP',
    });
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
  await flushPersistence({ force: true, httpMethod: 'POST' });
  setSessionCookie(req, res, token, maxAgeSeconds);
  void dispatchWebhooks(
    'admin.login',
    `Вход: ${matchedAdmin.username} (${matchedAdmin.role}) · IP ${ip}`,
    { username: matchedAdmin.username, role: matchedAdmin.role, ip }
  );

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

app.post('/api/auth/logout', verifyCsrfProtection, async (req, res) => {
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
  await flushPersistence({ force: true, httpMethod: 'POST' });
  res.json({ ok: true });
});

function buildHappMetaForUser(user: VpnUser, baseUrl: string): HappMetaOptions {
  const db = loadDb();
  const s = db.settings;
  const limitBytes = user.trafficLimitGb ? Math.round(user.trafficLimitGb * 1024 ** 3) : 0;
  const expireEpoch = user.expiresAt ? Math.floor(Date.parse(`${user.expiresAt}T23:59:59Z`) / 1000) : 0;
  return {
    profileTitle: (user.subTitle && user.subTitle.trim()) || s.subProfileTitle || 'Xray Reality VPN',
    updateIntervalHours: user.subUpdateIntervalHours || s.subUpdateIntervalHours || 6,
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
    allLinks[0]?.link ||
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
  if (fmt === 'tuic' || fmt === 'wireguard' || fmt === 'wg' || fmt === 'socks' || fmt === 'socks5' || fmt === 'http') {
    const normalized = fmt === 'wg' ? 'wireguard' : fmt === 'socks5' ? 'socks' : fmt;
    const filtered = buildAllProtocolLinks(shareClient, [target], tpl)
      .filter((x) => x.protocol === normalized)
      .map((x) => x.link);
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(buildLinesBase64(filtered));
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
  const hideDead = Boolean(db.settings.hideUnreachableInSub);
  const rawProfileId = typeof req.query.profile === 'string' ? req.query.profile.trim() : '';
  const selectedProfile = rawProfileId
    ? (db.subProfiles || []).find((p) => p.id === rawProfileId) || null
    : null;
  const candidateServers = db.servers.filter(
    (s) => s.enabled && user.allowedServerIds.includes(s.id) && (!hideDead || s.healthStatus !== 'unreachable')
  );
  const allowedServers = (selectedProfile
    ? applySubProfileFilter(candidateServers, selectedProfile)
    : candidateServers
  ).map(serverToSubTarget);
  const baseUrl = resolvePublicBaseUrl(req);
  const profileQuery = selectedProfile ? `?profile=${encodeURIComponent(selectedProfile.id)}` : '';
  const subscriptionUrl = `${baseUrl}/api/sub/${user.subToken}${profileQuery}`;
  const happFormatQuery = selectedProfile
    ? `?format=happ&profile=${encodeURIComponent(selectedProfile.id)}`
    : '?format=happ';
  const clashFormatQuery = selectedProfile
    ? `?format=clash&profile=${encodeURIComponent(selectedProfile.id)}`
    : '?format=clash';
  const singboxFormatQuery = selectedProfile
    ? `?format=singbox&profile=${encodeURIComponent(selectedProfile.id)}`
    : '?format=singbox';
  const happMeta = buildHappMetaForUser(user, baseUrl);
  const qrDataUrl = await QRCode.toDataURL(subscriptionUrl, {
    width: 240,
    margin: 2,
    color: { dark: '#0f172a', light: '#f8fafc' },
    errorCorrectionLevel: 'M',
  });

  const nowMs = Date.now();
  const userStatus = getUserStatus(user);
  const expMs = user.expiresAt ? Date.parse(`${user.expiresAt}T23:59:59Z`) : NaN;
  const isExpiringSoon = !Number.isNaN(expMs) && expMs >= nowMs && expMs - nowMs <= 7 * 86400 * 1000;
  const activeAnnouncements = (db.announcements || [])
    .filter((a) => {
      if (!a.enabled) return false;
      if (a.expiresAt) {
        const ae = Date.parse(`${a.expiresAt}T23:59:59Z`);
        if (!Number.isNaN(ae) && ae < nowMs) return false;
      }
      if (a.target === 'active' && userStatus !== 'active') return false;
      if (a.target === 'expiring_7d' && !isExpiringSoon) return false;
      return true;
    })
    .sort((a, b) => Number(b.pinned) - Number(a.pinned));

  const html = renderPublicSubPage({
    profileTitle: happMeta.profileTitle,
    userName: user.name,
    status: userStatus,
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
    happDeepLink: buildHappAddDeepLink(`${baseUrl}/api/sub/${user.subToken}${happFormatQuery}`),
    happRoutingDeepLink: buildHappRoutingDeepLink(happMeta.routingPreset),
    clashUrl: `${baseUrl}/api/sub/${user.subToken}${clashFormatQuery}`,
    singboxUrl: `${baseUrl}/api/sub/${user.subToken}${singboxFormatQuery}`,
    qrDataUrl,
    links: isUserEligibleForConfig(user) ? buildAllProtocolLinks(user, allowedServers) : [],
    accentPreset: db.settings.branding?.accentPreset || 'mint',
    logoGlyph: db.settings.branding?.logoGlyph || 'V',
    footerText: db.settings.branding?.footerText || '',
    showStatusLink: db.settings.branding?.showStatusLink !== false,
    maintenanceMode: Boolean(db.settings.maintenanceMode),
    maintenanceMessage: db.settings.maintenanceMessage || '',
    announcements: activeAnnouncements.map((a) => ({
      title: a.title,
      message: a.message,
      linkUrl: a.linkUrl,
      pinned: a.pinned,
    })),
  });
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(html);
});

// Public unified subscription endpoint supporting ?format=all|vless|ss|hysteria2|happ|clash|singbox
app.get('/api/sub/:token', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');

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
  const hideDead = Boolean(db.settings.hideUnreachableInSub);
  const rawProfileId = typeof req.query.profile === 'string' ? req.query.profile.trim() : '';
  const selectedProfile = rawProfileId
    ? (db.subProfiles || []).find((p) => p.id === rawProfileId) || null
    : null;
  const candidateServers = db.servers.filter(
    (s) => s.enabled && user.allowedServerIds.includes(s.id) && (!hideDead || s.healthStatus !== 'unreachable')
  );
  const allowedServers = (selectedProfile
    ? applySubProfileFilter(candidateServers, selectedProfile)
    : candidateServers
  ).map(serverToSubTarget);

  if (allowedServers.length === 0) {
    res.status(404).type('text/plain').send('No active servers assigned to this subscription');
    return;
  }

  const nowIso = new Date().toISOString();
  if (!Array.isArray(sub.devices)) sub.devices = [];

  // Enforce per-subscription HWID / fingerprint device limit (supports Happ & variant headers)
  const hwidHeader =
    (typeof req.headers['x-hwid'] === 'string' && req.headers['x-hwid']) ||
    (typeof req.headers['hwid'] === 'string' && req.headers['hwid']) ||
    null;
  const deviceIdHeader =
    (typeof req.headers['x-device-id'] === 'string' && req.headers['x-device-id']) ||
    (typeof req.headers['device-id'] === 'string' && req.headers['device-id']) ||
    null;
  const deviceOsHeader =
    (typeof req.headers['x-device-os'] === 'string' && req.headers['x-device-os']) ||
    (typeof req.headers['x-ver-os'] === 'string' && req.headers['x-ver-os']) ||
    null;
  const identity = resolveDeviceIdentity({
    hwidHeader,
    deviceIdHeader,
    queryDeviceId:
      typeof req.query.hwid === 'string'
        ? req.query.hwid
        : typeof req.query.device === 'string'
          ? req.query.device
          : null,
    deviceOsHeader,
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
    await flushPersistence({ force: true, httpMethod: 'POST' });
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

  // Record subscription fetch telemetry and persist HWID bindings durably across serverless containers
  sub.lastFetchedAt = nowIso;
  sub.lastUserAgent = identity.userAgent;
  sub.fetchCount = (sub.fetchCount || 0) + 1;
  saveDb();
  await flushPersistence({ force: true, httpMethod: 'POST' });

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
  if (fmt === 'tuic' || fmt === 'wireguard' || fmt === 'wg' || fmt === 'socks' || fmt === 'socks5' || fmt === 'http') {
    const normalized = fmt === 'wg' ? 'wireguard' : fmt === 'socks5' ? 'socks' : fmt;
    const filtered = buildAllProtocolLinks(user, allowedServers, tpl)
      .filter((x) => x.protocol === normalized)
      .map((x) => x.link);
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(buildLinesBase64(filtered));
    return;
  }
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.send(buildLinesBase64(buildAllProtocolLinks(user, allowedServers, tpl).map((x) => x.link)));
});

// =========================================================================
// Public Gift-Code Activation Portal (/redeem/:code & /api/redeem/:code)
// =========================================================================

const redeemAttempts = new Map<string, number[]>();
const REDEEM_WINDOW_MS = 1000 * 60 * 15;
const REDEEM_MAX_ATTEMPTS = 25;

function pruneRedeemAttempts(now: number) {
  if (redeemAttempts.size <= 500) return;
  for (const [key, list] of redeemAttempts.entries()) {
    const fresh = list.filter((ts) => now - ts < REDEEM_WINDOW_MS);
    if (fresh.length === 0) redeemAttempts.delete(key);
    else redeemAttempts.set(key, fresh);
  }
}

function checkRedeemRateLimit(ip: string): boolean {
  const now = Date.now();
  pruneRedeemAttempts(now);
  const list = (redeemAttempts.get(ip) || []).filter((ts) => now - ts < REDEEM_WINDOW_MS);
  if (list.length > 0) redeemAttempts.set(ip, list);
  else redeemAttempts.delete(ip);
  return list.length < REDEEM_MAX_ATTEMPTS;
}

function recordRedeemAttempt(ip: string) {
  const now = Date.now();
  pruneRedeemAttempts(now);
  const list = (redeemAttempts.get(ip) || []).filter((ts) => now - ts < REDEEM_WINDOW_MS);
  list.push(now);
  redeemAttempts.set(ip, list);
}

function inviteFailureMessage(reason: 'not_found' | 'disabled' | 'exhausted' | 'expired'): string {
  switch (reason) {
    case 'disabled':
      return 'Этот код отключён администратором.';
    case 'exhausted':
      return 'Лимит активаций для этого кода уже исчерпан.';
    case 'expired':
      return 'Срок действия этого кода истёк.';
    default:
      return 'Код не найден. Проверьте правильность ввода.';
  }
}

app.get('/redeem/:code', (req, res) => {
  const rawCode = String(req.params.code || '').trim().toUpperCase().slice(0, 48);
  const db = loadDb();
  const invites = db.invites || [];
  const invite = invites.find((i) => i.code.toUpperCase() === rawCode);
  const brandTitle = db.settings.subProfileTitle || 'Xray Reality VPN';
  const supportUrl = db.settings.subSupportUrl || '';
  const redeemBrand = {
    accentPreset: db.settings.branding?.accentPreset || 'mint',
    logoGlyph: db.settings.branding?.logoGlyph || 'V',
    footerText: db.settings.branding?.footerText || '',
    showStatusLink: db.settings.branding?.showStatusLink !== false,
    maintenanceMode: Boolean(db.settings.maintenanceMode),
    maintenanceMessage: db.settings.maintenanceMessage || '',
  };

  if (!invite) {
    res.status(404).type('html').send(
      renderRedeemPage({
        brandTitle,
        code: rawCode || '—',
        error: inviteFailureMessage('not_found'),
        supportUrl,
        ...redeemBrand,
      })
    );
    return;
  }

  const check = isInviteRedeemable(invite);
  if (!check.ok) {
    res.status(410).type('html').send(
      renderRedeemPage({
        brandTitle,
        code: invite.code,
        error: inviteFailureMessage(check.reason),
        supportUrl,
        ...redeemBrand,
      })
    );
    return;
  }

  res.type('html').send(
    renderRedeemPage({
      brandTitle,
      code: invite.code,
      supportUrl,
      ...redeemBrand,
      planSummary: {
        planName: invite.planName,
        trafficLimitGb: invite.trafficLimitGb,
        durationDays: invite.durationDays,
        maxDevices: invite.maxDevices,
        onHold: invite.onHold,
        remainingUses: Math.max(0, invite.maxUses - invite.usedCount),
        expiresAt: invite.expiresAt,
        protocol: invite.protocol,
      },
    })
  );
});

app.get('/api/redeem/:code', (req, res) => {
  const rawCode = String(req.params.code || '').trim().toUpperCase().slice(0, 48);
  const db = loadDb();
  const invite = (db.invites || []).find((i) => i.code.toUpperCase() === rawCode);
  if (!invite) {
    res.status(404).json({ valid: false, code: rawCode, reason: inviteFailureMessage('not_found') });
    return;
  }
  const check = isInviteRedeemable(invite);
  if (!check.ok) {
    res.status(410).json({ valid: false, code: invite.code, reason: inviteFailureMessage(check.reason) });
    return;
  }
  res.json({
    valid: true,
    code: invite.code,
    planName: invite.planName,
    trafficLimitGb: invite.trafficLimitGb,
    durationDays: invite.durationDays,
    maxDevices: invite.maxDevices,
    onHold: invite.onHold,
    protocol: invite.protocol,
    remainingUses: Math.max(0, invite.maxUses - invite.usedCount),
    expiresAt: invite.expiresAt,
  });
});

app.post('/api/redeem/:code', async (req, res) => {
  const ip = getClientIp(req);
  if (!checkRedeemRateLimit(ip)) {
    res.status(429).json({ ok: false, error: 'Слишком много попыток. Повторите через несколько минут.' });
    return;
  }
  recordRedeemAttempt(ip);

  const rawCode = String(req.params.code || '').trim().toUpperCase().slice(0, 48);
  const db = loadDb();
  const invite = (db.invites || []).find((i) => i.code.toUpperCase() === rawCode);
  if (!invite) {
    res.status(404).json({ ok: false, error: inviteFailureMessage('not_found') });
    return;
  }
  const check = isInviteRedeemable(invite);
  if (!check.ok) {
    res.status(410).json({ ok: false, error: inviteFailureMessage(check.reason) });
    return;
  }

  const bodyParsed = z.object({ userName: z.string().max(40).optional() }).safeParse(req.body || {});
  const cleanedName = bodyParsed.success
    ? (bodyParsed.data.userName || '').replace(/[^\p{L}\p{N}._\- ]/gu, '').trim().slice(0, 32)
    : '';
  const suffix = crypto.randomBytes(2).toString('hex');
  const userName = cleanedName ? `${cleanedName}` : `guest-${suffix}`;
  const finalName = db.users.some((u) => u.name.toLowerCase() === userName.toLowerCase())
    ? `${userName}-${suffix}`.slice(0, 36)
    : userName;

  const owner = getOwnerAdmin();
  const assignedServerIds =
    invite.serverIds && invite.serverIds.length > 0
      ? invite.serverIds.filter((id) => db.servers.some((s) => s.id === id))
      : db.servers.filter((s) => s.enabled).map((s) => s.id);

  const now = new Date();
  const nowIso = now.toISOString();
  const expiresAt =
    !invite.onHold && invite.durationDays && invite.durationDays > 0
      ? new Date(now.getTime() + invite.durationDays * 86400 * 1000).toISOString().slice(0, 10)
      : null;

  const newUser: VpnUser = {
    id: crypto.randomUUID(),
    name: finalName,
    uuid: crypto.randomUUID(),
    subToken: crypto.randomBytes(18).toString('base64url'),
    enabled: true,
    trafficLimitGb: invite.trafficLimitGb,
    uploadBytes: 0,
    downloadBytes: 0,
    expiresAt,
    notes: `Активировано по коду ${invite.code}${invite.planName ? ` (${invite.planName})` : ''}`,
    ownerAdminId: owner.id,
    allowedServerIds: assignedServerIds,
    protocol: invite.protocol || 'vless-reality',
    ssPassword: generateShadowsocks2022Key('2022-blake3-aes-256-gcm'),
    hy2Password: generateHysteriaPassword(18),
    trojanPassword: generateTrojanPassword(20),
    maxDevices: invite.maxDevices,
    onHold: Boolean(invite.onHold),
    onHoldDays: invite.onHold ? invite.durationDays ?? 30 : null,
    trafficResetStrategy: invite.trafficResetStrategy || 'no_reset',
    lastTrafficResetAt: nowIso,
    squadIds: [],
    createdAt: nowIso,
    updatedAt: nowIso,
    lastSeenAt: null,
    disabledReason: null,
  };

  db.users.unshift(newUser);
  getOrCreateSubscription(newUser);
  invite.usedCount += 1;
  invite.redeemedUserIds = Array.isArray(invite.redeemedUserIds)
    ? [...invite.redeemedUserIds, newUser.id]
    : [newUser.id];
  invite.updatedAt = nowIso;
  saveDb();

  syncAffectedServers(assignedServerIds, req);

  addAudit({
    actor: 'invite-portal',
    actorAdminId: null,
    actorRole: 'anonymous',
    action: 'invite.redeemed',
    target: newUser.name,
    objectType: 'invite',
    objectId: invite.id,
    detail: `Code ${invite.code} redeemed (${invite.usedCount}/${invite.maxUses}) -> user ${newUser.name}`,
    ip,
    outcome: 'success',
  });

  const baseUrl = resolvePublicBaseUrl(req);
  const subscriptionUrl = `${baseUrl}/api/sub/${newUser.subToken}`;
  const subPageUrl = `${baseUrl}/sub/${newUser.subToken}`;
  const happDeepLink = buildHappAddDeepLink(`${subscriptionUrl}?format=happ`);
  const qrDataUrl = await QRCode.toDataURL(subscriptionUrl, {
    width: 240,
    margin: 2,
    color: { dark: '#0f172a', light: '#f8fafc' },
    errorCorrectionLevel: 'M',
  });

  void dispatchWebhooks(
    'invite.redeemed',
    `Код ${invite.code} активирован пользователем ${newUser.name} (${invite.usedCount}/${invite.maxUses})`,
    { code: invite.code, userName: newUser.name, planName: invite.planName }
  );

  res.status(201).json({
    ok: true,
    userName: newUser.name,
    subscriptionUrl,
    subPageUrl,
    happDeepLink,
    qrDataUrl,
  });
});

// =========================================================================
// Public Network Status Page (/status) — zero IPs, zero usernames, zero secrets
// =========================================================================

function buildPublicStatusPayload() {
  const db = loadDb();
  const enabledServers = db.servers.filter((s) => s.enabled);
  const healthyNodes = enabledServers.filter((s) => s.healthStatus === 'healthy').length;
  const uptimePercent =
    enabledServers.length > 0 ? Math.round((healthyNodes / enabledServers.length) * 100) : 100;

  const regionMap = new Map<
    string,
    { total: number; healthy: number; degraded: number; unreachable: number; pings: number[] }
  >();
  for (const s of enabledServers) {
    const country = (s.country || 'Другие').trim();
    const row = regionMap.get(country) || {
      total: 0,
      healthy: 0,
      degraded: 0,
      unreachable: 0,
      pings: [],
    };
    row.total += 1;
    if (s.healthStatus === 'healthy') row.healthy += 1;
    else if (s.healthStatus === 'degraded') row.degraded += 1;
    else if (s.healthStatus === 'unreachable') row.unreachable += 1;
    if (typeof s.latencyMs === 'number' && Number.isFinite(s.latencyMs)) row.pings.push(s.latencyMs);
    regionMap.set(country, row);
  }

  const regions = Array.from(regionMap.entries())
    .map(([country, r]) => ({
      country,
      total: r.total,
      healthy: r.healthy,
      degraded: r.degraded,
      unreachable: r.unreachable,
      avgLatencyMs:
        r.pings.length > 0 ? Math.round(r.pings.reduce((a, b) => a + b, 0) / r.pings.length) : null,
    }))
    .sort((a, b) => b.total - a.total);

  const nowMs = Date.now();
  const announcements = (db.announcements || [])
    .filter((a) => {
      if (!a.enabled) return false;
      if (a.expiresAt) {
        const ae = Date.parse(`${a.expiresAt}T23:59:59Z`);
        if (!Number.isNaN(ae) && ae < nowMs) return false;
      }
      return a.target === 'all';
    })
    .sort((a, b) => Number(b.pinned) - Number(a.pinned))
    .slice(0, 5)
    .map((a) => ({ title: a.title, message: a.message, pinned: a.pinned, createdAt: a.createdAt }));

  return {
    brandTitle: db.settings.subProfileTitle || 'Xray Reality VPN',
    logoGlyph: db.settings.branding?.logoGlyph || 'V',
    accentPreset: db.settings.branding?.accentPreset || 'mint',
    footerText: db.settings.branding?.footerText || '',
    supportUrl: db.settings.subSupportUrl || '',
    maintenanceMode: Boolean(db.settings.maintenanceMode),
    maintenanceMessage: db.settings.maintenanceMessage || '',
    checkedAt: new Date().toISOString(),
    uptimePercent,
    totalNodes: enabledServers.length,
    healthyNodes,
    regions,
    announcements,
  };
}

app.get('/status', (_req, res) => {
  const html = renderPublicStatusPage(buildPublicStatusPayload());
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(html);
});

app.get('/api/public/status', (_req, res) => {
  const payload = buildPublicStatusPayload();
  res.setHeader('Cache-Control', 'public, max-age=30');
  res.json({
    title: payload.brandTitle,
    status: payload.maintenanceMode
      ? 'maintenance'
      : payload.totalNodes === 0
        ? 'empty'
        : payload.healthyNodes === payload.totalNodes
          ? 'operational'
          : payload.healthyNodes > 0
            ? 'degraded'
            : 'outage',
    maintenanceMode: payload.maintenanceMode,
    maintenanceMessage: payload.maintenanceMessage,
    uptimePercent: payload.uptimePercent,
    totalNodes: payload.totalNodes,
    healthyNodes: payload.healthyNodes,
    checkedAt: payload.checkedAt,
    regions: payload.regions,
    announcements: payload.announcements,
  });
});

app.get('/api/public/badge.svg', (req, res) => {
  const payload = buildPublicStatusPayload();
  const label = typeof req.query.label === 'string' && req.query.label.trim()
    ? req.query.label.trim().slice(0, 20)
    : 'VPN';
  let value = `${payload.uptimePercent}% online`;
  let tone: 'ok' | 'warn' | 'bad' = 'ok';
  if (payload.maintenanceMode) {
    value = 'maintenance';
    tone = 'warn';
  } else if (payload.totalNodes === 0) {
    value = 'ready';
    tone = 'ok';
  } else if (payload.healthyNodes === 0) {
    value = 'offline';
    tone = 'bad';
  } else if (payload.healthyNodes < payload.totalNodes) {
    value = `${payload.healthyNodes}/${payload.totalNodes} online`;
    tone = 'warn';
  }
  const svg = renderStatusBadgeSvg({
    label,
    value,
    accentPreset: payload.accentPreset,
    maintenanceMode: payload.maintenanceMode,
    tone,
  });
  res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
  res.setHeader('Cache-Control', 'public, max-age=60');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.send(svg);
});

async function sendSingleWebhook(
  rule: StoredWebhookRule,
  event: WebhookEventType,
  summary: string,
  details: Record<string, unknown> = {}
): Promise<{ ok: boolean; statusCode: number | null; error: string | null }> {
  const db = loadDb();
  let rawUrl = '';
  try {
    rawUrl = decryptSecret(rule.urlEncrypted);
  } catch {
    return { ok: false, statusCode: null, error: 'Не удалось расшифровать URL вебхука.' };
  }
  const urlCheck = await validateWebhookUrlAsync(rawUrl);
  if (!urlCheck.ok) {
    return { ok: false, statusCode: null, error: urlCheck.error };
  }

  const body = buildWebhookPayload(rule, event, summary, details);
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (rule.secretEncrypted) {
    try {
      const secret = decryptSecret(rule.secretEncrypted);
      if (secret) headers['X-Panel-Signature'] = `sha256=${signWebhookBody(body, secret)}`;
    } catch {
      // ignore secret decrypt failure
    }
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 7000);
  let statusCode: number | null = null;
  let error: string | null = null;
  let ok = false;
  try {
    const resp = await fetch(urlCheck.url.toString(), {
      method: 'POST',
      headers,
      body,
      redirect: 'error',
      signal: controller.signal,
    });
    statusCode = resp.status;
    ok = resp.ok;
    if (!resp.ok) error = `HTTP ${resp.status}`;
  } catch (err) {
    error = err instanceof Error ? err.message : 'Ошибка отправки вебхука';
  } finally {
    clearTimeout(timer);
  }

  const nowIso = new Date().toISOString();
  rule.lastStatus = statusCode;
  rule.lastSentAt = nowIso;
  rule.lastError = error;
  rule.updatedAt = nowIso;

  if (!Array.isArray(db.webhookDeliveries)) db.webhookDeliveries = [];
  db.webhookDeliveries.unshift({
    id: `whd-${crypto.randomBytes(5).toString('hex')}`,
    ruleId: rule.id,
    ruleName: rule.name,
    event,
    ok,
    statusCode,
    error,
    summary: summary.slice(0, 180),
    createdAt: nowIso,
  });
  if (db.webhookDeliveries.length > 100) {
    db.webhookDeliveries = db.webhookDeliveries.slice(0, 100);
  }
  saveDb();
  return { ok, statusCode, error };
}

async function dispatchWebhooks(
  event: WebhookEventType,
  summary: string,
  details: Record<string, unknown> = {}
): Promise<number> {
  const db = loadDb();
  const rules = (db.webhooks || []).filter((r) => r.enabled && r.events.includes(event));
  let count = 0;
  for (const r of rules) {
    count += 1;
    await sendSingleWebhook(r, event, summary, details).catch(() => {});
  }
  return count;
}

async function dispatchAlertWithCooldown(
  key: string,
  event: WebhookEventType,
  summary: string,
  details: Record<string, unknown> = {}
): Promise<number> {
  const db = loadDb();
  if (!db.alertCooldowns || typeof db.alertCooldowns !== 'object') {
    db.alertCooldowns = {};
  }
  const cooldownMinutes = Math.max(5, Math.min(1440, db.settings.automation?.alertCooldownMinutes ?? 60));
  const lastIso = db.alertCooldowns[key];
  if (lastIso) {
    const lastMs = Date.parse(lastIso);
    if (!Number.isNaN(lastMs) && Date.now() - lastMs < cooldownMinutes * 60 * 1000) {
      return 0;
    }
  }
  const count = await dispatchWebhooks(event, summary, details);
  if (count > 0) {
    db.alertCooldowns[key] = new Date().toISOString();
    // Prune stale cooldown entries to keep state compact
    const cutoff = Date.now() - 7 * 86400 * 1000;
    for (const [k, v] of Object.entries(db.alertCooldowns)) {
      const ms = Date.parse(v);
      if (Number.isNaN(ms) || ms < cutoff) delete db.alertCooldowns[k];
    }
    saveDb();
  }
  return count;
}

function applyHealthOutcomeForServer(
  srv: StoredServer,
  beforeStatus: StoredServer['healthStatus'],
  db: ReturnType<typeof loadDb>
): { autoDisabledNow: boolean; autoRecoveredNow: boolean; becameDown: boolean; becameRecovered: boolean } {
  const cfg = db.settings.automation || {
    expiringWarningDays: 7,
    trafficAlertPercent: 85,
    autoDisableUnreachableNodes: false,
    nodeFailureThreshold: 3,
    autoRecoverNodes: true,
    alertCooldownMinutes: 60,
    lastRunAt: null,
  };
  const threshold = Math.max(1, Math.min(10, cfg.nodeFailureThreshold ?? 3));
  const nowIso = new Date().toISOString();
  let autoDisabledNow = false;
  let autoRecoveredNow = false;
  let becameDown = false;
  let becameRecovered = false;

  if (srv.healthStatus === 'unreachable') {
    srv.consecutiveFailures = (srv.consecutiveFailures ?? 0) + 1;
    srv.consecutiveSuccesses = 0;
    if (beforeStatus !== 'unreachable') becameDown = true;

    if (cfg.autoDisableUnreachableNodes && srv.enabled && srv.consecutiveFailures >= threshold) {
      srv.enabled = false;
      srv.autoDisabled = true;
      srv.autoDisabledAt = nowIso;
      srv.updatedAt = nowIso;
      autoDisabledNow = true;
      appendLog(
        'warning',
        'panel',
        `Узел «${srv.name}» автоматически отключён после ${srv.consecutiveFailures} сбоев подряд`
      );
    }
  } else if (srv.healthStatus === 'healthy') {
    srv.consecutiveFailures = 0;
    srv.consecutiveSuccesses = (srv.consecutiveSuccesses ?? 0) + 1;
    if (beforeStatus === 'unreachable') becameRecovered = true;

    if (cfg.autoRecoverNodes !== false && !srv.enabled && srv.autoDisabled) {
      srv.enabled = true;
      srv.autoDisabled = false;
      srv.autoDisabledAt = null;
      srv.updatedAt = nowIso;
      autoRecoveredNow = true;
      appendLog('info', 'panel', `Узел «${srv.name}» восстановился и автоматически включён обратно`);
    }
  } else if (srv.healthStatus === 'degraded') {
    srv.consecutiveSuccesses = 0;
  }

  return { autoDisabledNow, autoRecoveredNow, becameDown, becameRecovered };
}

// =========================================================================
// Protected Admin API Middleware
// =========================================================================

app.use('/api', (req, res, next) => {
  if (
    req.path === '/health' ||
    req.path === '/auth/status' ||
    req.path === '/auth/setup' ||
    req.path === '/auth/login' ||
    req.path === '/auth/logout' ||
    req.path.startsWith('/sub/') ||
    req.path.startsWith('/redeem/')
  ) {
    next();
    return;
  }
  requireAuth(req as AuthedRequest, res, next);
});

app.use('/api', verifyCsrfProtection);

// Active sessions manager for current administrator (no 2FA / Google Auth)
app.get('/api/auth/sessions', (req: AuthedRequest, res) => {
  const token = getSessionTokenFromRequest(req);
  const list = listSessionsForAdmin(req.adminAccount!.id, token);
  res.json({ sessions: list });
});

app.post('/api/auth/sessions/revoke-others', (req: AuthedRequest, res) => {
  const token = getSessionTokenFromRequest(req);
  const admin = req.adminAccount!;
  revokeAllSessionsForAdmin(admin.id, token);
  const list = listSessionsForAdmin(admin.id, token);
  addAudit({
    ...auditActor(req),
    action: 'auth.sessions_revoked_others',
    target: admin.username,
    objectType: 'admin',
    objectId: admin.id,
    detail: 'Revoked all other active sessions',
    outcome: 'success',
  });
  res.json({ ok: true, sessions: list });
});

app.delete('/api/auth/sessions/:id', (req: AuthedRequest, res) => {
  const admin = req.adminAccount!;
  const sessionId = String(req.params.id || '').trim();
  const removed = revokeSessionById(admin.id, sessionId);
  if (!removed) {
    res.status(404).json({ error: 'Сессия не найдена или уже завершена.' });
    return;
  }
  addAudit({
    ...auditActor(req),
    action: 'auth.session_revoked',
    target: admin.username,
    objectType: 'admin',
    objectId: admin.id,
    detail: `Revoked session ${sessionId}`,
    outcome: 'success',
  });
  const token = getSessionTokenFromRequest(req);
  res.json({ ok: true, sessions: listSessionsForAdmin(admin.id, token) });
});

app.post('/api/auth/change-password', async (req: AuthedRequest, res) => {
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

  await flushPersistence({ force: true, httpMethod: 'POST' });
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
      autoDisabled: visibleServers.filter((s) => Boolean(s.autoDisabled)).length,
      list: visibleServers.map((s) => ({
        id: s.id,
        name: s.name,
        country: s.country,
        address: s.address,
        port: s.port,
        healthStatus: s.healthStatus,
        autoDisabled: Boolean(s.autoDisabled),
        consecutiveFailures: s.consecutiveFailures ?? 0,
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
    driveSync: (() => {
      const visibleLinks = (db.driveLinks || []).filter((item) =>
        canAdminAccessDriveLink(actor, item, db)
      );
      let synced = 0;
      let pending = 0;
      let failed = 0;
      for (const dl of visibleLinks) {
        if (dl.syncStatus === 'pending') pending += 1;
        else if (dl.syncStatus === 'failed') failed += 1;
        else synced += 1;
      }
      return { total: visibleLinks.length, synced, pending, failed };
    })(),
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
      tuic: visibleUsers.filter((u) => u.protocol === 'tuic').length,
      wireguard: visibleUsers.filter((u) => u.protocol === 'wireguard').length,
      socks: visibleUsers.filter((u) => u.protocol === 'socks').length,
      http: visibleUsers.filter((u) => u.protocol === 'http').length,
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
  const role = parsed.data.role || 'admin';
  const basePerms: AdminPermissions =
    role === 'owner'
      ? {
          canDeleteUsers: true,
          canResetTraffic: true,
          canManageSubscriptions: true,
          canSyncServers: true,
          canViewLogs: true,
          canViewAudit: true,
          canManageSquads: true,
          canImportNodes: true,
        }
      : {
          canDeleteUsers: false,
          canResetTraffic: true,
          canManageSubscriptions: true,
          canSyncServers: false,
          canViewLogs: false,
          canViewAudit: true,
          canManageSquads: false,
          canImportNodes: false,
        };
  const permissions: AdminPermissions = {
    ...basePerms,
    ...(parsed.data.permissions || {}),
  };
  const newAdmin: StoredAdmin = {
    id: `adm-${crypto.randomUUID().slice(0, 8)}`,
    username: parsed.data.username,
    passwordHash: hash,
    passwordSalt: salt,
    role,
    enabled: parsed.data.enabled ?? true,
    mustChangePassword: parsed.data.mustChangePassword ?? Boolean(oneTimePassword),
    canManageAllUsers: parsed.data.canManageAllUsers ?? false,
    permissions,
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
  if (parsed.data.permissions !== undefined) {
    target.permissions = {
      canDeleteUsers: false,
      canResetTraffic: true,
      canManageSubscriptions: true,
      canSyncServers: false,
      canViewLogs: false,
      canViewAudit: true,
      canManageSquads: false,
      canImportNodes: false,
      ...(target.permissions || {}),
      ...parsed.data.permissions,
    };
    changes.push('permissions updated');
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

app.post('/api/admins/:id/revoke-sessions', requireOwner, (req: AuthedRequest, res) => {
  const db = loadDb();
  const target = db.admins.find((a) => a.id === req.params.id);
  if (!target) {
    res.status(404).json({ error: 'Admin not found' });
    return;
  }
  const keepCurrent = target.id === req.adminRecord?.id ? getSessionTokenFromRequest(req) : null;
  revokeAllSessionsForAdmin(target.id, keepCurrent);
  addAudit({
    ...auditActor(req),
    action: 'admin.sessions_revoked',
    target: target.username,
    objectType: 'admin',
    objectId: target.id,
    detail: 'Owner revoked active sessions for administrator',
    outcome: 'warning',
  });
  res.json({ ok: true });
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
    isPrimary: !db.servers.some((s) => s.nodeMode !== 'external'),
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

app.post('/api/servers/import', async (req: AuthedRequest, res) => {
  const actorAccount = req.adminAccount!;
  if (!hasAdminPermission(actorAccount, 'canImportNodes')) {
    res.status(403).json({ error: 'Недостаточно прав для импорта узлов по ссылкам.' });
    return;
  }
  const rawText = typeof req.body?.rawText === 'string' ? req.body.rawText : '';
  const enabled = typeof req.body?.enabled === 'boolean' ? req.body.enabled : true;
  if (!rawText.trim()) {
    res.status(400).json({ error: 'Вставьте хотя бы одну ссылку сервера (ss://, vless://, vmess://, trojan://, hy2://, tuic://, wireguard://, socks5://, http://).' });
    return;
  }
  if (rawText.length > 200_000) {
    res.status(400).json({ error: 'Слишком большой список ссылок (максимум 200 КБ за один импорт).' });
    return;
  }

  const { parsed, errors } = parseManyNodeUris(rawText);
  if (parsed.length === 0) {
    res.status(400).json({
      error: errors[0]?.error || 'Не удалось распознать ни одной корректной ссылки.',
      errors,
    });
    return;
  }

  const db = loadDb();
  const nowIso = new Date().toISOString();
  const createdRecords: StoredServer[] = [];
  const baseUrl = resolvePublicBaseUrl(req);

  for (const node of parsed) {
    const newServer = createExternalStoredServer(node, { enabled, nowIso });
    db.servers.push(newServer);
    createdRecords.push(newServer);

    // If a sub-admin imports a node, grant them access to the node they added
    if (actorAccount.role !== 'owner') {
      const admRecord = db.admins.find((a) => a.id === actorAccount.id);
      if (admRecord && !admRecord.allowedServerIds.includes(newServer.id)) {
        admRecord.allowedServerIds.push(newServer.id);
      }
    }
  }

  saveDb();

  addAudit({
    ...auditActor(req),
    action: 'server.imported',
    target: `${createdRecords.length} node(s)`,
    objectType: 'server',
    objectId: createdRecords.map((s) => s.id).join(',').slice(0, 64),
    detail: `Imported ${createdRecords.length} external node(s) (${Array.from(new Set(createdRecords.map((s) => s.externalProtocol))).join(', ')}); errors: ${errors.length}`,
    outcome: createdRecords.length > 0 ? 'success' : 'warning',
  });

  res.status(201).json({
    created: createdRecords.map((s) => toSafeServer(s, baseUrl)),
    errors,
  });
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
  if (d.enabled !== undefined) {
    srv.enabled = d.enabled;
    // Manual owner override clears auto-disable marker so auto-recovery won't undo it
    srv.autoDisabled = false;
    srv.autoDisabledAt = null;
    if (d.enabled) srv.consecutiveFailures = 0;
  }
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

  enqueueDriveSync({ serverIds: [srv.id] });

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
  const impactedUserIds = db.users
    .filter((u) => u.allowedServerIds.includes(srv.id))
    .map((u) => u.id);
  db.servers.splice(idx, 1);
  if (srv.isPrimary) {
    const nextManaged = db.servers.find((s) => s.nodeMode !== 'external');
    if (nextManaged) {
      nextManaged.isPrimary = true;
    }
  }
  detachRemovedServerIds(db, new Set([srv.id]));
  saveDb();

  if (impactedUserIds.length > 0) {
    enqueueDriveSync({ userIds: impactedUserIds });
  }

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

// Helper to build a StoredServer from a parsed external node URI
function createExternalStoredServer(
  node: ParsedNodeUri,
  opts: { enabled: boolean; nowIso: string; sourceSubId?: string | null; fingerprint?: string | null }
): StoredServer {
  return {
    id: `srv-${crypto.randomUUID().slice(0, 8)}`,
    name: node.name.slice(0, 64),
    address: node.host,
    country: node.countryCode || 'UN',
    port: node.port,
    endpointUrl: '',
    credentialsEncrypted: '',
    sni: node.sni || node.host,
    serverNames: [node.sni || node.host],
    dest: `${node.sni || node.host}:${node.port}`,
    fingerprint: 'chrome',
    flow: '',
    networkType: 'tcp',
    publicKey: '',
    privateKeyEncrypted: '',
    shortIds: [''],
    statsApiPort: 10085,
    maxUsers: null,
    maxMonthlyTrafficGb: null,
    monthlyUsedBytes: 0,
    enabled: opts.enabled,
    isPrimary: false,
    healthStatus: 'unknown',
    xrayRunning: false,
    configValid: true,
    cpuPercent: null,
    ramPercent: null,
    metricsSource: 'unavailable',
    latencyMs: null,
    lastProbeError: null,
    lastCheckedAt: null,
    lastSyncedAt: opts.nowIso,
    nodeMode: 'external',
    externalProtocol: node.protocol,
    externalCipher: node.cipher || null,
    externalUriEncrypted: encryptSecret(node.raw),
    sourceSubId: opts.sourceSubId ?? null,
    externalFingerprint: opts.fingerprint ?? computeNodeFingerprint(node),
    ssEnabled: node.protocol === 'shadowsocks',
    ssPort: node.protocol === 'shadowsocks' ? node.port : 8388,
    ssCipher:
      node.protocol === 'shadowsocks' &&
      (node.cipher === '2022-blake3-aes-256-gcm' ||
        node.cipher === '2022-blake3-aes-128-gcm' ||
        node.cipher === '2022-blake3-chacha20-poly1305' ||
        node.cipher === 'aes-256-gcm' ||
        node.cipher === 'aes-128-gcm' ||
        node.cipher === 'chacha20-poly1305')
        ? node.cipher
        : 'aes-256-gcm',
    ssServerKeyEncrypted: '',
    hy2Enabled: node.protocol === 'hysteria2',
    hy2Port: node.protocol === 'hysteria2' ? node.port : 8443,
    hy2Sni: node.sni || node.host,
    hy2Insecure: Boolean(node.allowInsecure),
    hy2ObfsPasswordEncrypted: '',
    vmessEnabled: node.protocol === 'vmess',
    vmessPort: node.protocol === 'vmess' ? node.port : 10086,
    vmessNetwork: node.network === 'tcp' ? 'tcp' : 'ws',
    vmessSecurity: 'auto',
    vmessPath: node.path || '/vmess',
    vmessHost: node.hostHeader || node.sni || '',
    vmessTls: Boolean(node.tls),
    trojanEnabled: node.protocol === 'trojan',
    trojanPort: node.protocol === 'trojan' ? node.port : 8444,
    trojanSni: node.sni || node.host,
    trojanAllowInsecure: Boolean(node.allowInsecure),
    shareEnabled: true,
    shareToken: crypto.randomBytes(18).toString('base64url'),
    shareUuid: crypto.randomUUID(),
    shareSsPassword: '',
    shareHy2Password: '',
    shareTrojanPassword: '',
    diskPercent: null,
    tlsCertExpiresAt: null,
    realityKeyRotatedAt: null,
    realityKeyExpiresAt: null,
    createdAt: opts.nowIso,
    updatedAt: opts.nowIso,
  };
}

function previewSubUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl.trim());
    const p = u.pathname.length > 18 ? `${u.pathname.slice(0, 14)}…` : u.pathname;
    return `${u.protocol}//${u.host}${p}`;
  } catch {
    return rawUrl.slice(0, 32);
  }
}

async function syncSingleSubSource(
  source: StoredSubscriptionSource,
  rawUrl: string,
  actorAdmin: AdminAccount
): Promise<{ createdCount: number; updatedCount: number; removedCount: number; duplicatesRemoved: number; error: string | null }> {
  const db = loadDb();
  const nowIso = new Date().toISOString();
  const result = await fetchAndParseSubscriptionUrl(rawUrl);

  if (result.error) {
    source.lastError = result.error;
    source.lastSyncedAt = nowIso;
    source.updatedAt = nowIso;
    saveDb();
    return {
      createdCount: 0,
      updatedCount: 0,
      removedCount: 0,
      duplicatesRemoved: result.duplicatesRemoved,
      error: result.error,
    };
  }

  // Existing nodes from THIS source
  const sourceServers = db.servers.filter((s) => s.sourceSubId === source.id);
  const existingByFp = new Map<string, StoredServer>();
  for (const s of sourceServers) {
    const fp = s.externalFingerprint || '';
    if (fp) existingByFp.set(fp, s);
  }

  // Fingerprints already present on manual / other-source external nodes (for global dedup)
  const otherFingerprints = new Set<string>();
  for (const s of db.servers) {
    if (s.nodeMode === 'external' && s.sourceSubId !== source.id && s.externalFingerprint) {
      otherFingerprints.add(s.externalFingerprint);
    }
  }

  const seenInFeed = new Set<string>();
  let createdCount = 0;
  let updatedCount = 0;
  let duplicatesSkipped = result.duplicatesRemoved;

  for (const node of result.nodes) {
    const fp = computeNodeFingerprint(node);
    if (otherFingerprints.has(fp)) {
      duplicatesSkipped++;
      continue;
    }
    seenInFeed.add(fp);
    const existing = existingByFp.get(fp);
    if (existing) {
      existing.name = node.name.slice(0, 64);
      existing.address = node.host;
      existing.port = node.port;
      existing.country = node.countryCode || existing.country;
      existing.sni = node.sni || node.host;
      existing.externalProtocol = node.protocol;
      existing.externalCipher = node.cipher || null;
      existing.externalUriEncrypted = encryptSecret(node.raw);
      existing.enabled = source.enabled;
      existing.lastSyncedAt = nowIso;
      existing.updatedAt = nowIso;
      updatedCount++;
    } else {
      const srv = createExternalStoredServer(node, {
        enabled: source.enabled,
        nowIso,
        sourceSubId: source.id,
        fingerprint: fp,
      });
      db.servers.push(srv);
      if (actorAdmin.role !== 'owner') {
        const admRecord = db.admins.find((a) => a.id === actorAdmin.id);
        if (admRecord && !admRecord.allowedServerIds.includes(srv.id)) {
          admRecord.allowedServerIds.push(srv.id);
        }
      }
      createdCount++;
    }
  }

  // Remove stale nodes belonging strictly to this source that vanished from the feed
  const staleIds = new Set(
    sourceServers
      .filter((s) => !s.externalFingerprint || !seenInFeed.has(s.externalFingerprint))
      .map((s) => s.id)
  );
  if (staleIds.size > 0) {
    db.servers = db.servers.filter((s) => !staleIds.has(s.id));
    for (const u of db.users) {
      u.allowedServerIds = u.allowedServerIds.filter((id) => !staleIds.has(id));
    }
    for (const a of db.admins) {
      a.allowedServerIds = a.allowedServerIds.filter((id) => !staleIds.has(id));
    }
  }

  source.nodeCount = db.servers.filter((s) => s.sourceSubId === source.id).length;
  source.lastDuplicatesRemoved = duplicatesSkipped;
  source.lastError = null;
  source.lastSyncedAt = nowIso;
  source.updatedAt = nowIso;
  saveDb();

  return {
    createdCount,
    updatedCount,
    removedCount: staleIds.size,
    duplicatesRemoved: duplicatesSkipped,
    error: null,
  };
}

// External Subscription URL Aggregator API
const subSourceCreateSchema = z.object({
  name: z.string().trim().min(1).max(64),
  url: z.string().trim().url().max(2048),
  enabled: z.boolean().optional(),
});

const subSourceUpdateSchema = z.object({
  name: z.string().trim().min(1).max(64).optional(),
  enabled: z.boolean().optional(),
});

app.get('/api/sub-sources', (req: AuthedRequest, res) => {
  if (!hasAdminPermission(req.adminAccount!, 'canImportNodes')) {
    res.status(403).json({ error: 'Недостаточно прав для просмотра источников подписок.' });
    return;
  }
  const db = loadDb();
  const sources = (db.subSources || []).map(toSafeSubSource);
  res.json({ sources });
});

app.post('/api/sub-sources', async (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!hasAdminPermission(actor, 'canImportNodes')) {
    res.status(403).json({ error: 'Недостаточно прав для добавления источников подписок.' });
    return;
  }
  const parsed = subSourceCreateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Укажите название и корректный URL подписки.' });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.subSources)) db.subSources = [];
  if (db.subSources.length >= 25) {
    res.status(400).json({ error: 'Достигнут лимит источников подписок (макс. 25).' });
    return;
  }
  const nowIso = new Date().toISOString();
  const src: StoredSubscriptionSource = {
    id: `subsrc-${crypto.randomUUID().slice(0, 8)}`,
    name: parsed.data.name,
    urlEncrypted: encryptSecret(parsed.data.url),
    urlPreview: previewSubUrl(parsed.data.url),
    enabled: parsed.data.enabled ?? true,
    nodeCount: 0,
    lastDuplicatesRemoved: 0,
    lastError: null,
    lastSyncedAt: null,
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  db.subSources.push(src);
  saveDb();

  const syncResult = await syncSingleSubSource(src, parsed.data.url, actor);

  addAudit({
    ...auditActor(req),
    action: 'sub_source.created',
    target: src.name,
    objectType: 'system',
    objectId: src.id,
    detail: syncResult.error
      ? `Added source (${src.urlPreview}), initial sync failed: ${syncResult.error}`
      : `Added source (${src.urlPreview}): +${syncResult.createdCount} nodes, dupes skipped: ${syncResult.duplicatesRemoved}`,
    outcome: syncResult.error ? 'warning' : 'success',
  });

  res.status(201).json({
    source: toSafeSubSource(src),
    ...syncResult,
  });
});

app.post('/api/sub-sources/sync-all', async (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!hasAdminPermission(actor, 'canImportNodes')) {
    res.status(403).json({ error: 'Недостаточно прав для синхронизации источников.' });
    return;
  }
  const db = loadDb();
  const enabledSources = (db.subSources || []).filter((s) => s.enabled);
  let synced = 0;
  let failed = 0;
  let createdCount = 0;
  let updatedCount = 0;
  let removedCount = 0;
  let duplicatesRemoved = 0;

  for (const src of enabledSources) {
    const rawUrl = decryptSecret(src.urlEncrypted);
    if (!rawUrl) {
      failed++;
      continue;
    }
    const r = await syncSingleSubSource(src, rawUrl, actor);
    if (r.error) {
      failed++;
    } else {
      synced++;
      createdCount += r.createdCount;
      updatedCount += r.updatedCount;
      removedCount += r.removedCount;
    }
    duplicatesRemoved += r.duplicatesRemoved;
  }

  if (createdCount > 0 || updatedCount > 0 || removedCount > 0) {
    enqueueDriveSyncAll();
  }

  addAudit({
    ...auditActor(req),
    action: 'sub_source.sync_all',
    target: `${enabledSources.length} source(s)`,
    objectType: 'system',
    objectId: 'sub-sources',
    detail: `Synced ${synced}/${enabledSources.length} (failed ${failed}): +${createdCount}, ~${updatedCount}, -${removedCount}, dupes ${duplicatesRemoved}`,
    outcome: failed > 0 ? 'warning' : 'success',
  });

  res.json({
    synced,
    failed,
    total: enabledSources.length,
    createdCount,
    updatedCount,
    removedCount,
    duplicatesRemoved,
  });
});

app.post('/api/sub-sources/:id/sync', async (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!hasAdminPermission(actor, 'canImportNodes')) {
    res.status(403).json({ error: 'Недостаточно прав для синхронизации источников.' });
    return;
  }
  const db = loadDb();
  const src = (db.subSources || []).find((s) => s.id === req.params.id);
  if (!src) {
    res.status(404).json({ error: 'Источник подписки не найден.' });
    return;
  }
  const rawUrl = decryptSecret(src.urlEncrypted);
  if (!rawUrl) {
    res.status(400).json({ error: 'Не удалось расшифровать URL источника.' });
    return;
  }
  const syncResult = await syncSingleSubSource(src, rawUrl, actor);
  if (
    !syncResult.error &&
    (syncResult.createdCount > 0 || syncResult.updatedCount > 0 || syncResult.removedCount > 0)
  ) {
    enqueueDriveSyncAll();
  }
  addAudit({
    ...auditActor(req),
    action: 'sub_source.synced',
    target: src.name,
    objectType: 'system',
    objectId: src.id,
    detail: syncResult.error
      ? `Sync failed: ${syncResult.error}`
      : `Synced: +${syncResult.createdCount}, ~${syncResult.updatedCount}, -${syncResult.removedCount}, dupes: ${syncResult.duplicatesRemoved}`,
    outcome: syncResult.error ? 'warning' : 'success',
  });
  res.json({
    source: toSafeSubSource(src),
    ...syncResult,
  });
});

app.patch('/api/sub-sources/:id', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!hasAdminPermission(actor, 'canImportNodes')) {
    res.status(403).json({ error: 'Недостаточно прав для изменения источников.' });
    return;
  }
  const parsed = subSourceUpdateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Неверные параметры.' });
    return;
  }
  const db = loadDb();
  const src = (db.subSources || []).find((s) => s.id === req.params.id);
  if (!src) {
    res.status(404).json({ error: 'Источник подписки не найден.' });
    return;
  }
  if (parsed.data.name !== undefined) src.name = parsed.data.name;
  if (parsed.data.enabled !== undefined) {
    src.enabled = parsed.data.enabled;
    for (const s of db.servers) {
      if (s.sourceSubId === src.id) {
        s.enabled = parsed.data.enabled;
        s.updatedAt = new Date().toISOString();
      }
    }
  }
  src.updatedAt = new Date().toISOString();
  saveDb();
  res.json({ source: toSafeSubSource(src) });
});

app.delete('/api/sub-sources/:id', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!hasAdminPermission(actor, 'canImportNodes')) {
    res.status(403).json({ error: 'Недостаточно прав для удаления источников.' });
    return;
  }
  const db = loadDb();
  const idx = (db.subSources || []).findIndex((s) => s.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'Источник подписки не найден.' });
    return;
  }
  const [removed] = db.subSources!.splice(idx, 1);
  const removedServerIds = new Set(db.servers.filter((s) => s.sourceSubId === removed.id).map((s) => s.id));
  db.servers = db.servers.filter((s) => s.sourceSubId !== removed.id);
  detachRemovedServerIds(db, removedServerIds);
  saveDb();
  addAudit({
    ...auditActor(req),
    action: 'sub_source.deleted',
    target: removed.name,
    objectType: 'system',
    objectId: removed.id,
    detail: `Deleted source and ${removedServerIds.size} attached node(s)`,
    outcome: 'warning',
  });
  res.json({ ok: true, removedNodes: removedServerIds.size });
});

// Remove duplicate external nodes across manual imports & subscription URL sources
app.post('/api/servers/deduplicate', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!hasAdminPermission(actor, 'canImportNodes')) {
    res.status(403).json({ error: 'Недостаточно прав для очистки дубликатов узлов.' });
    return;
  }
  const db = loadDb();
  const score = (s: StoredServer): number => {
    let pts = 0;
    if (s.enabled) pts += 100;
    if (s.healthStatus === 'healthy') pts += 50;
    else if (s.healthStatus === 'degraded') pts += 20;
    if (s.latencyMs !== null && Number.isFinite(s.latencyMs)) {
      pts += Math.max(0, 10 - s.latencyMs / 200);
    }
    return pts;
  };

  const keptByFp = new Map<string, StoredServer>();
  const toRemoveIds = new Set<string>();

  for (const s of db.servers) {
    if (s.nodeMode !== 'external' || !canAdminAccessServer(actor, s.id)) continue;
    let fp = s.externalFingerprint || '';
    if (!fp && s.externalUriEncrypted) {
      const rawUri = decryptSecret(s.externalUriEncrypted);
      const parsed = rawUri ? parseNodeUri(rawUri) : null;
      if (parsed && !('error' in parsed)) {
        fp = computeNodeFingerprint(parsed);
        s.externalFingerprint = fp;
      }
    }
    if (!fp) continue;

    const prev = keptByFp.get(fp);
    if (!prev) {
      keptByFp.set(fp, s);
      continue;
    }
    if (score(s) > score(prev)) {
      toRemoveIds.add(prev.id);
      keptByFp.set(fp, s);
    } else {
      toRemoveIds.add(s.id);
    }
  }

  if (toRemoveIds.size > 0) {
    const impactedUserIds = db.users
      .filter((u) => u.allowedServerIds.some((sid) => toRemoveIds.has(sid)))
      .map((u) => u.id);
    db.servers = db.servers.filter((s) => !toRemoveIds.has(s.id));
    detachRemovedServerIds(db, toRemoveIds);
    if (Array.isArray(db.subSources)) {
      for (const src of db.subSources) {
        src.nodeCount = db.servers.filter((s) => s.sourceSubId === src.id).length;
      }
    }
    saveDb();
    if (impactedUserIds.length > 0) enqueueDriveSync({ userIds: impactedUserIds });
    addAudit({
      ...auditActor(req),
      action: 'server.deduplicated',
      target: `${toRemoveIds.size} duplicate(s)`,
      objectType: 'server',
      objectId: 'dedup',
      detail: `Removed ${toRemoveIds.size} duplicate external node(s)`,
      outcome: 'success',
    });
  }

  res.json({
    removed: toRemoveIds.size,
    remaining: db.servers.filter((s) => s.nodeMode === 'external' && canAdminAccessServer(actor, s.id)).length,
  });
});

// Remove all unreachable external nodes (never deletes managed VPS servers)
app.post('/api/servers/prune-unreachable', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!hasAdminPermission(actor, 'canImportNodes')) {
    res.status(403).json({ error: 'Недостаточно прав для удаления недоступных узлов.' });
    return;
  }
  const db = loadDb();
  const toRemoveIds = new Set(
    db.servers
      .filter(
        (s) =>
          s.nodeMode === 'external' &&
          s.healthStatus === 'unreachable' &&
          canAdminAccessServer(actor, s.id)
      )
      .map((s) => s.id)
  );

  if (toRemoveIds.size > 0) {
    const impactedUserIds = db.users
      .filter((u) => u.allowedServerIds.some((sid) => toRemoveIds.has(sid)))
      .map((u) => u.id);
    db.servers = db.servers.filter((s) => !toRemoveIds.has(s.id));
    detachRemovedServerIds(db, toRemoveIds);
    if (Array.isArray(db.subSources)) {
      for (const src of db.subSources) {
        src.nodeCount = db.servers.filter((s) => s.sourceSubId === src.id).length;
      }
    }
    saveDb();
    if (impactedUserIds.length > 0) enqueueDriveSync({ userIds: impactedUserIds });
    addAudit({
      ...auditActor(req),
      action: 'server.pruned_unreachable',
      target: `${toRemoveIds.size} node(s)`,
      objectType: 'server',
      objectId: 'prune',
      detail: `Removed ${toRemoveIds.size} unreachable external node(s)`,
      outcome: 'warning',
    });
  }

  res.json({
    removed: toRemoveIds.size,
    remaining: db.servers.filter((s) => canAdminAccessServer(actor, s.id)).length,
  });
});

// Export all accessible external node URIs as plain text for backup or client import
app.get('/api/servers/export-uri', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!hasAdminPermission(actor, 'canImportNodes')) {
    res.status(403).json({ error: 'Недостаточно прав для экспорта URI узлов.' });
    return;
  }
  const db = loadDb();
  const uris: string[] = [];
  for (const s of db.servers) {
    if (s.nodeMode !== 'external' || !canAdminAccessServer(actor, s.id)) continue;
    if (!s.externalUriEncrypted) continue;
    const raw = decryptSecret(s.externalUriEncrypted).trim();
    if (raw) uris.push(raw);
  }
  res.json({
    count: uris.length,
    text: uris.join('\n'),
  });
});

// Bulk rename / brand-tag external or selected servers
const bulkRenameSchema = z.object({
  scope: z.enum(['all_external', 'source', 'ids']),
  sourceSubId: z.string().max(120).optional(),
  serverIds: z.array(z.string().max(120)).max(500).optional(),
  prefix: z.string().max(24).optional(),
  suffix: z.string().max(24).optional(),
  find: z.string().max(48).optional(),
  replace: z.string().max(48).optional(),
  trimSpaces: z.boolean().optional(),
});

app.post('/api/servers/bulk-rename', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!hasAdminPermission(actor, 'canImportNodes')) {
    res.status(403).json({ error: 'Недостаточно прав для массового переименования узлов.' });
    return;
  }
  const parsed = bulkRenameSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Неверные параметры переименования.' });
    return;
  }
  const { scope, sourceSubId, serverIds, prefix, suffix, find, replace, trimSpaces } = parsed.data;
  if (!prefix && !suffix && !find) {
    res.status(400).json({ error: 'Укажите префикс, суффикс или текст для замены.' });
    return;
  }

  const db = loadDb();
  const idSet = new Set(serverIds || []);
  let updatedCount = 0;
  const nowIso = new Date().toISOString();

  const renamedServerIds: string[] = [];

  for (const s of db.servers) {
    if (!canAdminAccessServer(actor, s.id)) continue;
    const matched =
      scope === 'all_external'
        ? s.nodeMode === 'external'
        : scope === 'source'
          ? s.nodeMode === 'external' && Boolean(sourceSubId) && s.sourceSubId === sourceSubId
          : idSet.has(s.id);
    if (!matched) continue;
    const nextName = applyRenameTransform(s.name, { prefix, suffix, find, replace, trimSpaces });
    if (nextName !== s.name) {
      s.name = nextName;
      s.updatedAt = nowIso;
      renamedServerIds.push(s.id);
      updatedCount += 1;
    }
  }

  if (updatedCount > 0) {
    saveDb();
    enqueueDriveSync({ serverIds: renamedServerIds });
    addAudit({
      ...auditActor(req),
      action: 'server.bulk_renamed',
      target: `${updatedCount} server(s)`,
      objectType: 'server',
      objectId: scope,
      detail: `Renamed ${updatedCount} server(s) (scope=${scope})`,
      outcome: 'success',
    });
  }

  res.json({ updatedCount });
});

// =========================================================================
// v1.5 Service Plans & Invite/Promo Codes
// =========================================================================

const planSchema = z.object({
  name: z.string().trim().min(2).max(48),
  description: z.string().trim().max(180).optional(),
  trafficLimitGb: z.number().min(0).max(100000).nullable().optional(),
  durationDays: z.number().int().min(1).max(3650).nullable().optional(),
  maxDevices: z.number().int().min(1).max(50).nullable().optional(),
  onHold: z.boolean().optional(),
  trafficResetStrategy: resetStrategyEnum.optional(),
  protocol: protocolEnum.optional(),
  serverIds: z.array(z.string().max(120)).max(200).optional(),
});

app.get('/api/plans', (_req: AuthedRequest, res) => {
  const db = loadDb();
  res.json({ plans: db.plans || [] });
});

app.post('/api/plans', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (actor.role !== 'owner' && !actor.permissions?.canManageSquads) {
    res.status(403).json({ error: 'Недостаточно прав для создания тарифов.' });
    return;
  }
  const parsed = planSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Проверьте параметры тарифа.' });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.plans)) db.plans = [];
  const nowIso = new Date().toISOString();
  const plan: ServicePlan = {
    id: `plan-${crypto.randomBytes(6).toString('hex')}`,
    name: parsed.data.name,
    description: parsed.data.description || '',
    trafficLimitGb: parsed.data.trafficLimitGb && parsed.data.trafficLimitGb > 0 ? parsed.data.trafficLimitGb : null,
    durationDays: parsed.data.durationDays ?? null,
    maxDevices: parsed.data.maxDevices ?? null,
    onHold: Boolean(parsed.data.onHold),
    trafficResetStrategy: parsed.data.trafficResetStrategy || 'no_reset',
    protocol: parsed.data.protocol || 'vless-reality',
    serverIds: Array.from(new Set(parsed.data.serverIds || [])).filter((id) =>
      db.servers.some((s) => s.id === id)
    ),
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  db.plans.unshift(plan);
  saveDb();
  addAudit({
    ...auditActor(req),
    action: 'plan.created',
    target: plan.name,
    objectType: 'plan',
    objectId: plan.id,
    detail: `Traffic=${plan.trafficLimitGb ?? 'unlimited'}GB, Days=${plan.durationDays ?? 'unlimited'}`,
    outcome: 'success',
  });
  res.status(201).json({ plan });
});

app.patch('/api/plans/:id', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (actor.role !== 'owner' && !actor.permissions?.canManageSquads) {
    res.status(403).json({ error: 'Недостаточно прав для изменения тарифов.' });
    return;
  }
  const parsed = planSchema.partial().safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Некорректные данные тарифа.' });
    return;
  }
  const db = loadDb();
  const plan = (db.plans || []).find((p) => p.id === req.params.id);
  if (!plan) {
    res.status(404).json({ error: 'Тариф не найден.' });
    return;
  }
  if (parsed.data.name !== undefined) plan.name = parsed.data.name;
  if (parsed.data.description !== undefined) plan.description = parsed.data.description;
  if (parsed.data.trafficLimitGb !== undefined) {
    plan.trafficLimitGb =
      parsed.data.trafficLimitGb && parsed.data.trafficLimitGb > 0 ? parsed.data.trafficLimitGb : null;
  }
  if (parsed.data.durationDays !== undefined) plan.durationDays = parsed.data.durationDays ?? null;
  if (parsed.data.maxDevices !== undefined) plan.maxDevices = parsed.data.maxDevices ?? null;
  if (parsed.data.onHold !== undefined) plan.onHold = parsed.data.onHold;
  if (parsed.data.trafficResetStrategy !== undefined) plan.trafficResetStrategy = parsed.data.trafficResetStrategy;
  if (parsed.data.protocol !== undefined) plan.protocol = parsed.data.protocol;
  if (parsed.data.serverIds !== undefined) {
    plan.serverIds = Array.from(new Set(parsed.data.serverIds)).filter((id) =>
      db.servers.some((s) => s.id === id)
    );
  }
  plan.updatedAt = new Date().toISOString();
  saveDb();
  res.json({ plan });
});

app.delete('/api/plans/:id', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (actor.role !== 'owner' && !actor.permissions?.canManageSquads) {
    res.status(403).json({ error: 'Недостаточно прав для удаления тарифов.' });
    return;
  }
  const db = loadDb();
  const before = (db.plans || []).length;
  db.plans = (db.plans || []).filter((p) => p.id !== req.params.id);
  if (db.plans.length === before) {
    res.status(404).json({ error: 'Тариф не найден.' });
    return;
  }
  for (const inv of db.invites || []) {
    if (inv.planId === req.params.id) {
      inv.planId = null;
    }
  }
  saveDb();
  res.json({ ok: true });
});

const createInvitesSchema = z.object({
  planId: z.string().max(120).nullable().optional(),
  planName: z.string().trim().max(48).optional(),
  trafficLimitGb: z.number().min(0).max(100000).nullable().optional(),
  durationDays: z.number().int().min(1).max(3650).nullable().optional(),
  maxDevices: z.number().int().min(1).max(50).nullable().optional(),
  onHold: z.boolean().optional(),
  trafficResetStrategy: resetStrategyEnum.optional(),
  protocol: protocolEnum.optional(),
  serverIds: z.array(z.string().max(120)).max(200).optional(),
  count: z.number().int().min(1).max(50).optional(),
  prefix: z.string().trim().max(8).optional(),
  maxUses: z.number().int().min(1).max(10000).optional(),
  expiresAt: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable().optional(),
  note: z.string().trim().max(140).optional(),
});

app.get('/api/invites', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (actor.role !== 'owner' && !actor.permissions?.canManageSubscriptions) {
    res.status(403).json({ error: 'Недостаточно прав для просмотра промокодов.' });
    return;
  }
  const db = loadDb();
  const baseUrl = resolvePublicBaseUrl(req);
  const invites = (db.invites || []).map((i) => ({
    ...i,
    redeemUrl: `${baseUrl}/redeem/${encodeURIComponent(i.code)}`,
  }));
  res.json({ invites });
});

app.post('/api/invites', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (actor.role !== 'owner' && !actor.permissions?.canManageSubscriptions) {
    res.status(403).json({ error: 'Недостаточно прав для генерации промокодов.' });
    return;
  }
  const parsed = createInvitesSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Проверьте параметры промокода.' });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.invites)) db.invites = [];

  const plan = parsed.data.planId ? (db.plans || []).find((p) => p.id === parsed.data.planId) : undefined;
  const count = parsed.data.count ?? 1;
  const prefix = parsed.data.prefix || 'VPN';
  const maxUses = parsed.data.maxUses ?? 1;
  const nowIso = new Date().toISOString();
  const existingCodes = new Set(db.invites.map((i) => i.code.toUpperCase()));
  const created: InviteCode[] = [];

  for (let i = 0; i < count; i++) {
    let code = generateInviteCode(prefix);
    let guard = 0;
    while (existingCodes.has(code.toUpperCase()) && guard < 10) {
      code = generateInviteCode(prefix);
      guard++;
    }
    existingCodes.add(code.toUpperCase());
    const item: InviteCode = {
      id: `inv-${crypto.randomBytes(6).toString('hex')}`,
      code,
      planId: plan?.id ?? null,
      planName: plan?.name || parsed.data.planName || 'Индивидуальный доступ',
      trafficLimitGb:
        plan !== undefined
          ? plan.trafficLimitGb
          : parsed.data.trafficLimitGb && parsed.data.trafficLimitGb > 0
            ? parsed.data.trafficLimitGb
            : null,
      durationDays: plan !== undefined ? plan.durationDays : (parsed.data.durationDays ?? 30),
      maxDevices: plan !== undefined ? plan.maxDevices : (parsed.data.maxDevices ?? null),
      onHold: plan !== undefined ? plan.onHold : Boolean(parsed.data.onHold),
      trafficResetStrategy:
        plan !== undefined ? plan.trafficResetStrategy : parsed.data.trafficResetStrategy || 'no_reset',
      protocol: plan !== undefined ? plan.protocol : parsed.data.protocol || 'vless-reality',
      serverIds:
        plan !== undefined
          ? plan.serverIds.filter((id) => canAdminAccessServer(actor, id))
          : Array.from(new Set(parsed.data.serverIds || [])).filter(
              (id) => db.servers.some((s) => s.id === id) && canAdminAccessServer(actor, id)
            ),
      maxUses,
      usedCount: 0,
      expiresAt: parsed.data.expiresAt ?? null,
      enabled: true,
      createdBy: actor.username,
      redeemedUserIds: [],
      note: parsed.data.note || '',
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    db.invites.unshift(item);
    created.push(item);
  }

  saveDb();
  addAudit({
    ...auditActor(req),
    action: 'invite.created_batch',
    target: `${created.length} code(s)`,
    objectType: 'invite',
    objectId: created[0]?.id || 'batch',
    detail: `Generated ${created.length} invite code(s) for plan "${created[0]?.planName || ''}"`,
    outcome: 'success',
  });

  const baseUrl = resolvePublicBaseUrl(req);
  res.status(201).json({
    invites: created.map((i) => ({ ...i, redeemUrl: `${baseUrl}/redeem/${encodeURIComponent(i.code)}` })),
  });
});

app.post('/api/invites/:id/toggle', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (actor.role !== 'owner' && !actor.permissions?.canManageSubscriptions) {
    res.status(403).json({ error: 'Недостаточно прав.' });
    return;
  }
  const db = loadDb();
  const invite = (db.invites || []).find((i) => i.id === req.params.id);
  if (!invite) {
    res.status(404).json({ error: 'Код не найден.' });
    return;
  }
  invite.enabled = !invite.enabled;
  invite.updatedAt = new Date().toISOString();
  saveDb();
  res.json({ invite });
});

app.delete('/api/invites/:id', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (actor.role !== 'owner' && !actor.permissions?.canManageSubscriptions) {
    res.status(403).json({ error: 'Недостаточно прав.' });
    return;
  }
  const db = loadDb();
  const before = (db.invites || []).length;
  db.invites = (db.invites || []).filter((i) => i.id !== req.params.id);
  if (db.invites.length === before) {
    res.status(404).json({ error: 'Код не найден.' });
    return;
  }
  saveDb();
  res.json({ ok: true });
});

app.post('/api/invites/prune', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (actor.role !== 'owner' && !actor.permissions?.canManageSubscriptions) {
    res.status(403).json({ error: 'Недостаточно прав.' });
    return;
  }
  const db = loadDb();
  const before = (db.invites || []).length;
  db.invites = (db.invites || []).filter((inv) => isInviteRedeemable(inv).ok);
  const removed = before - db.invites.length;
  if (removed > 0) {
    saveDb();
    addAudit({
      ...auditActor(req),
      action: 'invite.pruned',
      target: `${removed} code(s)`,
      objectType: 'invite',
      objectId: 'prune',
      detail: `Removed ${removed} expired/used/disabled invite code(s)`,
      outcome: 'success',
    });
  }
  res.json({ removed, remaining: db.invites.length });
});

// =========================================================================
// v1.5 Real-Data Analytics Endpoint
// =========================================================================

app.get('/api/analytics', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  const db = loadDb();
  const now = new Date();
  const visibleUsers = db.users.filter((u) => canAdminAccessUser(actor, u));
  const visibleServers = db.servers.filter((s) => canAdminAccessServer(actor, s.id));
  const invites = db.invites || [];

  const statusCounts = { active: 0, disabled: 0, expired: 0, over_limit: 0 };
  let totalTrafficBytes = 0;
  let expiringSoon = 0;
  const expiringBuckets = { d3: 0, d7: 0, d30: 0 };
  for (const u of visibleUsers) {
    const st = getUserStatus(u, now);
    statusCounts[st] += 1;
    totalTrafficBytes += u.uploadBytes + u.downloadBytes;
    if (u.expiresAt) {
      const target = Date.parse(`${u.expiresAt}T23:59:59Z`);
      if (!Number.isNaN(target) && target >= now.getTime()) {
        const diffMs = target - now.getTime();
        if (diffMs <= 3 * 86400 * 1000) expiringBuckets.d3 += 1;
        if (diffMs <= 7 * 86400 * 1000) {
          expiringSoon += 1;
          expiringBuckets.d7 += 1;
        }
        if (diffMs <= 30 * 86400 * 1000) expiringBuckets.d30 += 1;
      }
    }
  }

  const visibleDriveLinks = (db.driveLinks || []).filter((item) =>
    canAdminAccessDriveLink(actor, item, db)
  );
  const driveSync = {
    total: visibleDriveLinks.length,
    synced: 0,
    pending: 0,
    failed: 0,
  };
  for (const dl of visibleDriveLinks) {
    if (dl.syncStatus === 'pending') driveSync.pending += 1;
    else if (dl.syncStatus === 'failed') driveSync.failed += 1;
    else driveSync.synced += 1;
  }

  const protoMap = new Map<string, number>();
  const countryMap = new Map<string, { count: number; healthy: number }>();
  const healthCounts = { healthy: 0, degraded: 0, unreachable: 0, unknown: 0 };
  const latencies: number[] = [];
  let autoDisabledServers = 0;

  for (const s of visibleServers) {
    healthCounts[s.healthStatus] += 1;
    if (s.autoDisabled) autoDisabledServers += 1;
    const proto = s.nodeMode === 'external' ? s.externalProtocol || 'other' : 'vless-reality';
    protoMap.set(proto, (protoMap.get(proto) || 0) + 1);
    const country = s.country?.trim() || '??';
    const prev = countryMap.get(country) || { count: 0, healthy: 0 };
    prev.count += 1;
    if (s.healthStatus === 'healthy') prev.healthy += 1;
    countryMap.set(country, prev);
    if (typeof s.latencyMs === 'number' && Number.isFinite(s.latencyMs)) {
      latencies.push(s.latencyMs);
    }
  }

  const avgLatencyMs =
    latencies.length > 0 ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length) : null;

  const summary: AnalyticsSummary = {
    generatedAt: now.toISOString(),
    totals: {
      users: visibleUsers.length,
      activeUsers: statusCounts.active,
      expiringSoon,
      totalTrafficBytes,
      servers: visibleServers.length,
      healthyServers: healthCounts.healthy,
      unreachableServers: healthCounts.unreachable,
      autoDisabledServers,
      avgLatencyMs,
      plansCount: (db.plans || []).length,
      invitesTotal: invites.length,
      invitesActive: invites.filter((i) => isInviteRedeemable(i, now).ok).length,
      invitesRedeemed: invites.reduce((acc, i) => acc + i.usedCount, 0),
    },
    expiringBuckets,
    driveSync,
    userStatuses: [
      { status: 'active', label: 'Активные', count: statusCounts.active },
      { status: 'disabled', label: 'Отключены', count: statusCounts.disabled },
      { status: 'expired', label: 'Истекли', count: statusCounts.expired },
      { status: 'over_limit', label: 'Лимит', count: statusCounts.over_limit },
    ],
    serversByProtocol: Array.from(protoMap.entries())
      .map(([protocol, count]) => ({ protocol, count }))
      .sort((a, b) => b.count - a.count),
    serversByCountry: Array.from(countryMap.entries())
      .map(([country, v]) => ({ country, count: v.count, healthy: v.healthy }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 10),
    serverHealth: [
      { status: 'healthy', label: 'Живые', count: healthCounts.healthy },
      { status: 'degraded', label: 'Деградация', count: healthCounts.degraded },
      { status: 'unreachable', label: 'Недоступны', count: healthCounts.unreachable },
      { status: 'unknown', label: 'Не проверены', count: healthCounts.unknown },
    ],
    fastestServers: visibleServers
      .map((s) => ({
        id: s.id,
        name: s.name,
        country: s.country || '??',
        protocol: s.nodeMode === 'external' ? s.externalProtocol || 'other' : 'vless-reality',
        healthStatus: s.healthStatus,
        latencyMs: typeof s.latencyMs === 'number' && Number.isFinite(s.latencyMs) ? s.latencyMs : null,
        activeUserCount: visibleUsers.filter(
          (u) => u.allowedServerIds.includes(s.id) && isUserEligibleForConfig(u, now)
        ).length,
      }))
      .sort((a, b) => (a.latencyMs ?? 999999) - (b.latencyMs ?? 999999))
      .slice(0, 12),
    topUsers: [...visibleUsers]
      .map((u) => ({
        id: u.id,
        name: u.name,
        status: getUserStatus(u, now),
        usedBytes: u.uploadBytes + u.downloadBytes,
        trafficLimitGb: u.trafficLimitGb,
        protocol: u.protocol,
      }))
      .sort((a, b) => b.usedBytes - a.usedBytes)
      .slice(0, 10),
    admins: (actor.role === 'owner' ? db.admins : db.admins.filter((a) => a.id === actor.id)).map((a) => {
      const owned = db.users.filter((u) => u.ownerAdminId === a.id);
      return {
        id: a.id,
        username: a.username,
        role: a.role,
        userCount: owned.length,
        maxUsers: a.role === 'owner' ? null : a.maxUsers,
        totalTrafficBytes: owned.reduce((acc, u) => acc + u.uploadBytes + u.downloadBytes, 0),
      };
    }),
  };

  res.json(summary);
});

// =========================================================================
// v1.5 Mega: Webhooks, Announcements, Sub Profiles, Power Tools & Automation
// =========================================================================

const webhookEventEnum = z.enum([
  'user.created',
  'user.expired',
  'user.over_limit',
  'invite.redeemed',
  'server.down',
  'server.recovered',
  'backup.created',
  'admin.login',
  'panel.digest',
  'panel.test',
]);

const webhookCreateSchema = z.object({
  name: z.string().trim().min(2).max(48),
  kind: z.enum(['telegram', 'discord', 'generic']),
  url: z.string().trim().min(8).max(500),
  telegramChatId: z.string().trim().max(64).optional(),
  secret: z.string().max(128).optional(),
  events: z.array(webhookEventEnum).min(1).max(12),
  enabled: z.boolean().optional(),
});

app.get('/api/webhooks', requireOwner, (_req: AuthedRequest, res) => {
  const db = loadDb();
  res.json({
    webhooks: (db.webhooks || []).map(toSafeWebhook),
    deliveries: (db.webhookDeliveries || []).slice(0, 50),
  });
});

app.post('/api/webhooks', requireOwner, async (req: AuthedRequest, res) => {
  const parsed = webhookCreateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Проверьте параметры вебхука.' });
    return;
  }
  const urlCheck = await validateWebhookUrlAsync(parsed.data.url);
  if (!urlCheck.ok) {
    res.status(400).json({ error: urlCheck.error });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.webhooks)) db.webhooks = [];
  const nowIso = new Date().toISOString();
  const rule: StoredWebhookRule = {
    id: `wh-${crypto.randomBytes(6).toString('hex')}`,
    name: parsed.data.name,
    kind: parsed.data.kind,
    urlEncrypted: encryptSecret(urlCheck.url.toString()),
    urlPreview: maskWebhookUrl(urlCheck.url.toString()),
    telegramChatId: parsed.data.telegramChatId || '',
    secretEncrypted: parsed.data.secret?.trim() ? encryptSecret(parsed.data.secret.trim()) : undefined,
    events: Array.from(new Set(parsed.data.events)),
    enabled: parsed.data.enabled ?? true,
    lastStatus: null,
    lastSentAt: null,
    lastError: null,
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  db.webhooks.unshift(rule);
  saveDb();
  addAudit({
    ...auditActor(req),
    action: 'webhook.created',
    target: rule.name,
    objectType: 'webhook',
    objectId: rule.id,
    detail: `Kind=${rule.kind}, Events=${rule.events.join(',')}`,
    outcome: 'success',
  });
  res.status(201).json({ webhook: toSafeWebhook(rule) });
});

app.patch('/api/webhooks/:id', requireOwner, async (req: AuthedRequest, res) => {
  const db = loadDb();
  const rule = (db.webhooks || []).find((w) => w.id === req.params.id);
  if (!rule) {
    res.status(404).json({ error: 'Вебхук не найден.' });
    return;
  }
  const parsed = webhookCreateSchema.partial().safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Неверные данные вебхука.' });
    return;
  }
  if (parsed.data.name !== undefined) rule.name = parsed.data.name;
  if (parsed.data.kind !== undefined) rule.kind = parsed.data.kind;
  if (parsed.data.telegramChatId !== undefined) rule.telegramChatId = parsed.data.telegramChatId;
  if (parsed.data.events !== undefined) rule.events = Array.from(new Set(parsed.data.events));
  if (parsed.data.enabled !== undefined) rule.enabled = parsed.data.enabled;
  if (parsed.data.url !== undefined) {
    const check = await validateWebhookUrlAsync(parsed.data.url);
    if (!check.ok) {
      res.status(400).json({ error: check.error });
      return;
    }
    rule.urlEncrypted = encryptSecret(check.url.toString());
    rule.urlPreview = maskWebhookUrl(check.url.toString());
  }
  if (parsed.data.secret !== undefined && parsed.data.secret.trim()) {
    rule.secretEncrypted = encryptSecret(parsed.data.secret.trim());
  }
  rule.updatedAt = new Date().toISOString();
  saveDb();
  res.json({ webhook: toSafeWebhook(rule) });
});

app.delete('/api/webhooks/:id', requireOwner, (req: AuthedRequest, res) => {
  const db = loadDb();
  const before = (db.webhooks || []).length;
  db.webhooks = (db.webhooks || []).filter((w) => w.id !== req.params.id);
  if (db.webhooks.length === before) {
    res.status(404).json({ error: 'Вебхук не найден.' });
    return;
  }
  saveDb();
  res.json({ ok: true });
});

app.post('/api/webhooks/:id/test', requireOwner, async (req: AuthedRequest, res) => {
  const db = loadDb();
  const rule = (db.webhooks || []).find((w) => w.id === req.params.id);
  if (!rule) {
    res.status(404).json({ error: 'Вебхук не найден.' });
    return;
  }
  const result = await sendSingleWebhook(
    rule,
    'panel.test',
    `Тестовая отправка из панели от ${req.adminAccount!.username}.`,
    { actor: req.adminAccount!.username }
  );
  res.json({ ...result, webhook: toSafeWebhook(rule) });
});

app.post('/api/webhooks/test-all', requireOwner, async (req: AuthedRequest, res) => {
  const db = loadDb();
  const enabledRules = (db.webhooks || []).filter((w) => w.enabled);
  if (enabledRules.length === 0) {
    res.json({ total: 0, ok: 0, failed: 0, results: [] });
    return;
  }
  const results: Array<{ id: string; name: string; ok: boolean; statusCode: number | null; error: string | null }> = [];
  let okCount = 0;
  for (const rule of enabledRules) {
    const r = await sendSingleWebhook(
      rule,
      'panel.test',
      `Массовый тест вебхуков от ${req.adminAccount!.username}.`,
      { actor: req.adminAccount!.username, batch: true }
    );
    if (r.ok) okCount += 1;
    results.push({ id: rule.id, name: rule.name, ok: r.ok, statusCode: r.statusCode, error: r.error });
  }
  addAudit({
    ...auditActor(req),
    action: 'webhooks.test_all',
    target: 'webhooks',
    objectType: 'system',
    objectId: 'webhooks',
    detail: `Проверено: ${enabledRules.length}, успешно: ${okCount}, ошибок: ${enabledRules.length - okCount}`,
    outcome: okCount === enabledRules.length ? 'success' : 'failure',
  });
  res.json({
    total: enabledRules.length,
    ok: okCount,
    failed: enabledRules.length - okCount,
    results,
  });
});

app.post('/api/webhooks/deliveries/:id/retry', requireOwner, async (req: AuthedRequest, res) => {
  const db = loadDb();
  const delivery = (db.webhookDeliveries || []).find((d) => d.id === req.params.id);
  if (!delivery) {
    res.status(404).json({ error: 'Запись доставки не найдена.' });
    return;
  }
  const rule = (db.webhooks || []).find((w) => w.id === delivery.ruleId);
  if (!rule) {
    res.status(404).json({ error: 'Правило вебхука уже удалено.' });
    return;
  }
  const result = await sendSingleWebhook(
    rule,
    delivery.event,
    delivery.summary || `Повторная отправка события ${delivery.event}`,
    { retriedFrom: delivery.id }
  );
  res.json({ ...result, webhook: toSafeWebhook(rule) });
});

app.delete('/api/webhooks/deliveries', requireOwner, (req: AuthedRequest, res) => {
  const db = loadDb();
  const removed = (db.webhookDeliveries || []).length;
  db.webhookDeliveries = [];
  saveDb();
  addAudit({
    ...auditActor(req),
    action: 'webhook.deliveries_cleared',
    target: 'deliveries',
    objectType: 'webhook',
    detail: `Cleared=${removed}`,
    outcome: 'success',
  });
  res.json({ ok: true, removed });
});

app.post('/api/webhooks/digest', requireOwner, async (req: AuthedRequest, res) => {
  const db = loadDb();
  const now = new Date();
  let activeUsers = 0;
  let expiringSoon = 0;
  let overLimit = 0;
  let totalTrafficBytes = 0;
  for (const u of db.users) {
    const st = getUserStatus(u, now);
    if (st === 'active') activeUsers += 1;
    if (st === 'over_limit') overLimit += 1;
    totalTrafficBytes += u.uploadBytes + u.downloadBytes;
    if (u.expiresAt) {
      const target = Date.parse(`${u.expiresAt}T23:59:59Z`);
      if (!Number.isNaN(target) && target >= now.getTime() && target - now.getTime() <= 7 * 86400 * 1000) {
        expiringSoon += 1;
      }
    }
  }
  const healthyServers = db.servers.filter((s) => s.healthStatus === 'healthy').length;
  const unreachableServers = db.servers.filter((s) => s.healthStatus === 'unreachable').length;
  const latencies = db.servers
    .map((s) => s.latencyMs)
    .filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
  const avgLatencyMs =
    latencies.length > 0 ? Math.round(latencies.reduce((a, b) => a + b, 0) / latencies.length) : null;
  const invitesActive = (db.invites || []).filter((i) => isInviteRedeemable(i, now).ok).length;

  const summary = buildPanelDigestText({
    brandTitle: db.settings.subProfileTitle || 'Xray Reality VPN',
    usersTotal: db.users.length,
    usersActive: activeUsers,
    usersExpiringSoon: expiringSoon,
    usersOverLimit: overLimit,
    trafficLabel: formatBytes(totalTrafficBytes),
    serversTotal: db.servers.length,
    serversHealthy: healthyServers,
    serversUnreachable: unreachableServers,
    avgLatencyMs,
    invitesActive,
  });

  const enabledRules = (db.webhooks || []).filter((w) => w.enabled);
  const digestRules = enabledRules.filter((w) => w.events.includes('panel.digest'));
  const targets = digestRules.length > 0 ? digestRules : enabledRules;

  let okCount = 0;
  let failCount = 0;
  for (const rule of targets) {
    const result = await sendSingleWebhook(rule, 'panel.digest', summary, {
      actor: req.adminAccount!.username,
      activeUsers,
      totalUsers: db.users.length,
      healthyServers,
      totalServers: db.servers.length,
      avgLatencyMs,
    });
    if (result.ok) okCount += 1;
    else failCount += 1;
  }

  res.json({ sent: targets.length, ok: okCount, failed: failCount, summary });
});

// Broadcast announcements CRUD
const announcementSchema = z.object({
  title: z.string().trim().min(2).max(80),
  message: z.string().trim().min(2).max(400),
  target: z.enum(['all', 'active', 'expiring_7d']).optional(),
  linkUrl: z
    .string()
    .trim()
    .max(255)
    .refine((v) => v === '' || /^https?:\/\/.+/i.test(v), 'URL должен начинаться с http:// или https://')
    .optional(),
  pinned: z.boolean().optional(),
  enabled: z.boolean().optional(),
  expiresAt: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable().optional(),
});

app.get('/api/announcements', (_req: AuthedRequest, res) => {
  const db = loadDb();
  res.json({ announcements: db.announcements || [] });
});

app.post('/api/announcements', requireOwner, (req: AuthedRequest, res) => {
  const parsed = announcementSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Неверные данные объявления.' });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.announcements)) db.announcements = [];
  const nowIso = new Date().toISOString();
  const item: Announcement = {
    id: `ann-${crypto.randomBytes(6).toString('hex')}`,
    title: parsed.data.title,
    message: parsed.data.message,
    target: parsed.data.target || 'all',
    linkUrl: parsed.data.linkUrl || '',
    pinned: Boolean(parsed.data.pinned),
    enabled: parsed.data.enabled ?? true,
    expiresAt: parsed.data.expiresAt ?? null,
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  db.announcements.unshift(item);
  saveDb();
  res.status(201).json({ announcement: item });
});

app.patch('/api/announcements/:id', requireOwner, (req: AuthedRequest, res) => {
  const parsed = announcementSchema.partial().safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Неверные данные объявления.' });
    return;
  }
  const db = loadDb();
  const item = (db.announcements || []).find((a) => a.id === req.params.id);
  if (!item) {
    res.status(404).json({ error: 'Объявление не найдено.' });
    return;
  }
  Object.assign(item, parsed.data);
  item.updatedAt = new Date().toISOString();
  saveDb();
  res.json({ announcement: item });
});

app.delete('/api/announcements/:id', requireOwner, (req: AuthedRequest, res) => {
  const db = loadDb();
  const before = (db.announcements || []).length;
  db.announcements = (db.announcements || []).filter((a) => a.id !== req.params.id);
  if (db.announcements.length === before) {
    res.status(404).json({ error: 'Объявление не найдено.' });
    return;
  }
  saveDb();
  res.json({ ok: true });
});

// Subscription Profiles / Constructor CRUD & live preview
const subProfileSchema = z.object({
  name: z.string().trim().min(2).max(48),
  description: z.string().trim().max(180).optional(),
  protocols: z.array(protocolEnum).max(9).optional(),
  countries: z.array(z.string().trim().max(32)).max(40).optional(),
  includeTags: z.array(z.string().trim().max(24)).max(20).optional(),
  maxLatencyMs: z.number().int().min(1).max(10000).nullable().optional(),
  sortByPing: z.boolean().optional(),
  hideUnreachable: z.boolean().optional(),
  maxNodes: z.number().int().min(1).max(500).nullable().optional(),
  remarkTemplate: z.string().max(100).optional(),
});

app.get('/api/sub-profiles', (_req: AuthedRequest, res) => {
  const db = loadDb();
  res.json({ profiles: db.subProfiles || [] });
});

app.post('/api/sub-profiles', requireOwner, (req: AuthedRequest, res) => {
  const parsed = subProfileSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Проверьте параметры профиля подписки.' });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.subProfiles)) db.subProfiles = [];
  const nowIso = new Date().toISOString();
  const profile: SubProfile = {
    id: `prof-${crypto.randomBytes(6).toString('hex')}`,
    name: parsed.data.name,
    description: parsed.data.description || '',
    protocols: parsed.data.protocols || [],
    countries: parsed.data.countries || [],
    includeTags: parsed.data.includeTags || [],
    maxLatencyMs: parsed.data.maxLatencyMs ?? null,
    sortByPing: Boolean(parsed.data.sortByPing),
    hideUnreachable: parsed.data.hideUnreachable ?? true,
    maxNodes: parsed.data.maxNodes ?? null,
    remarkTemplate: parsed.data.remarkTemplate || '',
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  db.subProfiles.unshift(profile);
  saveDb();
  res.status(201).json({ profile });
});

app.patch('/api/sub-profiles/:id', requireOwner, (req: AuthedRequest, res) => {
  const parsed = subProfileSchema.partial().safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Проверьте параметры профиля подписки.' });
    return;
  }
  const db = loadDb();
  const profile = (db.subProfiles || []).find((p) => p.id === req.params.id);
  if (!profile) {
    res.status(404).json({ error: 'Профиль не найден.' });
    return;
  }
  if (parsed.data.name !== undefined) profile.name = parsed.data.name;
  if (parsed.data.description !== undefined) profile.description = parsed.data.description;
  if (parsed.data.protocols !== undefined) profile.protocols = parsed.data.protocols;
  if (parsed.data.countries !== undefined) profile.countries = parsed.data.countries;
  if (parsed.data.includeTags !== undefined) profile.includeTags = parsed.data.includeTags;
  if (parsed.data.maxLatencyMs !== undefined) profile.maxLatencyMs = parsed.data.maxLatencyMs;
  if (parsed.data.sortByPing !== undefined) profile.sortByPing = parsed.data.sortByPing;
  if (parsed.data.hideUnreachable !== undefined) profile.hideUnreachable = parsed.data.hideUnreachable;
  if (parsed.data.maxNodes !== undefined) profile.maxNodes = parsed.data.maxNodes;
  if (parsed.data.remarkTemplate !== undefined) profile.remarkTemplate = parsed.data.remarkTemplate;
  profile.updatedAt = new Date().toISOString();
  saveDb();
  addAudit({
    ...auditActor(req),
    action: 'sub_profile.updated',
    target: profile.name,
    objectType: 'system',
    objectId: profile.id,
    detail: `Обновлён профиль подписки «${profile.name}»`,
    outcome: 'success',
  });
  res.json({ profile });
});

app.delete('/api/sub-profiles/:id', requireOwner, (req: AuthedRequest, res) => {
  const db = loadDb();
  const before = (db.subProfiles || []).length;
  db.subProfiles = (db.subProfiles || []).filter((p) => p.id !== req.params.id);
  if (db.subProfiles.length === before) {
    res.status(404).json({ error: 'Профиль не найден.' });
    return;
  }
  saveDb();
  res.json({ ok: true });
});

app.post('/api/sub-profiles/:id/preview', (req: AuthedRequest, res) => {
  const db = loadDb();
  const profile = (db.subProfiles || []).find((p) => p.id === req.params.id);
  if (!profile) {
    res.status(404).json({ error: 'Профиль не найден.' });
    return;
  }
  const visibleEnabledServers = db.servers.filter(
    (s) => s.enabled && canAdminAccessServer(req.adminAccount!, s.id)
  );
  const matched = applySubProfileFilter(visibleEnabledServers, profile);
  res.json({
    matchedCount: matched.length,
    totalEnabled: visibleEnabledServers.length,
    servers: matched.slice(0, 20).map((s) => ({
      id: s.id,
      name: s.name,
      country: s.country,
      protocol: s.nodeMode === 'external' ? s.externalProtocol || 'other' : 'vless-reality',
      latencyMs: s.latencyMs,
      healthStatus: s.healthStatus,
    })),
  });
});

// Server Power Tools: Auto-tag countries, Smart filter bulk action, Tags, TCP Probe
app.post('/api/servers/auto-tag-countries', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!hasAdminPermission(actor, 'canImportNodes')) {
    res.status(403).json({ error: 'Недостаточно прав.' });
    return;
  }
  const dryRun = Boolean(req.body?.dryRun);
  const db = loadDb();
  const changes: Array<{ id: string; name: string; from: string; to: string }> = [];
  const nowIso = new Date().toISOString();

  for (const s of db.servers) {
    if (!canAdminAccessServer(actor, s.id)) continue;
    const hit = detectCountryFromName(s.name) || detectCountryFromName(s.country);
    if (!hit) continue;
    const target = `${hit.flag} ${hit.code}`;
    if (s.country !== target) {
      changes.push({ id: s.id, name: s.name, from: s.country || '—', to: target });
      if (!dryRun) {
        s.country = target;
        s.updatedAt = nowIso;
      }
    }
  }
  if (!dryRun && changes.length > 0) {
    saveDb();
    addAudit({
      ...auditActor(req),
      action: 'server.auto_tagged_countries',
      target: `${changes.length} server(s)`,
      objectType: 'server',
      objectId: 'auto-tag',
      detail: `Updated country flags on ${changes.length} node(s)`,
      outcome: 'success',
    });
  }
  res.json({ dryRun, updatedCount: changes.length, preview: changes.slice(0, 15) });
});

const bulkFilterSchema = z.object({
  action: z.enum(['enable', 'disable', 'delete']),
  dryRun: z.boolean().optional(),
  protocol: z.string().max(32).optional(),
  countryQuery: z.string().max(32).optional(),
  nameQuery: z.string().max(64).optional(),
  minLatencyMs: z.number().int().min(1).max(10000).nullable().optional(),
  onlyUnreachable: z.boolean().optional(),
});

app.post('/api/servers/bulk-filter-action', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!hasAdminPermission(actor, 'canImportNodes')) {
    res.status(403).json({ error: 'Недостаточно прав.' });
    return;
  }
  const parsed = bulkFilterSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Неверные параметры фильтра.' });
    return;
  }
  const f = parsed.data;
  const db = loadDb();
  const matched = db.servers.filter((s) => {
    if (s.nodeMode !== 'external' || !canAdminAccessServer(actor, s.id)) return false;
    if (f.onlyUnreachable && s.healthStatus !== 'unreachable') return false;
    if (f.protocol && f.protocol !== 'all' && (s.externalProtocol || '').toLowerCase() !== f.protocol.toLowerCase()) {
      return false;
    }
    if (f.countryQuery && !(s.country || '').toLowerCase().includes(f.countryQuery.toLowerCase())) return false;
    if (f.nameQuery && !s.name.toLowerCase().includes(f.nameQuery.toLowerCase())) return false;
    if (f.minLatencyMs && f.minLatencyMs > 0) {
      if (typeof s.latencyMs !== 'number' || s.latencyMs < f.minLatencyMs) return false;
    }
    return true;
  });

  if (!f.dryRun && matched.length > 0) {
    const ids = new Set(matched.map((m) => m.id));
    const impactedUserIds = db.users
      .filter((u) => u.allowedServerIds.some((sid) => ids.has(sid)))
      .map((u) => u.id);
    if (f.action === 'delete') {
      db.servers = db.servers.filter((s) => !ids.has(s.id));
      detachRemovedServerIds(db, ids);
    } else {
      const nextEnabled = f.action === 'enable';
      const nowIso = new Date().toISOString();
      for (const s of matched) {
        s.enabled = nextEnabled;
        s.autoDisabled = false;
        s.autoDisabledAt = null;
        if (nextEnabled) s.consecutiveFailures = 0;
        s.updatedAt = nowIso;
      }
    }
    saveDb();
    if (f.action === 'delete') {
      if (impactedUserIds.length > 0) enqueueDriveSync({ userIds: impactedUserIds });
    } else {
      enqueueDriveSync({ serverIds: Array.from(ids) });
    }
    addAudit({
      ...auditActor(req),
      action: `server.bulk_filter_${f.action}`,
      target: `${matched.length} external node(s)`,
      objectType: 'server',
      objectId: 'filter',
      detail: `Action=${f.action}, matched=${matched.length}`,
      outcome: f.action === 'delete' ? 'warning' : 'success',
    });
  }

  res.json({
    dryRun: Boolean(f.dryRun),
    matchedCount: matched.length,
    sample: matched.slice(0, 8).map((m) => ({ id: m.id, name: m.name, country: m.country, latencyMs: m.latencyMs })),
  });
});

app.patch('/api/servers/:id/tags', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!hasAdminPermission(actor, 'canImportNodes')) {
    res.status(403).json({ error: 'Недостаточно прав.' });
    return;
  }
  const parsed = z.object({ tags: z.array(z.string().trim().min(1).max(24)).max(12) }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Неверный формат тегов.' });
    return;
  }
  const db = loadDb();
  const srv = db.servers.find((s) => s.id === req.params.id);
  if (!srv || !canAdminAccessServer(actor, srv.id)) {
    res.status(404).json({ error: 'Сервер не найден.' });
    return;
  }
  srv.tags = Array.from(new Set(parsed.data.tags.map((t) => t.trim())));
  srv.updatedAt = new Date().toISOString();
  saveDb();
  res.json({ server: toSafeServer(srv, resolvePublicBaseUrl(req)) });
});

app.post('/api/tools/probe', async (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (
    actor.role !== 'owner' &&
    !hasAdminPermission(actor, 'canImportNodes') &&
    !hasAdminPermission(actor, 'canSyncServers')
  ) {
    res.status(403).json({ error: 'Недостаточно прав для проверки доступности узлов.' });
    return;
  }
  const parsed = z
    .object({
      host: z.string().trim().min(1).max(255),
      port: z.number().int().min(1).max(65535),
    })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Укажите корректный хост и порт (1–65535).' });
    return;
  }
  const safety = await validateWebhookUrlAsync(`http://${parsed.data.host}:${parsed.data.port}`);
  if (!safety.ok) {
    res.status(400).json({ error: 'Проверка локальных и приватных адресов запрещена.' });
    return;
  }
  const tcp = await probeTcpPort(parsed.data.host, parsed.data.port, 3500);
  res.json({ host: parsed.data.host, port: parsed.data.port, ...tcp });
});

// Bulk User CSV/Lines Import
const bulkImportUsersSchema = z.object({
  rawText: z.string().min(1).max(50000),
  defaultTrafficLimitGb: z.number().min(0).max(100000).nullable().optional(),
  defaultDurationDays: z.number().int().min(1).max(3650).nullable().optional(),
  protocol: protocolEnum.optional(),
  serverIds: z.array(z.string().max(120)).max(200).optional(),
  onHold: z.boolean().optional(),
});

app.post('/api/users/import', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  const parsed = bulkImportUsersSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'Проверьте формат списка пользователей.' });
    return;
  }
  const db = loadDb();
  const { rows, errors } = parseBulkUsersInput(parsed.data.rawText, {
    trafficLimitGb:
      parsed.data.defaultTrafficLimitGb && parsed.data.defaultTrafficLimitGb > 0
        ? parsed.data.defaultTrafficLimitGb
        : null,
    durationDays: parsed.data.defaultDurationDays ?? 30,
  });
  const serverIds = (
    parsed.data.serverIds && parsed.data.serverIds.length > 0
      ? parsed.data.serverIds.filter((id) => db.servers.some((s) => s.id === id))
      : db.servers.filter((s) => s.enabled).map((s) => s.id)
  ).filter((id) => canAdminAccessServer(actor, id));
  const proto: ProtocolType = parsed.data.protocol || 'vless-reality';
  if (actor.role !== 'owner' && !actor.limits.allowedProtocols.includes(proto)) {
    res.status(403).json({ error: 'Выбранный протокол недоступен для вашего аккаунта.' });
    return;
  }
  const now = new Date();
  const nowIso = now.toISOString();
  const baseUrl = resolvePublicBaseUrl(req);
  const created: Array<{ name: string; subscriptionUrl: string }> = [];

  const serverById = new Map(db.servers.map((s) => [s.id, s]));
  for (const row of rows.slice(0, 100)) {
    const ownedUsers = db.users.filter((u) => u.ownerAdminId === actor.id);
    const limitCheck = checkAdminLimitsForUserCreate(
      actor,
      ownedUsers,
      {
        trafficLimitGb: row.trafficLimitGb,
        allowedServerIds: serverIds,
        protocol: proto,
      },
      serverById,
      getActiveCountByServer()
    );
    if (!limitCheck.allowed) {
      errors.push({ line: row.line, input: row.name, error: limitCheck.error || 'Лимит аккаунта достигнут.' });
      continue;
    }
    const suffix = crypto.randomBytes(2).toString('hex');
    const finalName = db.users.some((u) => u.name.toLowerCase() === row.name.toLowerCase())
      ? `${row.name}-${suffix}`.slice(0, 40)
      : row.name;
    const expiresAt =
      !parsed.data.onHold && row.durationDays
        ? new Date(now.getTime() + row.durationDays * 86400 * 1000).toISOString().slice(0, 10)
        : null;
    const user: VpnUser = {
      id: crypto.randomUUID(),
      name: finalName,
      uuid: crypto.randomUUID(),
      subToken: crypto.randomBytes(18).toString('base64url'),
      enabled: true,
      trafficLimitGb: row.trafficLimitGb,
      uploadBytes: 0,
      downloadBytes: 0,
      expiresAt,
      notes: row.notes,
      ownerAdminId: actor.id,
      allowedServerIds: serverIds,
      protocol: proto,
      ssPassword: generateShadowsocks2022Key('2022-blake3-aes-256-gcm'),
      hy2Password: generateHysteriaPassword(18),
      trojanPassword: generateTrojanPassword(20),
      maxDevices: null,
      onHold: Boolean(parsed.data.onHold),
      onHoldDays: parsed.data.onHold ? (row.durationDays ?? 30) : null,
      trafficResetStrategy: 'no_reset',
      lastTrafficResetAt: nowIso,
      squadIds: [],
      createdAt: nowIso,
      updatedAt: nowIso,
      lastSeenAt: null,
      disabledReason: null,
    };
    db.users.unshift(user);
    getOrCreateSubscription(user);
    created.push({ name: finalName, subscriptionUrl: `${baseUrl}/api/sub/${user.subToken}` });
  }

  if (created.length > 0) {
    saveDb();
    syncAffectedServers(serverIds, req);
    addAudit({
      ...auditActor(req),
      action: 'user.bulk_imported',
      target: `${created.length} user(s)`,
      objectType: 'user',
      objectId: 'bulk-import',
      detail: `Imported ${created.length} user(s), errors=${errors.length}`,
      outcome: 'success',
    });
    void dispatchWebhooks(
      'user.created',
      `Массовый импорт: создано ${created.length} клиентов (${req.adminAccount!.username})`,
      { count: created.length, errors: errors.length }
    );
  }

  res.status(201).json({ created, errors });
});

// Automation Engine Runner
app.post('/api/automation/run', requireOwner, async (req: AuthedRequest, res) => {
  const db = loadDb();
  const cfg = db.settings.automation || {
    expiringWarningDays: 7,
    trafficAlertPercent: 85,
    autoDisableUnreachableNodes: false,
    nodeFailureThreshold: 3,
    autoRecoverNodes: true,
    alertCooldownMinutes: 60,
    lastRunAt: null,
  };
  const syncRes = runTrafficSyncAndEnforcement(req.adminAccount!.username, getClientIp(req));
  const now = new Date();
  const warnMs = cfg.expiringWarningDays * 86400 * 1000;
  const threshold = Math.max(1, Math.min(10, cfg.nodeFailureThreshold ?? 3));

  let expiringSoonCount = 0;
  let highTrafficUsersCount = 0;
  for (const u of db.users) {
    if (!u.enabled) continue;
    if (u.expiresAt) {
      const target = Date.parse(`${u.expiresAt}T23:59:59Z`);
      if (!Number.isNaN(target) && target >= now.getTime() && target - now.getTime() <= warnMs) {
        expiringSoonCount += 1;
      }
    }
    if (u.trafficLimitGb && u.trafficLimitGb > 0) {
      const pct = ((u.uploadBytes + u.downloadBytes) / (u.trafficLimitGb * 1024 ** 3)) * 100;
      if (pct >= cfg.trafficAlertPercent) highTrafficUsersCount += 1;
    }
  }

  const unreachableServers = db.servers.filter(
    (s) => s.enabled && s.healthStatus === 'unreachable'
  );
  const autoDisabledChangedIds: string[] = [];
  let autoDisabledServersCount = 0;
  if (cfg.autoDisableUnreachableNodes) {
    for (const s of unreachableServers) {
      const failures = s.consecutiveFailures ?? 0;
      if (failures >= threshold || s.nodeMode === 'external') {
        s.enabled = false;
        s.autoDisabled = true;
        s.autoDisabledAt = now.toISOString();
        s.updatedAt = now.toISOString();
        autoDisabledServersCount += 1;
        autoDisabledChangedIds.push(s.id);
      }
    }
  }
  if (cfg.autoRecoverNodes !== false) {
    for (const s of db.servers) {
      if (!s.enabled && s.autoDisabled && s.healthStatus === 'healthy') {
        s.enabled = true;
        s.autoDisabled = false;
        s.autoDisabledAt = null;
        s.updatedAt = now.toISOString();
        autoDisabledChangedIds.push(s.id);
      }
    }
  }

  db.settings.automation = { ...cfg, lastRunAt: now.toISOString() };
  saveDb();

  if (autoDisabledChangedIds.length > 0) {
    enqueueDriveSync({ serverIds: autoDisabledChangedIds });
  }

  let webhooksQueued = 0;
  if (syncRes.disabledUsers.length > 0) {
    webhooksQueued += await dispatchAlertWithCooldown(
      'automation:user_expired',
      'user.expired',
      `Автоматически отключено пользователей: ${syncRes.disabledUsers.length}`
    );
  }
  if (unreachableServers.length > 0) {
    webhooksQueued += await dispatchAlertWithCooldown(
      'automation:server_down',
      'server.down',
      `Недоступных узлов: ${unreachableServers.length} (отключено автоматически: ${autoDisabledServersCount})`
    );
  }
  if (expiringSoonCount > 0) {
    webhooksQueued += await dispatchAlertWithCooldown(
      'automation:expiring_soon',
      'user.expired',
      `Скоро истекают подписки (в пределах ${cfg.expiringWarningDays} дн.): ${expiringSoonCount}`,
      { expiringSoonCount }
    );
  }
  if (highTrafficUsersCount > 0) {
    webhooksQueued += await dispatchAlertWithCooldown(
      'automation:traffic_high',
      'user.over_limit',
      `Клиенты с расходом ≥${cfg.trafficAlertPercent}% лимита: ${highTrafficUsersCount}`,
      { highTrafficUsersCount }
    );
  }

  const result: AutomationRunResult = {
    ranAt: now.toISOString(),
    disabledUsers: syncRes.disabledUsers.length,
    resetUsers: syncRes.resetUsers.length,
    expiringSoonCount,
    highTrafficUsersCount,
    unreachableServersCount: unreachableServers.length,
    autoDisabledServersCount,
    webhooksQueued,
  };
  res.json(result);
});

// Portable Sanitized Bundle Export / Import (no passwords, hashes, or private keys!)
app.get('/api/export/bundle', requireOwner, (_req: AuthedRequest, res) => {
  const db = loadDb();
  res.json({
    version: '1.5',
    exportedAt: new Date().toISOString(),
    plans: db.plans || [],
    announcements: db.announcements || [],
    subProfiles: db.subProfiles || [],
    branding: db.settings.branding || null,
    subProfileTitle: db.settings.subProfileTitle,
    subSupportUrl: db.settings.subSupportUrl,
    subAnnounceText: db.settings.subAnnounceText,
    welcomeMessageTemplate: db.settings.welcomeMessageTemplate || '',
  });
});

app.post('/api/import/bundle', requireOwner, (req: AuthedRequest, res) => {
  const body = req.body;
  if (!body || typeof body !== 'object') {
    res.status(400).json({ error: 'Некорректный JSON-снимок.' });
    return;
  }
  const db = loadDb();
  let importedPlans = 0;
  let importedAnnouncements = 0;
  let importedProfiles = 0;

  if (Array.isArray(body.plans)) {
    if (!Array.isArray(db.plans)) db.plans = [];
    for (const raw of body.plans.slice(0, 50)) {
      const parsed = planSchema.safeParse(raw);
      if (!parsed.success) continue;
      db.plans.unshift({
        id: `plan-${crypto.randomBytes(6).toString('hex')}`,
        name: parsed.data.name,
        description: parsed.data.description || '',
        trafficLimitGb: parsed.data.trafficLimitGb ?? null,
        durationDays: parsed.data.durationDays ?? null,
        maxDevices: parsed.data.maxDevices ?? null,
        onHold: Boolean(parsed.data.onHold),
        trafficResetStrategy: parsed.data.trafficResetStrategy || 'no_reset',
        protocol: parsed.data.protocol || 'vless-reality',
        serverIds: [],
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      });
      importedPlans += 1;
    }
  }
  if (Array.isArray(body.announcements)) {
    if (!Array.isArray(db.announcements)) db.announcements = [];
    for (const raw of body.announcements.slice(0, 30)) {
      const parsed = announcementSchema.safeParse(raw);
      if (!parsed.success) continue;
      db.announcements.unshift({
        id: `ann-${crypto.randomBytes(6).toString('hex')}`,
        title: parsed.data.title,
        message: parsed.data.message,
        target: parsed.data.target || 'all',
        linkUrl: parsed.data.linkUrl || '',
        pinned: Boolean(parsed.data.pinned),
        enabled: parsed.data.enabled ?? true,
        expiresAt: parsed.data.expiresAt ?? null,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      });
      importedAnnouncements += 1;
    }
  }
  if (Array.isArray(body.subProfiles)) {
    if (!Array.isArray(db.subProfiles)) db.subProfiles = [];
    for (const raw of body.subProfiles.slice(0, 30)) {
      const parsed = subProfileSchema.safeParse(raw);
      if (!parsed.success) continue;
      db.subProfiles.unshift({
        id: `prof-${crypto.randomBytes(6).toString('hex')}`,
        name: parsed.data.name,
        description: parsed.data.description || '',
        protocols: parsed.data.protocols || [],
        countries: parsed.data.countries || [],
        includeTags: parsed.data.includeTags || [],
        maxLatencyMs: parsed.data.maxLatencyMs ?? null,
        sortByPing: Boolean(parsed.data.sortByPing),
        hideUnreachable: parsed.data.hideUnreachable ?? true,
        maxNodes: parsed.data.maxNodes ?? null,
        remarkTemplate: parsed.data.remarkTemplate || '',
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      });
      importedProfiles += 1;
    }
  }
  saveDb();
  res.json({ ok: true, importedPlans, importedAnnouncements, importedProfiles });
});

// Bulk ping health-check across all visible servers (bounded concurrency)
app.post('/api/servers/health-check-all', async (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!hasAdminPermission(actor, 'canSyncServers')) {
    res.status(403).json({ error: 'Недостаточно прав для массовой проверки серверов.' });
    return;
  }
  const db = loadDb();
  const targets = db.servers.filter(
    (s) => (s.enabled || s.autoDisabled) && canAdminAccessServer(actor, s.id)
  );
  const prevHealth = new Map(targets.map((s) => [s.id, s.healthStatus]));
  const batchSize = 6;
  for (let i = 0; i < targets.length; i += batchSize) {
    const batch = targets.slice(i, i + batchSize);
    await Promise.all(batch.map((srv) => runServerHealthCheck(srv)));
  }

  let healthy = 0;
  let degraded = 0;
  let unreachable = 0;
  const newlyDown: string[] = [];
  const newlyRecovered: string[] = [];
  const toggledServerIds: string[] = [];
  for (const s of targets) {
    const before = prevHealth.get(s.id) || 'unknown';
    const outcome = applyHealthOutcomeForServer(s, before, db);
    if (outcome.autoDisabledNow || outcome.autoRecoveredNow) {
      toggledServerIds.push(s.id);
    }
    if (s.healthStatus === 'healthy') {
      healthy++;
      if (outcome.becameRecovered || outcome.autoRecoveredNow) newlyRecovered.push(s.name);
    } else if (s.healthStatus === 'degraded') degraded++;
    else if (s.healthStatus === 'unreachable') {
      unreachable++;
      if (outcome.becameDown || outcome.autoDisabledNow) newlyDown.push(s.name);
    }
  }
  saveDb();
  if (toggledServerIds.length > 0) {
    enqueueDriveSync({ serverIds: toggledServerIds });
  }
  if (newlyDown.length > 0) {
    void dispatchAlertWithCooldown(
      'server:down:bulk',
      'server.down',
      `Недоступны узлы (${newlyDown.length}): ${newlyDown.slice(0, 5).join(', ')}`,
      { servers: newlyDown }
    );
  }
  if (newlyRecovered.length > 0) {
    void dispatchAlertWithCooldown(
      'server:recovered:bulk',
      'server.recovered',
      `Восстановились узлы (${newlyRecovered.length}): ${newlyRecovered.slice(0, 5).join(', ')}`,
      { servers: newlyRecovered }
    );
  }

  addAudit({
    ...auditActor(req),
    action: 'server.health_check_all',
    target: `${targets.length} server(s)`,
    objectType: 'server',
    objectId: 'bulk',
    detail: `Checked ${targets.length}: healthy=${healthy}, degraded=${degraded}, unreachable=${unreachable}`,
    outcome: unreachable > 0 ? 'warning' : 'success',
  });

  const baseUrl = resolvePublicBaseUrl(req);
  res.json({
    checked: targets.length,
    healthy,
    degraded,
    unreachable,
    servers: targets.map((s) => toSafeServer(s, baseUrl)),
  });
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
  if (!hasAdminPermission(req.adminAccount!, 'canSyncServers')) {
    res.status(403).json({ error: 'Недостаточно прав для проверки серверов.' });
    return;
  }
  const beforeStatus = srv.healthStatus;
  await runServerHealthCheck(srv);
  const outcome = applyHealthOutcomeForServer(srv, beforeStatus, db);
  saveDb();
  if (outcome.autoDisabledNow || outcome.autoRecoveredNow) {
    enqueueDriveSync({ serverIds: [srv.id] });
  }
  if (outcome.becameDown || outcome.autoDisabledNow) {
    const suffix = outcome.autoDisabledNow ? ' — отключён автоматически' : '';
    void dispatchAlertWithCooldown(
      `server:down:${srv.id}`,
      'server.down',
      `Сервер недоступен: ${srv.name} (${srv.country})${suffix}`,
      {
        serverId: srv.id,
        name: srv.name,
        autoDisabled: outcome.autoDisabledNow,
        consecutiveFailures: srv.consecutiveFailures ?? 0,
      }
    );
  } else if (outcome.becameRecovered || outcome.autoRecoveredNow) {
    const suffix = outcome.autoRecoveredNow ? ' — снова включён автоматически' : '';
    void dispatchAlertWithCooldown(
      `server:recovered:${srv.id}`,
      'server.recovered',
      `Сервер восстановился: ${srv.name} (${srv.country})${suffix}`,
      {
        serverId: srv.id,
        name: srv.name,
        latencyMs: srv.latencyMs,
        autoRecovered: outcome.autoRecoveredNow,
      }
    );
  }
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
  if (!hasAdminPermission(req.adminAccount!, 'canSyncServers')) {
    res.status(403).json({ error: 'Недостаточно прав для синхронизации серверов.' });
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
  if (srv.nodeMode === 'external') {
    res.status(400).json({ error: 'Внешний узел не поддерживает ротацию ключей Reality.' });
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
  enqueueDriveSync({ serverIds: [srv.id] });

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
  enqueueDriveSync({ serverIds: [srv.id] });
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
  enqueueDriveSync({ serverIds: [srv.id] });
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
  const actor = req.adminAccount!;
  const users = db.users
    .filter(
      (u) =>
        u.allowedServerIds.includes(srv.id) &&
        isUserEligibleForConfig(u, now) &&
        canAdminAccessUser(actor, u)
    )
    .map((u) => ({ name: u.name, password: u.hy2Password }));
  if (actor.role === 'owner' && srv.shareEnabled !== false) {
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
    subTitle: parsed.data.subTitle ? parsed.data.subTitle : null,
    subUpdateIntervalHours: parsed.data.subUpdateIntervalHours ?? null,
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
  void dispatchWebhooks(
    'user.created',
    `Новый клиент: ${newUser.name} (${newUser.trafficLimitGb ? `${newUser.trafficLimitGb} ГБ` : 'безлимит'})`,
    { userId: newUser.id, name: newUser.name, protocol: newUser.protocol }
  );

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
  if (parsed.data.action === 'reset_traffic' && !hasAdminPermission(actor, 'canResetTraffic')) {
    res.status(403).json({ error: 'Недостаточно прав для сброса трафика клиентов.' });
    return;
  }
  if (parsed.data.action === 'delete' && !hasAdminPermission(actor, 'canDeleteUsers')) {
    res.status(403).json({ error: 'Недостаточно прав для удаления клиентов.' });
    return;
  }
  if (
    (parsed.data.action === 'reset_devices' || parsed.data.action === 'apply_plan') &&
    !hasAdminPermission(actor, 'canManageSubscriptions')
  ) {
    res.status(403).json({ error: 'Недостаточно прав для массового управления подписками.' });
    return;
  }
  const targetPlan =
    parsed.data.action === 'apply_plan' && parsed.data.planId
      ? (db.plans || []).find((p) => p.id === parsed.data.planId)
      : null;
  if (parsed.data.action === 'apply_plan' && !targetPlan) {
    res.status(404).json({ error: 'Выбранный тариф не найден.' });
    return;
  }
  const affectedServerIds: string[] = [];
  const updatedUserIds: string[] = [];
  const deletedUserIds = new Set<string>();
  let updatedCount = 0;
  let skippedCount = 0;
  const nowIso = new Date().toISOString();

  for (const id of parsed.data.userIds) {
    const user = db.users.find((u) => u.id === id);
    if (!user || !canAdminAccessUser(actor, user)) {
      skippedCount++;
      continue;
    }

    if (parsed.data.action === 'delete') {
      deletedUserIds.add(user.id);
      affectedServerIds.push(...user.allowedServerIds);
      updatedCount++;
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
    } else if (parsed.data.action === 'set_happ_interval') {
      user.subUpdateIntervalHours = parsed.data.subUpdateIntervalHours ?? null;
    } else if (parsed.data.action === 'reset_devices') {
      const sub = db.subscriptions.find((s) => s.userId === user.id);
      if (sub) sub.devices = [];
    } else if (parsed.data.action === 'apply_plan' && targetPlan) {
      user.trafficLimitGb = targetPlan.trafficLimitGb;
      user.maxDevices = targetPlan.maxDevices ?? null;
      user.trafficResetStrategy = targetPlan.trafficResetStrategy || 'no_reset';
      user.protocol = targetPlan.protocol || user.protocol;
      if (Array.isArray(targetPlan.serverIds) && targetPlan.serverIds.length > 0) {
        const validServers = targetPlan.serverIds.filter((sid) =>
          db.servers.some((s) => s.id === sid)
        );
        if (validServers.length > 0) {
          user.allowedServerIds = Array.from(new Set(validServers));
        }
      }
      if (targetPlan.durationDays && targetPlan.durationDays > 0) {
        if (targetPlan.onHold) {
          user.onHold = true;
          user.onHoldDays = targetPlan.durationDays;
        } else {
          user.onHold = false;
          user.onHoldDays = null;
          user.expiresAt = new Date(Date.now() + targetPlan.durationDays * 86400 * 1000)
            .toISOString()
            .slice(0, 10);
        }
      }
    }

    user.updatedAt = nowIso;
    affectedServerIds.push(...user.allowedServerIds);
    updatedUserIds.push(user.id);
    updatedCount++;
  }

  if (deletedUserIds.size > 0) {
    db.users = db.users.filter((u) => !deletedUserIds.has(u.id));
    db.subscriptions = db.subscriptions.filter((sub) => !deletedUserIds.has(sub.userId));
    if (Array.isArray(db.driveLinks)) {
      db.driveLinks = db.driveLinks.filter(
        (item) => !(item.kind === 'user' && deletedUserIds.has(item.targetId))
      );
    }
    for (const key of Object.keys(db.userServerTraffic)) {
      const [uid] = key.split(':');
      if (deletedUserIds.has(uid)) {
        delete db.userServerTraffic[key];
      }
    }
  }

  saveDb();
  if (affectedServerIds.length > 0) syncAffectedServers(affectedServerIds, req);
  if (updatedUserIds.length > 0) enqueueDriveSync({ userIds: updatedUserIds });

  addAudit({
    ...auditActor(req),
    action: `users.bulk_${parsed.data.action}`,
    target: `${updatedCount} user(s)`,
    objectType: 'user_batch',
    objectId: parsed.data.action,
    detail: `${parsed.data.action === 'delete' ? 'Deleted' : 'Updated'} ${updatedCount}, skipped ${skippedCount}${parsed.data.days ? ` (+${parsed.data.days} days)` : ''}${targetPlan ? ` (plan: ${targetPlan.name})` : ''}`,
    outcome: updatedCount > 0 ? (parsed.data.action === 'delete' ? 'warning' : 'success') : 'warning',
  });

  res.json({ ok: true, updatedCount, skippedCount });
});

app.patch('/api/users/:id', async (req: AuthedRequest, res) => {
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
  if (parsed.data.subTitle !== undefined) {
    user.subTitle = parsed.data.subTitle && parsed.data.subTitle.trim() ? parsed.data.subTitle.trim() : null;
    changes.push(`subTitle=${user.subTitle || 'default'}`);
  }
  if (parsed.data.subUpdateIntervalHours !== undefined) {
    user.subUpdateIntervalHours = parsed.data.subUpdateIntervalHours ?? null;
    changes.push(`subUpdateInterval=${user.subUpdateIntervalHours ?? 'default'}h`);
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
    if (!hasAdminPermission(actor, 'canResetTraffic')) {
      res.status(403).json({ error: 'Недостаточно прав для сброса трафика клиентов.' });
      return;
    }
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
  enqueueDriveSync({ userIds: [user.id] });

  addAudit({
    ...auditActor(req),
    action: 'user.updated',
    target: user.name,
    objectType: 'user',
    objectId: user.id,
    detail: changes.join(' · ') || 'No changes',
    outcome: 'success',
  });
  await flushPersistence({ force: true, httpMethod: 'POST' });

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
  if (!hasAdminPermission(actor, 'canDeleteUsers')) {
    res.status(403).json({ error: 'Недостаточно прав для удаления клиентов.' });
    return;
  }

  const affectedServers = [...target.allowedServerIds];
  db.users.splice(idx, 1);

  // Cascade: revoke & remove subscription + Drive link metadata + per-server traffic records
  db.subscriptions = db.subscriptions.filter((s) => s.userId !== target.id);
  if (Array.isArray(db.driveLinks)) {
    db.driveLinks = db.driveLinks.filter(
      (item) => !(item.kind === 'user' && item.targetId === target.id)
    );
  }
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
    allLinks[0]?.link ||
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

app.post('/api/users/:id/subscription/rotate', async (req: AuthedRequest, res) => {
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
  if (!hasAdminPermission(req.adminAccount!, 'canManageSubscriptions')) {
    res.status(403).json({ error: 'Недостаточно прав для управления подписками.' });
    return;
  }
  const nextSub = rotateUserSubscriptionToken(user);
  enqueueDriveSync({ userIds: [user.id] });
  addAudit({
    ...auditActor(req),
    action: 'subscription.rotated',
    target: user.name,
    objectType: 'subscription',
    objectId: nextSub.id,
    detail: 'Rotated subscription token (old URL invalidated)',
    outcome: 'warning',
  });
  await flushPersistence({ force: true, httpMethod: 'POST' });
  res.json({ subscription: toSubscriptionInfo(nextSub, user, resolvePublicBaseUrl(req)) });
});

app.delete('/api/users/:id/subscription', async (req: AuthedRequest, res) => {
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
  if (!hasAdminPermission(req.adminAccount!, 'canManageSubscriptions')) {
    res.status(403).json({ error: 'Недостаточно прав для отзыва подписок.' });
    return;
  }
  const isDeleteMode = req.query.mode === 'delete';
  if (isDeleteMode) {
    resetSubscriptionDevices(user);
    if (Array.isArray(db.driveLinks)) {
      db.driveLinks = db.driveLinks.filter((d) => !(d.kind === 'user' && d.targetId === user.id));
    }
    rotateUserSubscriptionToken(user);
  }
  const sub = revokeUserSubscriptionToken(user);
  saveDb();
  addAudit({
    ...auditActor(req),
    action: isDeleteMode ? 'subscription.deleted' : 'subscription.revoked',
    target: user.name,
    objectType: 'subscription',
    objectId: sub.id,
    detail: isDeleteMode
      ? 'Deleted subscription link, cleared devices, invalidated token & removed Drive links metadata'
      : 'Revoked subscription token; client can no longer fetch configs',
    outcome: 'warning',
  });
  await flushPersistence({ force: true, httpMethod: 'POST' });
  res.json({ ok: true, subscription: toSubscriptionInfo(sub, user, resolvePublicBaseUrl(req)) });
});

app.delete('/api/users/:id/devices/:deviceId', async (req: AuthedRequest, res) => {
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
  if (!hasAdminPermission(req.adminAccount!, 'canManageSubscriptions')) {
    res.status(403).json({ error: 'Недостаточно прав для управления устройствами.' });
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
  await flushPersistence({ force: true, httpMethod: 'POST' });
  res.json({ ok: true, subscription: toSubscriptionInfo(sub, user, resolvePublicBaseUrl(req)) });
});

app.post('/api/users/:id/devices/reset', async (req: AuthedRequest, res) => {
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
  if (!hasAdminPermission(req.adminAccount!, 'canManageSubscriptions')) {
    res.status(403).json({ error: 'Недостаточно прав для сброса устройств.' });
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
  await flushPersistence({ force: true, httpMethod: 'POST' });
  res.json({ ok: true, clearedCount, subscription: toSubscriptionInfo(sub, user, resolvePublicBaseUrl(req)) });
});

// =========================================================================
// Google Drive Published Subscription Link Metadata (No OAuth tokens stored)
// =========================================================================

const driveLinkFormatEnum = z.enum(['happ_base64', 'links_txt', 'clash_yaml', 'singbox_json', 'bundle_json']);
const driveLinkKindEnum = z.enum(['user', 'server', 'bundle']);
const driveFileIdRegex = /^[A-Za-z0-9_-]{8,128}$/;

const saveDriveLinkSchema = z.object({
  kind: driveLinkKindEnum,
  targetId: z.string().trim().min(1).max(128),
  targetName: z.string().trim().min(1).max(120),
  format: driveLinkFormatEnum,
  driveFileId: z.string().trim().regex(driveFileIdRegex, 'Неверный идентификатор файла Google Drive.'),
  folderId: z.string().trim().regex(driveFileIdRegex).nullable().optional(),
  fileName: z.string().trim().min(1).max(160),
  isPublic: z.boolean().default(true),
});

function buildDriveUrlsFromId(driveFileId: string) {
  const encodedId = encodeURIComponent(driveFileId);
  const directUrl = `https://drive.google.com/uc?export=download&id=${encodedId}`;
  const altDirectUrl = `https://drive.usercontent.google.com/download?id=${encodedId}&export=download&confirm=t`;
  const viewUrl = `https://drive.google.com/file/d/${encodedId}/view`;
  const happDeepLink = `happ://add/${encodeURIComponent(directUrl)}`;
  return { directUrl, altDirectUrl, viewUrl, happDeepLink };
}

function canAdminAccessDriveLink(
  actor: NonNullable<AuthedRequest['adminAccount']>,
  item: DrivePublishedLink,
  db: ReturnType<typeof loadDb>
): boolean {
  if (actor.role === 'owner') return true;
  if (item.kind === 'bundle') return false;
  if (item.kind === 'server') return canAdminAccessServer(actor, item.targetId);
  const user = db.users.find((u) => u.id === item.targetId);
  return Boolean(user && canAdminAccessUser(actor, user));
}

app.get('/api/drive-links', (req: AuthedRequest, res) => {
  const db = loadDb();
  const actor = req.adminAccount!;
  const list = (db.driveLinks || [])
    .filter((item) => canAdminAccessDriveLink(actor, item, db))
    .slice()
    .sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  res.json({ links: list });
});

app.post('/api/drive-links', (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  const parsed = saveDriveLinkSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Неверные данные ссылки Google Drive.' });
    return;
  }
  const db = loadDb();
  if (!Array.isArray(db.driveLinks)) db.driveLinks = [];

  const { kind, targetId, targetName, format, driveFileId, folderId, fileName, isPublic } = parsed.data;
  if (kind === 'bundle' && actor.role !== 'owner') {
    res.status(403).json({ error: 'Публикация сводного экспорта панели доступна только владельцу.' });
    return;
  }
  if (kind === 'server') {
    const srv = db.servers.find((s) => s.id === targetId);
    if (!srv) {
      res.status(404).json({ error: 'Сервер не найден.' });
      return;
    }
    if (!canAdminAccessServer(actor, srv.id)) {
      res.status(403).json({ error: 'Нет доступа к этому серверу.' });
      return;
    }
  }
  if (kind === 'user') {
    const user = db.users.find((u) => u.id === targetId);
    if (!user) {
      res.status(404).json({ error: 'Клиент не найден.' });
      return;
    }
    if (!canAdminAccessUser(actor, user)) {
      res.status(403).json({ error: 'Нет доступа к этому клиенту.' });
      return;
    }
    if (!hasAdminPermission(actor, 'canManageSubscriptions')) {
      res.status(403).json({ error: 'Недостаточно прав для публикации подписок.' });
      return;
    }
  }

  const nowIso = new Date().toISOString();
  const urls = buildDriveUrlsFromId(driveFileId);
  const existing = db.driveLinks.find(
    (item) => item.kind === kind && item.targetId === targetId && item.format === format
  );

  let record: DrivePublishedLink;
  if (existing) {
    existing.targetName = targetName;
    existing.driveFileId = driveFileId;
    existing.folderId = folderId ?? existing.folderId ?? null;
    existing.fileName = fileName;
    existing.directUrl = urls.directUrl;
    existing.altDirectUrl = urls.altDirectUrl;
    existing.viewUrl = urls.viewUrl;
    existing.happDeepLink = urls.happDeepLink;
    existing.isPublic = isPublic;
    existing.updatedBy = actor.username;
    existing.updatedAt = nowIso;
    record = existing;
  } else {
    record = {
      id: `drv-${crypto.randomBytes(6).toString('hex')}`,
      kind,
      targetId,
      targetName,
      format,
      driveFileId,
      folderId: folderId ?? null,
      fileName,
      ...urls,
      isPublic,
      updatedBy: actor.username,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    db.driveLinks.unshift(record);
  }

  saveDb();
  addAudit({
    ...auditActor(req),
    action: 'drive_link.published',
    target: `${targetName} (${format})`,
    objectType: 'drive_link',
    objectId: record.id,
    detail: `Published ${fileName} to Google Drive (${driveFileId})`,
    outcome: 'success',
  });
  res.status(existing ? 200 : 201).json({ link: record });
});

app.delete('/api/drive-links/:id', (req: AuthedRequest, res) => {
  const db = loadDb();
  const actor = req.adminAccount!;
  if (!Array.isArray(db.driveLinks)) db.driveLinks = [];
  const idx = db.driveLinks.findIndex((item) => item.id === req.params.id);
  if (idx === -1) {
    res.status(404).json({ error: 'Запись Google Drive не найдена.' });
    return;
  }
  const target = db.driveLinks[idx];
  if (!canAdminAccessDriveLink(actor, target, db)) {
    res.status(403).json({ error: 'Нет доступа к этой записи Google Drive.' });
    return;
  }
  db.driveLinks.splice(idx, 1);
  saveDb();
  addAudit({
    ...auditActor(req),
    action: 'drive_link.removed',
    target: target.fileName,
    objectType: 'drive_link',
    objectId: target.id,
    detail: `Removed Google Drive link reference for ${target.targetName}`,
    outcome: 'warning',
  });
  res.json({ ok: true });
});

// =========================================================================
// Domain-independent Google Drive Auto-Upload Proxy (Google Apps Script)
// Works from any domain without Firebase or Google Cloud domain allowlists.
// =========================================================================
const DRIVE_ALLOWED_WEBHOOK_HOSTS = new Set(['script.google.com', 'script.googleusercontent.com']);
const DRIVE_ALLOWED_MIME_TYPES = new Set([
  'text/plain',
  'text/yaml',
  'application/json',
  'application/x-yaml',
]);

function getValidatedDriveWebhookUrl(): URL | null {
  const raw = (process.env.GOOGLE_DRIVE_WEBHOOK_URL || '').trim();
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:') return null;
    if (!DRIVE_ALLOWED_WEBHOOK_HOSTS.has(parsed.hostname.toLowerCase())) return null;
    return parsed;
  } catch {
    return null;
  }
}

function getDriveFolderName(): string {
  const raw = (process.env.GOOGLE_DRIVE_FOLDER_NAME || '').trim();
  return raw ? raw.slice(0, 80) : 'VPN Panel Subscriptions';
}

async function callGoogleDriveWebhook<T = Record<string, unknown>>(
  body: Record<string, unknown>
): Promise<T> {
  const initialUrl = getValidatedDriveWebhookUrl();
  if (!initialUrl) {
    throw new Error(
      'Серверная автозагрузка Google Drive не настроена. Задайте GOOGLE_DRIVE_WEBHOOK_URL (https://script.google.com/...) в переменных окружения хостинга.'
    );
  }
  const secret = (process.env.GOOGLE_DRIVE_WEBHOOK_SECRET || '').trim();
  const payload = JSON.stringify({
    ...body,
    folderName: getDriveFolderName(),
    ...(secret ? { secret } : {}),
  });

  let currentUrl = initialUrl;
  let method: 'POST' | 'GET' = 'POST';
  let reqBody: string | undefined = payload;

  for (let hop = 0; hop <= 3; hop += 1) {
    const response = await fetch(currentUrl.toString(), {
      method,
      headers: method === 'POST' ? { 'Content-Type': 'application/json' } : undefined,
      body: reqBody,
      redirect: 'manual',
      signal: AbortSignal.timeout(20000),
    });

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (!location || hop === 3) {
        throw new Error('Скрипт Google Apps Script вернул слишком много перенаправлений.');
      }
      let nextUrl: URL;
      try {
        nextUrl = new URL(location, currentUrl);
      } catch {
        throw new Error('Некорректный адрес перенаправления от Google Apps Script.');
      }
      if (
        nextUrl.protocol !== 'https:' ||
        !DRIVE_ALLOWED_WEBHOOK_HOSTS.has(nextUrl.hostname.toLowerCase())
      ) {
        throw new Error('Запрещённое перенаправление за пределы доменов Google Apps Script.');
      }
      currentUrl = nextUrl;
      if (response.status === 301 || response.status === 302 || response.status === 303) {
        method = 'GET';
        reqBody = undefined;
      }
      continue;
    }

    const rawText = await response.text();
    let json: (T & { ok?: boolean; error?: string }) | null = null;
    try {
      json = rawText ? (JSON.parse(rawText) as T & { ok?: boolean; error?: string }) : null;
    } catch {
      throw new Error(
        `Google Apps Script вернул не-JSON ответ (HTTP ${response.status}). Проверьте права доступа веб-приложения: «Кто имеет доступ: Все».`
      );
    }

    if (!response.ok || !json || json.ok === false) {
      throw new Error(
        json?.error
          ? `Ошибка Google Drive скрипта: ${String(json.error).slice(0, 200)}`
          : `Ошибка Google Apps Script (HTTP ${response.status}).`
      );
    }
    return json;
  }

  throw new Error('Не удалось выполнить запрос к Google Apps Script.');
}

const driveUploadProxySchema = z.object({
  kind: driveLinkKindEnum,
  targetId: z.string().trim().min(1).max(128),
  targetName: z.string().trim().min(1).max(120),
  format: driveLinkFormatEnum,
  fileName: z.string().trim().min(1).max(160),
  mimeType: z.string().trim().min(1).max(100),
  content: z.string().min(1).max(2_000_000),
  existingFileId: z.string().trim().regex(driveFileIdRegex).nullable().optional(),
  makePublic: z.boolean().default(true),
});

app.get('/api/drive/status', (_req: AuthedRequest, res) => {
  const configured = Boolean(getValidatedDriveWebhookUrl());
  const hasSecret = Boolean((process.env.GOOGLE_DRIVE_WEBHOOK_SECRET || '').trim());
  res.json({
    configured,
    folderName: getDriveFolderName(),
    hasSecret,
  });
});

app.get('/api/drive/files', async (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (actor.role !== 'owner') {
    res.status(403).json({ error: 'Просмотр всех файлов папки Google Drive доступен только владельцу.' });
    return;
  }
  try {
    const data = await callGoogleDriveWebhook<{
      folderId?: string | null;
      folderUrl?: string | null;
      files?: Array<{
        id: string;
        name: string;
        mimeType?: string;
        size?: string;
        modifiedTime?: string;
        webViewLink?: string;
        shared?: boolean;
      }>;
    }>({ action: 'list' });
    res.json({
      folderId: data.folderId || null,
      folderUrl: data.folderUrl || null,
      files: Array.isArray(data.files) ? data.files : [],
    });
  } catch (err) {
    res.status(502).json({
      error: err instanceof Error ? err.message : 'Не удалось получить список файлов Google Drive.',
    });
  }
});

app.post('/api/drive/upload', async (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  const parsed = driveUploadProxySchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || 'Неверные данные выгрузки.' });
    return;
  }

  const db = loadDb();
  if (!Array.isArray(db.driveLinks)) db.driveLinks = [];

  const { kind, targetId, targetName, format, fileName, mimeType, content, existingFileId, makePublic } =
    parsed.data;

  if (kind === 'bundle' && actor.role !== 'owner') {
    res.status(403).json({ error: 'Публикация сводного экспорта панели доступна только владельцу.' });
    return;
  }
  if (kind === 'server') {
    const srv = db.servers.find((s) => s.id === targetId);
    if (!srv) {
      res.status(404).json({ error: 'Сервер не найден.' });
      return;
    }
    if (!canAdminAccessServer(actor, srv.id)) {
      res.status(403).json({ error: 'Нет доступа к этому серверу.' });
      return;
    }
  }
  if (kind === 'user') {
    const user = db.users.find((u) => u.id === targetId);
    if (!user) {
      res.status(404).json({ error: 'Клиент не найден.' });
      return;
    }
    if (!canAdminAccessUser(actor, user)) {
      res.status(403).json({ error: 'Нет доступа к этому клиенту.' });
      return;
    }
    if (!hasAdminPermission(actor, 'canManageSubscriptions')) {
      res.status(403).json({ error: 'Недостаточно прав для публикации подписок.' });
      return;
    }
  }

  const baseMime = mimeType.split(';')[0].trim().toLowerCase();
  const safeMime = DRIVE_ALLOWED_MIME_TYPES.has(baseMime) ? baseMime : 'text/plain';
  const safeFileName = fileName.replace(/[\\/\r\n\0]+/g, '_').slice(0, 160);

  try {
    const uploaded = await callGoogleDriveWebhook<{
      fileId?: string;
      fileName?: string;
      folderId?: string | null;
      isPublic?: boolean;
    }>({
      action: 'upload',
      fileName: safeFileName,
      mimeType: safeMime,
      content,
      existingFileId: existingFileId || null,
      makePublic,
    });

    const returnedFileId = String(uploaded.fileId || '').trim();
    if (!driveFileIdRegex.test(returnedFileId)) {
      res.status(502).json({ error: 'Google Apps Script вернул некорректный ID файла.' });
      return;
    }

    const latestDb = loadDb();
    if (!Array.isArray(latestDb.driveLinks)) latestDb.driveLinks = [];
    const nowIso = new Date().toISOString();
    const urls = buildDriveUrlsFromId(returnedFileId);
    const existing = latestDb.driveLinks.find(
      (item) => item.kind === kind && item.targetId === targetId && item.format === format
    );
    const finalFileName = String(uploaded.fileName || safeFileName).slice(0, 160);
    const finalFolderId =
      uploaded.folderId && driveFileIdRegex.test(uploaded.folderId) ? uploaded.folderId : null;

    let record: DrivePublishedLink;
    if (existing) {
      existing.targetName = targetName;
      existing.driveFileId = returnedFileId;
      existing.folderId = finalFolderId ?? existing.folderId ?? null;
      existing.fileName = finalFileName;
      existing.directUrl = urls.directUrl;
      existing.altDirectUrl = urls.altDirectUrl;
      existing.viewUrl = urls.viewUrl;
      existing.happDeepLink = urls.happDeepLink;
      existing.isPublic = uploaded.isPublic !== false;
      existing.updatedBy = actor.username;
      existing.updatedAt = nowIso;
      existing.syncStatus = 'synced';
      existing.lastSyncAttemptAt = nowIso;
      existing.syncError = null;
      existing.syncRetryCount = 0;
      record = existing;
    } else {
      record = {
        id: `drv-${crypto.randomBytes(6).toString('hex')}`,
        kind,
        targetId,
        targetName,
        format,
        driveFileId: returnedFileId,
        folderId: finalFolderId,
        fileName: finalFileName,
        ...urls,
        isPublic: uploaded.isPublic !== false,
        updatedBy: actor.username,
        createdAt: nowIso,
        updatedAt: nowIso,
        syncStatus: 'synced',
        lastSyncAttemptAt: nowIso,
        syncError: null,
        syncRetryCount: 0,
      };
      latestDb.driveLinks.unshift(record);
    }

    saveDb();
    addAudit({
      ...auditActor(req),
      action: 'drive_link.published',
      target: `${targetName} (${format})`,
      objectType: 'drive_link',
      objectId: record.id,
      detail: `Uploaded ${finalFileName} to Google Drive via webhook (${returnedFileId})`,
      outcome: 'success',
    });
    res.status(existing ? 200 : 201).json({ link: record });
  } catch (err) {
    res.status(502).json({
      error: err instanceof Error ? err.message : 'Ошибка автозагрузки файла в Google Drive.',
    });
  }
});

app.delete('/api/drive/files/:fileId', async (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  const fileId = String(req.params.fileId || '').trim();
  if (!driveFileIdRegex.test(fileId)) {
    res.status(400).json({ error: 'Некорректный ID файла Google Drive.' });
    return;
  }

  const db = loadDb();
  if (!Array.isArray(db.driveLinks)) db.driveLinks = [];
  const linked = db.driveLinks.find((item) => item.driveFileId === fileId);

  if (actor.role !== 'owner') {
    if (!linked || !canAdminAccessDriveLink(actor, linked, db)) {
      res.status(403).json({ error: 'Нет прав на удаление этого файла Google Drive.' });
      return;
    }
  }

  try {
    await callGoogleDriveWebhook({ action: 'delete', fileId });
    const latestDb = loadDb();
    if (Array.isArray(latestDb.driveLinks)) {
      latestDb.driveLinks = latestDb.driveLinks.filter((item) => item.driveFileId !== fileId);
      saveDb();
    }
    addAudit({
      ...auditActor(req),
      action: 'drive_link.removed',
      target: linked?.fileName || fileId,
      objectType: 'drive_link',
      objectId: linked?.id || fileId,
      detail: `Deleted file ${fileId} from Google Drive via webhook`,
      outcome: 'warning',
    });
    res.json({ ok: true });
  } catch (err) {
    res.status(502).json({
      error: err instanceof Error ? err.message : 'Не удалось удалить файл из Google Drive.',
    });
  }
});

// =========================================================================
// Automatic Coalesced Google Drive Sync Queue (Preserves Existing File IDs)
// =========================================================================

const DRIVE_SYNC_DEBOUNCE_MS = 600;
let driveSyncTimer: ReturnType<typeof setTimeout> | null = null;
let driveSyncInFlight = false;
const driveSyncPendingLinkIds = new Set<string>();

function sanitizeDriveSyncError(err: unknown): string {
  const msg = err instanceof Error ? err.message : 'Ошибка синхронизации Google Drive.';
  return msg.replace(/https?:\/\/\S+/g, '[url]').slice(0, 220);
}

function buildDrivePayloadForLink(
  link: DrivePublishedLink,
  db: ReturnType<typeof loadDb>
): { content: string; mimeType: string; fileName: string } | null {
  if (link.kind === 'user') {
    const user = db.users.find((u) => u.id === link.targetId);
    if (!user) return null;
    const targets = db.servers
      .filter((s) => s.enabled && user.allowedServerIds.includes(s.id))
      .map(serverToSubTarget);
    const happMeta = buildHappMetaForUser(user, '');
    const tpl = happMeta.remarkTemplate;
    if (link.format === 'clash_yaml') {
      return {
        content: buildClashYaml(user, targets, tpl),
        mimeType: 'text/yaml',
        fileName: link.fileName || `${user.name}-clash.yaml`,
      };
    }
    if (link.format === 'singbox_json') {
      return {
        content: buildSingboxJson(user, targets, tpl),
        mimeType: 'application/json',
        fileName: link.fileName || `${user.name}-singbox.json`,
      };
    }
    if (link.format === 'links_txt') {
      const links = buildAllProtocolLinks(user, targets, tpl).map((x) => x.link).join('\n');
      return {
        content: links || '# Нет активных узлов для этого клиента',
        mimeType: 'text/plain',
        fileName: link.fileName || `${user.name}-links.txt`,
      };
    }
    return {
      content: buildHappSubscriptionBody(user, targets, happMeta),
      mimeType: 'text/plain',
      fileName: link.fileName || `${user.name}-happ.txt`,
    };
  }

  if (link.kind === 'server') {
    const srv = db.servers.find((s) => s.id === link.targetId);
    if (!srv) return null;
    const target = serverToSubTarget(srv);
    const shareClient = getServerShareClient(srv);
    const happMeta = buildHappMetaForServer(srv, '');
    const tpl = happMeta.remarkTemplate;
    if (link.format === 'clash_yaml') {
      return {
        content: buildClashYaml(shareClient, [target], tpl),
        mimeType: 'text/yaml',
        fileName: link.fileName || `${srv.name}-clash.yaml`,
      };
    }
    if (link.format === 'singbox_json') {
      return {
        content: buildSingboxJson(shareClient, [target], tpl),
        mimeType: 'application/json',
        fileName: link.fileName || `${srv.name}-singbox.json`,
      };
    }
    if (link.format === 'links_txt') {
      const links = buildAllProtocolLinks(shareClient, [target], tpl).map((x) => x.link).join('\n');
      return {
        content: links || '# Узел отключён или нет активных протоколов',
        mimeType: 'text/plain',
        fileName: link.fileName || `${srv.name}-links.txt`,
      };
    }
    return {
      content: buildHappSubscriptionBody(shareClient, [target], happMeta),
      mimeType: 'text/plain',
      fileName: link.fileName || `${srv.name}-happ.txt`,
    };
  }

  return null;
}

async function syncSingleDriveLinkRecord(linkId: string): Promise<{ ok: boolean; error?: string; link?: DrivePublishedLink }> {
  if (!getValidatedDriveWebhookUrl()) {
    return { ok: false, error: 'GOOGLE_DRIVE_WEBHOOK_URL не настроен на сервере.' };
  }
  const db = loadDb();
  const record = (db.driveLinks || []).find((item) => item.id === linkId);
  if (!record) return { ok: false, error: 'Запись ссылки не найдена.' };

  const payload = buildDrivePayloadForLink(record, db);
  if (!payload) {
    record.syncStatus = 'failed';
    record.lastSyncAttemptAt = new Date().toISOString();
    record.syncError = 'Источник (клиент или сервер) удалён или не поддерживается для автосинка.';
    saveDb();
    return { ok: false, error: record.syncError, link: record };
  }

  let lastErr: unknown = null;
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const uploaded = await callGoogleDriveWebhook<{
        fileId?: string;
        fileName?: string;
        folderId?: string | null;
        isPublic?: boolean;
      }>({
        action: 'upload',
        fileName: payload.fileName.replace(/[\\/\r\n\0]+/g, '_').slice(0, 160),
        mimeType: payload.mimeType,
        content: payload.content,
        existingFileId: record.driveFileId || null,
        makePublic: record.isPublic !== false,
      });
      const returnedFileId = String(uploaded.fileId || record.driveFileId || '').trim();
      const latestDb = loadDb();
      const latest = (latestDb.driveLinks || []).find((item) => item.id === linkId);
      if (!latest) return { ok: true };
      const nowIso = new Date().toISOString();
      if (driveFileIdRegex.test(returnedFileId)) {
        const urls = buildDriveUrlsFromId(returnedFileId);
        latest.driveFileId = returnedFileId;
        latest.directUrl = urls.directUrl;
        latest.altDirectUrl = urls.altDirectUrl;
        latest.viewUrl = urls.viewUrl;
        latest.happDeepLink = urls.happDeepLink;
      }
      if (uploaded.folderId && driveFileIdRegex.test(uploaded.folderId)) {
        latest.folderId = uploaded.folderId;
      }
      latest.syncStatus = 'synced';
      latest.lastSyncAttemptAt = nowIso;
      latest.syncError = null;
      latest.syncRetryCount = 0;
      latest.updatedAt = nowIso;
      saveDb();
      return { ok: true, link: latest };
    } catch (err) {
      lastErr = err;
      if (attempt === 0) {
        await new Promise((r) => setTimeout(r, 400));
      }
    }
  }

  const latestDb = loadDb();
  const latest = (latestDb.driveLinks || []).find((item) => item.id === linkId);
  const cleanErr = sanitizeDriveSyncError(lastErr);
  if (latest) {
    latest.syncStatus = 'failed';
    latest.lastSyncAttemptAt = new Date().toISOString();
    latest.syncError = cleanErr;
    latest.syncRetryCount = (latest.syncRetryCount ?? 0) + 1;
    saveDb();
    void dispatchAlertWithCooldown(
      `drive_sync_failed:${latest.id}`,
      'server.down',
      `Ошибка автообновления Google Drive (${latest.targetName}): ${cleanErr}`,
      { driveLinkId: latest.id, targetName: latest.targetName }
    );
  }
  return { ok: false, error: cleanErr, link: latest };
}

async function flushDriveSyncQueue(): Promise<{ synced: number; failed: number }> {
  if (driveSyncInFlight || driveSyncPendingLinkIds.size === 0) {
    return { synced: 0, failed: 0 };
  }
  driveSyncInFlight = true;
  let synced = 0;
  let failed = 0;
  try {
    const batch = Array.from(driveSyncPendingLinkIds);
    driveSyncPendingLinkIds.clear();
    for (const id of batch) {
      const res = await syncSingleDriveLinkRecord(id);
      if (res.ok) synced += 1;
      else failed += 1;
    }
  } finally {
    driveSyncInFlight = false;
    if (driveSyncPendingLinkIds.size > 0 && !driveSyncTimer) {
      driveSyncTimer = setTimeout(() => {
        driveSyncTimer = null;
        void flushDriveSyncQueue();
      }, DRIVE_SYNC_DEBOUNCE_MS);
    }
  }
  return { synced, failed };
}

function enqueueDriveSync(opts: { userIds?: string[]; serverIds?: string[] }): number {
  const db = loadDb();
  if (!Array.isArray(db.driveLinks) || db.driveLinks.length === 0) return 0;
  const userSet = new Set(opts.userIds || []);
  const serverSet = new Set(opts.serverIds || []);
  if (serverSet.size > 0) {
    for (const u of db.users) {
      if (u.allowedServerIds.some((sid) => serverSet.has(sid))) {
        userSet.add(u.id);
      }
    }
  }
  const matched = db.driveLinks.filter(
    (item) =>
      (item.kind === 'user' && userSet.has(item.targetId)) ||
      (item.kind === 'server' && serverSet.has(item.targetId))
  );
  if (matched.length === 0) return 0;

  if (!getValidatedDriveWebhookUrl()) {
    return 0;
  }

  let marked = 0;
  for (const link of matched) {
    link.syncStatus = 'pending';
    driveSyncPendingLinkIds.add(link.id);
    marked += 1;
  }
  saveDb();

  if (driveSyncTimer) clearTimeout(driveSyncTimer);
  driveSyncTimer = setTimeout(() => {
    driveSyncTimer = null;
    void flushDriveSyncQueue();
  }, DRIVE_SYNC_DEBOUNCE_MS);

  return marked;
}

app.post('/api/drive/links/:id/sync', async (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  const db = loadDb();
  const link = (db.driveLinks || []).find((item) => item.id === req.params.id);
  if (!link) {
    res.status(404).json({ error: 'Ссылка Google Drive не найдена.' });
    return;
  }
  if (!canAdminAccessDriveLink(actor, link, db)) {
    res.status(403).json({ error: 'Нет доступа к этой ссылке Google Drive.' });
    return;
  }
  const result = await syncSingleDriveLinkRecord(link.id);
  if (!result.ok) {
    res.status(502).json({ error: result.error || 'Не удалось синхронизировать файл.', link: result.link });
    return;
  }
  res.json({ ok: true, link: result.link });
});

function enqueueDriveSyncAll(): number {
  const db = loadDb();
  if (!Array.isArray(db.driveLinks) || db.driveLinks.length === 0) return 0;
  if (!getValidatedDriveWebhookUrl()) return 0;
  const matched = db.driveLinks.filter((item) => item.kind === 'user' || item.kind === 'server');
  if (matched.length === 0) return 0;
  for (const link of matched) {
    link.syncStatus = 'pending';
    driveSyncPendingLinkIds.add(link.id);
  }
  saveDb();
  if (driveSyncTimer) clearTimeout(driveSyncTimer);
  driveSyncTimer = setTimeout(() => {
    driveSyncTimer = null;
    void flushDriveSyncQueue();
  }, DRIVE_SYNC_DEBOUNCE_MS);
  return matched.length;
}

app.post('/api/drive/sync-pending', async (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!getValidatedDriveWebhookUrl()) {
    res.status(400).json({ error: 'GOOGLE_DRIVE_WEBHOOK_URL не настроен на сервере.' });
    return;
  }
  const db = loadDb();
  const targets = (db.driveLinks || []).filter(
    (item) =>
      canAdminAccessDriveLink(actor, item, db) &&
      (item.syncStatus === 'pending' || item.syncStatus === 'failed')
  );
  let synced = 0;
  let failed = 0;
  for (const item of targets) {
    const r = await syncSingleDriveLinkRecord(item.id);
    if (r.ok) synced += 1;
    else failed += 1;
  }
  res.json({ ok: true, total: targets.length, synced, failed });
});

app.post('/api/drive/sync-all', async (req: AuthedRequest, res) => {
  const actor = req.adminAccount!;
  if (!getValidatedDriveWebhookUrl()) {
    res.status(400).json({ error: 'GOOGLE_DRIVE_WEBHOOK_URL не настроен на сервере.' });
    return;
  }
  const db = loadDb();
  const targets = (db.driveLinks || []).filter(
    (item) =>
      canAdminAccessDriveLink(actor, item, db) &&
      (item.kind === 'user' || item.kind === 'server')
  );
  let synced = 0;
  let failed = 0;
  for (const item of targets) {
    const r = await syncSingleDriveLinkRecord(item.id);
    if (r.ok) synced += 1;
    else failed += 1;
  }
  addAudit({
    ...auditActor(req),
    action: 'drive_link.sync_all',
    target: `${targets.length} link(s)`,
    objectType: 'drive_link',
    objectId: 'sync-all',
    detail: `Synced ${synced}/${targets.length} (failed ${failed})`,
    outcome: failed > 0 ? 'warning' : 'success',
  });
  res.json({ ok: true, total: targets.length, synced, failed });
});

// =========================================================================
// Access Squads (Remnawave-style Internal Groups) & Scheduled Resets
// =========================================================================

app.post('/api/users/reset-due-traffic', (req: AuthedRequest, res) => {
  if (!hasAdminPermission(req.adminAccount!, 'canResetTraffic')) {
    res.status(403).json({ error: 'Недостаточно прав для сброса трафика.' });
    return;
  }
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

app.post('/api/squads', (req: AuthedRequest, res) => {
  if (!hasAdminPermission(req.adminAccount!, 'canManageSquads')) {
    res.status(403).json({ error: 'Недостаточно прав для управления группами (Squads).' });
    return;
  }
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

app.patch('/api/squads/:id', (req: AuthedRequest, res) => {
  if (!hasAdminPermission(req.adminAccount!, 'canManageSquads')) {
    res.status(403).json({ error: 'Недостаточно прав для управления группами (Squads).' });
    return;
  }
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

app.delete('/api/squads/:id', (req: AuthedRequest, res) => {
  if (!hasAdminPermission(req.adminAccount!, 'canManageSquads')) {
    res.status(403).json({ error: 'Недостаточно прав для управления группами (Squads).' });
    return;
  }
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

  if (updates.statsIntervalSeconds !== undefined) {
    startBackgroundScheduler();
  }

  const subAffectingKeys = [
    'serverAddress',
    'port',
    'sni',
    'serverNames',
    'dest',
    'fingerprint',
    'flow',
    'networkType',
    'shortIds',
    'subProfileTitle',
    'subUpdateIntervalHours',
    'subSupportUrl',
    'subWebPageUrl',
    'subAnnounceText',
    'happRoutingPreset',
    'happEnableFragment',
    'hideUnreachableInSub',
    'subRemarkTemplate',
    'routing',
    'warp',
  ];
  if (subAffectingKeys.some((k) => k in updates)) {
    enqueueDriveSyncAll();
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
  if (primary) enqueueDriveSync({ serverIds: [primary.id] });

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

  if (srv.nodeMode === 'external') {
    res.json({
      serverId: srv.id,
      serverName: srv.name,
      generatedConfig: '{}',
      appliedConfig: null,
      pendingChanges: false,
      includedUsers: [],
      excludedUsers: [],
      backups: db.backups.map(({ configJson: _omit, ...rest }) => rest),
      validation: {
        valid: Boolean(srv.externalUriEncrypted),
        mode: 'schema',
        errors: srv.externalUriEncrypted ? [] : ['Ссылка внешнего узла отсутствует.'],
        warnings: ['Внешний узел передаётся в подписку напрямую без генерации Xray-конфига.'],
      },
      xrayBinaryAvailable: detectXrayBinary().available,
      lastAppliedAt: srv.lastSyncedAt || null,
    });
    return;
  }

  const now = new Date();
  const isOwner = actor.role === 'owner';
  const assignedUsers = db.users.filter((u) => u.allowedServerIds.includes(srv.id));
  const visibleAssignedUsers = assignedUsers.filter((u) => canAdminAccessUser(actor, u));
  const cfgUsers = isOwner
    ? srv.shareEnabled !== false
      ? [...assignedUsers, getServerShareClient(srv)]
      : assignedUsers
    : visibleAssignedUsers;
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
  const includedUsers = visibleAssignedUsers
    .filter((u) => isUserEligibleForConfig(u, now))
    .map((u) => ({ id: u.id, name: u.name, uuid: u.uuid }));
  const excludedUsers = visibleAssignedUsers
    .filter((u) => !isUserEligibleForConfig(u, now))
    .map((u) => ({ id: u.id, name: u.name, reason: getUserStatus(u, now) }));

  const appliedConfig = isOwner
    ? db.appliedConfigByServer[srv.id] || (srv.isPrimary ? db.appliedConfigJson : null)
    : null;

  res.json({
    serverId: srv.id,
    serverName: srv.name,
    generatedConfig,
    appliedConfig,
    pendingChanges: isOwner ? appliedConfig !== generatedConfig : false,
    includedUsers,
    excludedUsers,
    backups: isOwner ? db.backups.map(({ configJson: _omit, ...rest }) => rest) : [],
    validation,
    xrayBinaryAvailable: detectXrayBinary().available,
    lastAppliedAt: db.lastAppliedByServer[srv.id] || db.lastAppliedAt,
  });
});

app.post('/api/xray/apply', (req: AuthedRequest, res) => {
  const db = loadDb();
  const serverId = typeof req.body?.serverId === 'string' ? req.body.serverId.trim() : '';
  const srv = serverId ? db.servers.find((s) => s.id === serverId) : getPrimaryServer();
  if (serverId && !srv) {
    res.status(404).json({ error: 'Сервер не найден.' });
    return;
  }
  if (!srv) {
    res.status(400).json({ error: 'Сначала добавьте хотя бы один сервер.' });
    return;
  }
  if (!canAdminAccessServer(req.adminAccount!, srv.id)) {
    res.status(403).json({ error: 'Not allowed to apply config to this server.' });
    return;
  }
  if (!hasAdminPermission(req.adminAccount!, 'canSyncServers')) {
    res.status(403).json({ error: 'Недостаточно прав для применения конфигурации.' });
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

app.get('/api/xray/logs', (req: AuthedRequest, res) => {
  if (!hasAdminPermission(req.adminAccount!, 'canViewLogs')) {
    res.status(403).json({ error: 'Недостаточно прав для просмотра системных логов.' });
    return;
  }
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

app.delete('/api/xray/logs', requireOwner, (req: AuthedRequest, res) => {
  const db = loadDb();
  const clearedCount = db.logs.length;
  db.logs = [];
  saveDb();
  addAudit({
    ...auditActor(req),
    action: 'logs.cleared',
    target: 'xray-logs',
    objectType: 'system',
    objectId: 'logs',
    detail: `Cleared ${clearedCount} log line(s)`,
    outcome: 'warning',
  });
  res.json({ ok: true, clearedCount });
});

app.get('/api/audit', (req: AuthedRequest, res) => {
  if (!hasAdminPermission(req.adminAccount!, 'canViewAudit')) {
    res.status(403).json({ error: 'Недостаточно прав для просмотра журнала аудита.' });
    return;
  }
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

app.post('/api/audit/prune', requireOwner, (req: AuthedRequest, res) => {
  const schema = z.object({
    keep: z.number().int().min(0).max(5000).optional(),
  });
  const parsed = schema.safeParse(req.body || {});
  if (!parsed.success) {
    res.status(400).json({ error: 'Некорректное значение keep.' });
    return;
  }
  const keep = parsed.data.keep ?? 200;
  const db = loadDb();
  const before = db.audits.length;
  db.audits = db.audits.slice(0, keep);
  const removed = Math.max(0, before - db.audits.length);
  addAudit({
    ...auditActor(req),
    action: 'audit.pruned',
    target: 'audit',
    objectType: 'system',
    objectId: 'audit',
    detail: `Удалено старых записей: ${removed} (оставлено: ${db.audits.length})`,
    outcome: 'success',
  });
  saveDb();
  res.json({ ok: true, removed, remaining: db.audits.length });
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
  void dispatchWebhooks(
    'backup.created',
    `Создана зашифрованная резервная копия (${req.adminAccount!.username})`,
    { fileName: result.record.fileName, sizeBytes: result.record.sizeBytes }
  );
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

app.get('/api/export/vps-files', requireOwner, (_req, res) => {
  res.json({ files: listVpsBundleFiles() });
});

app.get('/api/export/python-repo', requireOwner, async (req: AuthedRequest, res) => {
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

// Return clean JSON 404 for unmatched /api routes instead of HTML fallback
app.use('/api', (_req, res) => {
  res.status(404).json({ error: 'API-маршрут не найден.' });
});

// =========================================================================
// Vite Dev Middleware (development) / Static Dist (production)
// =========================================================================

async function startServer() {
  const httpServer = http.createServer(app);
  let viteServer: { close: () => Promise<void> } | null = null;

  if (process.env.PANEL_API_ONLY !== '1') {
    if (process.env.NODE_ENV === 'production') {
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
        server: {
          middlewareMode: true,
          hmr: process.env.DISABLE_HMR === 'true' ? false : { server: httpServer },
        },
        appType: 'spa',
      });
      viteServer = vite;
      app.use(vite.middlewares);
    }
  }

  const shutdown = (signal: string) => {
    console.log(`Received ${signal}, shutting down gracefully…`);
    const forceTimer = setTimeout(() => process.exit(0), 3000);
    forceTimer.unref?.();
    const closeVite = viteServer ? viteServer.close().catch(() => {}) : Promise.resolve();
    void closeVite.finally(() => {
      httpServer.close(() => process.exit(0));
    });
  };
  process.once('SIGTERM', () => shutdown('SIGTERM'));
  process.once('SIGINT', () => shutdown('SIGINT'));

  httpServer.on('error', (err) => {
    console.error('Fatal HTTP server error:', err);
    process.exit(1);
  });

  httpServer.listen(PORT, HOST, () => {
    console.log(`Xray Reality Control server listening on http://localhost:${PORT}`);
  });
}

export { app };

if (!IS_SERVERLESS) {
  startServer().catch((err) => {
    console.error('Fatal startup error:', err);
    process.exit(1);
  });
}
