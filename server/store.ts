import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type {
  AccessSquad,
  AdminAccount,
  AdminPermissions,
  AdminRole,
  Announcement,
  AuditEntry,
  BackupRecord,
  ConfigBackup,
  DrivePublishedLink,
  ExternalSubscriptionSource,
  HealthStatus,
  InviteCode,
  LogLine,
  PanelSettings,
  ProtocolType,
  ServicePlan,
  SessionInfo,
  SubProfile,
  SubscriptionDevice,
  TrafficPoint,
  UserSubscriptionInfo,
  VpnServer,
  VpnUser,
  WebhookDelivery,
  WebhookEventType,
  WebhookKind,
  WebhookRule,
} from '../src/types.ts';
import {
  ALL_PROTOCOLS,
  buildXrayConfig,
  defaultAdminPermissions,
  defaultRoutingSettings,
  defaultWarpSettings,
  generateHysteriaPassword,
  generateRealityKeypair,
  generateShadowsocks2022Key,
  generateShortId,
  generateTrojanPassword,
  isUserEligibleForConfig,
  isUserExpired,
  isUserOverLimit,
  sha256Hex,
  shouldResetUserTraffic,
  validateXrayConfig,
  type ExtraShadowsocksInboundOptions,
  type ExtraTrojanInboundOptions,
  type ExtraVmessInboundOptions,
  type ShadowsocksCipher,
  type VmessNetwork,
  type VmessSecurity,
} from './xrayCore.ts';
import { decryptSecret, encryptSecret, maskSecret, redactSecrets } from './crypto.ts';
import { parseNodeUri } from './nodeUriParser.ts';
import type { SubscriptionServerTarget } from './subscriptions.ts';
import {
  getLocalHostMetrics,
  isLocalAddress,
  isPlaceholderHost,
  probeRemoteAgent,
  probeTcpPort,
  sampleHostCpuPercent,
  type MetricsSource,
} from './serverProbe.ts';

const IS_SERVERLESS =
  process.env.NETLIFY === 'true' ||
  process.env.SERVERLESS === 'true' ||
  Boolean(process.env.AWS_LAMBDA_FUNCTION_NAME);

export function resolveDataDir(env: NodeJS.ProcessEnv = process.env): string {
  const custom = env.PANEL_DATA_DIR?.trim() || env.DATA_DIR?.trim();
  if (custom) return path.resolve(custom);
  const serverless =
    env.NETLIFY === 'true' ||
    env.SERVERLESS === 'true' ||
    Boolean(env.AWS_LAMBDA_FUNCTION_NAME);
  if (serverless) {
    return path.join(os.tmpdir(), 'vpn-panel-data');
  }
  return path.resolve(process.cwd(), 'data');
}

const DATA_DIR = resolveDataDir();
const DB_FILE = path.join(DATA_DIR, 'panel-db.json');
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');
const XRAY_CONFIG_PATH = path.resolve(process.env.XRAY_CONFIG_PATH || path.join(DATA_DIR, 'xray', 'config.json'));
const XRAY_BACKUP_DIR = path.resolve(process.env.XRAY_BACKUP_DIR || path.join(DATA_DIR, 'xray', 'backups'));
const XRAY_LOG_PATH = path.resolve(process.env.XRAY_LOG_PATH || path.join(DATA_DIR, 'xray', 'access.log'));
void IS_SERVERLESS;

export interface AdminAuthRecord {
  username: string;
  passwordHash: string | null;
  passwordSalt: string | null;
  updatedAt: string | null;
}

export interface StoredAdmin {
  id: string;
  username: string;
  passwordHash: string | null;
  passwordSalt: string | null;
  role: AdminRole;
  enabled: boolean;
  mustChangePassword: boolean;
  canManageAllUsers: boolean;
  permissions?: AdminPermissions;
  maxUsers: number | null;
  maxTotalTrafficGb: number | null;
  allowedServerIds: string[];
  allowedProtocols: ProtocolType[];
  createdAt: string;
  updatedAt: string;
  lastLoginAt: string | null;
}

export interface StoredServer {
  id: string;
  name: string;
  address: string;
  country: string;
  port: number;
  endpointUrl: string;
  credentialsEncrypted: string;
  sni: string;
  serverNames: string[];
  dest: string;
  fingerprint: PanelSettings['fingerprint'];
  flow: PanelSettings['flow'];
  networkType: PanelSettings['networkType'];
  publicKey: string;
  privateKeyEncrypted: string;
  shortIds: string[];
  statsApiPort: number;
  maxUsers: number | null;
  maxMonthlyTrafficGb: number | null;
  monthlyUsedBytes: number;
  enabled: boolean;
  isPrimary: boolean;
  healthStatus: HealthStatus;
  xrayRunning: boolean;
  configValid: boolean;
  cpuPercent: number | null;
  ramPercent: number | null;
  metricsSource: MetricsSource;
  latencyMs: number | null;
  lastProbeError: string | null;
  lastCheckedAt: string | null;
  lastSyncedAt: string | null;
  consecutiveFailures?: number;
  consecutiveSuccesses?: number;
  autoDisabled?: boolean;
  autoDisabledAt?: string | null;
  // Node mode (managed Xray server vs imported external node URI)
  nodeMode?: 'managed' | 'external';
  externalProtocol?: ProtocolType | null;
  externalCipher?: string | null;
  externalUriEncrypted?: string;
  sourceSubId?: string | null;
  externalFingerprint?: string | null;
  tags?: string[];
  // Shadowsocks (SIP002 / SIP022)
  ssEnabled: boolean;
  ssPort: number;
  ssCipher: ShadowsocksCipher;
  ssServerKeyEncrypted: string;
  // Hysteria2 (QUIC)
  hy2Enabled: boolean;
  hy2Port: number;
  hy2Sni: string;
  hy2Insecure: boolean;
  hy2ObfsPasswordEncrypted: string;
  // VMess (WS / TCP)
  vmessEnabled?: boolean;
  vmessPort?: number;
  vmessNetwork?: VmessNetwork;
  vmessSecurity?: VmessSecurity;
  vmessPath?: string;
  vmessHost?: string;
  vmessTls?: boolean;
  // Trojan (TLS)
  trojanEnabled?: boolean;
  trojanPort?: number;
  trojanSni?: string;
  trojanAllowInsecure?: boolean;
  // Server-level share subscription link (real Xray/Hy2/Trojan client credentials)
  shareEnabled: boolean;
  shareToken: string;
  shareUuid: string;
  shareSsPassword: string;
  shareHy2Password: string;
  shareTrojanPassword?: string;
  // Real telemetry metadata
  diskPercent: number | null;
  tlsCertExpiresAt: string | null;
  realityKeyRotatedAt: string | null;
  realityKeyExpiresAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface StoredSubscription {
  id: string;
  userId: string;
  tokenHash: string;
  tokenPreview: string;
  revoked: boolean;
  lastFetchedAt: string | null;
  lastUserAgent: string | null;
  fetchCount: number;
  rotatedAt: string | null;
  devices: SubscriptionDevice[];
}

export interface UserServerTrafficRecord {
  uploadBytes: number;
  downloadBytes: number;
  updatedAt: string;
}

export interface StoredSubscriptionSource {
  id: string;
  name: string;
  urlEncrypted: string;
  urlPreview: string;
  enabled: boolean;
  nodeCount: number;
  lastDuplicatesRemoved: number;
  lastError: string | null;
  lastSyncedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface StoredWebhookRule {
  id: string;
  name: string;
  kind: WebhookKind;
  urlEncrypted: string;
  urlPreview: string;
  telegramChatId?: string;
  secretEncrypted?: string;
  events: WebhookEventType[];
  enabled: boolean;
  lastStatus: number | null;
  lastSentAt: string | null;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface DatabaseState {
  schemaVersion?: number;
  admin: AdminAuthRecord;
  admins: StoredAdmin[];
  servers: StoredServer[];
  subSources?: StoredSubscriptionSource[];
  squads?: AccessSquad[];
  plans?: ServicePlan[];
  invites?: InviteCode[];
  webhooks?: StoredWebhookRule[];
  webhookDeliveries?: WebhookDelivery[];
  announcements?: Announcement[];
  subProfiles?: SubProfile[];
  settings: PanelSettings;
  users: VpnUser[];
  userServerTraffic: Record<string, UserServerTrafficRecord>;
  subscriptions: StoredSubscription[];
  driveLinks?: DrivePublishedLink[];
  alertCooldowns?: Record<string, string>;
  appliedConfigJson: string | null;
  appliedConfigByServer: Record<string, string>;
  lastAppliedAt: string | null;
  lastAppliedByServer: Record<string, string>;
  statsLastSyncedAt: string | null;
  backups: ConfigBackup[];
  fullBackups: BackupRecord[];
  audits: AuditEntry[];
  trafficSeries: TrafficPoint[];
  logs: LogLine[];
}

export interface StoredSession {
  tokenHash: string;
  adminId: string;
  username: string;
  role: AdminRole;
  createdAt: number;
  expiresAt: number;
  ip: string;
}

const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 7;
const RATE_LIMIT_WINDOW_MS = 1000 * 60 * 15;
const RATE_LIMIT_MAX_ATTEMPTS = 5;

const failedLoginAttempts = new Map<string, number[]>();
let sessions: StoredSession[] = [];
let dbState: DatabaseState | null = null;
let lastDbMtimeMs = 0;
let lastDbSize = 0;

export type PersistenceMode = 'local' | 'blobs' | 'ephemeral';

export interface PersistenceFlushResult {
  ok: boolean;
  mode: PersistenceMode;
  error?: string;
}

export interface PersistenceAdapter {
  getMode: () => PersistenceMode;
  getError?: () => string | null;
  syncBeforeRequest: () => Promise<void>;
  flush: (opts?: { force?: boolean; httpMethod?: string }) => Promise<PersistenceFlushResult>;
}

type PersistHook = (file: 'panel-db.json' | 'sessions.json', payload: string) => void;
let persistHook: PersistHook | null = null;
let persistenceAdapter: PersistenceAdapter | null = null;

export function setPersistHook(hook: PersistHook | null) {
  persistHook = hook;
}

export function setPersistenceAdapter(adapter: PersistenceAdapter | null) {
  persistenceAdapter = adapter;
}

export function getPersistenceMode(): PersistenceMode {
  if (persistenceAdapter) return persistenceAdapter.getMode();
  return IS_SERVERLESS ? 'ephemeral' : 'local';
}

export function getPersistenceError(): string | null {
  if (persistenceAdapter?.getError) return persistenceAdapter.getError();
  return null;
}

export async function syncPersistenceBeforeRequest(): Promise<void> {
  if (!persistenceAdapter) return;
  await persistenceAdapter.syncBeforeRequest();
}

export async function flushPersistence(opts?: {
  force?: boolean;
  httpMethod?: string;
}): Promise<PersistenceFlushResult> {
  if (!persistenceAdapter) {
    return {
      ok: true,
      mode: IS_SERVERLESS ? 'ephemeral' : 'local',
    };
  }
  return persistenceAdapter.flush(opts);
}

function ensureDirs() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.mkdirSync(path.dirname(XRAY_CONFIG_PATH), { recursive: true });
  fs.mkdirSync(XRAY_BACKUP_DIR, { recursive: true });
  fs.mkdirSync(path.dirname(XRAY_LOG_PATH), { recursive: true });
}

function atomicWriteJson(targetPath: string, data: unknown) {
  ensureDirs();
  const dir = path.dirname(targetPath);
  const tmpPath = path.join(dir, `.${path.basename(targetPath)}.${crypto.randomBytes(4).toString('hex')}.tmp`);
  const payload = JSON.stringify(data, null, 2);
  const fd = fs.openSync(tmpPath, 'w', 0o600);
  try {
    fs.writeFileSync(fd, payload, 'utf8');
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmpPath, targetPath);
  try {
    const dirFd = fs.openSync(dir, 'r');
    try {
      fs.fsyncSync(dirFd);
    } finally {
      fs.closeSync(dirFd);
    }
  } catch {
    // Directory fsync may be unsupported on some filesystems
  }
}

function recordDbFileStat() {
  try {
    const stat = fs.statSync(DB_FILE);
    lastDbMtimeMs = stat.mtimeMs;
    lastDbSize = stat.size;
  } catch {
    lastDbMtimeMs = 0;
    lastDbSize = 0;
  }
}

export function getPaths() {
  return {
    dataDir: DATA_DIR,
    configPath: XRAY_CONFIG_PATH,
    backupDir: XRAY_BACKUP_DIR,
    logPath: XRAY_LOG_PATH,
  };
}

function buildSubscriptionRecord(user: VpnUser, existing?: StoredSubscription): StoredSubscription {
  return {
    id: existing?.id || crypto.randomUUID(),
    userId: user.id,
    tokenHash: sha256Hex(user.subToken),
    tokenPreview: `${user.subToken.slice(0, 6)}••••${user.subToken.slice(-4)}`,
    revoked: existing?.revoked ?? false,
    lastFetchedAt: existing?.lastFetchedAt ?? null,
    lastUserAgent: existing?.lastUserAgent ?? null,
    fetchCount: existing?.fetchCount ?? 0,
    rotatedAt: existing?.rotatedAt ?? null,
    devices: Array.isArray(existing?.devices) ? existing.devices : [],
  };
}

export function serverToPanelSettings(srv: StoredServer, base: PanelSettings): PanelSettings {
  return {
    ...base,
    serverAddress: srv.address,
    port: srv.port,
    sni: srv.sni,
    serverNames: srv.serverNames,
    dest: srv.dest,
    fingerprint: srv.fingerprint,
    flow: srv.flow,
    networkType: srv.networkType,
    publicKey: srv.publicKey,
    privateKey: decryptSecret(srv.privateKeyEncrypted),
    shortIds: srv.shortIds,
    statsApiPort: srv.statsApiPort,
  };
}

export function serverToSsOptions(srv: StoredServer): ExtraShadowsocksInboundOptions {
  return {
    enabled: Boolean(srv.ssEnabled),
    port: srv.ssPort || 8388,
    cipher: srv.ssCipher || '2022-blake3-aes-256-gcm',
    serverKey: srv.ssServerKeyEncrypted ? decryptSecret(srv.ssServerKeyEncrypted) : '',
  };
}

export function serverToVmessOptions(srv: StoredServer): ExtraVmessInboundOptions {
  return {
    enabled: Boolean(srv.vmessEnabled),
    port: srv.vmessPort || 10086,
    network: srv.vmessNetwork === 'tcp' ? 'tcp' : 'ws',
    security: srv.vmessSecurity || 'auto',
    path: srv.vmessPath || '/vmess',
    host: srv.vmessHost || srv.sni || '',
    tls: Boolean(srv.vmessTls),
  };
}

export function serverToTrojanOptions(srv: StoredServer): ExtraTrojanInboundOptions {
  return {
    enabled: Boolean(srv.trojanEnabled),
    port: srv.trojanPort || 8444,
    sni: srv.trojanSni || srv.sni || '',
    allowInsecure: Boolean(srv.trojanAllowInsecure),
  };
}

export function serverToSubTarget(srv: StoredServer): SubscriptionServerTarget {
  let externalNode: SubscriptionServerTarget['externalNode'];
  if (srv.nodeMode === 'external' && srv.externalUriEncrypted) {
    try {
      const rawUri = decryptSecret(srv.externalUriEncrypted);
      const parsed = parseNodeUri(rawUri);
      if (!('error' in parsed)) {
        externalNode = parsed;
      }
    } catch {
      externalNode = undefined;
    }
  }
  return {
    id: srv.id,
    name: srv.name,
    country: srv.country,
    address: srv.address,
    port: srv.port,
    sni: srv.sni,
    fingerprint: srv.fingerprint,
    flow: srv.flow,
    networkType: srv.networkType,
    publicKey: srv.publicKey,
    shortIds: srv.shortIds,
    nodeMode: srv.nodeMode || 'managed',
    externalNode,
    ssEnabled: Boolean(srv.ssEnabled),
    ssPort: srv.ssPort || 8388,
    ssCipher: srv.ssCipher || '2022-blake3-aes-256-gcm',
    ssServerKey: srv.ssServerKeyEncrypted ? decryptSecret(srv.ssServerKeyEncrypted) : '',
    hy2Enabled: Boolean(srv.hy2Enabled),
    hy2Port: srv.hy2Port || 8443,
    hy2Sni: srv.hy2Sni || srv.sni,
    hy2Insecure: Boolean(srv.hy2Insecure),
    hy2ObfsPassword: srv.hy2ObfsPasswordEncrypted ? decryptSecret(srv.hy2ObfsPasswordEncrypted) : '',
    vmessEnabled: Boolean(srv.vmessEnabled),
    vmessPort: srv.vmessPort || 10086,
    vmessNetwork: srv.vmessNetwork === 'tcp' ? 'tcp' : 'ws',
    vmessSecurity: srv.vmessSecurity || 'auto',
    vmessPath: srv.vmessPath || '/vmess',
    vmessHost: srv.vmessHost || srv.sni || '',
    vmessTls: Boolean(srv.vmessTls),
    trojanEnabled: Boolean(srv.trojanEnabled),
    trojanPort: srv.trojanPort || 8444,
    trojanSni: srv.trojanSni || srv.sni || '',
    trojanAllowInsecure: Boolean(srv.trojanAllowInsecure),
  };
}

function createInitialState(): DatabaseState {
  const now = new Date();
  const nowIso = now.toISOString();
  const keypair = generateRealityKeypair();
  const shortId = generateShortId(8);

  const settings: PanelSettings = {
    serverAddress: '',
    port: 443,
    sni: 'www.microsoft.com',
    serverNames: ['www.microsoft.com'],
    dest: 'www.microsoft.com:443',
    fingerprint: 'chrome',
    flow: 'xtls-rprx-vision',
    networkType: 'tcp',
    publicKey: keypair.publicKey,
    privateKey: keypair.privateKey,
    shortIds: [shortId],
    statsApiPort: 10085,
    statsIntervalSeconds: Number(process.env.STATS_INTERVAL_SECONDS || 180),
    panelPublicUrl: process.env.PANEL_PUBLIC_URL?.trim() || '',
    xrayLogLevel: 'warning',
    subProfileTitle: 'Xray Reality VPN',
    subUpdateIntervalHours: 6,
    subSupportUrl: '',
    subWebPageUrl: '',
    subAnnounceText: '',
    happRoutingPreset: 'balanced-ru',
    happEnableFragment: true,
    hideUnreachableInSub: false,
    subRemarkTemplate: '',
    routing: defaultRoutingSettings(),
    warp: defaultWarpSettings(),
  };

  const ownerAdmin: StoredAdmin = {
    id: 'adm-owner',
    username: process.env.ADMIN_USERNAME?.trim() || 'admin',
    passwordHash: null,
    passwordSalt: null,
    role: 'owner',
    enabled: true,
    mustChangePassword: false,
    canManageAllUsers: true,
    permissions: defaultAdminPermissions('owner'),
    maxUsers: null,
    maxTotalTrafficGb: null,
    allowedServerIds: [],
    allowedProtocols: [...ALL_PROTOCOLS],
    createdAt: nowIso,
    updatedAt: nowIso,
    lastLoginAt: null,
  };

  return {
    schemaVersion: 5,
    admin: {
      username: ownerAdmin.username,
      passwordHash: null,
      passwordSalt: null,
      updatedAt: null,
    },
    admins: [ownerAdmin],
    servers: [],
    subSources: [],
    squads: [],
    plans: [],
    invites: [],
    webhooks: [],
    webhookDeliveries: [],
    announcements: [],
    subProfiles: [],
    settings: {
      ...settings,
      branding: {
        accentPreset: 'mint',
        logoGlyph: 'V',
        footerText: '',
        showStatusLink: true,
      },
      maintenanceMode: false,
      maintenanceMessage: '',
      automation: {
        expiringWarningDays: 7,
        trafficAlertPercent: 85,
        autoDisableUnreachableNodes: false,
        nodeFailureThreshold: 3,
        autoRecoverNodes: true,
        alertCooldownMinutes: 60,
        lastRunAt: null,
      },
      welcomeMessageTemplate:
        'Привет, {name}! Твой VPN готов.\nТариф: {limit} · до {expires}\nПодписка: {sub_url}\nОткрыть в Happ: {happ_url}',
    },
    users: [],
    userServerTraffic: {},
    subscriptions: [],
    appliedConfigJson: '',
    appliedConfigByServer: {},
    lastAppliedAt: null,
    lastAppliedByServer: {},
    statsLastSyncedAt: nowIso,
    backups: [],
    fullBackups: [],
    audits: [
      {
        id: crypto.randomUUID(),
        timestamp: nowIso,
        actor: 'system',
        actorAdminId: null,
        actorRole: 'system',
        action: 'panel.initialized',
        target: 'xray-panel',
        objectType: 'system',
        objectId: 'bootstrap',
        detail: 'Clean database initialized without demo servers or clients',
        ip: '127.0.0.1',
        outcome: 'success',
      },
    ],
    trafficSeries: [],
    logs: [],
  };
}

function migrateLegacyDb(state: DatabaseState): boolean {
  let dirty = false;
  const nowIso = new Date().toISOString();

  if (!Array.isArray(state.admins) || state.admins.length === 0) {
    state.admins = [
      {
        id: 'adm-owner',
        username: state.admin?.username || process.env.ADMIN_USERNAME?.trim() || 'admin',
        passwordHash: state.admin?.passwordHash || null,
        passwordSalt: state.admin?.passwordSalt || null,
        role: 'owner',
        enabled: true,
        mustChangePassword: false,
        canManageAllUsers: true,
        permissions: defaultAdminPermissions('owner'),
        maxUsers: null,
        maxTotalTrafficGb: null,
        allowedServerIds: [],
        allowedProtocols: [...ALL_PROTOCOLS],
        createdAt: state.admin?.updatedAt || nowIso,
        updatedAt: nowIso,
        lastLoginAt: null,
      },
    ];
    dirty = true;
  }

  for (const adm of state.admins) {
    if (!adm.permissions) {
      adm.permissions = defaultAdminPermissions(adm.role);
      dirty = true;
    } else {
      const defaults = defaultAdminPermissions(adm.role);
      for (const key of Object.keys(defaults) as Array<keyof AdminPermissions>) {
        if (typeof adm.permissions[key] !== 'boolean') {
          adm.permissions[key] = defaults[key];
          dirty = true;
        }
      }
    }
    if (adm.role === 'owner' && adm.allowedProtocols.length < ALL_PROTOCOLS.length) {
      adm.allowedProtocols = [...ALL_PROTOCOLS];
      dirty = true;
    }
  }

  const owner = state.admins.find((a) => a.role === 'owner') || state.admins[0];

  if (!Array.isArray(state.servers)) {
    state.servers = [];
    dirty = true;
  } else if (state.servers.length > 0) {
    // Ensure all private keys & credentials are encrypted at rest and SS-2022/Hy2 defaults exist
    for (const srv of state.servers) {
      if (srv.privateKeyEncrypted && !srv.privateKeyEncrypted.startsWith('enc:v1:')) {
        srv.privateKeyEncrypted = encryptSecret(srv.privateKeyEncrypted);
        dirty = true;
      }
      if (srv.credentialsEncrypted && !srv.credentialsEncrypted.startsWith('enc:v1:')) {
        srv.credentialsEncrypted = encryptSecret(srv.credentialsEncrypted);
        dirty = true;
      }
      if (srv.ssEnabled === undefined) {
        srv.ssEnabled = true;
        dirty = true;
      }
      if (!srv.ssPort) {
        srv.ssPort = 8388;
        dirty = true;
      }
      if (!srv.ssCipher) {
        srv.ssCipher = '2022-blake3-aes-256-gcm';
        dirty = true;
      }
      if (!srv.ssServerKeyEncrypted) {
        srv.ssServerKeyEncrypted = encryptSecret(generateShadowsocks2022Key(srv.ssCipher));
        dirty = true;
      }
      if (srv.hy2Enabled === undefined) {
        srv.hy2Enabled = true;
        dirty = true;
      }
      if (!srv.hy2Port) {
        srv.hy2Port = 8443;
        dirty = true;
      }
      if (!srv.hy2Sni) {
        srv.hy2Sni = srv.sni || 'www.microsoft.com';
        dirty = true;
      }
      if (srv.hy2Insecure === undefined) {
        srv.hy2Insecure = false;
        dirty = true;
      }
      if (!srv.hy2ObfsPasswordEncrypted) {
        srv.hy2ObfsPasswordEncrypted = encryptSecret(generateHysteriaPassword(18));
        dirty = true;
      }
      if (srv.vmessEnabled === undefined) {
        srv.vmessEnabled = false;
        dirty = true;
      }
      if (!srv.vmessPort) {
        srv.vmessPort = 10086;
        dirty = true;
      }
      if (!srv.vmessNetwork) {
        srv.vmessNetwork = 'ws';
        dirty = true;
      }
      if (!srv.vmessSecurity) {
        srv.vmessSecurity = 'auto';
        dirty = true;
      }
      if (!srv.vmessPath) {
        srv.vmessPath = '/vmess';
        dirty = true;
      }
      if (srv.vmessHost === undefined) {
        srv.vmessHost = srv.sni || '';
        dirty = true;
      }
      if (srv.vmessTls === undefined) {
        srv.vmessTls = false;
        dirty = true;
      }
      if (srv.trojanEnabled === undefined) {
        srv.trojanEnabled = false;
        dirty = true;
      }
      if (!srv.trojanPort) {
        srv.trojanPort = 8444;
        dirty = true;
      }
      if (srv.trojanSni === undefined) {
        srv.trojanSni = srv.sni || '';
        dirty = true;
      }
      if (srv.trojanAllowInsecure === undefined) {
        srv.trojanAllowInsecure = false;
        dirty = true;
      }
      if (!srv.shareTrojanPassword) {
        srv.shareTrojanPassword = generateTrojanPassword(20);
        dirty = true;
      }
      if (!srv.shareToken) {
        srv.shareToken = crypto.randomBytes(18).toString('base64url');
        dirty = true;
      }
      if (srv.shareEnabled === undefined) {
        srv.shareEnabled = true;
        dirty = true;
      }
      if (!srv.shareUuid) {
        srv.shareUuid = crypto.randomUUID();
        dirty = true;
      }
      if (!srv.shareSsPassword) {
        srv.shareSsPassword = generateShadowsocks2022Key(srv.ssCipher || '2022-blake3-aes-256-gcm');
        dirty = true;
      }
      if (!srv.shareHy2Password) {
        srv.shareHy2Password = generateHysteriaPassword(18);
        dirty = true;
      }
      if (!srv.metricsSource) {
        srv.metricsSource = srv.isPrimary ? 'local_host' : 'unavailable';
        // Clear old fabricated jitter values on non-primary servers until probed
        if (!srv.isPrimary && isPlaceholderHost(srv.address)) {
          srv.cpuPercent = null;
          srv.ramPercent = null;
          srv.diskPercent = null;
        }
        dirty = true;
      }
      if (srv.latencyMs === undefined) {
        srv.latencyMs = null;
        dirty = true;
      }
      if (srv.lastProbeError === undefined) {
        srv.lastProbeError = null;
        dirty = true;
      }
      if (srv.diskPercent === undefined) {
        srv.diskPercent = null;
        dirty = true;
      }
      if (srv.tlsCertExpiresAt === undefined) {
        srv.tlsCertExpiresAt = new Date(Date.now() + (srv.isPrimary ? 64 : 45) * 86400 * 1000).toISOString();
        dirty = true;
      }
      if (srv.realityKeyRotatedAt === undefined) {
        srv.realityKeyRotatedAt = nowIso;
        dirty = true;
      }
      if (srv.realityKeyExpiresAt === undefined) {
        srv.realityKeyExpiresAt = new Date(Date.now() + (srv.isPrimary ? 72 : 58) * 86400 * 1000).toISOString();
        dirty = true;
      }
    }
  }

  // Ensure Happ & subscription portal settings defaults exist
  if (!state.settings.subProfileTitle) {
    state.settings.subProfileTitle = 'Xray Reality VPN';
    dirty = true;
  }
  if (!state.settings.subUpdateIntervalHours) {
    state.settings.subUpdateIntervalHours = 6;
    dirty = true;
  }
  if (state.settings.subSupportUrl === undefined) {
    state.settings.subSupportUrl = '';
    dirty = true;
  }
  if (state.settings.subWebPageUrl === undefined) {
    state.settings.subWebPageUrl = '';
    dirty = true;
  }
  if (state.settings.subAnnounceText === undefined) {
    state.settings.subAnnounceText = '';
    dirty = true;
  }
  if (!state.settings.happRoutingPreset) {
    state.settings.happRoutingPreset = 'balanced-ru';
    dirty = true;
  }
  if (state.settings.happEnableFragment === undefined) {
    state.settings.happEnableFragment = true;
    dirty = true;
  }
  if (state.settings.hideUnreachableInSub === undefined) {
    state.settings.hideUnreachableInSub = false;
    dirty = true;
  }
  if (state.settings.subRemarkTemplate === undefined) {
    state.settings.subRemarkTemplate = '';
    dirty = true;
  }
  if (!state.settings.routing) {
    state.settings.routing = defaultRoutingSettings();
    dirty = true;
  }
  if (!state.settings.warp) {
    state.settings.warp = defaultWarpSettings();
    dirty = true;
  }
  if (!Array.isArray(state.subSources)) {
    state.subSources = [];
    dirty = true;
  }
  if (!Array.isArray(state.squads)) {
    state.squads = [];
    dirty = true;
  }
  if (!Array.isArray(state.plans)) {
    state.plans = [];
    dirty = true;
  }
  if (!Array.isArray(state.invites)) {
    state.invites = [];
    dirty = true;
  }
  if (!Array.isArray(state.webhooks)) {
    state.webhooks = [];
    dirty = true;
  }
  if (!Array.isArray(state.webhookDeliveries)) {
    state.webhookDeliveries = [];
    dirty = true;
  }
  if (!Array.isArray(state.announcements)) {
    state.announcements = [];
    dirty = true;
  }
  if (!Array.isArray(state.subProfiles)) {
    state.subProfiles = [];
    dirty = true;
  }
  if (!state.settings.branding) {
    state.settings.branding = {
      accentPreset: 'mint',
      logoGlyph: 'V',
      footerText: '',
      showStatusLink: true,
    };
    dirty = true;
  }
  if (state.settings.maintenanceMode === undefined) {
    state.settings.maintenanceMode = false;
    dirty = true;
  }
  if (state.settings.maintenanceMessage === undefined) {
    state.settings.maintenanceMessage = '';
    dirty = true;
  }
  if (!state.settings.automation) {
    state.settings.automation = {
      expiringWarningDays: 7,
      trafficAlertPercent: 85,
      autoDisableUnreachableNodes: false,
      nodeFailureThreshold: 3,
      autoRecoverNodes: true,
      alertCooldownMinutes: 60,
      lastRunAt: null,
    };
    dirty = true;
  } else {
    if (state.settings.automation.nodeFailureThreshold === undefined) {
      state.settings.automation.nodeFailureThreshold = 3;
      dirty = true;
    }
    if (state.settings.automation.autoRecoverNodes === undefined) {
      state.settings.automation.autoRecoverNodes = true;
      dirty = true;
    }
    if (state.settings.automation.alertCooldownMinutes === undefined) {
      state.settings.automation.alertCooldownMinutes = 60;
      dirty = true;
    }
  }
  if (state.settings.welcomeMessageTemplate === undefined) {
    state.settings.welcomeMessageTemplate =
      'Привет, {name}! Твой VPN готов.\nТариф: {limit} · до {expires}\nПодписка: {sub_url}\nОткрыть в Happ: {happ_url}';
    dirty = true;
  }

  const primaryServer = state.servers.find((s) => s.isPrimary) || state.servers[0];

  for (const user of state.users) {
    if (!user.ownerAdminId) {
      user.ownerAdminId = owner.id;
      dirty = true;
    }
    if (!Array.isArray(user.allowedServerIds)) {
      user.allowedServerIds = primaryServer ? [primaryServer.id] : [];
      dirty = true;
    }
    if (!user.protocol) {
      user.protocol = 'vless-reality';
      dirty = true;
    }
    if (!user.ssPassword) {
      user.ssPassword = generateShadowsocks2022Key('2022-blake3-aes-256-gcm');
      dirty = true;
    }
    if (!user.hy2Password) {
      user.hy2Password = generateHysteriaPassword(18);
      dirty = true;
    }
    if (!user.trojanPassword) {
      user.trojanPassword = generateTrojanPassword(20);
      dirty = true;
    }
    if (!user.trafficResetStrategy) {
      user.trafficResetStrategy = 'no_reset';
      dirty = true;
    }
    if (user.lastTrafficResetAt === undefined) {
      user.lastTrafficResetAt = null;
      dirty = true;
    }
    if (!Array.isArray(user.squadIds)) {
      user.squadIds = [];
      dirty = true;
    }
    if (user.maxDevices === undefined) {
      user.maxDevices = null;
      dirty = true;
    }
    if (user.onHold === undefined) {
      user.onHold = false;
      dirty = true;
    }
    if (user.onHoldDays === undefined) {
      user.onHoldDays = null;
      dirty = true;
    }
  }

  if (!state.userServerTraffic || typeof state.userServerTraffic !== 'object') {
    state.userServerTraffic = {};
    if (primaryServer) {
      for (const user of state.users) {
        const sid = user.allowedServerIds[0] || primaryServer.id;
        state.userServerTraffic[`${user.id}:${sid}`] = {
          uploadBytes: user.uploadBytes,
          downloadBytes: user.downloadBytes,
          updatedAt: nowIso,
        };
      }
    }
    dirty = true;
  }

  if (!Array.isArray(state.subscriptions)) {
    state.subscriptions = [];
    dirty = true;
  }
  for (const user of state.users) {
    if (!state.subscriptions.some((s) => s.userId === user.id)) {
      state.subscriptions.push(buildSubscriptionRecord(user));
      dirty = true;
    }
  }
  for (const sub of state.subscriptions) {
    if (!Array.isArray(sub.devices)) {
      sub.devices = [];
      dirty = true;
    }
  }

  if (!state.appliedConfigByServer || typeof state.appliedConfigByServer !== 'object') {
    state.appliedConfigByServer = {};
    if (primaryServer && state.appliedConfigJson) {
      state.appliedConfigByServer[primaryServer.id] = state.appliedConfigJson;
    }
    dirty = true;
  }
  if (!state.lastAppliedByServer || typeof state.lastAppliedByServer !== 'object') {
    state.lastAppliedByServer = {};
    if (primaryServer && state.lastAppliedAt) {
      state.lastAppliedByServer[primaryServer.id] = state.lastAppliedAt;
    }
    dirty = true;
  }

  if (!Array.isArray(state.fullBackups)) {
    state.fullBackups = [];
    dirty = true;
  }

  if (state.schemaVersion !== 6) {
    state.schemaVersion = 6;
    dirty = true;
  }
  return dirty;
}

export function loadDb(): DatabaseState {
  ensureDirs();
  if (dbState) {
    if (fs.existsSync(DB_FILE)) {
      try {
        const stat = fs.statSync(DB_FILE);
        if (stat.mtimeMs !== lastDbMtimeMs || stat.size !== lastDbSize) {
          const parsed = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')) as DatabaseState;
          const migrated = migrateLegacyDb(parsed);
          dbState = parsed;
          lastDbMtimeMs = stat.mtimeMs;
          lastDbSize = stat.size;
          if (migrated) saveDb();
          loadSessions();
        }
      } catch {
        // Keep current valid in-memory state if disk read is momentarily unavailable
      }
    }
    return dbState;
  }
  if (fs.existsSync(DB_FILE)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')) as DatabaseState;
      const migrated = migrateLegacyDb(parsed);
      dbState = parsed;
      recordDbFileStat();
      if (migrated) saveDb();
    } catch {
      try {
        const backupPath = path.join(DATA_DIR, `panel-db.corrupt.${Date.now()}.json`);
        fs.copyFileSync(DB_FILE, backupPath);
      } catch {
        // Ignore backup copy failure
      }
      dbState = createInitialState();
      saveDb();
    }
  } else {
    dbState = createInitialState();
    saveDb();
    fs.writeFileSync(XRAY_CONFIG_PATH, dbState.appliedConfigJson || '{}', { mode: 0o600 });
    if (dbState.backups.length > 0 && dbState.backups[0]) {
      fs.writeFileSync(
        path.join(XRAY_BACKUP_DIR, `${dbState.backups[0].id}.json`),
        dbState.backups[0].configJson,
        { mode: 0o600 }
      );
    }
  }
  loadSessions();
  return dbState;
}

/**
 * Forces both panel-db.json and sessions.json to be re-read from DATA_DIR into memory.
 * Used by serverless persistence wrappers after hydrating fresh state from Netlify Blobs.
 */
export function reloadStoreFromDisk(): DatabaseState {
  dbState = null;
  lastDbMtimeMs = 0;
  lastDbSize = 0;
  const db = loadDb();
  loadSessions();
  return db;
}

export function saveDb() {
  if (!dbState) return;
  atomicWriteJson(DB_FILE, dbState);
  recordDbFileStat();
  if (persistHook) {
    try {
      persistHook('panel-db.json', JSON.stringify(dbState, null, 2));
    } catch {
      // hook errors handled by caller
    }
  }
}

/**
 * Atomically replaces runtime DB state from a validated backup archive while preserving
 * the caller's active `fullBackups` index (plus any pre-restore safety entry) and alerts history.
 */
export function replaceDbStateForRestore(
  restored: Record<string, unknown>,
  preserve: {
    fullBackups: BackupRecord[];
  }
): DatabaseState {
  const cloned = JSON.parse(JSON.stringify(restored)) as DatabaseState;
  cloned.fullBackups = preserve.fullBackups;
  migrateLegacyDb(cloned);
  dbState = cloned;
  saveDb();
  return cloned;
}

function loadSessions() {
  if (!fs.existsSync(SESSIONS_FILE)) {
    sessions = [];
    return;
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(SESSIONS_FILE, 'utf8')) as Partial<StoredSession>[];
    const now = Date.now();
    const db = loadDb();
    const validAdminById = new Map(db.admins.filter((a) => a.enabled).map((a) => [a.id, a]));
    const beforeLen = Array.isArray(parsed) ? parsed.length : 0;
    sessions = Array.isArray(parsed)
      ? parsed
          .filter(
            (s) =>
              typeof s.tokenHash === 'string' &&
              typeof s.expiresAt === 'number' &&
              s.expiresAt > now &&
              typeof s.adminId === 'string' &&
              validAdminById.has(s.adminId)
          )
          .map((s) => {
            const admin = validAdminById.get(s.adminId!)!;
            return {
              tokenHash: s.tokenHash!,
              adminId: admin.id,
              username: admin.username,
              role: admin.role,
              createdAt: s.createdAt || now,
              expiresAt: s.expiresAt!,
              ip: s.ip || 'unknown',
            };
          })
      : [];
    if (sessions.length !== beforeLen) {
      saveSessions();
    }
  } catch {
    sessions = [];
  }
}

function saveSessions() {
  atomicWriteJson(SESSIONS_FILE, sessions);
  if (persistHook) {
    try {
      persistHook('sessions.json', JSON.stringify(sessions, null, 2));
    } catch {
      // hook errors handled by caller
    }
  }
}

export function hashPassword(password: string, saltHex?: string): { hash: string; salt: string } {
  const salt = saltHex || crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { hash: derived, salt };
}

export function verifyPassword(password: string, storedHash: string, storedSalt: string): boolean {
  const derived = crypto.scryptSync(password, storedSalt, 64);
  const expected = Buffer.from(storedHash, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export function isEnvPasswordConfigured(): boolean {
  return Boolean(process.env.ADMIN_PASSWORD && process.env.ADMIN_PASSWORD.trim().length > 0);
}

export function getOwnerAdmin(): StoredAdmin {
  const db = loadDb();
  return db.admins.find((a) => a.role === 'owner') || db.admins[0];
}

export function getAdminById(id: string): StoredAdmin | undefined {
  const db = loadDb();
  return db.admins.find((a) => a.id === id);
}

export function getAdminByUsername(username: string): StoredAdmin | undefined {
  const db = loadDb();
  const target = username.trim().toLowerCase();
  return db.admins.find((a) => a.username.toLowerCase() === target);
}

export function getAdminUsername(): string {
  const owner = getOwnerAdmin();
  return process.env.ADMIN_USERNAME?.trim() || owner.username || 'admin';
}

export function needsAdminSetup(): boolean {
  if (isEnvPasswordConfigured()) return false;
  const owner = getOwnerAdmin();
  return !owner.passwordHash || !owner.passwordSalt;
}

export function authenticateAdmin(
  usernameInput: string | undefined,
  password: string
): StoredAdmin | null {
  const db = loadDb();
  const owner = getOwnerAdmin();
  const targetName = usernameInput?.trim() || owner.username;
  const envPass = process.env.ADMIN_PASSWORD?.trim();

  // Env password always unlocks owner account (when enabled)
  if (envPass && targetName.toLowerCase() === (process.env.ADMIN_USERNAME?.trim() || owner.username).toLowerCase()) {
    if (!owner.enabled) return null;
    const a = crypto.createHash('sha256').update(password).digest();
    const b = crypto.createHash('sha256').update(envPass).digest();
    if (crypto.timingSafeEqual(a, b)) {
      return owner;
    }
    return null;
  }

  const candidate = db.admins.find((a) => a.username.toLowerCase() === targetName.toLowerCase());
  if (!candidate || !candidate.enabled || !candidate.passwordHash || !candidate.passwordSalt) {
    return null;
  }
  if (!verifyPassword(password, candidate.passwordHash, candidate.passwordSalt)) {
    return null;
  }
  return candidate;
}

export function toSafeAdmin(admin: StoredAdmin): AdminAccount {
  const db = loadDb();
  const owned = db.users.filter((u) => u.ownerAdminId === admin.id);
  const totalTrafficBytes = owned.reduce((acc, u) => acc + u.uploadBytes + u.downloadBytes, 0);
  const basePerms = defaultAdminPermissions(admin.role);
  const perms: AdminPermissions =
    admin.role === 'owner'
      ? basePerms
      : {
          ...basePerms,
          ...(admin.permissions || {}),
        };
  return {
    id: admin.id,
    username: admin.username,
    role: admin.role,
    enabled: admin.enabled,
    mustChangePassword: admin.mustChangePassword,
    canManageAllUsers: admin.role === 'owner' ? true : admin.canManageAllUsers,
    permissions: perms,
    limits: {
      maxUsers: admin.role === 'owner' ? null : admin.maxUsers,
      maxTotalTrafficGb: admin.role === 'owner' ? null : admin.maxTotalTrafficGb,
      allowedServerIds: admin.role === 'owner' ? db.servers.map((s) => s.id) : admin.allowedServerIds,
      allowedProtocols: admin.role === 'owner' ? [...ALL_PROTOCOLS] : admin.allowedProtocols,
    },
    createdAt: admin.createdAt,
    updatedAt: admin.updatedAt,
    lastLoginAt: admin.lastLoginAt,
    userCount: owned.length,
    totalTrafficBytes,
  };
}

export function getServerShareClient(srv: StoredServer): VpnUser {
  const safeName =
    srv.name
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 32) || srv.id;
  return {
    id: `share-${srv.id}`,
    name: `node-${safeName}`,
    uuid: srv.shareUuid,
    subToken: srv.shareToken,
    enabled: Boolean(srv.enabled && srv.shareEnabled),
    trafficLimitGb: null,
    uploadBytes: 0,
    downloadBytes: 0,
    expiresAt: null,
    notes: `Auto share subscription client for server ${srv.name}`,
    ownerAdminId: 'system',
    allowedServerIds: [srv.id],
    protocol: 'vless-reality',
    ssPassword: srv.shareSsPassword,
    hy2Password: srv.shareHy2Password,
    trojanPassword: srv.shareTrojanPassword || '',
    maxDevices: null,
    onHold: false,
    onHoldDays: null,
    createdAt: srv.createdAt,
    updatedAt: srv.updatedAt,
    lastSeenAt: null,
    disabledReason: null,
  };
}

export function rotateServerShareCredentials(srv: StoredServer): StoredServer {
  srv.shareToken = crypto.randomBytes(18).toString('base64url');
  srv.shareUuid = crypto.randomUUID();
  srv.shareSsPassword = generateShadowsocks2022Key(srv.ssCipher || '2022-blake3-aes-256-gcm');
  srv.shareHy2Password = generateHysteriaPassword(18);
  srv.shareTrojanPassword = generateTrojanPassword(20);
  srv.updatedAt = new Date().toISOString();
  saveDb();
  return srv;
}

export function toSafeServer(srv: StoredServer, baseUrl = ''): VpnServer {
  const db = loadDb();
  const now = new Date();
  const activeUserCount = db.users.filter(
    (u) => u.allowedServerIds.includes(srv.id) && isUserEligibleForConfig(u, now)
  ).length;
  const cleanBase = baseUrl.replace(/\/+$/, '');
  const sharePreview = srv.shareToken
    ? `${srv.shareToken.slice(0, 6)}••••${srv.shareToken.slice(-4)}`
    : '';
  return {
    id: srv.id,
    name: srv.name,
    address: srv.address,
    country: srv.country,
    port: srv.port,
    endpointUrl: srv.endpointUrl,
    hasCredentials: Boolean(srv.credentialsEncrypted),
    sni: srv.sni,
    serverNames: srv.serverNames,
    dest: srv.dest,
    fingerprint: srv.fingerprint,
    flow: srv.flow,
    networkType: srv.networkType,
    publicKey: srv.publicKey,
    hasPrivateKey: Boolean(srv.privateKeyEncrypted),
    privateKeyPreview: maskSecret(srv.privateKeyEncrypted),
    shortIds: srv.shortIds,
    statsApiPort: srv.statsApiPort,
    maxUsers: srv.maxUsers,
    maxMonthlyTrafficGb: srv.maxMonthlyTrafficGb,
    monthlyUsedBytes: srv.monthlyUsedBytes,
    enabled: srv.enabled,
    isPrimary: srv.isPrimary,
    healthStatus: srv.healthStatus,
    xrayRunning: srv.xrayRunning,
    configValid: srv.configValid,
    cpuPercent: typeof srv.cpuPercent === 'number' && Number.isFinite(srv.cpuPercent) ? srv.cpuPercent : null,
    ramPercent: typeof srv.ramPercent === 'number' && Number.isFinite(srv.ramPercent) ? srv.ramPercent : null,
    metricsSource: srv.metricsSource || (srv.isPrimary ? 'local_host' : 'unavailable'),
    latencyMs: typeof srv.latencyMs === 'number' && Number.isFinite(srv.latencyMs) ? srv.latencyMs : null,
    lastProbeError: srv.lastProbeError ?? null,
    lastCheckedAt: srv.lastCheckedAt,
    lastSyncedAt: srv.lastSyncedAt,
    consecutiveFailures: srv.consecutiveFailures ?? 0,
    consecutiveSuccesses: srv.consecutiveSuccesses ?? 0,
    autoDisabled: Boolean(srv.autoDisabled),
    autoDisabledAt: srv.autoDisabledAt ?? null,
    activeUserCount,
    nodeMode: srv.nodeMode || 'managed',
    externalProtocol: srv.externalProtocol ?? null,
    externalCipher: srv.externalCipher ?? null,
    sourceSubId: srv.sourceSubId ?? null,
    tags: Array.isArray(srv.tags) ? srv.tags : [],
    ssEnabled: Boolean(srv.ssEnabled),
    ssPort: srv.ssPort || 8388,
    ssCipher: srv.ssCipher || '2022-blake3-aes-256-gcm',
    hasSsServerKey: Boolean(srv.ssServerKeyEncrypted),
    hy2Enabled: Boolean(srv.hy2Enabled),
    hy2Port: srv.hy2Port || 8443,
    hy2Sni: srv.hy2Sni || srv.sni,
    hy2Insecure: Boolean(srv.hy2Insecure),
    hasHy2ObfsPassword: Boolean(srv.hy2ObfsPasswordEncrypted),
    vmessEnabled: Boolean(srv.vmessEnabled),
    vmessPort: srv.vmessPort || 10086,
    vmessNetwork: srv.vmessNetwork === 'tcp' ? 'tcp' : 'ws',
    vmessSecurity: srv.vmessSecurity || 'auto',
    vmessPath: srv.vmessPath || '/vmess',
    vmessHost: srv.vmessHost || srv.sni || '',
    vmessTls: Boolean(srv.vmessTls),
    trojanEnabled: Boolean(srv.trojanEnabled),
    trojanPort: srv.trojanPort || 8444,
    trojanSni: srv.trojanSni || srv.sni || '',
    trojanAllowInsecure: Boolean(srv.trojanAllowInsecure),
    shareEnabled: srv.shareEnabled !== false,
    shareTokenPreview: sharePreview,
    subscriptionUrl: cleanBase && srv.shareToken ? `${cleanBase}/api/sub/server/${srv.shareToken}` : `/api/sub/server/${srv.shareToken}`,
    subPageUrl: cleanBase && srv.shareToken ? `${cleanBase}/sub/server/${srv.shareToken}` : `/sub/server/${srv.shareToken}`,
    diskPercent: typeof srv.diskPercent === 'number' && Number.isFinite(srv.diskPercent) ? srv.diskPercent : null,
    tlsCertExpiresAt: srv.tlsCertExpiresAt ?? null,
    realityKeyRotatedAt: srv.realityKeyRotatedAt ?? null,
    realityKeyExpiresAt: srv.realityKeyExpiresAt ?? null,
    createdAt: srv.createdAt,
    updatedAt: srv.updatedAt,
  };
}

export function getOrCreateSubscription(user: VpnUser): StoredSubscription {
  const db = loadDb();
  let sub = db.subscriptions.find((s) => s.userId === user.id);
  if (!sub) {
    sub = buildSubscriptionRecord(user);
    db.subscriptions.push(sub);
    saveDb();
  }
  return sub;
}

export function toSubscriptionInfo(
  sub: StoredSubscription,
  user: VpnUser,
  baseUrl: string
): UserSubscriptionInfo {
  const db = loadDb();
  const owner = db.admins.find((a) => a.id === user.ownerAdminId);
  const serverCount = db.servers.filter(
    (s) => s.enabled && user.allowedServerIds.includes(s.id)
  ).length;
  return {
    id: sub.id,
    userId: user.id,
    userName: user.name,
    ownerAdminId: user.ownerAdminId,
    ownerUsername: owner?.username || 'admin',
    userStatus: !user.enabled
      ? isUserOverLimit(user)
        ? 'over_limit'
        : isUserExpired(user)
          ? 'expired'
          : 'disabled'
      : isUserOverLimit(user)
        ? 'over_limit'
        : isUserExpired(user)
          ? 'expired'
          : 'active',
    serverCount,
    maxDevices: user.maxDevices ?? null,
    deviceCount: Array.isArray(sub.devices) ? sub.devices.length : 0,
    devices: Array.isArray(sub.devices)
      ? [...sub.devices].sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt))
      : [],
    tokenPreview: sub.tokenPreview,
    subscriptionUrl: `${baseUrl.replace(/\/+$/, '')}/api/sub/${user.subToken}`,
    revoked: sub.revoked,
    lastFetchedAt: sub.lastFetchedAt,
    lastUserAgent: sub.lastUserAgent,
    fetchCount: sub.fetchCount,
    rotatedAt: sub.rotatedAt,
    subTitle: user.subTitle ?? null,
    subUpdateIntervalHours: user.subUpdateIntervalHours ?? null,
    userUpdatedAt: user.updatedAt || null,
  };
}

export function rotateUserSubscriptionToken(user: VpnUser): StoredSubscription {
  const db = loadDb();
  user.subToken = crypto.randomBytes(18).toString('base64url');
  user.updatedAt = new Date().toISOString();
  const idx = db.subscriptions.findIndex((s) => s.userId === user.id);
  const nextSub: StoredSubscription = {
    id: idx >= 0 ? db.subscriptions[idx].id : crypto.randomUUID(),
    userId: user.id,
    tokenHash: sha256Hex(user.subToken),
    tokenPreview: `${user.subToken.slice(0, 6)}••••${user.subToken.slice(-4)}`,
    revoked: false,
    lastFetchedAt: null,
    lastUserAgent: null,
    fetchCount: 0,
    rotatedAt: new Date().toISOString(),
    devices: [],
  };
  if (idx >= 0) db.subscriptions[idx] = nextSub;
  else db.subscriptions.push(nextSub);
  saveDb();
  return nextSub;
}

export function revokeUserSubscriptionToken(user: VpnUser): StoredSubscription {
  const db = loadDb();
  const sub = getOrCreateSubscription(user);
  sub.revoked = true;
  sub.rotatedAt = new Date().toISOString();
  sub.devices = [];
  // Invalidate old token string immediately as well
  user.subToken = crypto.randomBytes(18).toString('base64url');
  sub.tokenHash = sha256Hex(user.subToken);
  sub.tokenPreview = 'Revoked';
  user.updatedAt = new Date().toISOString();
  saveDb();
  return sub;
}

export function removeSubscriptionDevice(user: VpnUser, deviceId: string): { removed: boolean; sub: StoredSubscription } {
  const sub = getOrCreateSubscription(user);
  if (!Array.isArray(sub.devices)) sub.devices = [];
  const before = sub.devices.length;
  sub.devices = sub.devices.filter((d) => d.id !== deviceId);
  const removed = sub.devices.length < before;
  if (removed) saveDb();
  return { removed, sub };
}

export function resetSubscriptionDevices(user: VpnUser): { clearedCount: number; sub: StoredSubscription } {
  const sub = getOrCreateSubscription(user);
  const clearedCount = Array.isArray(sub.devices) ? sub.devices.length : 0;
  sub.devices = [];
  saveDb();
  return { clearedCount, sub };
}

function pruneFailedLoginMap(now: number) {
  if (failedLoginAttempts.size <= 500) return;
  for (const [key, list] of failedLoginAttempts.entries()) {
    const fresh = list.filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
    if (fresh.length === 0) failedLoginAttempts.delete(key);
    else failedLoginAttempts.set(key, fresh);
  }
}

export function checkLoginRateLimit(ip: string): { allowed: boolean; retryAfterSeconds: number } {
  const now = Date.now();
  pruneFailedLoginMap(now);
  const attempts = (failedLoginAttempts.get(ip) || []).filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
  if (attempts.length > 0) failedLoginAttempts.set(ip, attempts);
  else failedLoginAttempts.delete(ip);
  if (attempts.length >= RATE_LIMIT_MAX_ATTEMPTS) {
    const oldest = attempts[0];
    const retryAfterSeconds = Math.max(1, Math.ceil((RATE_LIMIT_WINDOW_MS - (now - oldest)) / 1000));
    return { allowed: false, retryAfterSeconds };
  }
  return { allowed: true, retryAfterSeconds: 0 };
}

export function recordFailedLogin(ip: string) {
  const now = Date.now();
  pruneFailedLoginMap(now);
  const attempts = (failedLoginAttempts.get(ip) || []).filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
  attempts.push(now);
  failedLoginAttempts.set(ip, attempts);
}

export function clearFailedLogins(ip: string) {
  failedLoginAttempts.delete(ip);
}

export function createSession(admin: StoredAdmin, ip: string): { token: string; maxAgeSeconds: number } {
  const token = crypto.randomBytes(32).toString('base64url');
  const tokenHash = sha256Hex(token);
  const now = Date.now();
  sessions = sessions.filter((s) => s.expiresAt > now);
  sessions.push({
    tokenHash,
    adminId: admin.id,
    username: admin.username,
    role: admin.role,
    createdAt: now,
    expiresAt: now + SESSION_TTL_MS,
    ip,
  });
  admin.lastLoginAt = new Date(now).toISOString();
  saveDb();
  saveSessions();
  return { token, maxAgeSeconds: Math.floor(SESSION_TTL_MS / 1000) };
}

export function verifySession(token: string | null | undefined): StoredSession | null {
  if (!token) return null;
  const tokenHash = sha256Hex(token);
  const now = Date.now();
  const found = sessions.find((s) => s.tokenHash === tokenHash && s.expiresAt > now);
  if (!found) return null;
  const admin = getAdminById(found.adminId);
  if (!admin || !admin.enabled) return null;
  return found;
}

export function revokeSession(token: string | null | undefined) {
  if (!token) return;
  const tokenHash = sha256Hex(token);
  sessions = sessions.filter((s) => s.tokenHash !== tokenHash);
  saveSessions();
}

export function revokeAllSessionsForAdmin(adminId: string, exceptToken?: string | null) {
  const exceptHash = exceptToken ? sha256Hex(exceptToken) : null;
  sessions = sessions.filter((s) => s.adminId !== adminId || (exceptHash !== null && s.tokenHash === exceptHash));
  saveSessions();
}

export function listSessionsForAdmin(adminId: string, currentToken?: string | null): SessionInfo[] {
  const now = Date.now();
  const currentHash = currentToken ? sha256Hex(currentToken) : null;
  return sessions
    .filter((s) => s.adminId === adminId && s.expiresAt > now)
    .sort((a, b) => b.createdAt - a.createdAt)
    .map((s) => ({
      id: s.tokenHash.slice(0, 12),
      ip: s.ip || 'unknown',
      createdAt: new Date(s.createdAt).toISOString(),
      expiresAt: new Date(s.expiresAt).toISOString(),
      current: currentHash !== null && s.tokenHash === currentHash,
    }));
}

export function revokeSessionById(adminId: string, sessionId: string): boolean {
  if (!sessionId || sessionId.length < 8) return false;
  const before = sessions.length;
  sessions = sessions.filter(
    (s) => !(s.adminId === adminId && s.tokenHash.slice(0, 12) === sessionId)
  );
  if (sessions.length !== before) {
    saveSessions();
    return true;
  }
  return false;
}

export function toSafeSubSource(src: StoredSubscriptionSource): ExternalSubscriptionSource {
  return {
    id: src.id,
    name: src.name,
    urlPreview: src.urlPreview,
    enabled: src.enabled,
    nodeCount: src.nodeCount,
    lastDuplicatesRemoved: src.lastDuplicatesRemoved || 0,
    lastError: src.lastError ?? null,
    lastSyncedAt: src.lastSyncedAt ?? null,
    createdAt: src.createdAt,
    updatedAt: src.updatedAt,
  };
}

export function toSafeWebhook(rule: StoredWebhookRule): WebhookRule {
  return {
    id: rule.id,
    name: rule.name,
    kind: rule.kind,
    urlPreview: rule.urlPreview,
    telegramChatId: rule.telegramChatId || '',
    hasSecret: Boolean(rule.secretEncrypted),
    events: Array.isArray(rule.events) ? rule.events : [],
    enabled: Boolean(rule.enabled),
    lastStatus: rule.lastStatus ?? null,
    lastSentAt: rule.lastSentAt ?? null,
    lastError: rule.lastError ?? null,
    createdAt: rule.createdAt,
    updatedAt: rule.updatedAt,
  };
}

export function addAudit(entry: Omit<AuditEntry, 'id' | 'timestamp'>) {
  const db = loadDb();
  db.audits.unshift({
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    ...entry,
    detail: redactSecrets(entry.detail),
  });
  if (db.audits.length > 1000) {
    db.audits = db.audits.slice(0, 1000);
  }
  saveDb();
}

export function appendLog(level: LogLine['level'], source: string, message: string) {
  const db = loadDb();
  db.logs.push({
    timestamp: new Date().toISOString(),
    level,
    source: redactSecrets(source),
    message: redactSecrets(message),
  });
  if (db.logs.length > 1000) {
    db.logs = db.logs.slice(db.logs.length - 1000);
  }
  saveDb();
}

export function writeBackupFile(backup: ConfigBackup) {
  ensureDirs();
  const safeId = backup.id.replace(/[^a-zA-Z0-9_-]/g, '');
  const target = path.resolve(XRAY_BACKUP_DIR, `${safeId}.json`);
  if (!target.startsWith(XRAY_BACKUP_DIR + path.sep)) {
    throw new Error('Invalid backup path');
  }
  fs.writeFileSync(target, backup.configJson, { mode: 0o600 });
}

export function writeAppliedConfigFile(configJson: string) {
  ensureDirs();
  const tmpPath = `${XRAY_CONFIG_PATH}.tmp`;
  fs.writeFileSync(tmpPath, configJson, { mode: 0o600 });
  fs.renameSync(tmpPath, XRAY_CONFIG_PATH);
}

export async function runServerHealthCheck(server: StoredServer): Promise<StoredServer> {
  const db = loadDb();
  const now = new Date();
  if (server.nodeMode === 'external') {
    server.configValid = Boolean(server.externalUriEncrypted);
    server.lastCheckedAt = now.toISOString();
    if (!server.enabled) {
      server.xrayRunning = false;
      server.healthStatus = 'unreachable';
      server.latencyMs = null;
      server.lastProbeError = 'Узел выключен администратором';
    } else {
      const tcp = await probeTcpPort(server.address, server.port);
      server.cpuPercent = null;
      server.ramPercent = null;
      server.diskPercent = null;
      server.latencyMs = tcp.latencyMs;
      if (tcp.reachable) {
        server.metricsSource = 'tcp_only';
        server.xrayRunning = true;
        server.lastProbeError = null;
        server.healthStatus = server.configValid ? 'healthy' : 'degraded';
      } else {
        server.metricsSource = 'unavailable';
        server.xrayRunning = false;
        server.lastProbeError = tcp.error || 'Порт недоступен';
        server.healthStatus = 'unreachable';
      }
    }
    server.updatedAt = now.toISOString();
    saveDb();
    return server;
  }

  const eligibleUsers = db.users.filter(
    (u) => u.allowedServerIds.includes(server.id) && isUserEligibleForConfig(u, now)
  );
  const configUsers = server.shareEnabled ? [...eligibleUsers, getServerShareClient(server)] : eligibleUsers;
  const cfg = buildXrayConfig(
    configUsers,
    serverToPanelSettings(server, db.settings),
    now,
    serverToSsOptions(server),
    serverToVmessOptions(server),
    serverToTrojanOptions(server)
  );
  const validation = validateXrayConfig(cfg);
  server.configValid = validation.valid;
  server.lastCheckedAt = now.toISOString();

  if (!server.enabled) {
    server.xrayRunning = false;
    server.healthStatus = 'unreachable';
    server.latencyMs = null;
    server.lastProbeError = 'Сервер выключен администратором';
    server.updatedAt = now.toISOString();
    saveDb();
    return server;
  }

  const overMonthly =
    server.maxMonthlyTrafficGb !== null &&
    server.monthlyUsedBytes >= server.maxMonthlyTrafficGb * 1024 ** 3;

  // 1. Real remote agent HTTP probe when endpointUrl is configured
  if (server.endpointUrl && server.endpointUrl.trim()) {
    const token = server.credentialsEncrypted ? decryptSecret(server.credentialsEncrypted) : '';
    const [agent, tcp] = await Promise.all([
      probeRemoteAgent(server.endpointUrl, token),
      probeTcpPort(server.address, server.port),
    ]);
    if (agent.ok) {
      server.metricsSource = 'remote_agent';
      server.cpuPercent = agent.cpuPercent;
      server.ramPercent = agent.ramPercent;
      server.diskPercent = agent.diskPercent;
      server.latencyMs = tcp.reachable ? tcp.latencyMs : agent.latencyMs;
      server.xrayRunning = agent.xrayRunning ?? tcp.reachable;
      server.lastProbeError = tcp.reachable ? null : tcp.error || null;
      const highLoad =
        (server.cpuPercent !== null && server.cpuPercent > 85) ||
        (server.ramPercent !== null && server.ramPercent > 90) ||
        (server.diskPercent !== null && server.diskPercent > 85);
      server.healthStatus =
        !validation.valid || !server.xrayRunning || overMonthly || highLoad ? 'degraded' : 'healthy';
    } else if (tcp.reachable) {
      server.metricsSource = 'tcp_only';
      server.cpuPercent = null;
      server.ramPercent = null;
      server.diskPercent = null;
      server.latencyMs = tcp.latencyMs;
      server.xrayRunning = true;
      server.lastProbeError = agent.error || null;
      server.healthStatus = !validation.valid || overMonthly ? 'degraded' : 'healthy';
    } else {
      server.metricsSource = 'unavailable';
      server.cpuPercent = null;
      server.ramPercent = null;
      server.diskPercent = null;
      server.latencyMs = null;
      server.xrayRunning = false;
      server.lastProbeError = agent.error || tcp.error || 'Сервер недоступен';
      server.healthStatus = 'unreachable';
    }
  } else if (server.isPrimary || isLocalAddress(server.address)) {
    // 2. Real OS metrics for the local panel host
    const local = getLocalHostMetrics(DATA_DIR);
    server.metricsSource = 'local_host';
    server.cpuPercent = local.cpuPercent;
    server.ramPercent = local.ramPercent;
    server.diskPercent = local.diskPercent;

    if (!isPlaceholderHost(server.address)) {
      const tcp = await probeTcpPort(server.address, server.port);
      server.latencyMs = tcp.latencyMs;
      server.xrayRunning = tcp.reachable;
      server.lastProbeError = tcp.reachable ? null : tcp.error || null;
    } else {
      server.latencyMs = null;
      server.xrayRunning = false;
      server.lastProbeError = 'Замените example.com на IP/домен вашего VPS для проверки порта';
    }

    const highLoad =
      server.cpuPercent > 85 ||
      server.ramPercent > 90 ||
      (server.diskPercent !== null && server.diskPercent > 85);
    server.healthStatus = !validation.valid || overMonthly || highLoad ? 'degraded' : 'healthy';
  } else {
    // 3. Remote server without node agent: real TCP reachability probe only (no fake CPU!)
    const tcp = await probeTcpPort(server.address, server.port);
    server.cpuPercent = null;
    server.ramPercent = null;
    server.diskPercent = null;
    server.latencyMs = tcp.latencyMs;
    if (tcp.reachable) {
      server.metricsSource = 'tcp_only';
      server.xrayRunning = true;
      server.lastProbeError = null;
      server.healthStatus = !validation.valid || overMonthly ? 'degraded' : 'healthy';
    } else {
      server.metricsSource = 'unavailable';
      server.xrayRunning = false;
      server.lastProbeError = tcp.error || 'Порт недоступен';
      server.healthStatus = isPlaceholderHost(server.address) ? 'unknown' : 'unreachable';
    }
  }

  server.updatedAt = now.toISOString();
  saveDb();
  return server;
}

export function syncConfigForServer(
  server: StoredServer,
  actor: string,
  actorAdminId: string | null,
  actorRole: AdminRole | 'system',
  ip: string
): { ok: boolean; error?: string; validation: ReturnType<typeof validateXrayConfig>; backupId?: string } {
  const db = loadDb();
  const now = new Date();
  const nowIso = now.toISOString();
  if (server.nodeMode === 'external') {
    const valid = Boolean(server.externalUriEncrypted);
    server.configValid = valid;
    server.lastSyncedAt = nowIso;
    server.updatedAt = nowIso;
    saveDb();
    return {
      ok: valid,
      error: valid ? undefined : 'Отсутствует ссылка внешнего узла',
      validation: {
        valid,
        mode: 'schema',
        output: valid
          ? 'Внешний узел готов и передаётся в подписку без генерации Xray-конфига.'
          : 'Ссылка внешнего узла повреждена или отсутствует.',
        errors: valid ? [] : ['Missing externalUriEncrypted'],
      },
    };
  }
  const eligibleUsers = db.users.filter(
    (u) => u.allowedServerIds.includes(server.id) && isUserEligibleForConfig(u, now)
  );
  const configUsers = server.shareEnabled ? [...eligibleUsers, getServerShareClient(server)] : eligibleUsers;
  const cfg = buildXrayConfig(
    configUsers,
    serverToPanelSettings(server, db.settings),
    now,
    serverToSsOptions(server),
    serverToVmessOptions(server),
    serverToTrojanOptions(server)
  );
  const nextJson = JSON.stringify(cfg, null, 2);
  const validation = validateXrayConfig(cfg);

  if (!validation.valid) {
    server.configValid = false;
    server.healthStatus = 'degraded';
    saveDb();
    appendLog('error', `sync:${server.name}`, `Validation failed: ${validation.errors.join('; ')}`);
    addAudit({
      actor,
      actorAdminId,
      actorRole,
      action: 'server.sync_failed',
      target: server.name,
      objectType: 'server',
      objectId: server.id,
      detail: validation.errors.join('; '),
      ip,
      outcome: 'failure',
    });
    return { ok: false, error: 'Config validation failed; previous config preserved.', validation };
  }

  const prevJson = db.appliedConfigByServer[server.id] || (server.isPrimary ? db.appliedConfigJson : null);
  let backupId: string | undefined;
  if (prevJson) {
    backupId = `bak-${server.id}-${Date.now()}`;
    const backup: ConfigBackup = {
      id: backupId,
      serverId: server.id,
      serverName: server.name,
      createdAt: nowIso,
      reason: `Pre-sync backup for ${server.name} (${eligibleUsers.length} active)`,
      includedUsers: eligibleUsers.length,
      sha256: sha256Hex(prevJson),
      validationMode: validation.mode,
      configJson: prevJson,
    };
    db.backups.unshift(backup);
    if (db.backups.length > 40) db.backups = db.backups.slice(0, 40);
    writeBackupFile(backup);
  }

  db.appliedConfigByServer[server.id] = nextJson;
  db.lastAppliedByServer[server.id] = nowIso;
  if (server.isPrimary) {
    db.appliedConfigJson = nextJson;
    db.lastAppliedAt = nowIso;
    writeAppliedConfigFile(nextJson);
  }
  server.lastSyncedAt = nowIso;
  server.configValid = true;
  if (server.enabled) server.healthStatus = 'healthy';
  server.updatedAt = nowIso;
  saveDb();

  appendLog(
    'info',
    `sync:${server.name}`,
    `Synced validated config (${eligibleUsers.length} active user(s), sha256: ${sha256Hex(nextJson).slice(0, 12)})`
  );
  addAudit({
    actor,
    actorAdminId,
    actorRole,
    action: 'server.config_synced',
    target: server.name,
    objectType: 'server',
    objectId: server.id,
    detail: `Validated (${validation.mode}) and synced with ${eligibleUsers.length} active client(s)`,
    ip,
    outcome: 'success',
  });
  return { ok: true, validation, backupId };
}

export function runTrafficSyncAndEnforcement(actor = 'scheduler', ip = '127.0.0.1'): {
  syncedAt: string;
  disabledUsers: Array<{ id: string; name: string; reason: string }>;
  resetUsers: string[];
  totalDeltaBytes: number;
} {
  const db = loadDb();
  const now = new Date();
  const nowIso = now.toISOString();
  const disabledUsers: Array<{ id: string; name: string; reason: string }> = [];

  for (const user of db.users) {
    if (!user.enabled) continue;

    if (isUserOverLimit(user)) {
      user.enabled = false;
      user.disabledReason = 'Traffic limit exceeded';
      user.updatedAt = nowIso;
      disabledUsers.push({ id: user.id, name: user.name, reason: user.disabledReason });
      appendLog('warning', 'policy', `Auto-disabled user ${user.name}: traffic limit exceeded`);
      addAudit({
        actor,
        actorAdminId: null,
        actorRole: 'system',
        action: 'user.auto_disabled',
        target: user.name,
        objectType: 'user',
        objectId: user.id,
        detail: 'Exceeded configured traffic limit',
        ip,
        outcome: 'warning',
      });
    } else if (isUserExpired(user, now)) {
      user.enabled = false;
      user.disabledReason = 'Account expired';
      user.updatedAt = nowIso;
      disabledUsers.push({ id: user.id, name: user.name, reason: user.disabledReason });
      appendLog('warning', 'policy', `Auto-disabled user ${user.name}: expiry date reached`);
      addAudit({
        actor,
        actorAdminId: null,
        actorRole: 'system',
        action: 'user.auto_disabled',
        target: user.name,
        objectType: 'user',
        objectId: user.id,
        detail: 'Reached configured expiry date',
        ip,
        outcome: 'warning',
      });
    }
  }

  const resetUsers = applyScheduledTrafficResets(now, ip);

  // Update real host metrics on local/primary server (never invent fake random traffic!)
  const localMetrics = getLocalHostMetrics(DATA_DIR);
  for (const srv of db.servers) {
    if (srv.isPrimary || isLocalAddress(srv.address)) {
      srv.cpuPercent = localMetrics.cpuPercent;
      srv.ramPercent = localMetrics.ramPercent;
      srv.diskPercent = localMetrics.diskPercent;
      srv.metricsSource = 'local_host';
    }
  }

  const activeCount = db.users.filter((u) => u.enabled && !isUserExpired(u, now) && !isUserOverLimit(u)).length;
  db.statsLastSyncedAt = nowIso;
  appendLog(
    'info',
    'stats',
    `Policy check & host metrics updated (${activeCount} active, ${disabledUsers.length} auto-disabled, ${resetUsers.length} reset, host CPU ${localMetrics.cpuPercent}%, RAM ${localMetrics.ramPercent}%)`
  );
  saveDb();

  return {
    syncedAt: nowIso,
    disabledUsers,
    resetUsers,
    totalDeltaBytes: 0,
  };
}

export function applyScheduledTrafficResets(now: Date = new Date(), ip = '127.0.0.1'): string[] {
  const db = loadDb();
  const nowIso = now.toISOString();
  const resetNames: string[] = [];
  for (const user of db.users) {
    if (!shouldResetUserTraffic(user, now)) continue;
    user.uploadBytes = 0;
    user.downloadBytes = 0;
    user.lastTrafficResetAt = nowIso;
    user.updatedAt = nowIso;
    if (
      !user.enabled &&
      (user.disabledReason === 'over_limit' || user.disabledReason === 'Traffic limit exceeded') &&
      !isUserExpired(user, now)
    ) {
      user.enabled = true;
      user.disabledReason = null;
    }
    resetNames.push(user.name);
    addAudit({
      actor: 'system',
      actorAdminId: null,
      actorRole: 'system',
      action: 'user.traffic_auto_reset',
      target: user.name,
      objectType: 'user',
      objectId: user.id,
      detail: `Cycle reset (${user.trafficResetStrategy})`,
      ip,
      outcome: 'success',
    });
  }
  if (resetNames.length > 0) {
    saveDb();
  }
  return resetNames;
}

export function sampleCpuPercent(): number {
  return sampleHostCpuPercent();
}

const INVITE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

export function generateInviteCode(prefix = 'VPN'): string {
  const cleanPrefix = prefix
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '')
    .slice(0, 8) || 'VPN';
  const pick = (len: number) => {
    const bytes = crypto.randomBytes(len);
    let out = '';
    for (let i = 0; i < len; i++) {
      out += INVITE_ALPHABET[bytes[i] % INVITE_ALPHABET.length];
    }
    return out;
  };
  return `${cleanPrefix}-${pick(4)}-${pick(4)}`;
}

export function isInviteRedeemable(
  invite: Pick<InviteCode, 'enabled' | 'maxUses' | 'usedCount' | 'expiresAt'>,
  now: Date = new Date()
): { ok: true } | { ok: false; reason: 'disabled' | 'exhausted' | 'expired' } {
  if (!invite.enabled) return { ok: false, reason: 'disabled' };
  if (invite.usedCount >= invite.maxUses) return { ok: false, reason: 'exhausted' };
  if (invite.expiresAt) {
    const expMs = Date.parse(invite.expiresAt.length === 10 ? `${invite.expiresAt}T23:59:59Z` : invite.expiresAt);
    if (!Number.isNaN(expMs) && expMs < now.getTime()) {
      return { ok: false, reason: 'expired' };
    }
  }
  return { ok: true };
}

export interface RenameTransformOptions {
  prefix?: string;
  suffix?: string;
  find?: string;
  replace?: string;
  trimSpaces?: boolean;
}

export function applyRenameTransform(original: string, opts: RenameTransformOptions): string {
  let next = String(original || '');
  if (opts.find) {
    next = next.split(opts.find).join(opts.replace ?? '');
  }
  if (opts.trimSpaces !== false) {
    next = next.replace(/\s+/g, ' ').trim();
  }
  if (opts.prefix) {
    next = `${opts.prefix}${next}`;
  }
  if (opts.suffix) {
    next = `${next}${opts.suffix}`;
  }
  if (opts.trimSpaces !== false) {
    next = next.replace(/\s+/g, ' ').trim();
  }
  if (!next) {
    next = String(original || 'Node').trim().slice(0, 64) || 'Node';
  }
  return next.slice(0, 64);
}
