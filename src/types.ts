export type UserStatus = 'active' | 'disabled' | 'expired' | 'over_limit';
export type AdminRole = 'owner' | 'admin';
export type ProtocolType = 'vless-reality' | 'vmess' | 'trojan' | 'shadowsocks' | 'hysteria2';
export type HealthStatus = 'healthy' | 'degraded' | 'unreachable' | 'unknown';
export type SubscriptionFormat =
  | 'all'
  | 'vless'
  | 'vmess'
  | 'trojan'
  | 'ss'
  | 'hysteria2'
  | 'happ'
  | 'clash'
  | 'singbox';
export type HappRoutingPreset = 'balanced-ru' | 'global-proxy' | 'privacy-strict';
export type TrafficResetStrategy = 'no_reset' | 'day' | 'week' | 'month';
export type RoutingMatchType = 'domain' | 'ip' | 'protocol';
export type RoutingOutboundTag = 'direct' | 'block' | 'warp';

export interface RoutingRule {
  id: string;
  enabled: boolean;
  name: string;
  matchType: RoutingMatchType;
  values: string[];
  outboundTag: RoutingOutboundTag;
}

export interface RoutingSettings {
  blockBitTorrent: boolean;
  blockPrivateIp: boolean;
  blockAds: boolean;
  blockQuic: boolean;
  directRu: boolean;
  customRules: RoutingRule[];
}

export interface WarpSettings {
  enabled: boolean;
  endpoint: string;
  privateKey: string;
  publicKey: string;
  addresses: string[];
  mtu: number;
}

export interface AccessSquad {
  id: string;
  name: string;
  description: string;
  serverIds: string[];
  protocols: ProtocolType[];
  defaultTrafficLimitGb: number | null;
  defaultMaxDevices: number | null;
  defaultResetStrategy: TrafficResetStrategy;
  defaultOnHoldDays: number | null;
  memberCount?: number;
  createdAt: string;
  updatedAt: string;
}

export interface AdminLimits {
  maxUsers: number | null; // null = unlimited
  maxTotalTrafficGb: number | null; // null = unlimited
  allowedServerIds: string[]; // empty with owner means all
  allowedProtocols: ProtocolType[];
}

export interface AdminAccount {
  id: string;
  username: string;
  role: AdminRole;
  enabled: boolean;
  mustChangePassword: boolean;
  canManageAllUsers: boolean;
  limits: AdminLimits;
  createdAt: string;
  updatedAt: string;
  lastLoginAt: string | null;
  // Computed usage fields (returned by API)
  userCount?: number;
  totalTrafficBytes?: number;
}

export type MetricsSource = 'local_host' | 'remote_agent' | 'tcp_only' | 'unavailable';

export interface VpnServer {
  id: string;
  name: string;
  address: string;
  country: string;
  port: number;
  endpointUrl: string;
  hasCredentials: boolean;
  sni: string;
  serverNames: string[];
  dest: string;
  fingerprint: 'chrome' | 'firefox' | 'safari' | 'ios' | 'android' | 'edge' | 'random';
  flow: 'xtls-rprx-vision' | '';
  networkType: 'tcp' | 'grpc' | 'ws';
  publicKey: string;
  hasPrivateKey: boolean;
  privateKeyPreview: string;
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
  activeUserCount?: number;
  // Shadowsocks 2022 (SIP022)
  ssEnabled: boolean;
  ssPort: number;
  ssCipher: '2022-blake3-aes-256-gcm' | '2022-blake3-aes-128-gcm' | '2022-blake3-chacha20-poly1305';
  hasSsServerKey: boolean;
  // Hysteria2 (QUIC)
  hy2Enabled: boolean;
  hy2Port: number;
  hy2Sni: string;
  hy2Insecure: boolean;
  hasHy2ObfsPassword: boolean;
  // VMess (WS / TCP)
  vmessEnabled: boolean;
  vmessPort: number;
  vmessNetwork: 'ws' | 'tcp';
  vmessSecurity: 'auto' | 'aes-128-gcm' | 'chacha20-poly1305' | 'none';
  vmessPath: string;
  vmessHost: string;
  vmessTls: boolean;
  // Trojan (TLS)
  trojanEnabled?: boolean;
  trojanPort?: number;
  trojanSni?: string;
  trojanAllowInsecure?: boolean;
  // Server-level share subscription link
  shareEnabled: boolean;
  shareTokenPreview: string;
  subscriptionUrl: string;
  subPageUrl: string;
  // Real telemetry metadata
  diskPercent: number | null;
  tlsCertExpiresAt: string | null;
  realityKeyRotatedAt: string | null;
  realityKeyExpiresAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ServerSharePayload {
  serverId: string;
  serverName: string;
  country: string;
  address: string;
  port: number;
  shareEnabled: boolean;
  shareTokenPreview: string;
  subscriptionUrl: string;
  subPageUrl: string;
  happDeepLink: string;
  happRoutingDeepLink: string;
  happSubscriptionText: string;
  vlessLink: string;
  vmessLink: string | null;
  trojanLink?: string | null;
  ssLink: string | null;
  hy2Link: string | null;
  allLinks: ProtocolLinkItem[];
  clashYaml: string;
  singboxJson: string;
  qrDataUrl: string;
  nodeQrDataUrl: string;
}

export interface LinkDiagnosticItem {
  id: string;
  kind: 'server' | 'user' | 'protocol' | 'endpoint';
  title: string;
  url: string;
  ok: boolean;
  statusText: string;
  latencyMs?: number | null;
  detail?: string;
}

export interface LinkDiagnosticReport {
  checkedAt: string;
  totalChecks: number;
  okCount: number;
  warningCount: number;
  items: LinkDiagnosticItem[];
}

export interface SubscriptionDevice {
  id: string;
  label: string;
  os: string;
  userAgent: string;
  ip: string;
  source: 'hwid' | 'fingerprint';
  firstSeenAt: string;
  lastSeenAt: string;
  fetchCount: number;
}

export interface UserSubscriptionInfo {
  id: string;
  userId: string;
  userName?: string;
  ownerAdminId?: string;
  ownerUsername?: string;
  userStatus?: UserStatus;
  serverCount?: number;
  maxDevices?: number | null;
  deviceCount?: number;
  devices?: SubscriptionDevice[];
  tokenPreview: string;
  subscriptionUrl: string;
  revoked: boolean;
  lastFetchedAt: string | null;
  lastUserAgent: string | null;
  fetchCount: number;
  rotatedAt: string | null;
}

export interface VpnUser {
  id: string;
  name: string;
  uuid: string;
  subToken: string;
  enabled: boolean;
  trafficLimitGb: number | null; // null or 0 means unlimited
  uploadBytes: number;
  downloadBytes: number;
  expiresAt: string | null; // ISO date string YYYY-MM-DD or null
  notes: string;
  ownerAdminId: string;
  ownerUsername?: string;
  allowedServerIds: string[];
  protocol: ProtocolType;
  ssPassword: string;
  hy2Password: string;
  trojanPassword?: string;
  maxDevices: number | null;
  onHold: boolean;
  onHoldDays: number | null;
  trafficResetStrategy?: TrafficResetStrategy;
  lastTrafficResetAt?: string | null;
  squadIds?: string[];
  createdAt: string;
  updatedAt: string;
  lastSeenAt: string | null;
  disabledReason: string | null;
  subscription?: UserSubscriptionInfo | null;
}

export interface PanelSettings {
  serverAddress: string;
  port: number;
  sni: string;
  serverNames: string[];
  dest: string;
  fingerprint: 'chrome' | 'firefox' | 'safari' | 'ios' | 'android' | 'edge' | 'random';
  flow: 'xtls-rprx-vision' | '';
  networkType: 'tcp' | 'grpc' | 'ws';
  publicKey: string;
  privateKey: string;
  shortIds: string[];
  statsApiPort: number;
  statsIntervalSeconds: number;
  panelPublicUrl: string;
  xrayLogLevel: 'debug' | 'info' | 'warning' | 'error' | 'none';
  // Happ & branded subscription portal settings
  subProfileTitle: string;
  subUpdateIntervalHours: number;
  subSupportUrl: string;
  subWebPageUrl: string;
  subAnnounceText: string;
  happRoutingPreset: HappRoutingPreset;
  happEnableFragment: boolean;
  // Marzban/s-ui style dynamic remark template for subscription links
  subRemarkTemplate?: string;
  // 3x-ui/s-ui style server routing rules & WARP outbound
  routing?: RoutingSettings;
  warp?: WarpSettings;
}

export interface ConfigBackup {
  id: string;
  serverId?: string;
  serverName?: string;
  createdAt: string;
  reason: string;
  includedUsers: number;
  sha256: string;
  validationMode: 'binary' | 'schema';
  configJson: string;
}

export interface AuditEntry {
  id: string;
  timestamp: string;
  actor: string;
  actorAdminId?: string | null;
  actorRole?: AdminRole | 'system' | 'anonymous';
  action: string;
  target: string;
  objectType?: string;
  objectId?: string;
  detail: string;
  ip: string;
  outcome: 'success' | 'failure' | 'warning';
}

export interface TrafficPoint {
  time: string;
  uploadMb: number;
  downloadMb: number;
  activeUsers: number;
}

export interface LogLine {
  timestamp: string;
  level: 'info' | 'warning' | 'error' | 'debug';
  source: string;
  message: string;
}

export interface AuthStatus {
  needsSetup: boolean;
  authenticated: boolean;
  envManaged: boolean;
  adminId?: string;
  adminUsername: string;
  role?: AdminRole;
  mustChangePassword?: boolean;
  canManageAllUsers?: boolean;
  limits?: AdminLimits;
  encryptionEnvConfigured?: boolean;
}

export interface DashboardData {
  system: {
    cpuPercent: number;
    loadAvg1m: number;
    loadAvg5m: number;
    ramUsedBytes: number;
    ramTotalBytes: number;
    ramPercent: number;
    diskPercent: number | null;
    uptimeSeconds: number;
    hostname: string;
    platform: string;
    networkRxBytesPerSec: number;
    networkTxBytesPerSec: number;
    metricsSource: 'local_host';
  };
  users: {
    total: number;
    active: number;
    disabled: number;
    expired: number;
    overLimit: number;
    onlineNow: number;
  };
  traffic: {
    totalUploadBytes: number;
    totalDownloadBytes: number;
    totalBytes: number;
    series: TrafficPoint[];
  };
  servers: {
    total: number;
    healthy: number;
    degraded: number;
    unreachable: number;
    list: Array<{
      id: string;
      name: string;
      country: string;
      address: string;
      port: number;
      healthStatus: HealthStatus;
      xrayRunning: boolean;
      configValid: boolean;
      cpuPercent: number | null;
      ramPercent: number | null;
      diskPercent: number | null;
      metricsSource: MetricsSource;
      latencyMs: number | null;
      lastProbeError: string | null;
      activeUserCount: number;
      maxUsers: number | null;
      monthlyUsedBytes: number;
      maxMonthlyTrafficGb: number | null;
      tlsCertExpiresAt?: string | null;
      realityKeyExpiresAt?: string | null;
      lastCheckedAt: string | null;
    }>;
  };
  backups?: {
    count: number;
    retention: number;
    lastBackupAt: string | null;
    encryptionConfigured: boolean;
  };
  protocols?: {
    vlessReality: number;
    vmess: number;
    trojan?: number;
    shadowsocks: number;
    hysteria2: number;
  };
  xray: {
    binaryAvailable: boolean;
    mode: 'live' | 'preview';
    version: string;
    lastAppliedAt: string | null;
    pendingChanges: boolean;
    statsLastSyncedAt: string | null;
    backupCount: number;
    includedInConfig: number;
  };
  recentUsers: Array<{
    id: string;
    name: string;
    status: UserStatus;
    uploadBytes: number;
    downloadBytes: number;
    trafficLimitGb: number | null;
    lastSeenAt: string | null;
    expiresAt: string | null;
  }>;
  recentAudits: AuditEntry[];
}

export interface ProtocolLinkItem {
  serverId: string;
  serverName: string;
  country: string;
  protocol: ProtocolType;
  link: string;
}

export interface UserConfigPayload {
  userId: string;
  name: string;
  uuid: string;
  ssPassword: string;
  hy2Password: string;
  trojanPassword?: string;
  maxDevices: number | null;
  onHold: boolean;
  onHoldDays: number | null;
  trafficResetStrategy?: TrafficResetStrategy;
  vlessLink: string;
  vlessLinks: Array<{ serverId: string; serverName: string; country: string; link: string }>;
  vmessLinks: ProtocolLinkItem[];
  trojanLinks?: ProtocolLinkItem[];
  ssLinks: ProtocolLinkItem[];
  hy2Links: ProtocolLinkItem[];
  allLinks: ProtocolLinkItem[];
  subscriptionUrl: string;
  subPageUrl: string;
  happDeepLink: string;
  happRoutingDeepLink: string;
  happSubscriptionText: string;
  subscriptionRevoked: boolean;
  clashYaml: string;
  singboxJson: string;
  hysteria2ServerYaml: string;
  qrDataUrl: string;
  happQrDataUrl: string;
  eligible: boolean;
  status: UserStatus;
  params: {
    address: string;
    port: number;
    security: string;
    pbk: string;
    sid: string;
    sni: string;
    fp: string;
    flow: string;
    type: string;
  };
}

export interface XrayConfigPreview {
  serverId: string;
  serverName: string;
  generatedConfig: string;
  appliedConfig: string | null;
  pendingChanges: boolean;
  includedUsers: Array<{ id: string; name: string; uuid: string }>;
  excludedUsers: Array<{ id: string; name: string; reason: UserStatus }>;
  backups: Array<{
    id: string;
    serverId?: string;
    serverName?: string;
    createdAt: string;
    reason: string;
    includedUsers: number;
    sha256: string;
    validationMode: 'binary' | 'schema';
  }>;
  validation: {
    valid: boolean;
    mode: 'binary' | 'schema';
    output: string;
    errors: string[];
  };
  xrayBinaryAvailable: boolean;
  lastAppliedAt: string | null;
}

export interface SafeSettings extends Omit<PanelSettings, 'privateKey'> {
  hasPrivateKey: boolean;
  privateKeyPreview: string;
  xrayBinaryAvailable: boolean;
  configPath: string;
  backupDir: string;
  encryptionEnvConfigured: boolean;
  hasWarpPrivateKey?: boolean;
}

export type BackupTrigger = 'scheduled' | 'manual' | 'pre_restore';
export type BackupRemoteTarget = 'none' | 's3' | 'sftp';
export type BackupRemoteStatus = 'local_only' | 'uploaded' | 'failed';

export interface BackupRecord {
  id: string;
  createdAt: string;
  trigger: BackupTrigger;
  fileName: string;
  sizeBytes: number;
  sha256: string;
  encrypted: boolean;
  includesDb: boolean;
  serverConfigCount: number;
  remoteTarget: BackupRemoteTarget;
  remoteStatus: BackupRemoteStatus;
  remoteError: string | null;
  status: 'ok' | 'failed';
  errorMessage: string | null;
}

export interface BackupsOverview {
  backups: BackupRecord[];
  retentionCount: number;
  scheduleHours: number;
  encryptionConfigured: boolean;
  encryptionSource: 'BACKUP_ENCRYPTION_KEY' | 'ENCRYPTION_KEY' | 'ephemeral';
  remoteTarget: BackupRemoteTarget;
  remoteConfigured: boolean;
  lastBackupAt: string | null;
}

export type NavSection =
  | 'dashboard'
  | 'users'
  | 'subscriptions'
  | 'servers'
  | 'admins'
  | 'config'
  | 'backups'
  | 'logs'
  | 'settings'
  | 'audit'
  | 'vps';
