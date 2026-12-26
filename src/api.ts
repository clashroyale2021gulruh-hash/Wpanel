import type {
  AccessSquad,
  AdminAccount,
  AdminPermissions,
  AnalyticsSummary,
  Announcement,
  AuditEntry,
  AuthStatus,
  AutomationRunResult,
  BackupRecord,
  BackupsOverview,
  DashboardData,
  DriveLinkFormat,
  DriveLinkKind,
  DrivePublishedLink,
  ExternalSubscriptionSource,
  InviteCode,
  LinkDiagnosticReport,
  LogLine,
  ProtocolType,
  SafeSettings,
  ServerSharePayload,
  ServicePlan,
  SessionInfo,
  SubProfile,
  TrafficResetStrategy,
  UserConfigPayload,
  UserStatus,
  UserSubscriptionInfo,
  VpnServer,
  VpnUser,
  WebhookDelivery,
  WebhookEventType,
  WebhookKind,
  WebhookRule,
  XrayConfigPreview,
} from './types';

export interface UserWithMeta extends VpnUser {
  status: UserStatus;
  usedBytes: number;
}

class ApiError extends Error {
  status: number;
  code?: string;
  constructor(message: string, status: number, code?: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

// In-memory session token fallback for iframe/cross-site environments where cookies may be restricted.
// Never persisted to localStorage or sessionStorage.
let memorySessionToken: string | null = null;

export function setMemorySessionToken(token: string | null) {
  memorySessionToken = token && token.trim() ? token.trim() : null;
}

async function request<T>(url: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  headers.set('X-Requested-With', 'XrayPanel');
  if (memorySessionToken && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${memorySessionToken}`);
  }
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const res = await fetch(url, {
    cache: 'no-store',
    ...options,
    headers,
    credentials: 'include',
  });

  if (!res.ok) {
    if (res.status === 401 && url !== '/api/auth/login' && url !== '/api/auth/setup') {
      memorySessionToken = null;
    }
    let message =
      res.status === 404
        ? 'Сервер API не найден (404). Проверьте деплой и маршрутизацию /api/*.'
        : `Ошибка запроса (${res.status})`;
    let code: string | undefined;
    try {
      const data = await res.json();
      if (data?.error) {
        message = data?.detail
          ? `${String(data.error)} (${String(data.detail)})`
          : String(data.error);
      } else if (data?.detail) {
        message = String(data.detail);
      }
      if (data?.code) code = String(data.code);
    } catch {
      // ignore parse error
    }
    throw new ApiError(message, res.status, code);
  }
  return res.json() as Promise<T>;
}

export const api = {
  authStatus: () => request<AuthStatus>('/api/auth/status'),
  setupAdmin: async (username: string, password: string) => {
    const res = await request<{
      authenticated: boolean;
      needsSetup: boolean;
      adminUsername: string;
      role: 'owner';
      token?: string;
    }>('/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    if (res.token) setMemorySessionToken(res.token);
    return res;
  },
  login: async (username: string, password: string) => {
    const res = await request<{
      authenticated: boolean;
      adminId: string;
      adminUsername: string;
      role: 'owner' | 'admin';
      mustChangePassword: boolean;
      canManageAllUsers: boolean;
      token?: string;
    }>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    if (res.token) setMemorySessionToken(res.token);
    return res;
  },
  changePassword: (newPassword: string, currentPassword?: string) =>
    request<{ ok: boolean; mustChangePassword: boolean }>('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ newPassword, currentPassword }),
    }),
  logout: async () => {
    try {
      return await request<{ ok: boolean }>('/api/auth/logout', { method: 'POST' });
    } finally {
      setMemorySessionToken(null);
    }
  },

  dashboard: () => request<DashboardData>('/api/dashboard'),

  // Admins (Owner only)
  listAdmins: () => request<{ admins: AdminAccount[] }>('/api/admins'),
  createAdmin: (payload: {
    username: string;
    role?: 'owner' | 'admin';
    password?: string;
    generatePassword?: boolean;
    enabled?: boolean;
    mustChangePassword?: boolean;
    canManageAllUsers?: boolean;
    permissions?: Partial<AdminPermissions>;
    maxUsers: number | null;
    maxTotalTrafficGb: number | null;
    allowedServerIds: string[];
    allowedProtocols: ProtocolType[];
  }) =>
    request<{ admin: AdminAccount; oneTimePassword: string | null }>('/api/admins', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateAdmin: (
    id: string,
    payload: {
      enabled?: boolean;
      mustChangePassword?: boolean;
      canManageAllUsers?: boolean;
      permissions?: Partial<AdminPermissions>;
      password?: string;
      generatePassword?: boolean;
      maxUsers?: number | null;
      maxTotalTrafficGb?: number | null;
      allowedServerIds?: string[];
      allowedProtocols?: ProtocolType[];
    }
  ) =>
    request<{ admin: AdminAccount; oneTimePassword: string | null }>(
      `/api/admins/${encodeURIComponent(id)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
      }
    ),
  revokeAdminSessions: (id: string) =>
    request<{ ok: boolean }>(`/api/admins/${encodeURIComponent(id)}/revoke-sessions`, {
      method: 'POST',
    }),
  deleteAdmin: (id: string) =>
    request<{ ok: boolean; reassignedUsers: number }>(`/api/admins/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  // Servers
  listServers: () => request<{ servers: VpnServer[] }>('/api/servers'),
  createServer: (payload: Record<string, unknown>) =>
    request<{ server: VpnServer; share: ServerSharePayload }>('/api/servers', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  importServers: (rawText: string, enabled = true) =>
    request<{
      created: VpnServer[];
      errors: Array<{ line: number; input: string; error: string }>;
    }>('/api/servers/import', {
      method: 'POST',
      body: JSON.stringify({ rawText, enabled }),
    }),
  updateServer: (id: string, payload: Record<string, unknown>) =>
    request<{ server: VpnServer }>(`/api/servers/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteServer: (id: string) =>
    request<{ ok: boolean }>(`/api/servers/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  healthCheckServer: (id: string) =>
    request<{ server: VpnServer }>(`/api/servers/${encodeURIComponent(id)}/health-check`, {
      method: 'POST',
    }),
  healthCheckAllServers: () =>
    request<{
      checked: number;
      healthy: number;
      degraded: number;
      unreachable: number;
      servers: VpnServer[];
    }>('/api/servers/health-check-all', { method: 'POST' }),
  listSubSources: () =>
    request<{ sources: ExternalSubscriptionSource[] }>('/api/sub-sources'),
  createSubSource: (payload: { name: string; url: string; enabled?: boolean }) =>
    request<{
      source: ExternalSubscriptionSource;
      createdCount: number;
      updatedCount: number;
      removedCount: number;
      duplicatesRemoved: number;
      error: string | null;
    }>('/api/sub-sources', { method: 'POST', body: JSON.stringify(payload) }),
  syncSubSource: (id: string) =>
    request<{
      source: ExternalSubscriptionSource;
      createdCount: number;
      updatedCount: number;
      removedCount: number;
      duplicatesRemoved: number;
      error: string | null;
    }>(`/api/sub-sources/${encodeURIComponent(id)}/sync`, { method: 'POST' }),
  updateSubSource: (id: string, payload: { name?: string; enabled?: boolean }) =>
    request<{ source: ExternalSubscriptionSource }>(
      `/api/sub-sources/${encodeURIComponent(id)}`,
      { method: 'PATCH', body: JSON.stringify(payload) }
    ),
  deleteSubSource: (id: string) =>
    request<{ ok: boolean; removedNodes: number }>(
      `/api/sub-sources/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  syncAllSubSources: () =>
    request<{
      synced: number;
      failed: number;
      total: number;
      createdCount: number;
      updatedCount: number;
      removedCount: number;
      duplicatesRemoved: number;
    }>('/api/sub-sources/sync-all', { method: 'POST' }),
  deduplicateServers: () =>
    request<{ removed: number; remaining: number }>('/api/servers/deduplicate', {
      method: 'POST',
    }),
  pruneUnreachableServers: () =>
    request<{ removed: number; remaining: number }>('/api/servers/prune-unreachable', {
      method: 'POST',
    }),
  exportServerUris: () =>
    request<{ count: number; text: string }>('/api/servers/export-uri'),
  bulkRenameServers: (payload: {
    scope: 'all_external' | 'source' | 'ids';
    sourceSubId?: string;
    serverIds?: string[];
    prefix?: string;
    suffix?: string;
    find?: string;
    replace?: string;
    trimSpaces?: boolean;
  }) =>
    request<{ updatedCount: number }>('/api/servers/bulk-rename', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listPlans: () => request<{ plans: ServicePlan[] }>('/api/plans'),
  createPlan: (payload: Omit<ServicePlan, 'id' | 'createdAt' | 'updatedAt'>) =>
    request<{ plan: ServicePlan }>('/api/plans', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updatePlan: (id: string, payload: Partial<Omit<ServicePlan, 'id' | 'createdAt' | 'updatedAt'>>) =>
    request<{ plan: ServicePlan }>(`/api/plans/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deletePlan: (id: string) =>
    request<{ ok: boolean }>(`/api/plans/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  listInvites: () =>
    request<{ invites: Array<InviteCode & { redeemUrl: string }> }>('/api/invites'),
  createInvites: (payload: {
    planId?: string | null;
    planName?: string;
    trafficLimitGb?: number | null;
    durationDays?: number | null;
    maxDevices?: number | null;
    onHold?: boolean;
    trafficResetStrategy?: TrafficResetStrategy;
    protocol?: ProtocolType;
    serverIds?: string[];
    count?: number;
    prefix?: string;
    maxUses?: number;
    expiresAt?: string | null;
    note?: string;
  }) =>
    request<{ invites: Array<InviteCode & { redeemUrl: string }> }>('/api/invites', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  toggleInvite: (id: string) =>
    request<{ invite: InviteCode }>(`/api/invites/${encodeURIComponent(id)}/toggle`, {
      method: 'POST',
    }),
  deleteInvite: (id: string) =>
    request<{ ok: boolean }>(`/api/invites/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  pruneInvites: () =>
    request<{ removed: number; remaining: number }>('/api/invites/prune', { method: 'POST' }),
  getAnalytics: () => request<AnalyticsSummary>('/api/analytics'),
  listWebhooks: () =>
    request<{ webhooks: WebhookRule[]; deliveries: WebhookDelivery[] }>('/api/webhooks'),
  createWebhook: (payload: {
    name: string;
    kind: WebhookKind;
    url: string;
    telegramChatId?: string;
    secret?: string;
    events: WebhookEventType[];
    enabled?: boolean;
  }) =>
    request<{ webhook: WebhookRule }>('/api/webhooks', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateWebhook: (id: string, payload: Record<string, unknown>) =>
    request<{ webhook: WebhookRule }>(`/api/webhooks/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteWebhook: (id: string) =>
    request<{ ok: boolean }>(`/api/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  testWebhook: (id: string) =>
    request<{ ok: boolean; statusCode: number | null; error: string | null; webhook: WebhookRule }>(
      `/api/webhooks/${encodeURIComponent(id)}/test`,
      { method: 'POST' }
    ),
  testAllWebhooks: () =>
    request<{
      total: number;
      ok: number;
      failed: number;
      results: Array<{ id: string; name: string; ok: boolean; statusCode: number | null; error: string | null }>;
    }>('/api/webhooks/test-all', { method: 'POST' }),
  retryWebhookDelivery: (id: string) =>
    request<{ ok: boolean; statusCode: number | null; error: string | null; webhook: WebhookRule }>(
      `/api/webhooks/deliveries/${encodeURIComponent(id)}/retry`,
      { method: 'POST' }
    ),
  clearWebhookDeliveries: () =>
    request<{ ok: boolean; removed: number }>('/api/webhooks/deliveries', { method: 'DELETE' }),
  sendWebhookDigest: () =>
    request<{ sent: number; ok: number; failed: number; summary: string }>('/api/webhooks/digest', {
      method: 'POST',
    }),
  listAnnouncements: () => request<{ announcements: Announcement[] }>('/api/announcements'),
  createAnnouncement: (payload: Omit<Announcement, 'id' | 'createdAt' | 'updatedAt'>) =>
    request<{ announcement: Announcement }>('/api/announcements', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateAnnouncement: (id: string, payload: Partial<Omit<Announcement, 'id' | 'createdAt' | 'updatedAt'>>) =>
    request<{ announcement: Announcement }>(`/api/announcements/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteAnnouncement: (id: string) =>
    request<{ ok: boolean }>(`/api/announcements/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  listSubProfiles: () => request<{ profiles: SubProfile[] }>('/api/sub-profiles'),
  createSubProfile: (payload: Omit<SubProfile, 'id' | 'createdAt' | 'updatedAt'>) =>
    request<{ profile: SubProfile }>('/api/sub-profiles', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateSubProfile: (id: string, payload: Partial<Omit<SubProfile, 'id' | 'createdAt' | 'updatedAt'>>) =>
    request<{ profile: SubProfile }>(`/api/sub-profiles/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteSubProfile: (id: string) =>
    request<{ ok: boolean }>(`/api/sub-profiles/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  previewSubProfile: (id: string) =>
    request<{
      matchedCount: number;
      totalEnabled: number;
      servers: Array<{
        id: string;
        name: string;
        country: string;
        protocol: string;
        latencyMs: number | null;
        healthStatus: string;
      }>;
    }>(`/api/sub-profiles/${encodeURIComponent(id)}/preview`, { method: 'POST' }),
  autoTagCountries: (dryRun: boolean) =>
    request<{
      dryRun: boolean;
      updatedCount: number;
      preview: Array<{ id: string; name: string; from: string; to: string }>;
    }>('/api/servers/auto-tag-countries', {
      method: 'POST',
      body: JSON.stringify({ dryRun }),
    }),
  bulkFilterServers: (payload: {
    action: 'enable' | 'disable' | 'delete';
    dryRun?: boolean;
    protocol?: string;
    countryQuery?: string;
    nameQuery?: string;
    minLatencyMs?: number | null;
    onlyUnreachable?: boolean;
  }) =>
    request<{
      dryRun: boolean;
      matchedCount: number;
      sample: Array<{ id: string; name: string; country: string; latencyMs: number | null }>;
    }>('/api/servers/bulk-filter-action', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateServerTags: (id: string, tags: string[]) =>
    request<{ server: VpnServer }>(`/api/servers/${encodeURIComponent(id)}/tags`, {
      method: 'PATCH',
      body: JSON.stringify({ tags }),
    }),
  probeHostPort: (host: string, port: number) =>
    request<{ host: string; port: number; reachable: boolean; latencyMs: number | null; error?: string }>(
      '/api/tools/probe',
      { method: 'POST', body: JSON.stringify({ host, port }) }
    ),
  importUsersBulk: (payload: {
    rawText: string;
    defaultTrafficLimitGb?: number | null;
    defaultDurationDays?: number | null;
    protocol?: ProtocolType;
    serverIds?: string[];
    onHold?: boolean;
  }) =>
    request<{
      created: Array<{ name: string; subscriptionUrl: string }>;
      errors: Array<{ line: number; input: string; error: string }>;
    }>('/api/users/import', { method: 'POST', body: JSON.stringify(payload) }),
  runAutomation: () => request<AutomationRunResult>('/api/automation/run', { method: 'POST' }),
  exportPortableBundle: () => request<Record<string, unknown>>('/api/export/bundle'),
  importPortableBundle: (payload: Record<string, unknown>) =>
    request<{
      ok: boolean;
      importedPlans: number;
      importedAnnouncements: number;
      importedProfiles: number;
    }>('/api/import/bundle', { method: 'POST', body: JSON.stringify(payload) }),
  listSessions: () => request<{ sessions: SessionInfo[] }>('/api/auth/sessions'),
  revokeOtherSessions: () =>
    request<{ ok: boolean; sessions: SessionInfo[] }>('/api/auth/sessions/revoke-others', {
      method: 'POST',
    }),
  revokeSessionById: (id: string) =>
    request<{ ok: boolean; sessions: SessionInfo[] }>(
      `/api/auth/sessions/${encodeURIComponent(id)}`,
      { method: 'DELETE' }
    ),
  syncServer: (id: string) =>
    request<{ ok: boolean; server: VpnServer }>(`/api/servers/${encodeURIComponent(id)}/sync`, {
      method: 'POST',
    }),
  rotateServerKeys: (id: string) =>
    request<{ method: string; server: VpnServer }>(
      `/api/servers/${encodeURIComponent(id)}/rotate-keys`,
      { method: 'POST' }
    ),
  getServerShare: (id: string) =>
    request<ServerSharePayload>(`/api/servers/${encodeURIComponent(id)}/share`),
  rotateServerShare: (id: string) =>
    request<{ server: VpnServer; share: ServerSharePayload }>(
      `/api/servers/${encodeURIComponent(id)}/share/rotate`,
      { method: 'POST' }
    ),
  toggleServerShare: (id: string, enabled: boolean) =>
    request<{ server: VpnServer; share: ServerSharePayload }>(
      `/api/servers/${encodeURIComponent(id)}/share`,
      { method: 'PATCH', body: JSON.stringify({ enabled }) }
    ),
  getServerHysteriaConfig: (id: string) =>
    request<{ serverId: string; serverName: string; hysteria2Yaml: string }>(
      `/api/servers/${encodeURIComponent(id)}/hysteria-config`
    ),
  runLinkDiagnostics: () =>
    request<LinkDiagnosticReport>('/api/diagnostics/links', { method: 'POST' }),

  // Users
  listUsers: (q = '', status = 'all') => {
    const params = new URLSearchParams();
    if (q) params.set('q', q);
    if (status && status !== 'all') params.set('status', status);
    const qs = params.toString();
    return request<{ users: UserWithMeta[] }>(`/api/users${qs ? `?${qs}` : ''}`);
  },
  createUser: (payload: {
    name: string;
    trafficLimitGb: number | null;
    expiresAt: string | null;
    notes: string;
    enabled: boolean;
    allowedServerIds: string[];
    protocol: ProtocolType;
    maxDevices?: number | null;
    subTitle?: string | null;
    subUpdateIntervalHours?: number | null;
    onHold?: boolean;
    onHoldDays?: number | null;
    trafficResetStrategy?: TrafficResetStrategy;
    squadIds?: string[];
  }) =>
    request<{ user: UserWithMeta }>('/api/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateUser: (
    id: string,
    payload: {
      name?: string;
      trafficLimitGb?: number | null;
      expiresAt?: string | null;
      notes?: string;
      enabled?: boolean;
      resetTraffic?: boolean;
      regenerateUuid?: boolean;
      allowedServerIds?: string[];
      protocol?: ProtocolType;
      maxDevices?: number | null;
      subTitle?: string | null;
      subUpdateIntervalHours?: number | null;
      onHold?: boolean;
      onHoldDays?: number | null;
      trafficResetStrategy?: TrafficResetStrategy;
      squadIds?: string[];
    }
  ) =>
    request<{ user: UserWithMeta }>(`/api/users/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  bulkUsers: (payload: {
    userIds: string[];
    action:
      | 'disable'
      | 'enable'
      | 'extend_expiry'
      | 'reset_traffic'
      | 'delete'
      | 'set_happ_interval'
      | 'apply_plan'
      | 'reset_devices';
    days?: number;
    subUpdateIntervalHours?: number | null;
    planId?: string;
  }) =>
    request<{ ok: boolean; updatedCount: number; skippedCount: number }>('/api/users/bulk', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  resetDueTraffic: () =>
    request<{ ok: boolean; resetCount: number; resetUsers: string[] }>('/api/users/reset-due-traffic', {
      method: 'POST',
    }),
  deleteUser: (id: string) =>
    request<{ ok: boolean; syncedServers: number }>(`/api/users/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  getUserConfig: (id: string) =>
    request<UserConfigPayload>(`/api/users/${encodeURIComponent(id)}/config`),

  // Access Squads (Remnawave-style Internal Groups)
  listSquads: () => request<{ squads: AccessSquad[] }>('/api/squads'),
  createSquad: (payload: Omit<AccessSquad, 'id' | 'createdAt' | 'updatedAt' | 'memberCount'>) =>
    request<{ squad: AccessSquad }>('/api/squads', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateSquad: (
    id: string,
    payload: Partial<Omit<AccessSquad, 'id' | 'createdAt' | 'updatedAt' | 'memberCount'>>
  ) =>
    request<{ squad: AccessSquad }>(`/api/squads/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  deleteSquad: (id: string) =>
    request<{ ok: boolean }>(`/api/squads/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // Subscriptions
  listSubscriptions: () => request<{ subscriptions: UserSubscriptionInfo[] }>('/api/subscriptions'),
  rotateSubscription: (userId: string) =>
    request<{ subscription: UserSubscriptionInfo }>(
      `/api/users/${encodeURIComponent(userId)}/subscription/rotate`,
      { method: 'POST' }
    ),
  revokeSubscription: (userId: string, mode: 'revoke' | 'delete' = 'revoke') =>
    request<{ ok: boolean; subscription: UserSubscriptionInfo }>(
      `/api/users/${encodeURIComponent(userId)}/subscription${mode === 'delete' ? '?mode=delete' : ''}`,
      { method: 'DELETE' }
    ),
  removeUserDevice: (userId: string, deviceId: string) =>
    request<{ ok: boolean; subscription: UserSubscriptionInfo }>(
      `/api/users/${encodeURIComponent(userId)}/devices/${encodeURIComponent(deviceId)}`,
      { method: 'DELETE' }
    ),
  resetUserDevices: (userId: string) =>
    request<{ ok: boolean; clearedCount: number; subscription: UserSubscriptionInfo }>(
      `/api/users/${encodeURIComponent(userId)}/devices/reset`,
      { method: 'POST' }
    ),

  // Google Drive auto-upload via server-side Apps Script webhook (works on any domain, no Firebase)
  getDriveStatus: () =>
    request<{ configured: boolean; folderName: string; hasSecret: boolean }>('/api/drive/status'),
  listDriveFiles: () =>
    request<{
      folderId: string | null;
      folderUrl: string | null;
      files: Array<{
        id: string;
        name: string;
        mimeType: string;
        size?: string;
        modifiedTime?: string;
        webViewLink?: string;
        shared?: boolean;
      }>;
    }>('/api/drive/files'),
  uploadToDrive: (payload: {
    kind: DriveLinkKind;
    targetId: string;
    targetName: string;
    format: DriveLinkFormat;
    fileName: string;
    mimeType: string;
    content: string;
    existingFileId?: string | null;
    makePublic?: boolean;
  }) =>
    request<{ link: DrivePublishedLink }>('/api/drive/upload', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteDriveRemoteFile: (fileId: string) =>
    request<{ ok: boolean }>(`/api/drive/files/${encodeURIComponent(fileId)}`, {
      method: 'DELETE',
    }),
  syncDriveLink: (id: string) =>
    request<{ ok: boolean; link?: DrivePublishedLink }>(
      `/api/drive/links/${encodeURIComponent(id)}/sync`,
      { method: 'POST' }
    ),
  syncPendingDriveLinks: () =>
    request<{ ok: boolean; total: number; synced: number; failed: number }>(
      '/api/drive/sync-pending',
      { method: 'POST' }
    ),
  syncAllDriveLinks: () =>
    request<{ ok: boolean; total: number; synced: number; failed: number }>(
      '/api/drive/sync-all',
      { method: 'POST' }
    ),
  listDriveLinks: () => request<{ links: DrivePublishedLink[] }>('/api/drive-links'),
  saveDriveLink: (payload: {
    kind: DriveLinkKind;
    targetId: string;
    targetName: string;
    format: DriveLinkFormat;
    driveFileId: string;
    folderId?: string | null;
    fileName: string;
    isPublic: boolean;
  }) =>
    request<{ link: DrivePublishedLink }>('/api/drive-links', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteDriveLink: (id: string) =>
    request<{ ok: boolean }>(`/api/drive-links/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // Settings & Xray
  getSettings: () => request<{ settings: SafeSettings }>('/api/settings'),
  updateSettings: (payload: Record<string, unknown>) =>
    request<{ settings: SafeSettings }>('/api/settings', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  generateKeys: () =>
    request<{ method: string; publicKey: string; shortId: string; settings: SafeSettings }>(
      '/api/settings/generate-keys',
      { method: 'POST' }
    ),

  getXrayConfig: (serverId?: string) => {
    const qs = serverId ? `?serverId=${encodeURIComponent(serverId)}` : '';
    return request<XrayConfigPreview>(`/api/xray/config${qs}`);
  },
  applyXrayConfig: (serverId?: string) =>
    request<{ ok: boolean; appliedAt: string; reloaded: boolean; message: string }>(
      '/api/xray/apply',
      {
        method: 'POST',
        body: JSON.stringify({ serverId }),
      }
    ),
  rollbackConfig: (backupId: string) =>
    request<{ ok: boolean; backupId: string }>(
      `/api/xray/rollback/${encodeURIComponent(backupId)}`,
      { method: 'POST' }
    ),
  syncStats: () =>
    request<{
      syncedAt: string;
      disabledUsers: Array<{ id: string; name: string; reason: string }>;
      totalDeltaBytes: number;
    }>('/api/xray/sync-stats', { method: 'POST' }),

  getLogs: (lines = 200, level = 'all', q = '') => {
    const params = new URLSearchParams({ lines: String(lines), level });
    if (q) params.set('q', q);
    return request<{ lines: LogLine[]; totalStored: number }>(`/api/xray/logs?${params.toString()}`);
  },
  clearLogs: () =>
    request<{ ok: boolean; clearedCount: number }>('/api/xray/logs', { method: 'DELETE' }),
  getAudit: (q = '', role = 'all', limit = 150) => {
    const params = new URLSearchParams({ limit: String(limit), role });
    if (q) params.set('q', q);
    return request<{ entries: AuditEntry[] }>(`/api/audit?${params.toString()}`);
  },
  pruneAudit: (keep = 200) =>
    request<{ ok: boolean; removed: number; remaining: number }>('/api/audit/prune', {
      method: 'POST',
      body: JSON.stringify({ keep }),
    }),

  // Encrypted Backups (Owner only)
  listBackups: () => request<BackupsOverview>('/api/backups'),
  createBackup: () =>
    request<{ ok: boolean; record: BackupRecord; rotatedCount: number }>('/api/backups', {
      method: 'POST',
    }),
  restoreBackup: (id: string) =>
    request<{
      ok: boolean;
      restoredBackupId: string;
      safetyBackupId: string;
      validationMode: 'binary' | 'schema';
    }>(`/api/backups/${encodeURIComponent(id)}/restore`, {
      method: 'POST',
    }),
  deleteBackup: (id: string) =>
    request<{ ok: boolean; id: string }>(`/api/backups/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  getVpsFiles: () => request<{ files: string[] }>('/api/export/vps-files'),
};

export { ApiError };
