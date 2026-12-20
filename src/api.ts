import type {
  AccessSquad,
  AdminAccount,
  AuditEntry,
  AuthStatus,
  BackupRecord,
  BackupsOverview,
  DashboardData,
  LinkDiagnosticReport,
  LogLine,
  ProtocolType,
  SafeSettings,
  ServerSharePayload,
  TrafficResetStrategy,
  UserConfigPayload,
  UserStatus,
  UserSubscriptionInfo,
  VpnServer,
  VpnUser,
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
    let message = `Ошибка запроса (${res.status})`;
    let code: string | undefined;
    try {
      const data = await res.json();
      if (data?.error) message = String(data.error);
      else if (data?.detail) message = String(data.detail);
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
    action: 'disable' | 'enable' | 'extend_expiry' | 'reset_traffic';
    days?: number;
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
  revokeSubscription: (userId: string) =>
    request<{ ok: boolean; subscription: UserSubscriptionInfo }>(
      `/api/users/${encodeURIComponent(userId)}/subscription`,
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
  getAudit: (q = '', role = 'all', limit = 150) => {
    const params = new URLSearchParams({ limit: String(limit), role });
    if (q) params.set('q', q);
    return request<{ entries: AuditEntry[] }>(`/api/audit?${params.toString()}`);
  },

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
