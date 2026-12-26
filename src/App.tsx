import { lazy, Suspense, useCallback, useEffect, useMemo, useState } from 'react';
import { Bot } from 'lucide-react';
import { api, ApiError, setMemorySessionToken, type UserWithMeta } from './api';
import type {
  AccentPreset,
  AccessSquad,
  AdminAccount,
  AuthStatus,
  DashboardData,
  DrivePublishedLink,
  NavSection,
  ProtocolType,
  SafeSettings,
  UserStatus,
  UserSubscriptionInfo,
  VpnServer,
  XrayConfigPreview,
} from './types';

const ACCENT_UI_THEMES: Record<AccentPreset, { accent: string; ink: string; orbDark: string; orbLight: string }> = {
  mint: { accent: '#5ee6c1', ink: '#04221a', orbDark: 'rgba(94, 230, 193, 0.15)', orbLight: 'rgba(94, 230, 193, 0.28)' },
  cyan: { accent: '#38bdf8', ink: '#041c2b', orbDark: 'rgba(56, 189, 248, 0.16)', orbLight: 'rgba(56, 189, 248, 0.24)' },
  violet: { accent: '#a78bfa', ink: '#180e33', orbDark: 'rgba(167, 139, 250, 0.16)', orbLight: 'rgba(167, 139, 250, 0.24)' },
  amber: { accent: '#fbbf24', ink: '#291b02', orbDark: 'rgba(251, 191, 36, 0.14)', orbLight: 'rgba(251, 191, 36, 0.24)' },
  rose: { accent: '#fb7185', ink: '#2b0710', orbDark: 'rgba(251, 113, 133, 0.15)', orbLight: 'rgba(251, 113, 133, 0.24)' },
};
import { AuthScreen } from './components/AuthScreen';
import { Sidebar } from './components/Sidebar';
import { DashboardView } from './components/DashboardView';
import { UsersView } from './components/UsersView';
import { SubscriptionsView } from './components/SubscriptionsView';
import { ServersView } from './components/ServersView';
import { SystemHubView } from './components/SystemHubView';
import { Sheet } from './components/ui';

const AdminsView = lazy(() => import('./components/AdminsView').then((m) => ({ default: m.AdminsView })));
const ConfigView = lazy(() => import('./components/ConfigView').then((m) => ({ default: m.ConfigView })));
const BackupsView = lazy(() => import('./components/BackupsView').then((m) => ({ default: m.BackupsView })));
const LogsView = lazy(() => import('./components/LogsView').then((m) => ({ default: m.LogsView })));
const SettingsView = lazy(() => import('./components/SettingsView').then((m) => ({ default: m.SettingsView })));
const AuditLogView = lazy(() => import('./components/AuditLogView').then((m) => ({ default: m.AuditLogView })));
const VpsDeployView = lazy(() => import('./components/VpsDeployView').then((m) => ({ default: m.VpsDeployView })));
const QuickSearchView = lazy(() => import('./components/QuickSearchView').then((m) => ({ default: m.QuickSearchView })));
const PlansInvitesView = lazy(() => import('./components/PlansInvitesView').then((m) => ({ default: m.PlansInvitesView })));
const AnalyticsView = lazy(() => import('./components/AnalyticsView').then((m) => ({ default: m.AnalyticsView })));
const NotificationsView = lazy(() => import('./components/NotificationsView').then((m) => ({ default: m.NotificationsView })));
const AutomationView = lazy(() => import('./components/AutomationView').then((m) => ({ default: m.AutomationView })));
const BrandingView = lazy(() => import('./components/BrandingView').then((m) => ({ default: m.BrandingView })));
const DriveHubView = lazy(() => import('./components/DriveHubView').then((m) => ({ default: m.DriveHubView })));
const CommandChatSheet = lazy(() => import('./components/CommandChatSheet').then((m) => ({ default: m.CommandChatSheet })));

function ViewSkeletonFallback() {
  return (
    <div className="space-y-4 py-4 animate-pulse" aria-label="Загрузка раздела">
      <div className="h-7 w-44 rounded-lg bg-white/10" />
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div className="h-20 rounded-2xl bg-white/[0.06]" />
        <div className="h-20 rounded-2xl bg-white/[0.06]" />
        <div className="h-20 rounded-2xl bg-white/[0.06]" />
        <div className="h-20 rounded-2xl bg-white/[0.06]" />
      </div>
      <div className="h-44 rounded-2xl bg-white/[0.05]" />
    </div>
  );
}

type NoticeItem = { id: number; msg: string; type: 'success' | 'error' };

export default function App() {
  const [auth, setAuth] = useState<AuthStatus | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [active, setActive] = useState<NavSection>('dashboard');
  const [systemSubView, setSystemSubView] = useState<boolean>(false);
  const [searchOpen, setSearchOpen] = useState<boolean>(false);
  const [shortcutsOpen, setShortcutsOpen] = useState<boolean>(false);
  const [chatOpen, setChatOpen] = useState<boolean>(false);
  const [pendingUserId, setPendingUserId] = useState<string | null>(null);
  const [pendingUserFilter, setPendingUserFilter] = useState<'all' | 'expiring' | UserStatus | undefined>(undefined);
  const [pendingServerId, setPendingServerId] = useState<string | null>(null);
  const [pendingAdminId, setPendingAdminId] = useState<string | null>(null);

  const [darkMode, setDarkMode] = useState<boolean>(() => {
    try {
      return localStorage.getItem('liquid-theme') !== 'light';
    } catch {
      return true;
    }
  });

  const [dashboard, setDashboard] = useState<DashboardData | null>(null);
  const [users, setUsers] = useState<UserWithMeta[]>([]);
  const [servers, setServers] = useState<VpnServer[]>([]);
  const [subscriptions, setSubscriptions] = useState<UserSubscriptionInfo[]>([]);
  const [admins, setAdmins] = useState<AdminAccount[]>([]);
  const [squads, setSquads] = useState<AccessSquad[]>([]);
  const [configPreview, setConfigPreview] = useState<XrayConfigPreview | null>(null);
  const [selectedConfigServerId, setSelectedConfigServerId] = useState<string>('');
  const [settings, setSettings] = useState<SafeSettings | null>(null);

  const [loading, setLoading] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [applying, setApplying] = useState(false);
  const [notices, setNotices] = useState<NoticeItem[]>([]);

  const [accentPreview, setAccentPreview] = useState<AccentPreset | null>(null);

  // Google Drive integration state (domain-independent server-side Apps Script webhook)
  const [driveLinks, setDriveLinks] = useState<DrivePublishedLink[]>([]);
  const [driveConfigured, setDriveConfigured] = useState(false);
  const [driveFolderName, setDriveFolderName] = useState('VPN Panel Subscriptions');

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', darkMode ? 'dark' : 'light');
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute('content', darkMode ? '#0C0F13' : '#E7ECF1');
    }
    try {
      localStorage.setItem('liquid-theme', darkMode ? 'dark' : 'light');
    } catch {
      // ignore storage errors
    }
  }, [darkMode]);

  useEffect(() => {
    const preset: AccentPreset = accentPreview || settings?.branding?.accentPreset || 'mint';
    const pal = ACCENT_UI_THEMES[preset] || ACCENT_UI_THEMES.mint;
    const root = document.documentElement.style;
    root.setProperty('--accent', pal.accent);
    root.setProperty('--accent-ink', pal.ink);
    root.setProperty('--orb', darkMode ? pal.orbDark : pal.orbLight);
  }, [accentPreview, settings?.branding?.accentPreset, darkMode]);

  const expiringSoonCount = useMemo(() => {
    const now = Date.now();
    return users.filter((u) => {
      if (!u.expiresAt) return false;
      const target = Date.parse(`${u.expiresAt}T23:59:59Z`);
      return !Number.isNaN(target) && target >= now && target - now <= 7 * 86400 * 1000;
    }).length;
  }, [users]);

  const notify = useCallback((msg: string, type: 'success' | 'error' = 'success') => {
    const id = Date.now() + Math.random();
    setNotices((prev) => [...prev.slice(-2), { id, msg, type }]);
    setTimeout(() => {
      setNotices((prev) => prev.filter((n) => n.id !== id));
    }, 3400);
  }, []);

  const navigate = useCallback((section: NavSection) => {
    setSearchOpen(false);
    if (section === 'settings') {
      setSystemSubView(false);
    } else if (['drive', 'backups', 'config', 'logs', 'audit', 'vps', 'plans', 'analytics', 'notifications', 'automation', 'branding'].includes(section)) {
      setSystemSubView(true);
    } else {
      setSystemSubView(false);
    }
    setActive(section);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const openSystemDetail = useCallback((section: NavSection) => {
    setSearchOpen(false);
    setSystemSubView(true);
    setActive(section);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const backToSystemHub = useCallback(() => {
    setSearchOpen(false);
    setSystemSubView(false);
    setActive('settings');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const openUserDetail = useCallback((userId: string) => {
    setPendingUserId(userId);
    setPendingUserFilter(undefined);
    setSearchOpen(false);
    setSystemSubView(false);
    setActive('users');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const openExpiringUsers = useCallback(() => {
    setPendingUserId(null);
    setPendingUserFilter('expiring');
    setSearchOpen(false);
    setSystemSubView(false);
    setActive('users');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const openServerDetail = useCallback((serverId: string) => {
    setPendingServerId(serverId);
    setSearchOpen(false);
    setSystemSubView(false);
    setActive('servers');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const openAdminDetail = useCallback((adminId: string) => {
    setPendingAdminId(adminId);
    setSearchOpen(false);
    setSystemSubView(false);
    setActive('admins');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const refreshAuth = useCallback(async () => {
    const res = await api.authStatus();
    setAuthError(null);
    setAuth(res);
    return res;
  }, []);

  const handleUnauthorized = useCallback(() => {
    setMemorySessionToken(null);
    setAuth((prev) =>
      prev
        ? { ...prev, authenticated: false }
        : { needsSetup: false, authenticated: false, envManaged: false, adminUsername: 'admin' }
    );
    void api
      .authStatus()
      .then((fresh) => {
        setAuth(fresh);
      })
      .catch(() => {
        // Keep current fallback auth screen
      });
  }, []);

  const refreshDriveStatus = useCallback(async (): Promise<boolean> => {
    try {
      const status = await api.getDriveStatus();
      setDriveConfigured(Boolean(status.configured));
      if (status.folderName) setDriveFolderName(status.folderName);
      return Boolean(status.configured);
    } catch {
      return false;
    }
  }, []);

  const refreshDriveLinks = useCallback(async () => {
    try {
      const res = await api.listDriveLinks();
      setDriveLinks(res.links || []);
    } catch {
      // Ignore silent refresh errors
    }
  }, []);

  const refreshCore = useCallback(
    async (roleOverride?: 'owner' | 'admin') => {
      setLoading(true);
      try {
        const effectiveRole = roleOverride || auth?.role || 'admin';
        const [dashRes, usersRes, srvRes, subRes, cfgRes, settingsRes, squadsRes, admRes, driveRes, driveStatusRes] = await Promise.all([
          api.dashboard(),
          api.listUsers(),
          api.listServers(),
          api.listSubscriptions(),
          api.getXrayConfig(selectedConfigServerId || undefined),
          api.getSettings(),
          api.listSquads(),
          effectiveRole === 'owner' ? api.listAdmins() : Promise.resolve({ admins: [] }),
          api.listDriveLinks().catch(() => ({ links: [] })),
          api.getDriveStatus().catch(() => ({ configured: false, folderName: 'VPN Panel Subscriptions', hasSecret: false })),
        ]);
        setDashboard(dashRes);
        setUsers(usersRes.users);
        setServers(srvRes.servers);
        setSubscriptions(subRes.subscriptions);
        setConfigPreview(cfgRes);
        setSettings(settingsRes.settings);
        setSquads(squadsRes.squads);
        setAdmins(admRes.admins);
        setDriveLinks(driveRes.links || []);
        setDriveConfigured(Boolean(driveStatusRes.configured));
        if (driveStatusRes.folderName) setDriveFolderName(driveStatusRes.folderName);
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) {
          handleUnauthorized();
        } else if (err instanceof ApiError && err.code === 'MUST_CHANGE_PASSWORD') {
          await refreshAuth();
        } else {
          notify(err instanceof Error ? err.message : 'Не удалось обновить данные панели.', 'error');
        }
      } finally {
        setLoading(false);
      }
    },
    [auth?.role, handleUnauthorized, notify, refreshAuth, selectedConfigServerId]
  );

  useEffect(() => {
    refreshAuth().catch((err) => {
      setAuthError(
        err instanceof Error
          ? err.message
          : 'Не удалось связаться с сервером панели. Проверьте деплой и /api/*.'
      );
      setAuth({ needsSetup: false, authenticated: false, envManaged: false, adminUsername: 'admin' });
    });
  }, [refreshAuth]);

  useEffect(() => {
    if (auth?.authenticated && !auth.mustChangePassword) {
      void refreshCore(auth.role);
    }
  }, [auth?.authenticated, auth?.mustChangePassword, auth?.role, refreshCore]);

  useEffect(() => {
    if (!auth?.authenticated || auth.mustChangePassword || active !== 'dashboard' || searchOpen) return;
    const timer = setInterval(() => {
      api
        .dashboard()
        .then(setDashboard)
        .catch((err) => {
          if (err instanceof ApiError && err.status === 401) handleUnauthorized();
        });
    }, 15000);
    return () => clearInterval(timer);
  }, [auth?.authenticated, auth?.mustChangePassword, active, searchOpen, handleUnauthorized]);

  useEffect(() => {
    if (!auth?.authenticated || auth.mustChangePassword) return;
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setShortcutsOpen(false);
        setSearchOpen((prev) => !prev);
        return;
      }
      if (e.key === 'Escape' && shortcutsOpen) {
        setShortcutsOpen(false);
        return;
      }
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName?.toLowerCase();
      if (tag === 'input' || tag === 'textarea' || tag === 'select' || target?.isContentEditable) return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;

      const key = e.key.toLowerCase();
      if (e.key === '?' || (e.shiftKey && e.key === '/')) {
        e.preventDefault();
        setShortcutsOpen((prev) => !prev);
      } else if (key === '1' || key === 'g') {
        navigate('dashboard');
      } else if (key === '2' || key === 'u') {
        navigate('users');
      } else if (key === '3' || key === 's') {
        navigate('servers');
      } else if (key === '4') {
        navigate('admins');
      } else if (key === '5') {
        navigate('settings');
      } else if (key === 'a') {
        openSystemDetail('analytics');
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [auth?.authenticated, auth?.mustChangePassword, navigate, openSystemDetail, shortcutsOpen]);

  const handleLogout = async () => {
    try {
      await api.logout();
    } finally {
      setDashboard(null);
      setUsers([]);
      setServers([]);
      setSubscriptions([]);
      setAdmins([]);
      setSquads([]);
      setConfigPreview(null);
      setSettings(null);
      setActive('dashboard');
      setSystemSubView(false);
      setSearchOpen(false);
      await refreshAuth();
    }
  };

  const handleSyncStats = async () => {
    setSyncing(true);
    try {
      const res = await api.syncStats();
      await refreshCore();
      if (res.disabledUsers.length > 0) {
        notify(
          `Статистика обновлена. Отключены: ${res.disabledUsers.map((u) => u.name).join(', ')}.`,
          'error'
        );
      } else {
        notify('Статистика трафика обновлена.');
      }
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Ошибка обновления статистики.', 'error');
    } finally {
      setSyncing(false);
    }
  };

  const handleApplyConfig = async () => {
    setApplying(true);
    try {
      const res = await api.applyXrayConfig(selectedConfigServerId || undefined);
      await refreshCore();
      notify(res.message);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Не удалось применить конфиг.', 'error');
    } finally {
      setApplying(false);
    }
  };

  const handleRollbackConfig = async (backupId: string) => {
    try {
      await api.rollbackConfig(backupId);
      await refreshCore();
      notify(`Конфиг откачен к снимку ${backupId}.`);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Ошибка отката.', 'error');
    }
  };

  const handleSaveSettings = async (payload: Record<string, unknown>) => {
    try {
      const res = await api.updateSettings(payload);
      setSettings(res.settings);
      await refreshCore();
      notify('Настройки сохранены.');
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Ошибка сохранения настроек.', 'error');
    }
  };

  const handleGenerateKeys = async () => {
    try {
      const res = await api.generateKeys();
      setSettings(res.settings);
      await refreshCore();
      notify(`Ключи X25519 обновлены (${res.method}).`);
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Ошибка смены ключей.', 'error');
    }
  };

  const clearPendingUser = useCallback(() => {
    setPendingUserId(null);
    setPendingUserFilter(undefined);
  }, []);

  const clearPendingServer = useCallback(() => {
    setPendingServerId(null);
  }, []);

  const clearPendingAdmin = useCallback(() => {
    setPendingAdminId(null);
  }, []);

  if (!auth) {
    return (
      <div className="flex min-h-dvh items-center justify-center p-6">
        <div className="glass px-6 py-4 text-sm text-[var(--ink-2)]">Загрузка панели…</div>
      </div>
    );
  }

  if (!auth.authenticated || auth.mustChangePassword) {
    return (
      <AuthScreen
        needsSetup={auth.needsSetup}
        mustChangePassword={Boolean(auth.authenticated && auth.mustChangePassword)}
        adminUsername={auth.adminUsername}
        persistence={auth.persistence}
        persistenceError={auth.persistenceError}
        connectionError={authError}
        onRetryStatus={async () => {
          try {
            await refreshAuth();
          } catch (err) {
            setAuthError(
              err instanceof Error
                ? err.message
                : 'Не удалось связаться с сервером панели.'
            );
          }
        }}
        onAuthRefresh={async () => {
          try {
            await refreshAuth();
          } catch (err) {
            setAuthError(
              err instanceof Error
                ? err.message
                : 'Не удалось обновить статус входа.'
            );
          }
        }}
        onLogout={auth.authenticated && auth.mustChangePassword ? handleLogout : undefined}
        onAuthenticated={async () => {
          const next = await refreshAuth();
          if (next.authenticated && !next.mustChangePassword) {
            await refreshCore(next.role);
          } else if (!next.authenticated) {
            throw new Error('Не удалось подтвердить сессию. Попробуйте войти ещё раз.');
          }
        }}
      />
    );
  }

  const role = auth.role || 'admin';
  const pendingChanges = Boolean(configPreview?.pendingChanges);
  const allowedProtocols: ProtocolType[] = auth.limits?.allowedProtocols || ['vless-reality'];
  const isWide = !searchOpen && ['config', 'logs', 'vps', 'analytics', 'automation'].includes(active);

  return (
    <>
      {notices.length > 0 && (
        <div className="liquid-toast-stack" role="status" aria-live="polite">
          {notices.map((n) => (
            <div key={n.id} className="glass strong liquid-toast">
              <span className={`liquid-check ${n.type === 'error' ? 'off' : ''}`}>
                {n.type === 'error' ? '!' : '✓'}
              </span>
              <span className="min-w-0 flex-1 text-[13px]">{n.msg}</span>
            </div>
          ))}
        </div>
      )}

      <main className={`liquid-app ${isWide ? 'wide' : ''}`}>
        {searchOpen && (
          <Suspense fallback={<ViewSkeletonFallback />}>
            <QuickSearchView
              users={users}
              servers={servers}
              admins={admins}
              role={role}
              darkMode={darkMode}
              onToggleTheme={() => setDarkMode((d) => !d)}
              onNavigate={navigate}
              onBack={() => setSearchOpen(false)}
              onPickUser={openUserDetail}
              onPickServer={openServerDetail}
              onPickAdmin={openAdminDetail}
            />
          </Suspense>
        )}
        <Suspense fallback={<ViewSkeletonFallback />}>
            {active === 'dashboard' && (
              <DashboardView
                data={dashboard}
                expiringSoonCount={expiringSoonCount}
                loading={loading}
                syncing={syncing}
                adminUsername={auth.adminUsername}
                onSyncStats={handleSyncStats}
                onNavigate={(sec) => {
                  if (['backups', 'config', 'logs', 'audit', 'vps', 'plans', 'analytics', 'notifications', 'automation', 'branding'].includes(sec)) {
                    openSystemDetail(sec);
                  } else {
                    navigate(sec);
                  }
                }}
                onOpenSearch={() => setSearchOpen(true)}
                onOpenUser={openUserDetail}
                onOpenServer={openServerDetail}
                onOpenExpiringUsers={openExpiringUsers}
                onQuickRenewUser={async (userId) => {
                  try {
                    const res = await api.bulkUsers({
                      userIds: [userId],
                      action: 'extend_expiry',
                      days: 30,
                    });
                    if (res.updatedCount > 0) {
                      notify('Срок подписки продлён на 30 дней.');
                      await refreshCore();
                    } else {
                      notify('Не удалось продлить подписку.', 'error');
                    }
                  } catch (err) {
                    notify(err instanceof Error ? err.message : 'Ошибка продления.', 'error');
                  }
                }}
              />
            )}

            {active === 'users' && (
              <UsersView
                users={users}
                servers={servers}
                squads={squads}
                allowedProtocols={allowedProtocols}
                loading={loading}
                initialUserId={pendingUserId}
                initialFilter={pendingUserFilter}
                onConsumeInitial={clearPendingUser}
                onOpenSearch={() => setSearchOpen(true)}
                onRefresh={() => refreshCore()}
                onNotify={notify}
                welcomeMessageTemplate={settings?.welcomeMessageTemplate}
                driveLinks={driveLinks}
                driveConfigured={driveConfigured}
                onRefreshDriveLinks={refreshDriveLinks}
              />
            )}

            {active === 'servers' && (
              <ServersView
                servers={servers}
                role={role}
                canImportNodes={role === 'owner' || Boolean(auth.permissions?.canImportNodes)}
                canSyncServers={role === 'owner' || Boolean(auth.permissions?.canSyncServers)}
                hideUnreachableInSub={Boolean(settings?.hideUnreachableInSub)}
                onToggleHideUnreachable={
                  role === 'owner'
                    ? async (next) => {
                        await handleSaveSettings({ hideUnreachableInSub: next });
                      }
                    : undefined
                }
                initialServerId={pendingServerId}
                onConsumeInitial={clearPendingServer}
                onRefresh={() => refreshCore()}
                onNotify={notify}
                driveLinks={driveLinks}
                driveConfigured={driveConfigured}
                onRefreshDriveLinks={refreshDriveLinks}
              />
            )}

            {active === 'admins' && role === 'owner' && (
              <AdminsView
                admins={admins}
                servers={servers}
                squads={squads}
                subscriptions={subscriptions}
                initialAdminId={pendingAdminId}
                onConsumeInitial={clearPendingAdmin}
                onRefresh={() => refreshCore()}
                onNotify={notify}
              />
            )}

            {((active === 'admins' && role !== 'owner') || active === 'subscriptions') && (
              <SubscriptionsView
                subscriptions={subscriptions}
                onRefresh={() => refreshCore()}
                onNotify={notify}
                onBack={
                  active === 'subscriptions'
                    ? systemSubView
                      ? backToSystemHub
                      : () => navigate('dashboard')
                    : undefined
                }
                driveLinks={driveLinks}
                driveConfigured={driveConfigured}
                onRefreshDriveLinks={refreshDriveLinks}
              />
            )}

            {active === 'drive' && (
              <DriveHubView
                role={role}
                users={users}
                servers={servers}
                driveLinks={driveLinks}
                driveConfigured={driveConfigured}
                driveFolderName={driveFolderName}
                onRefreshDriveStatus={refreshDriveStatus}
                onRefreshDriveLinks={refreshDriveLinks}
                onNotify={notify}
                onBack={backToSystemHub}
              />
            )}

            {active === 'settings' && !systemSubView && (
              <SystemHubView
                role={role}
                adminUsername={auth.adminUsername}
                envManaged={auth.envManaged}
                pendingChanges={pendingChanges}
                backupCount={dashboard?.backups?.count}
                backupRetention={dashboard?.backups?.retention}
                darkMode={darkMode}
                onToggleTheme={() => setDarkMode((d) => !d)}
                onNavigate={openSystemDetail}
                onNotify={notify}
                onLogout={handleLogout}
                driveLinksCount={driveLinks.length}
              />
            )}

            {active === 'settings' && systemSubView && role === 'owner' && (
              <SettingsView
                settings={settings}
                loading={loading}
                onSave={handleSaveSettings}
                onGenerateKeys={handleGenerateKeys}
                onBack={backToSystemHub}
              />
            )}

            {active === 'backups' && role === 'owner' && (
              <BackupsView
                onRefreshCore={() => refreshCore()}
                onNotify={notify}
                onBack={backToSystemHub}
              />
            )}

            {active === 'config' && (
              <ConfigView
                preview={configPreview}
                servers={servers}
                settings={settings}
                canEditRouting={role === 'owner'}
                selectedServerId={selectedConfigServerId}
                onSelectServer={setSelectedConfigServerId}
                loading={loading}
                applying={applying}
                onApply={handleApplyConfig}
                onRollback={handleRollbackConfig}
                onSaveSettings={handleSaveSettings}
                onNotify={notify}
                onBack={backToSystemHub}
              />
            )}

            {active === 'logs' && (
              <LogsView isOwner={role === 'owner'} onNotify={notify} onBack={backToSystemHub} />
            )}

            {active === 'audit' && (
              <AuditLogView isOwner={role === 'owner'} onNotify={notify} onBack={backToSystemHub} />
            )}

            {active === 'vps' && role === 'owner' && (
              <VpsDeployView onNotify={notify} onBack={backToSystemHub} />
            )}

            {active === 'plans' && (
              <PlansInvitesView
                servers={servers}
                allowedProtocols={allowedProtocols}
                canManagePlans={role === 'owner' || Boolean(auth.permissions?.canManageSquads)}
                canManageInvites={role === 'owner' || Boolean(auth.permissions?.canManageSubscriptions)}
                welcomeMessageTemplate={settings?.welcomeMessageTemplate}
                onRefreshCore={() => refreshCore()}
                onNotify={notify}
                onBack={backToSystemHub}
                driveLinks={driveLinks}
                driveConfigured={driveConfigured}
                onRefreshDriveLinks={refreshDriveLinks}
              />
            )}

            {active === 'analytics' && (
              <AnalyticsView onNotify={notify} onBack={backToSystemHub} />
            )}

            {active === 'notifications' && (
              <NotificationsView
                isOwner={role === 'owner'}
                onNotify={notify}
                onBack={backToSystemHub}
              />
            )}

            {active === 'automation' && (
              <AutomationView
                settings={settings}
                isOwner={role === 'owner'}
                onSaveSettings={handleSaveSettings}
                onNotify={notify}
                onBack={backToSystemHub}
              />
            )}

            {active === 'branding' && role === 'owner' && (
              <BrandingView
                settings={settings}
                onSaveSettings={async (payload) => {
                  await handleSaveSettings(payload);
                  setAccentPreview(null);
                }}
                onPreviewAccent={setAccentPreview}
                onNotify={notify}
                onBack={backToSystemHub}
              />
            )}
        </Suspense>
      </main>

      <Sidebar active={active} onSelect={navigate} />

      <button
        type="button"
        onClick={() => setChatOpen(true)}
        className="fixed bottom-24 right-4 z-40 flex h-12 w-12 items-center justify-center rounded-full bg-[var(--accent)] text-[var(--accent-ink)] shadow-lg transition-transform hover:scale-105 active:scale-95 md:bottom-6 md:right-6"
        aria-label="Открыть бот-ассистент"
        title="Бот-ассистент панели"
      >
        <Bot className="h-5 w-5" strokeWidth={2.2} />
      </button>

      {chatOpen && (
        <Suspense fallback={null}>
          <CommandChatSheet
            open={chatOpen}
            onClose={() => setChatOpen(false)}
            users={users}
            servers={servers}
            allowedProtocols={allowedProtocols}
            driveConfigured={driveConfigured}
            onRefresh={() => refreshCore()}
            onRefreshDriveLinks={refreshDriveLinks}
            onNotify={notify}
          />
        </Suspense>
      )}

      <Sheet
        open={shortcutsOpen}
        onClose={() => setShortcutsOpen(false)}
        center
        title="Горячие клавиши"
        description="Быстрое управление панелью с клавиатуры."
      >
        <div className="glass small divide-y divide-[var(--hairline)] overflow-hidden text-[13px]">
          {[
            ['Ctrl / ⌘ + K', 'Быстрый поиск по людям, серверам и админам'],
            ['1 или G', 'Обзор'],
            ['2 или U', 'Люди (пользователи)'],
            ['3 или S', 'Серверы'],
            ['4', 'Доступ и подписки'],
            ['5', 'Система'],
            ['A', 'Аналитика и графики'],
            ['?', 'Открыть или закрыть эту подсказку'],
            ['Esc', 'Закрыть окно'],
          ].map(([combo, label]) => (
            <div key={combo} className="flex items-center justify-between gap-3 px-3.5 py-2.5">
              <span className="liquid-muted">{label}</span>
              <kbd className="rounded-lg border border-[var(--edge-soft)] bg-[var(--field-bg)] px-2 py-0.5 font-mono text-[11px] font-semibold">
                {combo}
              </kbd>
            </div>
          ))}
        </div>
      </Sheet>
    </>
  );
}
