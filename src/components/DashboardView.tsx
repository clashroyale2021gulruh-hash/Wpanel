import { useEffect, useRef, useState } from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  AlertCircle,
  BarChart3,
  Bell,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Gift,
  Link2,
  Palette,
  RefreshCw,
  Search,
  Sparkles,
  Zap,
} from 'lucide-react';
import { api } from '../api';
import type { DashboardData, LinkDiagnosticReport, NavSection } from '../types';
import { ChangelogV15Sheet } from './ChangelogV15Sheet';
import { Sheet, Skeleton } from './ui';
import {
  formatBytes,
  formatRelativeTime,
  formatShortTime,
  formatUptime,
  getHealthLabel,
  getInitials,
  getMetricsSourceLabel,
  getStatusLabel,
} from '../utils';

function useCountUp(target: number, durationMs = 650): number {
  const [value, setValue] = useState(target);
  const currentRef = useRef(target);

  useEffect(() => {
    const start = currentRef.current;
    if (
      start === target ||
      typeof window === 'undefined' ||
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    ) {
      currentRef.current = target;
      setValue(target);
      return;
    }
    const t0 = performance.now();
    let raf = 0;
    const step = (now: number) => {
      const p = Math.min(1, (now - t0) / durationMs);
      const eased = 1 - Math.pow(1 - p, 3);
      const next = Math.round(start + (target - start) * eased);
      currentRef.current = next;
      setValue(next);
      if (p < 1) raf = requestAnimationFrame(step);
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [target, durationMs]);

  return value;
}

interface DashboardViewProps {
  data: DashboardData | null;
  expiringSoonCount: number;
  loading: boolean;
  syncing: boolean;
  adminUsername: string;
  onSyncStats: () => void;
  onNavigate: (section: NavSection) => void;
  onOpenSearch: () => void;
  onOpenUser: (userId: string) => void;
  onOpenServer: (serverId: string) => void;
  onOpenExpiringUsers: () => void;
  onQuickRenewUser?: (userId: string) => Promise<void>;
}

export function DashboardView({
  data,
  expiringSoonCount,
  loading,
  syncing,
  adminUsername,
  onSyncStats,
  onNavigate,
  onOpenSearch,
  onOpenUser,
  onOpenServer,
  onOpenExpiringUsers,
  onQuickRenewUser,
}: DashboardViewProps) {
  const [usersTab, setUsersTab] = useState<'recent' | 'top' | 'expiring'>('recent');
  const [diagOpen, setDiagOpen] = useState(false);
  const [diagLoading, setDiagLoading] = useState(false);
  const [diagError, setDiagError] = useState<string | null>(null);
  const [diagReport, setDiagReport] = useState<LinkDiagnosticReport | null>(null);
  const [diagCopied, setDiagCopied] = useState<string | null>(null);
  const [v15Open, setV15Open] = useState(false);
  const [checklistDismissed, setChecklistDismissed] = useState<boolean>(() => {
    try {
      return localStorage.getItem('v15-checklist-dismissed') === '1';
    } catch {
      return false;
    }
  });
  const [autoRefresh, setAutoRefresh] = useState<boolean>(() => {
    try {
      return localStorage.getItem('dash-auto-refresh') === '1';
    } catch {
      return false;
    }
  });
  const [renewBusyId, setRenewBusyId] = useState<string | null>(null);
  const activeCount = useCountUp(data?.users.active ?? 0);
  const onlineCount = useCountUp(data?.users.onlineNow ?? 0);
  const healthyServers = useCountUp(data?.servers.healthy ?? 0);
  const expiringCount = useCountUp(expiringSoonCount);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = window.setInterval(() => {
      if (document.visibilityState === 'visible') onSyncStats();
    }, 30000);
    return () => window.clearInterval(id);
  }, [autoRefresh, onSyncStats]);

  const toggleAutoRefresh = () => {
    setAutoRefresh((prev) => {
      const next = !prev;
      try {
        localStorage.setItem('dash-auto-refresh', next ? '1' : '0');
      } catch {
        // ignore storage errors
      }
      return next;
    });
  };

  useEffect(() => {
    if (!diagOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDiagOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [diagOpen]);

  const runDiagnostics = async () => {
    setDiagOpen(true);
    setDiagLoading(true);
    setDiagError(null);
    try {
      const report = await api.runLinkDiagnostics();
      setDiagReport(report);
    } catch (err) {
      setDiagError(err instanceof Error ? err.message : 'Не удалось выполнить проверку ссылок.');
    } finally {
      setDiagLoading(false);
    }
  };

  const copyDiagUrl = async (id: string, url: string) => {
    try {
      await navigator.clipboard.writeText(url);
      setDiagCopied(id);
      setTimeout(() => setDiagCopied(null), 1600);
    } catch {
      // ignore clipboard errors
    }
  };

  if (loading && !data) {
    return (
      <div className="space-y-3.5">
        <Skeleton className="h-32 w-full rounded-[26px]" />
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <Skeleton key={i} className="h-24 w-full rounded-[18px]" />
          ))}
        </div>
        <Skeleton className="h-60 w-full rounded-[26px]" />
      </div>
    );
  }

  if (!data) return null;

  const { system, users, traffic, servers, driveSync, backups, protocols, xray, recentUsers, recentAudits } = data;
  const totalQuotaGb = servers.list.reduce((acc, s) => acc + (s.maxMonthlyTrafficGb || 0), 0);
  const totalMonthlyBytes = servers.list.reduce((acc, s) => acc + (s.monthlyUsedBytes || 0), 0);
  const quotaPct =
    totalQuotaGb > 0
      ? Math.min(100, (totalMonthlyBytes / (totalQuotaGb * 1024 ** 3)) * 100)
      : Math.min(100, Math.max(4, system.ramPercent));
  const currentMonth = new Date().toLocaleDateString('ru-RU', { month: 'long' });
  const monthLabel = currentMonth.charAt(0).toUpperCase() + currentMonth.slice(1);

  return (
    <div className="liquid-screen space-y-3.5">
      {/* Topbar */}
      <div className="liquid-topbar">
        <div>
          <div className="liquid-muted">Сегодня · аптайм {formatUptime(system.uptimeSeconds)}</div>
          <h1 className="liquid-title">Обзор</h1>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={toggleAutoRefresh}
            className={`liquid-chip cursor-pointer ${autoRefresh ? 'on' : ''}`}
            title="Автообновление метрик каждые 30 секунд"
          >
            <RefreshCw className={`mr-1 inline h-3 w-3 ${autoRefresh && syncing ? 'animate-spin' : ''}`} />
            {autoRefresh ? 'Live 30с' : 'Авто'}
          </button>
          <button
            type="button"
            onClick={() => setV15Open(true)}
            className="liquid-chip on"
            title="Что нового в 2.0"
          >
            <Sparkles className="mr-1 inline h-3 w-3" />
            v2.0
          </button>
          <button
            type="button"
            onClick={onOpenSearch}
            className="liquid-btn ghost sm"
            aria-label="Поиск"
            title="Поиск по людям, серверам и админам"
          >
            <Search className="h-4 w-4" />
          </button>
          <button
            type="button"
            onClick={() => onNavigate('settings')}
            className="liquid-avatar"
            title="Открыть меню системы"
          >
            {getInitials(adminUsername)}
          </button>
        </div>
      </div>

      {/* v1.5 Mega Quick launch row */}
      <div className="flex gap-2 overflow-x-auto pb-0.5">
        <button
          type="button"
          onClick={() => onNavigate('plans')}
          className="liquid-chip whitespace-nowrap"
        >
          <Gift className="mr-1.5 inline h-3.5 w-3.5" />
          Тарифы
        </button>
        <button
          type="button"
          onClick={() => onNavigate('analytics')}
          className="liquid-chip whitespace-nowrap"
        >
          <BarChart3 className="mr-1.5 inline h-3.5 w-3.5" />
          Аналитика
        </button>
        <button
          type="button"
          onClick={() => onNavigate('notifications')}
          className="liquid-chip whitespace-nowrap"
        >
          <Bell className="mr-1.5 inline h-3.5 w-3.5" />
          Вебхуки
        </button>
        <button
          type="button"
          onClick={() => onNavigate('automation')}
          className="liquid-chip whitespace-nowrap"
        >
          <Zap className="mr-1.5 inline h-3.5 w-3.5" />
          Автоматизация
        </button>
        <button
          type="button"
          onClick={() => onNavigate('branding')}
          className="liquid-chip whitespace-nowrap"
        >
          <Palette className="mr-1.5 inline h-3.5 w-3.5" />
          Брендинг
        </button>
        <a
          href="/status"
          target="_blank"
          rel="noopener noreferrer"
          className="liquid-chip whitespace-nowrap"
        >
          <ExternalLink className="mr-1.5 inline h-3.5 w-3.5" />
          Статус
        </a>
        <button
          type="button"
          onClick={() => onNavigate('drive')}
          className={`liquid-chip whitespace-nowrap tabular-nums ${
            driveSync && driveSync.failed > 0 ? 'text-rose-400' : ''
          }`}
          title="Статус автосинхронизации Google Drive"
        >
          Drive{driveSync ? `: ${driveSync.synced}/${driveSync.total}` : ''}
          {driveSync && driveSync.pending > 0 ? ` · ${driveSync.pending} в оч.` : ''}
          {driveSync && driveSync.failed > 0 ? ` · ${driveSync.failed} ош.` : ''}
        </button>
      </div>

      <ChangelogV15Sheet
        open={v15Open}
        onClose={() => setV15Open(false)}
        onOpenPlans={() => onNavigate('plans')}
        onOpenAnalytics={() => onNavigate('analytics')}
        onOpenNotifications={() => onNavigate('notifications')}
        onOpenAutomation={() => onNavigate('automation')}
        onOpenBranding={() => onNavigate('branding')}
      />

      {/* Smart Onboarding Checklist (auto-hides once complete or dismissed) */}
      {!checklistDismissed && (servers.total === 0 || users.total === 0) && (
        <div className="glass p-[18px] space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h2 className="liquid-section-title">Быстрый старт</h2>
              <p className="liquid-muted text-[12px]">
                Запустите панель за пару минут — отмечено автоматически по реальным данным.
              </p>
            </div>
            <button
              type="button"
              className="liquid-chip cursor-pointer"
              onClick={() => {
                setChecklistDismissed(true);
                try {
                  localStorage.setItem('v15-checklist-dismissed', '1');
                } catch {
                  // ignore storage errors
                }
              }}
            >
              Скрыть
            </button>
          </div>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {[
              {
                done: servers.total > 0,
                label: 'Добавить первый сервер или URI',
                target: 'servers' as NavSection,
              },
              {
                done: users.total > 0,
                label: 'Создать первого клиента или импорт CSV',
                target: 'users' as NavSection,
              },
              {
                done: false,
                label: 'Создать тариф или промокод /redeem',
                target: 'plans' as NavSection,
              },
              {
                done: false,
                label: 'Подключить Telegram / Discord вебхук',
                target: 'notifications' as NavSection,
              },
            ].map((step) => (
              <button
                key={step.label}
                type="button"
                onClick={() => onNavigate(step.target)}
                className="glass small flex items-center gap-2.5 px-3.5 py-2.5 text-left text-[13px] transition-transform active:scale-[0.98]"
              >
                <span className={`liquid-check shrink-0 ${step.done ? '' : 'opacity-40'}`}>
                  {step.done ? '✓' : '·'}
                </span>
                <span className={step.done ? 'line-through opacity-70' : 'font-medium'}>
                  {step.label}
                </span>
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Hero traffic meter card */}
      <div className="glass p-[18px]">
        <div className="flex items-start justify-between gap-3">
          <div>
            <div className="liquid-muted">
              {totalQuotaGb > 0 ? 'Трафик за месяц' : 'Всего трафика'}
            </div>
            <div className="liquid-num mt-1 text-[30px] leading-tight">
              {formatBytes(totalQuotaGb > 0 ? totalMonthlyBytes : traffic.totalBytes)}{' '}
              {totalQuotaGb > 0 && (
                <span className="liquid-muted text-[15px] font-normal">
                  из {totalQuotaGb.toLocaleString('ru-RU')} ГБ
                </span>
              )}
            </div>
            <div className="liquid-dim mt-1 tabular-nums">
              CPU {system.cpuPercent.toFixed(0)}% · RAM {system.ramPercent.toFixed(0)}%
              {system.diskPercent !== null ? ` · диск ${system.diskPercent.toFixed(0)}%` : ''} · load{' '}
              {system.loadAvg1m.toFixed(2)}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {(() => {
              const serverPts = servers.total > 0 ? Math.round((servers.healthy / servers.total) * 40) : 0;
              const userPts = users.total > 0 ? Math.round((users.active / users.total) * 25) : 25;
              const syncPts = xray.pendingChanges ? 0 : 20;
              const backupPts = (backups?.count ?? 0) > 0 ? 15 : 0;
              const score = Math.min(100, serverPts + userPts + syncPts + backupPts);
              const label = score >= 85 ? 'Отлично' : score >= 60 ? 'Норма' : 'Внимание';
              return (
                <span
                  className={`liquid-chip tabular-nums ${score >= 85 ? 'on' : ''}`}
                  title={`Серверы: ${serverPts}/40 · Клиенты: ${userPts}/25 · Синк Xray: ${syncPts}/20 · Копии: ${backupPts}/15`}
                >
                  Индекс: {score}% · {label}
                </span>
              );
            })()}
            <span className="liquid-chip">{monthLabel}</span>
          </div>
        </div>
        <div className="liquid-meter mt-3">
          <i style={{ width: `${Math.max(2, quotaPct)}%` }} />
        </div>
      </div>

      {/* 4 stat tiles with count-up */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <button
          type="button"
          onClick={() => onNavigate('users')}
          className="glass small p-4 text-left transition-transform active:scale-[0.98]"
        >
          <div className="liquid-muted text-[13px]">Пользователи</div>
          <div className="liquid-num mt-1.5 text-[26px]">{activeCount}</div>
          <div className="liquid-dim mt-0.5 tabular-nums">из {users.total}</div>
        </button>
        <button
          type="button"
          onClick={() => onNavigate('users')}
          className="glass small p-4 text-left transition-transform active:scale-[0.98]"
        >
          <div className="liquid-muted text-[13px]">Онлайн сейчас</div>
          <div className="liquid-num mt-1.5 text-[26px]">{onlineCount}</div>
          <div className="liquid-dim mt-0.5 tabular-nums">{users.disabled} откл.</div>
        </button>
        <button
          type="button"
          onClick={() => onNavigate('servers')}
          className="glass small p-4 text-left transition-transform active:scale-[0.98]"
        >
          <div className="liquid-muted text-[13px]">Серверы</div>
          <div className="liquid-num mt-1.5 text-[26px]">{healthyServers}</div>
          <div className="liquid-dim mt-0.5 tabular-nums">
            из {servers.total} в сети
            {(servers.autoDisabled ?? 0) > 0 && (
              <span className="text-rose-400"> · {servers.autoDisabled} автооткл.</span>
            )}
          </div>
        </button>
        <button
          type="button"
          onClick={onOpenExpiringUsers}
          className="glass small p-4 text-left transition-transform active:scale-[0.98]"
        >
          <div className="liquid-muted text-[13px]">Истекают за 7 дн.</div>
          <div className="liquid-num mt-1.5 text-[26px]">{expiringCount}</div>
          <div className="liquid-dim mt-0.5 tabular-nums">{users.expired} истекли</div>
        </button>
      </div>

      {/* Servers list */}
      <div className="glass p-[18px]">
        <div className="mb-2.5 flex items-center justify-between gap-2">
          <h2 className="liquid-section-title">Серверы</h2>
          <button type="button" onClick={() => onNavigate('servers')} className="liquid-chip">
            Все ({servers.total})
          </button>
        </div>
        {servers.list.length === 0 ? (
          <div className="liquid-muted py-5 text-center text-[13px]">
            Серверов пока нет.{' '}
            <button type="button" onClick={() => onNavigate('servers')} className="underline text-[var(--accent)]">
              Добавить первый сервер
            </button>
          </div>
        ) : (
          <div className="liquid-list px-0">
            {servers.list.map((s) => {
              const healthy = s.healthStatus === 'healthy';
              return (
                <div
                  key={s.id}
                  className="liquid-item tappable"
                  onClick={() => onOpenServer(s.id)}
                >
                  <span className={`liquid-dot ${healthy ? '' : 'off'}`} />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[15px] font-semibold">
                      {s.name}{' '}
                      <span className="liquid-dim font-mono text-[12px] font-normal">
                        {s.country}
                      </span>
                    </div>
                    <div className="liquid-muted truncate text-[13px] tabular-nums">
                      {s.xrayRunning ? 'Xray работает' : 'Xray остановлен'} ·{' '}
                      {s.cpuPercent !== null ? `CPU ${s.cpuPercent.toFixed(0)}%` : 'CPU —'} ·{' '}
                      {s.ramPercent !== null ? `RAM ${s.ramPercent.toFixed(0)}%` : 'RAM —'}
                      {typeof s.diskPercent === 'number' ? ` · диск ${s.diskPercent.toFixed(0)}%` : ''}
                      {typeof s.latencyMs === 'number' ? ` · ${s.latencyMs} мс` : ''} ·{' '}
                      {getMetricsSourceLabel(s.metricsSource)}
                      {(s.consecutiveFailures ?? 0) > 0 && (
                        <span className="text-amber-300"> · сбоев: {s.consecutiveFailures}</span>
                      )}
                      {s.autoDisabled && <span className="text-rose-400"> · автооткл.</span>}
                    </div>
                  </div>
                  <span className="liquid-status">
                    {s.autoDisabled ? 'Автооткл.' : getHealthLabel(s.healthStatus)}
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Protocols & Backups strip */}
      {(protocols || backups) && (
        <div className="glass p-[18px]">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              {protocols && (
                <>
                  <button type="button" onClick={() => onNavigate('servers')} className="liquid-chip">
                    VLESS: {protocols.vlessReality}
                  </button>
                  <button type="button" onClick={() => onNavigate('servers')} className="liquid-chip">
                    VMess: {protocols.vmess ?? 0}
                  </button>
                  <button type="button" onClick={() => onNavigate('servers')} className="liquid-chip">
                    Trojan: {protocols.trojan ?? 0}
                  </button>
                  <button type="button" onClick={() => onNavigate('servers')} className="liquid-chip">
                    SS-2022: {protocols.shadowsocks}
                  </button>
                  <button type="button" onClick={() => onNavigate('servers')} className="liquid-chip">
                    Hy2: {protocols.hysteria2}
                  </button>
                </>
              )}
              {backups && (
                <button
                  type="button"
                  onClick={() => onNavigate('backups')}
                  className="liquid-chip"
                >
                  Копии: {backups.count} / {backups.retention}
                </button>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <button type="button" onClick={runDiagnostics} className="liquid-chip">
                <Link2 className="h-3.5 w-3.5" />
                Проверка ссылок
              </button>
              <button type="button" onClick={() => onNavigate('vps')} className="liquid-chip on">
                Подключить VPS
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Traffic chart + runtime summary */}
      <div className="grid grid-cols-1 gap-3.5 md:grid-cols-3">
        <div className="glass p-[18px] md:col-span-2">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="liquid-section-title">Пропускная способность</h2>
              <p className="liquid-muted text-[13px]">
                Обновлено {formatRelativeTime(xray.statsLastSyncedAt)}
              </p>
            </div>
            <button
              type="button"
              onClick={onSyncStats}
              disabled={syncing}
              className="liquid-btn ghost sm"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${syncing ? 'animate-spin' : ''}`} />
              {syncing ? 'Синхронизация…' : 'Обновить'}
            </button>
          </div>
          <div className="h-52 w-full">
            {traffic.series.length === 0 ? (
              <div className="flex h-full items-center justify-center rounded-[18px] border border-dashed border-white/10 px-4 text-center text-[13px] liquid-muted">
                Данных о трафике пока нет — они появятся после подключения реального сервера Xray.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={traffic.series} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                  <defs>
                    <linearGradient id="mintDl" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="var(--accent)" stopOpacity={0.38} />
                      <stop offset="95%" stopColor="var(--accent)" stopOpacity={0.02} />
                    </linearGradient>
                    <linearGradient id="mintUl" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#eef2f6" stopOpacity={0.22} />
                      <stop offset="95%" stopColor="#eef2f6" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.08)" vertical={false} />
                  <XAxis dataKey="time" stroke="rgba(238,242,246,0.42)" fontSize={11} tickLine={false} axisLine={false} />
                  <YAxis stroke="rgba(238,242,246,0.42)" fontSize={11} tickLine={false} axisLine={false} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'rgba(12,15,19,0.9)',
                      borderColor: 'rgba(255,255,255,0.18)',
                      borderRadius: '14px',
                      fontSize: '12px',
                      color: '#eef2f6',
                      backdropFilter: 'blur(16px)',
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="downloadMb"
                    name="Скачивание (МБ)"
                    stroke="var(--accent)"
                    strokeWidth={2}
                    fillOpacity={1}
                    fill="url(#mintDl)"
                  />
                  <Area
                    type="monotone"
                    dataKey="uploadMb"
                    name="Отдача (МБ)"
                    stroke="rgba(238,242,246,0.72)"
                    strokeWidth={1.6}
                    fillOpacity={1}
                    fill="url(#mintUl)"
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="glass flex flex-col justify-between p-[18px]">
          <div>
            <h2 className="liquid-section-title">Xray</h2>
            <p className="liquid-muted mt-0.5 text-[13px]">
              {xray.binaryAvailable ? 'Подключён локальный бинарник' : 'Режим предпросмотра'}
            </p>
            <div className="mt-4 space-y-2.5 text-[13px]">
              <div className="flex items-center justify-between gap-2">
                <span className="liquid-muted">Активны в конфиге</span>
                <span className="liquid-num">{xray.includedInConfig}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="liquid-muted">Статус конфига</span>
                <span className="liquid-status">
                  <span className={`liquid-dot ${xray.pendingChanges ? 'off' : ''}`} />
                  {xray.pendingChanges ? 'ждёт синка' : 'в синхроне'}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="liquid-muted">Применён</span>
                <span className="tabular-nums text-[var(--ink)]">{formatRelativeTime(xray.lastAppliedAt)}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="liquid-muted">Снимков конфига</span>
                <span className="liquid-num">{xray.backupCount}</span>
              </div>
            </div>
          </div>

          <div className="mt-4 flex flex-col gap-2">
            {xray.pendingChanges && (
              <button
                type="button"
                onClick={() => onNavigate('config')}
                className="liquid-btn sm block"
              >
                Применить правки Xray
              </button>
            )}
            <button
              type="button"
              onClick={() => onNavigate('subscriptions')}
              className="liquid-btn ghost sm block"
            >
              Открыть подписки
            </button>
          </div>
        </div>
      </div>

      {/* Bottom split: Recent users & Recent actions */}
      <div className="grid grid-cols-1 gap-3.5 md:grid-cols-2">
        <div className="glass p-[18px]">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <div className="flex gap-1.5">
              <button
                type="button"
                onClick={() => setUsersTab('recent')}
                className={`liquid-chip ${usersTab === 'recent' ? 'on' : ''}`}
              >
                Недавно
              </button>
              <button
                type="button"
                onClick={() => setUsersTab('top')}
                className={`liquid-chip ${usersTab === 'top' ? 'on' : ''}`}
              >
                Топ трафика
              </button>
              <button
                type="button"
                onClick={() => setUsersTab('expiring')}
                className={`liquid-chip ${usersTab === 'expiring' ? 'on' : ''}`}
              >
                Истекают{expiringSoonCount > 0 ? ` (${expiringSoonCount})` : ''}
              </button>
            </div>
            <button type="button" onClick={() => onNavigate('users')} className="liquid-chip">
              Люди
            </button>
          </div>
          {(() => {
            const topUsers = [...recentUsers]
              .sort((a, b) => b.uploadBytes + b.downloadBytes - (a.uploadBytes + a.downloadBytes))
              .slice(0, 5);
            const nowMs = Date.now();
            const expiringUsers = [...recentUsers]
              .filter((u) => {
                if (!u.expiresAt) return false;
                const endMs = Date.parse(`${u.expiresAt}T23:59:59Z`);
                return Number.isFinite(endMs) && endMs >= nowMs && endMs - nowMs <= 7 * 86400 * 1000;
              })
              .sort((a, b) => Date.parse(`${a.expiresAt}T00:00:00Z`) - Date.parse(`${b.expiresAt}T00:00:00Z`))
              .slice(0, 5);
            const maxBytes = Math.max(
              1,
              topUsers.length > 0 ? topUsers[0].uploadBytes + topUsers[0].downloadBytes : 1
            );
            const list =
              usersTab === 'top'
                ? topUsers
                : usersTab === 'expiring'
                  ? expiringUsers
                  : recentUsers.slice(0, 5);
            return list.length === 0 ? (
              <div className="liquid-muted py-5 text-center text-[13px]">
                {usersTab === 'expiring' ? 'Нет истекающих в ближайшие 7 дней.' : 'Клиентов пока нет.'}
              </div>
            ) : (
              <div className="liquid-list px-0">
                {list.map((u) => {
                  const used = u.uploadBytes + u.downloadBytes;
                  const pct = Math.min(100, Math.max(2, (used / maxBytes) * 100));
                  return (
                    <div key={u.id} className="liquid-item tappable" onClick={() => onOpenUser(u.id)}>
                      <div className="liquid-avatar sm">{getInitials(u.name)}</div>
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-[15px] font-semibold">{u.name}</div>
                        <div className="liquid-muted truncate text-[13px] tabular-nums">
                          {formatBytes(used)} · {formatRelativeTime(u.lastSeenAt)}
                        </div>
                        {usersTab === 'top' && (
                          <div className="liquid-meter mt-1.5">
                            <i style={{ width: `${pct}%` }} />
                          </div>
                        )}
                      </div>
                      {usersTab === 'expiring' && onQuickRenewUser ? (
                        <button
                          type="button"
                          disabled={renewBusyId === u.id}
                          onClick={async (e) => {
                            e.stopPropagation();
                            setRenewBusyId(u.id);
                            try {
                              await onQuickRenewUser(u.id);
                            } finally {
                              setRenewBusyId(null);
                            }
                          }}
                          className="liquid-chip on cursor-pointer shrink-0"
                          title="Продлить на 30 дней"
                        >
                          {renewBusyId === u.id ? '…' : '+30д'}
                        </button>
                      ) : (
                        <span className="liquid-status">
                          <span className={`liquid-dot ${u.status === 'active' ? '' : 'off'}`} />
                          {getStatusLabel(u.status)}
                        </span>
                      )}
                    </div>
                  );
                })}
              </div>
            );
          })()}
        </div>

        <div className="glass p-[18px]">
          <div className="mb-2 flex items-center justify-between">
            <h2 className="liquid-section-title">Последние действия</h2>
            <button type="button" onClick={() => onNavigate('audit')} className="liquid-chip">
              Журнал
            </button>
          </div>
          <div className="liquid-list px-0">
            {recentAudits.slice(0, 5).map((entry) => (
              <div key={entry.id} className="liquid-item">
                <span className="liquid-dim w-12 shrink-0 font-mono text-[12px] tabular-nums">
                  {formatShortTime(entry.timestamp)}
                </span>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[14px] font-medium">
                    {entry.actor} · {entry.action}
                  </div>
                  <div className="liquid-muted truncate text-[12px]">{entry.detail}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <Sheet
        open={diagOpen}
        onClose={() => setDiagOpen(false)}
        wide
        title="Проверка ссылок и узлов"
        description={
          diagReport
            ? `${diagReport.okCount} из ${diagReport.totalChecks} проверок в норме · ${formatRelativeTime(diagReport.checkedAt)}`
            : 'Проверяем подписки серверов, пользователей и реальные порты…'
        }
      >
        <div className="space-y-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            {diagReport ? (
              <div className="flex flex-wrap gap-2">
                <span className="liquid-chip on tabular-nums">
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  Норма: {diagReport.okCount}
                </span>
                <span className={`liquid-chip tabular-nums ${diagReport.warningCount > 0 ? '' : 'opacity-60'}`}>
                  <AlertCircle className="h-3.5 w-3.5" />
                  Предупреждений: {diagReport.warningCount}
                </span>
              </div>
            ) : <span />}
            <button
              type="button"
              disabled={diagLoading}
              onClick={runDiagnostics}
              className="liquid-chip"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${diagLoading ? 'animate-spin' : ''}`} />
              Повторить
            </button>
          </div>

          {diagLoading && !diagReport && <Skeleton className="h-40 w-full rounded-[18px]" />}

          {diagError && (
            <div className="glass small px-3.5 py-3 text-[13px]">
              <span className="liquid-dot off mr-2 align-middle" />
              {diagError}
            </div>
          )}

          {diagReport && (
            <div className="max-h-80 overflow-auto rounded-[16px] border border-[var(--edge-soft)] bg-[var(--field-bg)] divide-y divide-[var(--edge-soft)]">
              {diagReport.items.map((item) => (
                <div key={item.id} className="flex items-start justify-between gap-3 px-3.5 py-2.5">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`liquid-dot ${item.ok ? '' : 'off'}`} />
                      <span className="truncate text-[14px] font-semibold">{item.title}</span>
                      <span className="liquid-dim text-[12px] tabular-nums">
                        {item.statusText}
                        {typeof item.latencyMs === 'number' ? ` · ${item.latencyMs} мс` : ''}
                      </span>
                    </div>
                    {item.detail && (
                      <div className="liquid-muted mt-0.5 text-[12px]">{item.detail}</div>
                    )}
                    {item.url && (
                      <div className="liquid-dim mt-0.5 truncate font-mono text-[11px]">{item.url}</div>
                    )}
                  </div>
                  {item.url && (
                    <button
                      type="button"
                      onClick={() => copyDiagUrl(item.id, item.url)}
                      className="liquid-chip shrink-0"
                      title="Скопировать ссылку"
                    >
                      {diagCopied === item.id ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </Sheet>
    </div>
  );
}
