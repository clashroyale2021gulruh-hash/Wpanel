import { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowLeft, Copy, Download, RefreshCw } from 'lucide-react';
import { api } from '../api';
import type { AnalyticsSummary } from '../types';
import { downloadTextFile, formatBytes } from '../utils';

interface AnalyticsViewProps {
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  onBack: () => void;
}

const CHART_COLORS = ['var(--accent)', '#60A5FA', '#F59E0B', '#F87171', '#A78BFA', '#34D399', '#38BDF8'];

function csvCell(value: string | number | null | undefined): string {
  let text = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

export function AnalyticsView({ onNotify, onBack }: AnalyticsViewProps) {
  const [data, setData] = useState<AnalyticsSummary | null>(null);
  const [loading, setLoading] = useState(true);

  const load = async () => {
    setLoading(true);
    try {
      const res = await api.getAnalytics();
      setData(res);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось загрузить аналитику.', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleExportCsv = () => {
    if (!data) return;
    const rows = [
      ['section', 'label', 'value', 'extra'],
      ['summary', 'users_total', data.totals.users, ''],
      ['summary', 'users_active', data.totals.activeUsers, ''],
      ['summary', 'users_expiring_7d', data.totals.expiringSoon, ''],
      ['summary', 'traffic_total_bytes', data.totals.totalTrafficBytes, formatBytes(data.totals.totalTrafficBytes)],
      ['summary', 'servers_total', data.totals.servers, ''],
      ['summary', 'servers_healthy', data.totals.healthyServers, ''],
      ['summary', 'servers_auto_disabled', data.totals.autoDisabledServers ?? 0, ''],
      ['summary', 'avg_latency_ms', data.totals.avgLatencyMs ?? '', ''],
      ['summary', 'invites_redeemed', data.totals.invitesRedeemed, ''],
      ...(data.expiringBuckets
        ? [
            ['expiring_bucket', '3d', data.expiringBuckets.d3, ''],
            ['expiring_bucket', '7d', data.expiringBuckets.d7, ''],
            ['expiring_bucket', '30d', data.expiringBuckets.d30, ''],
          ]
        : []),
      ...(data.driveSync
        ? [
            ['drive_sync', 'total', data.driveSync.total, ''],
            ['drive_sync', 'synced', data.driveSync.synced, ''],
            ['drive_sync', 'pending', data.driveSync.pending, ''],
            ['drive_sync', 'failed', data.driveSync.failed, ''],
          ]
        : []),
      ...data.serversByProtocol.map((p) => ['protocol', p.protocol, p.count, '']),
      ...data.serversByCountry.map((c) => ['country', c.country, c.count, `healthy=${c.healthy}`]),
      ...data.topUsers.map((u) => ['top_user', u.name, u.usedBytes, u.status]),
    ];
    const csv = rows.map((r) => r.map(csvCell).join(',')).join('\n');
    downloadTextFile(`vpn-analytics-${new Date().toISOString().slice(0, 10)}.csv`, csv);
    onNotify('Отчёт аналитики сохранён в CSV.');
  };

  const handleCopySummary = async () => {
    if (!data) return;
    const lines = [
      `VPN Панель — сводка (${new Date(data.generatedAt).toLocaleDateString('ru-RU')})`,
      `• Клиенты: ${data.totals.activeUsers} актив. / ${data.totals.users} всего (истекают ≤7 дн.: ${data.totals.expiringSoon})`,
      `• Трафик: ${formatBytes(data.totals.totalTrafficBytes)}`,
      `• Серверы: ${data.totals.healthyServers} живых / ${data.totals.servers} всего (недост.: ${data.totals.unreachableServers}${data.totals.autoDisabledServers ? `, автооткл.: ${data.totals.autoDisabledServers}` : ''})`,
      ...(data.expiringBuckets
        ? [`• Истекают: 3 дн. — ${data.expiringBuckets.d3} · 7 дн. — ${data.expiringBuckets.d7} · 30 дн. — ${data.expiringBuckets.d30}`]
        : []),
      ...(data.driveSync
        ? [`• Google Drive: ${data.driveSync.synced} синхр. · ${data.driveSync.pending} в очереди · ${data.driveSync.failed} ошибок`]
        : []),
      `• Средний пинг: ${data.totals.avgLatencyMs !== null ? `${data.totals.avgLatencyMs} мс` : '—'}`,
      `• Промокоды: ${data.totals.invitesActive} актив. / ${data.totals.invitesRedeemed} активаций`,
    ];
    if (data.serversByCountry.length > 0) {
      lines.push(
        `• Топ стран: ${data.serversByCountry.slice(0, 5).map((c) => `${c.country} (${c.healthy}/${c.count})`).join(', ')}`
      );
    }
    if (data.fastestServers.length > 0) {
      const fast = data.fastestServers
        .filter((s) => s.latencyMs !== null)
        .slice(0, 3)
        .map((s) => `${s.name} ${s.latencyMs}мс`);
      if (fast.length > 0) lines.push(`• Быстрые узлы: ${fast.join(', ')}`);
    }
    try {
      await navigator.clipboard.writeText(lines.join('\n'));
      onNotify('Сводка скопирована для Telegram.');
    } catch {
      onNotify('Не удалось скопировать сводку.', 'error');
    }
  };

  return (
    <div className="liquid-screen space-y-4">
      <div className="liquid-topbar">
        <div className="flex items-center gap-2.5">
          <button type="button" onClick={onBack} className="liquid-btn ghost sm" aria-label="Назад">
            <ArrowLeft className="h-4 w-4" />
          </button>
          <div>
            <div className="liquid-muted">Реальные метрики базы и серверов</div>
            <h1 className="liquid-title">Аналитика</h1>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            disabled={loading}
            onClick={() => void load()}
            className="liquid-btn ghost sm"
            aria-label="Обновить"
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
          <button
            type="button"
            disabled={!data}
            onClick={() => void handleCopySummary()}
            className="liquid-btn ghost sm"
          >
            <Copy className="h-4 w-4" />
            Сводка
          </button>
          <button
            type="button"
            disabled={!data}
            onClick={handleExportCsv}
            className="liquid-btn sm"
          >
            <Download className="h-4 w-4" />
            CSV
          </button>
        </div>
      </div>

      {loading && !data ? (
        <div className="glass p-8 text-center text-[13px] liquid-muted">Загрузка отчёта…</div>
      ) : !data ? (
        <div className="glass p-8 text-center text-[13px] liquid-muted">Нет данных для отображения.</div>
      ) : (
        <>
          {/* Summary metrics */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="glass small p-4">
              <div className="liquid-muted text-[12px]">Активные клиенты</div>
              <div className="liquid-num mt-1 text-[24px]">{data.totals.activeUsers}</div>
              <div className="liquid-dim text-[11px]">
                из {data.totals.users} · {data.totals.expiringSoon} истекают
              </div>
            </div>
            <div className="glass small p-4">
              <div className="liquid-muted text-[12px]">Живые серверы</div>
              <div className="liquid-num mt-1 text-[24px]">{data.totals.healthyServers}</div>
              <div className="liquid-dim text-[11px] tabular-nums">
                из {data.totals.servers} · {data.totals.unreachableServers} недост.
                {(data.totals.autoDisabledServers ?? 0) > 0 && ` · ${data.totals.autoDisabledServers} автооткл.`}
              </div>
            </div>
            <div className="glass small p-4">
              <div className="liquid-muted text-[12px]">Средний пинг</div>
              <div className="liquid-num mt-1 text-[24px]">
                {data.totals.avgLatencyMs !== null ? `${data.totals.avgLatencyMs} мс` : '—'}
              </div>
              <div className="liquid-dim text-[11px]">по проверенным узлам</div>
            </div>
            <div className="glass small p-4">
              <div className="liquid-muted text-[12px]">Активаций кодов</div>
              <div className="liquid-num mt-1 text-[24px]">{data.totals.invitesRedeemed}</div>
              <div className="liquid-dim text-[11px] tabular-nums">
                {data.totals.invitesActive} акт. · {data.totals.plansCount} тарифов
              </div>
            </div>
          </div>

          {(data.expiringBuckets || data.driveSync) && (
            <div className="grid gap-3 md:grid-cols-2">
              {data.expiringBuckets && (
                <div className="glass small p-4 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="text-[14px] font-semibold">Истекающие подписки</div>
                    <div className="liquid-muted text-[12px]">Горизонт продления активных клиентов</div>
                  </div>
                  <div className="flex items-center gap-4 text-[13px] tabular-nums">
                    <div>
                      <span className="liquid-dim mr-1">3 дн.</span>
                      <span className="font-semibold text-rose-300">{data.expiringBuckets.d3}</span>
                    </div>
                    <div>
                      <span className="liquid-dim mr-1">7 дн.</span>
                      <span className="font-semibold text-amber-300">{data.expiringBuckets.d7}</span>
                    </div>
                    <div>
                      <span className="liquid-dim mr-1">30 дн.</span>
                      <span className="font-semibold">{data.expiringBuckets.d30}</span>
                    </div>
                  </div>
                </div>
              )}
              {data.driveSync && (
                <div className="glass small p-4 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="text-[14px] font-semibold">Синхронизация Google Drive</div>
                    <div className="liquid-muted text-[12px]">Всего ссылок: {data.driveSync.total}</div>
                  </div>
                  <div className="flex items-center gap-4 text-[13px] tabular-nums">
                    <div>
                      <span className="liquid-dim mr-1">Синхр.</span>
                      <span className="font-semibold text-emerald-300">{data.driveSync.synced}</span>
                    </div>
                    <div>
                      <span className="liquid-dim mr-1">Очередь</span>
                      <span className="font-semibold text-amber-300">{data.driveSync.pending}</span>
                    </div>
                    <div>
                      <span className="liquid-dim mr-1">Ошибки</span>
                      <span className={`font-semibold ${data.driveSync.failed > 0 ? 'text-rose-400' : ''}`}>
                        {data.driveSync.failed}
                      </span>
                    </div>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Charts grid */}
          <div className="grid gap-3 md:grid-cols-3">
            <div className="glass p-4 space-y-2">
              <div className="text-[15px] font-semibold">Статусы клиентов</div>
              {data.totals.users === 0 ? (
                <div className="liquid-muted py-10 text-center text-[13px]">Клиенты пока не добавлены.</div>
              ) : (
                <div className="h-[220px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={data.userStatuses.filter((s) => s.count > 0)}
                        dataKey="count"
                        nameKey="label"
                        innerRadius={52}
                        outerRadius={82}
                        paddingAngle={3}
                      >
                        {data.userStatuses
                          .filter((s) => s.count > 0)
                          .map((entry, idx) => (
                            <Cell key={entry.status} fill={CHART_COLORS[idx % CHART_COLORS.length]} />
                          ))}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          background: '#141920',
                          border: '1px solid rgba(255,255,255,0.16)',
                          borderRadius: '14px',
                          color: '#EEF2F6',
                        }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              )}
              <div className="flex flex-wrap gap-2">
                {data.userStatuses.map((s, idx) => (
                  <span key={s.status} className="liquid-chip">
                    <span
                      className="mr-1.5 inline-block h-2 w-2 rounded-full"
                      style={{ background: CHART_COLORS[idx % CHART_COLORS.length] }}
                    />
                    {s.label}: {s.count}
                  </span>
                ))}
              </div>
            </div>

            <div className="glass p-4 space-y-2">
              <div className="text-[15px] font-semibold">Здоровье узлов</div>
              {data.totals.servers === 0 ? (
                <div className="liquid-muted py-10 text-center text-[13px]">Серверы пока не добавлены.</div>
              ) : (
                <div className="h-[220px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={data.serverHealth.filter((s) => s.count > 0)}
                        dataKey="count"
                        nameKey="label"
                        innerRadius={52}
                        outerRadius={82}
                        paddingAngle={3}
                      >
                        {data.serverHealth
                          .filter((s) => s.count > 0)
                          .map((entry) => {
                            const color =
                              entry.status === 'healthy'
                                ? 'var(--accent)'
                                : entry.status === 'degraded'
                                  ? '#F59E0B'
                                  : entry.status === 'unreachable'
                                    ? '#F87171'
                                    : '#64748B';
                            return <Cell key={entry.status} fill={color} />;
                          })}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          background: '#141920',
                          border: '1px solid rgba(255,255,255,0.16)',
                          borderRadius: '14px',
                          color: '#EEF2F6',
                        }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              )}
              <div className="flex flex-wrap gap-2">
                {data.serverHealth.map((s) => {
                  const color =
                    s.status === 'healthy'
                      ? 'var(--accent)'
                      : s.status === 'degraded'
                        ? '#F59E0B'
                        : s.status === 'unreachable'
                          ? '#F87171'
                          : '#64748B';
                  return (
                    <span key={s.status} className="liquid-chip">
                      <span
                        className="mr-1.5 inline-block h-2 w-2 rounded-full"
                        style={{ background: color }}
                      />
                      {s.label}: {s.count}
                    </span>
                  );
                })}
              </div>
            </div>

            <div className="glass p-4 space-y-2">
              <div className="text-[15px] font-semibold">Серверы по протоколам</div>
              {data.serversByProtocol.length === 0 ? (
                <div className="liquid-muted py-10 text-center text-[13px]">Серверы пока не добавлены.</div>
              ) : (
                <div className="h-[240px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={data.serversByProtocol} margin={{ top: 8, right: 8, left: -20, bottom: 8 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.08)" />
                      <XAxis dataKey="protocol" tick={{ fill: '#9aa4b2', fontSize: 11 }} />
                      <YAxis allowDecimals={false} tick={{ fill: '#9aa4b2', fontSize: 11 }} />
                      <Tooltip
                        contentStyle={{
                          background: '#141920',
                          border: '1px solid rgba(255,255,255,0.16)',
                          borderRadius: '14px',
                          color: '#EEF2F6',
                        }}
                      />
                      <Bar dataKey="count" name="Узлов" fill="var(--accent)" radius={[8, 8, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </div>

          {/* Countries & ping ranking */}
          <div className="grid gap-3 md:grid-cols-2">
            <div className="glass p-4 space-y-2.5">
              <div className="text-[15px] font-semibold">Топ стран</div>
              {data.serversByCountry.length === 0 ? (
                <div className="liquid-muted py-6 text-center text-[13px]">Нет серверов.</div>
              ) : (
                <div className="space-y-2">
                  {data.serversByCountry.map((c) => {
                    const pct = Math.max(8, Math.round((c.count / Math.max(1, data.totals.servers)) * 100));
                    return (
                      <div key={c.country} className="space-y-1">
                        <div className="flex justify-between text-[13px]">
                          <span className="font-semibold">{c.country}</span>
                          <span className="liquid-muted tabular-nums">
                            {c.healthy}/{c.count} живых
                          </span>
                        </div>
                        <div className="liquid-meter">
                          <i style={{ width: `${pct}%` }} />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="glass p-4 space-y-2.5">
              <div className="text-[15px] font-semibold">Самые быстрые узлы (пинг)</div>
              {data.fastestServers.length === 0 ? (
                <div className="liquid-muted py-6 text-center text-[13px]">Запустите проверку пинга.</div>
              ) : (
                <div className="divide-y divide-[var(--hairline)]">
                  {data.fastestServers.slice(0, 8).map((s) => (
                    <div key={s.id} className="flex items-center justify-between gap-2 py-2 text-[13px]">
                      <div className="min-w-0">
                        <div className="truncate font-semibold">{s.name}</div>
                        <div className="liquid-dim text-[11px]">
                          {s.country} · {s.protocol} · {s.activeUserCount} кл.
                        </div>
                      </div>
                      <span className={`liquid-chip tabular-nums ${s.healthStatus === 'healthy' ? 'on' : ''}`}>
                        {s.latencyMs !== null ? `${s.latencyMs} мс` : '—'}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Top users & admins */}
          <div className="grid gap-3 md:grid-cols-2">
            <div className="glass p-4 space-y-2.5">
              <div className="text-[15px] font-semibold">Топ клиентов по трафику</div>
              {data.topUsers.length === 0 ? (
                <div className="liquid-muted py-6 text-center text-[13px]">Нет клиентов.</div>
              ) : (
                <div className="divide-y divide-[var(--hairline)]">
                  {data.topUsers.slice(0, 8).map((u) => {
                    const maxUsed = Math.max(1, data.topUsers[0]?.usedBytes || 1);
                    const pct = u.trafficLimitGb
                      ? Math.min(100, Math.max(4, Math.round((u.usedBytes / (u.trafficLimitGb * 1024 ** 3)) * 100)))
                      : Math.min(100, Math.max(4, Math.round((u.usedBytes / maxUsed) * 100)));
                    return (
                      <div key={u.id} className="py-2 space-y-1 text-[13px]">
                        <div className="flex items-center justify-between gap-2">
                          <div className="min-w-0">
                            <div className="truncate font-semibold">{u.name}</div>
                            <div className="liquid-dim text-[11px]">
                              {u.protocol}
                              {u.trafficLimitGb ? ` · лимит ${u.trafficLimitGb} ГБ` : ' · ∞'}
                            </div>
                          </div>
                          <span className="font-mono text-[12px] font-semibold tabular-nums">
                            {formatBytes(u.usedBytes)}
                          </span>
                        </div>
                        <div className="liquid-meter">
                          <i style={{ width: `${pct}%` }} />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="glass p-4 space-y-2.5">
              <div className="text-[15px] font-semibold">Сводка по администраторам</div>
              <div className="divide-y divide-[var(--hairline)]">
                {data.admins.map((a) => (
                  <div key={a.id} className="flex items-center justify-between gap-2 py-2 text-[13px]">
                    <div>
                      <div className="font-semibold">
                        {a.username}{' '}
                        <span className="liquid-dim text-[11px]">
                          ({a.role === 'owner' ? 'владелец' : 'админ'})
                        </span>
                      </div>
                      <div className="liquid-dim text-[11px]">
                        Клиентов: {a.userCount}
                        {a.maxUsers !== null ? ` / ${a.maxUsers}` : ''}
                      </div>
                    </div>
                    <span className="font-mono text-[12px] font-semibold tabular-nums">
                      {formatBytes(a.totalTrafficBytes)}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
