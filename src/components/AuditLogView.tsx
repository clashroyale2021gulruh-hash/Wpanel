import { useEffect, useState } from 'react';
import { Download, RefreshCw, Search } from 'lucide-react';
import { api } from '../api';
import type { AuditEntry } from '../types';
import { csvCell, downloadTextFile, formatShortTime } from '../utils';

interface AuditLogViewProps {
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  onBack?: () => void;
}

const ROLE_OPTIONS = [
  { id: 'all', label: 'Все' },
  { id: 'owner', label: 'Владелец' },
  { id: 'admin', label: 'Админы' },
  { id: 'system', label: 'Система' },
  { id: 'anonymous', label: 'Аноним' },
] as const;

const OUTCOME_OPTIONS = [
  { id: 'all', label: 'Любой итог' },
  { id: 'success', label: 'Успех' },
  { id: 'error', label: 'Ошибки' },
] as const;

export function AuditLogView({ onNotify, onBack }: AuditLogViewProps) {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [query, setQuery] = useState('');
  const [role, setRole] = useState<string>('all');
  const [outcome, setOutcome] = useState<'all' | 'success' | 'error'>('all');
  const [loading, setLoading] = useState(true);

  const loadEntries = async () => {
    setLoading(true);
    try {
      const res = await api.getAudit(query, role, 200);
      setEntries(res.entries);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось загрузить журнал.', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadEntries();
  }, [role]);

  const visible = entries.filter((entry) => {
    if (outcome === 'success') return entry.outcome === 'success';
    if (outcome === 'error') return entry.outcome !== 'success';
    return true;
  });

  const handleExportCsv = () => {
    if (visible.length === 0) {
      onNotify('Нет записей для экспорта.', 'error');
      return;
    }
    const headers = ['Время', 'Кто', 'Роль', 'Действие', 'Тип объекта', 'Объект', 'Итог', 'Детали', 'IP'];
    const rows = visible.map((e) => [
      e.timestamp,
      e.actor,
      e.actorRole || '',
      e.action,
      e.objectType || '',
      e.target,
      e.outcome,
      e.detail,
      e.ip,
    ]);
    const csv = `\uFEFF${[headers, ...rows].map((row) => row.map(csvCell).join(',')).join('\n')}`;
    downloadTextFile(`vpn-audit-${new Date().toISOString().slice(0, 10)}.csv`, csv, 'text/csv;charset=utf-8;');
    onNotify(`Экспортировано записей: ${visible.length}`);
  };

  return (
    <div className="liquid-screen space-y-3.5">
      <div className="liquid-topbar flex-wrap">
        {onBack ? (
          <button type="button" onClick={onBack} className="liquid-btn ghost back">
            Назад
          </button>
        ) : (
          <span />
        )}
        <div className="flex items-center gap-2">
          <button type="button" onClick={handleExportCsv} className="liquid-btn ghost sm">
            <Download className="h-3.5 w-3.5" />
            CSV
          </button>
          <button type="button" onClick={loadEntries} className="liquid-btn ghost sm">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Обновить
          </button>
        </div>
      </div>

      <div className="px-1">
        <h1 className="liquid-title">Журнал</h1>
        <p className="liquid-muted mt-1 tabular-nums">
          Кто что создал, изменил или удалил · показано {visible.length}
        </p>
      </div>

      <div className="glass p-4 space-y-3">
        <div className="relative">
          <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ink-3)]" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && loadEntries()}
            placeholder="Поиск по действию, объекту или пользователю…"
            className="liquid-input pl-10"
          />
        </div>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-1.5">
            {ROLE_OPTIONS.map((r) => (
              <button
                key={r.id}
                type="button"
                onClick={() => setRole(r.id)}
                className={`liquid-chip ${role === r.id ? 'on' : ''}`}
              >
                {r.label}
              </button>
            ))}
          </div>
          <div className="flex flex-wrap gap-1.5">
            {OUTCOME_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setOutcome(opt.id)}
                className={`liquid-chip ${outcome === opt.id ? 'on' : ''}`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="glass liquid-list">
        {visible.length === 0 ? (
          <div className="p-8 text-center liquid-muted">Записей в журнале нет.</div>
        ) : (
          visible.map((entry) => (
            <div key={entry.id} className="liquid-item items-start">
              <span className="liquid-dim w-14 shrink-0 pt-0.5 font-mono text-[12px] tabular-nums">
                {formatShortTime(entry.timestamp)}
              </span>
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2">
                  <span className={`liquid-dot ${entry.outcome === 'success' ? '' : 'off'}`} />
                  <span className="truncate text-[15px] font-semibold">
                    {entry.actor} · {entry.action}
                  </span>
                </div>
                <div className="liquid-muted mt-0.5 text-[13px]">{entry.detail}</div>
                <div className="liquid-dim mt-0.5 font-mono text-[11px]">
                  {entry.objectType ? `${entry.objectType}:` : ''}
                  {entry.target} · {entry.ip}
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

