import { useEffect, useState } from 'react';
import { Copy, Download, RefreshCw, Search, Trash2 } from 'lucide-react';
import { api } from '../api';
import type { LogLine } from '../types';
import { formatShortTime } from '../utils';
import { ConfirmModal } from './ConfirmModal';

interface LogsViewProps {
  isOwner?: boolean;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  onBack?: () => void;
}

const LEVEL_OPTIONS = [
  { id: 'all', label: 'Все' },
  { id: 'info', label: 'Info' },
  { id: 'warning', label: 'Warning' },
  { id: 'error', label: 'Error' },
  { id: 'debug', label: 'Debug' },
] as const;

export function LogsView({ isOwner = false, onNotify, onBack }: LogsViewProps) {
  const [lines, setLines] = useState<LogLine[]>([]);
  const [totalStored, setTotalStored] = useState(0);
  const [lineCount, setLineCount] = useState(200);
  const [level, setLevel] = useState<string>('all');
  const [query, setQuery] = useState('');
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [loading, setLoading] = useState(true);
  const [clearOpen, setClearOpen] = useState(false);
  const [clearing, setClearing] = useState(false);

  const loadLogs = async () => {
    setLoading(true);
    try {
      const res = await api.getLogs(lineCount, level, query);
      setLines(res.lines);
      setTotalStored(res.totalStored);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось загрузить логи.', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadLogs();
  }, [lineCount, level]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = setInterval(loadLogs, 5000);
    return () => clearInterval(timer);
  }, [autoRefresh, lineCount, level, query]);

  const handleDownload = () => {
    const content = lines
      .map((l) => `${l.timestamp} [${l.level.toUpperCase()}] [${l.source}] ${l.message}`)
      .join('\n');
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `xray-logs-${Date.now()}.log`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopyVisible = async () => {
    if (lines.length === 0) {
      onNotify('Нет строк для копирования.', 'error');
      return;
    }
    const content = lines
      .map((l) => `${l.timestamp} [${l.level.toUpperCase()}] [${l.source}] ${l.message}`)
      .join('\n');
    try {
      await navigator.clipboard.writeText(content);
      onNotify(`Скопировано строк: ${lines.length}`);
    } catch {
      onNotify('Не удалось скопировать логи.', 'error');
    }
  };

  const handleConfirmClear = async () => {
    setClearing(true);
    try {
      const res = await api.clearLogs();
      setClearOpen(false);
      setLines([]);
      setTotalStored(0);
      onNotify(`Очищено записей: ${res.clearedCount}`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось очистить логи.', 'error');
    } finally {
      setClearing(false);
    }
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
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={loadLogs} className="liquid-btn ghost sm">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            Обновить
          </button>
          <button type="button" onClick={() => void handleCopyVisible()} className="liquid-btn ghost sm">
            <Copy className="h-3.5 w-3.5" />
            Копировать
          </button>
          <button type="button" onClick={handleDownload} className="liquid-btn ghost sm">
            <Download className="h-3.5 w-3.5" />
            Экспорт
          </button>
          {isOwner && totalStored > 0 && (
            <button
              type="button"
              onClick={() => setClearOpen(true)}
              className="liquid-btn ghost sm text-rose-400"
            >
              <Trash2 className="h-3.5 w-3.5" />
              Очистить
            </button>
          )}
        </div>
      </div>

      <div className="px-1">
        <h1 className="liquid-title">Логи Xray</h1>
        <p className="liquid-muted mt-1 tabular-nums">
          Показано {lines.length} из {totalStored} записей
        </p>
      </div>

      <div className="glass p-4 space-y-3">
        <div className="flex flex-wrap gap-2.5">
          <div className="relative flex-1 min-w-[200px]">
            <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ink-3)]" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && loadLogs()}
              placeholder="Фильтр по тексту…"
              className="liquid-input pl-10"
            />
          </div>
          <select
            value={lineCount}
            onChange={(e) => setLineCount(Number(e.target.value))}
            className="liquid-input max-w-[140px] tabular-nums"
          >
            <option value={50}>50 строк</option>
            <option value={100}>100 строк</option>
            <option value={200}>200 строк</option>
            <option value={500}>500 строк</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-1.5">
            {LEVEL_OPTIONS.map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setLevel(opt.id)}
                className={`liquid-chip ${level === opt.id ? 'on' : ''}`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2">
            <span className="liquid-muted text-[13px]">Авто (5 с)</span>
            <button
              type="button"
              role="switch"
              aria-checked={autoRefresh}
              onClick={() => setAutoRefresh((v) => !v)}
              className="liquid-switch"
            />
          </div>
        </div>
      </div>

      <div className="glass p-2">
        <div className="liquid-code max-h-[540px] overflow-auto divide-y divide-white/5">
          {lines.length === 0 ? (
            <div className="p-8 text-center font-sans liquid-muted">По фильтру записей не найдено.</div>
          ) : (
            lines.map((line, i) => (
              <div
                key={`${line.timestamp}-${i}`}
                className="flex flex-col gap-1 px-3.5 py-2.5 sm:flex-row sm:items-baseline sm:gap-3"
              >
                <span className="liquid-dim w-16 shrink-0 text-[11px] tabular-nums">
                  {formatShortTime(line.timestamp)}
                </span>
                <span className="inline-flex w-20 shrink-0 items-center gap-1.5 text-[11px] uppercase">
                  <span className={`liquid-dot ${line.level === 'error' || line.level === 'warning' ? 'off' : ''}`} />
                  {line.level}
                </span>
                <span className="liquid-dim w-16 shrink-0 text-[11px]">{line.source}</span>
                <span className="min-w-0 break-all text-[12px] text-[var(--ink)]">{line.message}</span>
              </div>
            ))
          )}
        </div>
      </div>
      <ConfirmModal
        open={clearOpen}
        title="Очистить логи?"
        description={`Все сохранённые записи логов (${totalStored} шт.) будут удалены.`}
        confirmLabel="Очистить"
        destructive
        busy={clearing}
        onCancel={() => !clearing && setClearOpen(false)}
        onConfirm={() => void handleConfirmClear()}
      />
    </div>
  );
}
