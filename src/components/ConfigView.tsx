import { useMemo, useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import type { SafeSettings, VpnServer, XrayConfigPreview } from '../types';
import { downloadTextFile, formatTimestamp, getStatusLabel } from '../utils';
import { ConfirmModal } from './ConfirmModal';
import { RoutingWarpPanel } from './RoutingWarpPanel';
import { Tabs } from './ui';

interface DiffLine {
  kind: 'same' | 'add' | 'del';
  text: string;
}

function buildLineDiff(beforeText: string, afterText: string): {
  lines: DiffLine[];
  added: number;
  removed: number;
} {
  const a = beforeText.split('\n');
  const b = afterText.split('\n');
  const n = a.length;
  const m = b.length;
  // Guard very large configs with a simple line-set comparison
  if (n * m > 360000) {
    const aSet = new Set(a);
    const bSet = new Set(b);
    const out: DiffLine[] = [];
    let added = 0;
    let removed = 0;
    for (const line of a) {
      if (!bSet.has(line)) {
        out.push({ kind: 'del', text: line });
        removed += 1;
      }
    }
    for (const line of b) {
      if (!aSet.has(line)) {
        out.push({ kind: 'add', text: line });
        added += 1;
      }
    }
    return { lines: out, added, removed };
  }

  const dp: Uint16Array[] = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }

  const lines: DiffLine[] = [];
  let i = 0;
  let j = 0;
  let added = 0;
  let removed = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      lines.push({ kind: 'same', text: a[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      lines.push({ kind: 'del', text: a[i] });
      removed += 1;
      i += 1;
    } else {
      lines.push({ kind: 'add', text: b[j] });
      added += 1;
      j += 1;
    }
  }
  while (i < n) {
    lines.push({ kind: 'del', text: a[i] });
    removed += 1;
    i += 1;
  }
  while (j < m) {
    lines.push({ kind: 'add', text: b[j] });
    added += 1;
    j += 1;
  }
  return { lines, added, removed };
}

interface ConfigViewProps {
  preview: XrayConfigPreview | null;
  servers: VpnServer[];
  settings?: SafeSettings | null;
  canEditRouting?: boolean;
  selectedServerId: string;
  onSelectServer: (id: string) => void;
  loading: boolean;
  applying: boolean;
  onApply: () => Promise<void>;
  onRollback: (backupId: string) => Promise<void>;
  onSaveSettings?: (payload: Record<string, unknown>) => Promise<void>;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  onBack?: () => void;
}

export function ConfigView({
  preview,
  servers,
  settings = null,
  canEditRouting = false,
  selectedServerId,
  onSelectServer,
  loading,
  applying,
  onApply,
  onRollback,
  onSaveSettings,
  onNotify,
  onBack,
}: ConfigViewProps) {
  const [section, setSection] = useState<'json' | 'routing'>('json');
  const [viewMode, setViewMode] = useState<'generated' | 'applied' | 'diff'>('generated');
  const [onlyChanged, setOnlyChanged] = useState(true);
  const [copied, setCopied] = useState(false);
  const [rollbackId, setRollbackId] = useState<string | null>(null);
  const [rollingBack, setRollingBack] = useState(false);

  const diffData = useMemo(() => {
    if (!preview) return { lines: [] as DiffLine[], added: 0, removed: 0 };
    return buildLineDiff(preview.appliedConfig || '', preview.generatedConfig || '');
  }, [preview]);

  if (loading && !preview) {
    return <div className="glass h-80 animate-pulse" />;
  }
  if (!preview) return null;

  const activeJson =
    viewMode === 'applied' ? preview.appliedConfig || '// Конфиг ещё не применялся' : preview.generatedConfig;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(activeJson);
      setCopied(true);
      onNotify('JSON скопирован');
      setTimeout(() => setCopied(false), 1800);
    } catch {
      onNotify('Не удалось скопировать.', 'error');
    }
  };

  const handleDownload = () => {
    const safeName = (preview.serverName || 'xray').toLowerCase().replace(/[^a-z0-9а-яё_-]+/gi, '-');
    downloadTextFile(`config-${safeName}.json`, activeJson, 'application/json;charset=utf-8;');
    onNotify('Файл config.json скачан');
  };

  const confirmRollback = async () => {
    if (!rollbackId) return;
    setRollingBack(true);
    try {
      await onRollback(rollbackId);
      setRollbackId(null);
    } finally {
      setRollingBack(false);
    }
  };

  const visibleDiffLines = onlyChanged
    ? diffData.lines.filter((l) => l.kind !== 'same')
    : diffData.lines;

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
        {servers.length > 0 && (
          <select
            value={selectedServerId || preview.serverId || ''}
            onChange={(e) => onSelectServer(e.target.value)}
            className="liquid-input max-w-[220px] min-h-[38px] py-0 text-[13px]"
          >
            {servers.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.country})
              </option>
            ))}
          </select>
        )}
      </div>

      <div className="px-1">
        <h1 className="liquid-title">Конфиг Xray</h1>
        <p className="liquid-muted mt-1">{preview.serverName}</p>
      </div>

      <Tabs
        value={section}
        onChange={setSection}
        options={[
          { id: 'json', label: 'Конфиг JSON' },
          {
            id: 'routing',
            label: 'Маршрутизация и WARP',
            count: settings?.routing?.customRules?.length || 0,
          },
        ]}
      />

      {section === 'routing' && onSaveSettings ? (
        <RoutingWarpPanel
          settings={settings}
          canEdit={canEditRouting}
          onSave={onSaveSettings}
          onNotify={onNotify}
        />
      ) : (
        <>

      <div className="glass p-[18px] space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <span className={`liquid-dot mt-1.5 ${preview.validation.valid ? '' : 'off'}`} />
            <div>
              <div className="text-[15px] font-semibold">
                {preview.validation.valid
                  ? `Конфиг валиден (${preview.validation.mode === 'binary' ? 'xray run -test' : 'проверка схемы'})`
                  : 'Ошибка валидации конфига'}
              </div>
              <p className="liquid-muted mt-0.5 text-[13px]">{preview.validation.output}</p>
            </div>
          </div>
          <span className={`liquid-chip ${preview.pendingChanges ? 'on' : ''}`}>
            {preview.pendingChanges ? `+${diffData.added} / −${diffData.removed}` : 'Синхронизирован'}
          </span>
        </div>

        {preview.validation.errors.length > 0 && (
          <ul className="liquid-muted list-inside list-disc text-[12px]">
            {preview.validation.errors.map((err, i) => (
              <li key={i}>{err}</li>
            ))}
          </ul>
        )}

        <button
          type="button"
          disabled={applying || !preview.validation.valid}
          onClick={onApply}
          className="liquid-btn block"
        >
          {applying ? 'Применяем…' : 'Проверить и применить'}
        </button>
      </div>

      <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
        <div className="glass small p-4">
          <div className="text-[14px] font-semibold">Включены ({preview.includedUsers.length})</div>
          <div className="mt-2.5 flex flex-wrap gap-1.5">
            {preview.includedUsers.length === 0 ? (
              <span className="liquid-dim text-[12px]">Нет подходящих пользователей</span>
            ) : (
              preview.includedUsers.map((u) => (
                <span key={u.id} className="liquid-chip on py-0.5 text-[12px]">
                  {u.name}
                </span>
              ))
            )}
          </div>
        </div>
        <div className="glass small p-4">
          <div className="text-[14px] font-semibold">Исключены ({preview.excludedUsers.length})</div>
          <div className="mt-2.5 space-y-1 text-[12px]">
            {preview.excludedUsers.length === 0 ? (
              <span className="liquid-dim">Все пользователи активны</span>
            ) : (
              preview.excludedUsers.map((u) => (
                <div key={u.id} className="flex justify-between gap-2">
                  <span>{u.name}</span>
                  <span className="liquid-dim">{getStatusLabel(u.reason)}</span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      <div className="glass p-[18px] space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-1.5">
            <button
              type="button"
              onClick={() => setViewMode('generated')}
              className={`liquid-chip ${viewMode === 'generated' ? 'on' : ''}`}
            >
              Сгенерированный
            </button>
            <button
              type="button"
              onClick={() => setViewMode('applied')}
              className={`liquid-chip ${viewMode === 'applied' ? 'on' : ''}`}
            >
              Применённый
            </button>
            <button
              type="button"
              onClick={() => setViewMode('diff')}
              className={`liquid-chip ${viewMode === 'diff' ? 'on' : ''}`}
            >
              Сравнить
            </button>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {viewMode === 'diff' ? (
              <button
                type="button"
                onClick={() => setOnlyChanged((v) => !v)}
                className={`liquid-chip ${onlyChanged ? 'on' : ''}`}
              >
                {onlyChanged ? 'Только правки' : 'Весь файл'}
              </button>
            ) : (
              <>
                <button type="button" onClick={handleDownload} className="liquid-chip">
                  <Download className="h-3.5 w-3.5" />
                  JSON
                </button>
                <button type="button" onClick={handleCopy} className="liquid-chip">
                  {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copied ? 'Готово' : 'Копировать'}
                </button>
              </>
            )}
          </div>
        </div>

        {viewMode === 'diff' ? (
          <div className="liquid-code max-h-[420px] overflow-auto py-2 text-[11px]">
            {visibleDiffLines.length === 0 ? (
              <div className="px-4 py-6 text-center font-sans liquid-muted">
                Отличий между применённым и сгенерированным конфигом нет.
              </div>
            ) : (
              visibleDiffLines.map((line, idx) => (
                <div
                  key={idx}
                  className={
                    line.kind === 'add'
                      ? 'bg-[color-mix(in_srgb,var(--accent)_14%,transparent)] text-[var(--accent)] px-3.5 py-0.5 whitespace-pre'
                      : line.kind === 'del'
                        ? 'bg-[rgba(255,255,255,0.05)] text-[var(--ink-3)] line-through px-3.5 py-0.5 whitespace-pre'
                        : 'px-3.5 py-0.5 text-[var(--ink-2)] whitespace-pre'
                  }
                >
                  {line.kind === 'add' ? '+ ' : line.kind === 'del' ? '- ' : '  '}
                  {line.text}
                </div>
              ))
            )}
          </div>
        ) : (
          <pre className="liquid-code max-h-[420px] overflow-auto p-4 text-[11px]">{activeJson}</pre>
        )}
      </div>

      <div className="glass p-[18px]">
        <div className="liquid-section-title mb-2">Снимки конфигурации</div>
        <div className="liquid-list px-0">
          {preview.backups.map((bak) => (
            <div key={bak.id} className="liquid-item flex-wrap sm:flex-nowrap">
              <div className="min-w-0 flex-1">
                <div className="text-[14px] font-semibold tabular-nums">{formatTimestamp(bak.createdAt)}</div>
                <div className="liquid-muted text-[12px]">
                  {bak.reason} · {bak.includedUsers} клиенты · {bak.sha256.slice(0, 10)}…
                </div>
              </div>
              <button type="button" onClick={() => setRollbackId(bak.id)} className="liquid-chip">
                Откатить
              </button>
            </div>
          ))}
        </div>
      </div>

      <ConfirmModal
        open={Boolean(rollbackId)}
        title="Откатить конфиг Xray?"
        description="Выбранный снимок будет проверен и применён как активный config.json. Записи пользователей в базе останутся без изменений."
        confirmLabel="Откатить"
        cancelLabel="Отмена"
        busy={rollingBack}
        onConfirm={confirmRollback}
        onCancel={() => setRollbackId(null)}
      />
        </>
      )}
    </div>
  );
}
