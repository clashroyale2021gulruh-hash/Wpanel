import { useCallback, useEffect, useState } from 'react';
import { api } from '../api';
import type { BackupRecord, BackupsOverview } from '../types';
import { formatBytes, formatRelativeTime } from '../utils';
import { ConfirmModal } from './ConfirmModal';

interface BackupsViewProps {
  onRefreshCore: () => Promise<void>;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  onBack?: () => void;
}

export function BackupsView({ onRefreshCore, onNotify, onBack }: BackupsViewProps) {
  const [data, setData] = useState<BackupsOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [creating, setCreating] = useState(false);
  const [restoreTarget, setRestoreTarget] = useState<BackupRecord | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<BackupRecord | null>(null);
  const [busy, setBusy] = useState(false);

  const triggerLabel = (trigger: BackupRecord['trigger']) => {
    switch (trigger) {
      case 'scheduled':
        return 'по расписанию';
      case 'pre_restore':
        return 'перед откатом';
      default:
        return 'вручную';
    }
  };

  const copyChecksum = async (rec: BackupRecord) => {
    try {
      await navigator.clipboard.writeText(rec.sha256);
      onNotify(`SHA-256 скопирован (${rec.sha256.slice(0, 12)}…)`);
    } catch {
      onNotify('Не удалось скопировать SHA-256.', 'error');
    }
  };

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.listBackups();
      setData(res);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось загрузить копии.', 'error');
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleCreate = async () => {
    setCreating(true);
    try {
      const res = await api.createBackup();
      await load();
      await onRefreshCore();
      const extra =
        res.record.remoteStatus === 'uploaded'
          ? ` · загружено в ${res.record.remoteTarget.toUpperCase()}`
          : res.record.remoteStatus === 'failed'
            ? ` · ошибка ${res.record.remoteTarget.toUpperCase()}`
            : '';
      onNotify(
        `Копия создана: ${res.record.fileName}${extra}`,
        res.record.remoteStatus === 'failed' ? 'error' : 'success'
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка создания копии.', 'error');
    } finally {
      setCreating(false);
    }
  };

  const confirmRestore = async () => {
    if (!restoreTarget) return;
    setBusy(true);
    try {
      const res = await api.restoreBackup(restoreTarget.id);
      setRestoreTarget(null);
      await load();
      await onRefreshCore();
      onNotify(`Восстановлено (${res.validationMode}). Снимок безопасности: ${res.safetyBackupId}`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка восстановления; данные не изменены.', 'error');
    } finally {
      setBusy(false);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setBusy(true);
    try {
      await api.deleteBackup(deleteTarget.id);
      setDeleteTarget(null);
      await load();
      await onRefreshCore();
      onNotify(`Удалена копия ${deleteTarget.fileName}.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось удалить копию.', 'error');
    } finally {
      setBusy(false);
    }
  };

  const pct = data ? Math.min(100, (data.backups.length / Math.max(1, data.retentionCount)) * 100) : 0;

  return (
    <div className="liquid-screen space-y-3.5">
      <div className="liquid-topbar">
        {onBack ? (
          <button type="button" onClick={onBack} className="liquid-btn ghost back">
            Назад
          </button>
        ) : (
          <span />
        )}
        <span className="liquid-chip">AES-256-GCM</span>
      </div>

      <div className="px-1">
        <h1 className="liquid-title">Резервные копии</h1>
        <p className="liquid-muted mt-1">
          Хранится до {data?.retentionCount ?? 14} копий, шифруются ключом из .env.
        </p>
      </div>

      <div className="glass p-[18px] space-y-3">
        <div className="flex items-center justify-between text-[14px]">
          <span className="liquid-muted">Заполнено архивов</span>
          <span className="liquid-num">
            {data ? data.backups.length : '—'} из {data?.retentionCount ?? 14}
          </span>
        </div>
        <div className="liquid-meter">
          <i style={{ width: `${Math.max(2, pct)}%` }} />
        </div>
        <div className="liquid-dim flex flex-wrap justify-between gap-2 text-[12px]">
          <span>Ключ: {data?.encryptionSource ?? '…'}</span>
          <span>
            Удалённо:{' '}
            {data?.remoteTarget && data.remoteTarget !== 'none'
              ? `${data.remoteTarget.toUpperCase()} (${data.remoteConfigured ? 'готово' : 'нет данных .env'})`
              : 'локально'}
          </span>
        </div>
        <button type="button" onClick={handleCreate} disabled={creating} className="liquid-btn block mt-1">
          {creating ? 'Создаём копию…' : 'Создать копию сейчас'}
        </button>
      </div>

      {data && !data.encryptionConfigured && (
        <div className="glass small p-4 text-[13px] leading-relaxed">
          <span className="liquid-dot off mr-2 align-middle" />
          Задайте <code className="font-mono">BACKUP_ENCRYPTION_KEY</code> (или <code className="font-mono">ENCRYPTION_KEY</code>) в <code className="font-mono">.env</code> и сохраните копию офлайн.
        </div>
      )}

      <div className="glass liquid-list">
        {loading && !data ? (
          <div className="p-8 text-center liquid-muted">Загрузка…</div>
        ) : !data || data.backups.length === 0 ? (
          <div className="p-8 text-center liquid-muted">Копий пока нет. Нажмите «Создать копию сейчас».</div>
        ) : (
          data.backups.map((rec) => (
            <div key={rec.id} className="liquid-item flex-wrap sm:flex-nowrap">
              <div className="min-w-0 flex-1">
                <div className="truncate text-[15px] font-semibold">
                  {formatRelativeTime(rec.createdAt)} · {triggerLabel(rec.trigger)}
                </div>
                <div className="liquid-muted truncate text-[12px] tabular-nums">
                  {formatBytes(rec.sizeBytes)} · {rec.serverConfigCount} конфиг. ·{' '}
                  {rec.remoteStatus === 'uploaded'
                    ? `в ${rec.remoteTarget.toUpperCase()}`
                    : rec.remoteStatus === 'failed'
                      ? `ошибка ${rec.remoteTarget.toUpperCase()}`
                      : 'на сервере'}
                </div>
              </div>
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  onClick={() => copyChecksum(rec)}
                  className="liquid-chip font-mono text-[11px]"
                  title="Скопировать контрольную сумму SHA-256"
                >
                  SHA
                </button>
                <a
                  href={`/api/backups/${encodeURIComponent(rec.id)}/download`}
                  download={rec.fileName}
                  className="liquid-chip"
                >
                  Скачать
                </a>
                <button type="button" onClick={() => setRestoreTarget(rec)} className="liquid-chip on">
                  Восстановить
                </button>
                <button type="button" onClick={() => setDeleteTarget(rec)} className="liquid-chip">
                  Удалить
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      <ConfirmModal
        open={Boolean(restoreTarget)}
        title="Восстановить из копии?"
        description="Текущие данные заменятся копией. Перед этим система сделает свой снимок безопасности и проверит конфиг Xray."
        confirmLabel="Восстановить"
        cancelLabel="Отмена"
        busy={busy}
        onConfirm={confirmRestore}
        onCancel={() => !busy && setRestoreTarget(null)}
      />

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title="Удалить резервную копию?"
        description={`Удалить локальный архив «${deleteTarget?.fileName || ''}»? Копия в S3/SFTP, если была загружена, не удаляется.`}
        confirmLabel="Удалить"
        cancelLabel="Оставить"
        busy={busy}
        onConfirm={confirmDelete}
        onCancel={() => !busy && setDeleteTarget(null)}
      />
    </div>
  );
}
