import { useCallback, useEffect, useState } from 'react';
import {
  Check,
  Cloud,
  CloudUpload,
  Copy,
  ExternalLink,
  FolderOpen,
  QrCode,
  RefreshCw,
  Server,
  Trash2,
  Users,
} from 'lucide-react';
import QRCode from 'qrcode';
import { api, type UserWithMeta } from '../api';
import type { DriveLinkFormat, DrivePublishedLink, VpnServer } from '../types';
import {
  DRIVE_FOLDER_NAME,
  DRIVE_FORMAT_META,
  GOOGLE_DRIVE_APPS_SCRIPT_CODE,
  formatSubscriptionPayloadForDrive,
  sanitizeDriveFileName,
  type DriveFileItem,
} from '../lib/googleDriveApi';
import { formatBytes, formatRelativeTime } from '../utils';
import { ConfirmModal } from './ConfirmModal';
import { Sheet, Skeleton } from './ui';

interface DriveHubViewProps {
  role: 'owner' | 'admin';
  users: UserWithMeta[];
  servers: VpnServer[];
  driveLinks: DrivePublishedLink[];
  driveConfigured: boolean;
  driveFolderName?: string;
  onRefreshDriveStatus: () => Promise<boolean>;
  onRefreshDriveLinks: () => Promise<void>;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  onBack?: () => void;
}

type BulkActionKind = 'all_users' | 'all_servers' | 'panel_bundle';

export function DriveHubView({
  role,
  users,
  servers,
  driveLinks,
  driveConfigured,
  driveFolderName = DRIVE_FOLDER_NAME,
  onRefreshDriveStatus,
  onRefreshDriveLinks,
  onNotify,
  onBack,
}: DriveHubViewProps) {
  const isOwner = role === 'owner';
  const [folderUrl, setFolderUrl] = useState<string | null>(null);
  const [files, setFiles] = useState<DriveFileItem[]>([]);
  const [loadingFiles, setLoadingFiles] = useState(false);
  const [filesError, setFilesError] = useState<string | null>(null);
  const [checkingStatus, setCheckingStatus] = useState(false);
  const [showScript, setShowScript] = useState(false);

  const [bulkFormat, setBulkFormat] = useState<DriveLinkFormat>('happ_base64');
  const [confirmBulk, setConfirmBulk] = useState<BulkActionKind | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);

  const [deleteLinkTarget, setDeleteLinkTarget] = useState<DrivePublishedLink | null>(null);
  const [deleteRawFileTarget, setDeleteRawFileTarget] = useState<DriveFileItem | null>(null);
  const [deleting, setDeleting] = useState(false);

  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [qrLink, setQrLink] = useState<DrivePublishedLink | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string>('');
  const [syncingLinkId, setSyncingLinkId] = useState<string | null>(null);
  const [syncingPending, setSyncingPending] = useState(false);
  const [syncingAll, setSyncingAll] = useState(false);

  const pendingOrFailedCount = driveLinks.filter(
    (item) => item.syncStatus === 'pending' || item.syncStatus === 'failed'
  ).length;
  const syncableCount = driveLinks.filter(
    (item) => item.kind === 'user' || item.kind === 'server'
  ).length;

  const handleSyncSingleLink = async (item: DrivePublishedLink) => {
    setSyncingLinkId(item.id);
    try {
      await api.syncDriveLink(item.id);
      await onRefreshDriveLinks();
      onNotify(`Обновлено на Google Drive: ${item.targetName}`);
    } catch (err) {
      await onRefreshDriveLinks();
      onNotify(err instanceof Error ? err.message : 'Ошибка синхронизации.', 'error');
    } finally {
      setSyncingLinkId(null);
    }
  };

  const handleSyncPending = async () => {
    setSyncingPending(true);
    try {
      const res = await api.syncPendingDriveLinks();
      await onRefreshDriveLinks();
      if (res.failed > 0) {
        onNotify(`Синхронизировано: ${res.synced}, ошибок: ${res.failed}`, 'error');
      } else {
        onNotify(`Очередь синхронизирована: ${res.synced} из ${res.total}`);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось синхронизировать очередь.', 'error');
    } finally {
      setSyncingPending(false);
    }
  };

  const handleSyncAll = async () => {
    setSyncingAll(true);
    try {
      const res = await api.syncAllDriveLinks();
      await onRefreshDriveLinks();
      if (res.failed > 0) {
        onNotify(`Обновлено: ${res.synced}/${res.total}, ошибок: ${res.failed}`, 'error');
      } else {
        onNotify(`Все ссылки обновлены на Google Drive: ${res.synced}`);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось обновить ссылки.', 'error');
    } finally {
      setSyncingAll(false);
    }
  };

  const loadDriveFiles = useCallback(async () => {
    if (!driveConfigured || !isOwner) return;
    setLoadingFiles(true);
    setFilesError(null);
    try {
      const res = await api.listDriveFiles();
      setFolderUrl(res.folderUrl || (res.folderId ? `https://drive.google.com/drive/folders/${encodeURIComponent(res.folderId)}` : null));
      setFiles(res.files || []);
    } catch (err) {
      setFilesError(err instanceof Error ? err.message : 'Не удалось загрузить файлы с Google Drive.');
    } finally {
      setLoadingFiles(false);
    }
  }, [driveConfigured, isOwner]);

  useEffect(() => {
    if (driveConfigured && isOwner) {
      void loadDriveFiles();
    } else {
      setFiles([]);
      setFolderUrl(null);
    }
  }, [driveConfigured, isOwner, loadDriveFiles]);

  useEffect(() => {
    if (!qrLink) {
      setQrDataUrl('');
      return;
    }
    let active = true;
    void QRCode.toDataURL(qrLink.directUrl, {
      margin: 1,
      width: 340,
      color: { dark: '#0c0f13', light: '#ffffff' },
    })
      .then((url) => {
        if (active) setQrDataUrl(url);
      })
      .catch(() => {
        if (active) setQrDataUrl('');
      });
    return () => {
      active = false;
    };
  }, [qrLink]);

  const copyText = async (id: string, value: string, msg = 'Скопировано') => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      onNotify(msg);
      setTimeout(() => setCopiedId(null), 1800);
    } catch {
      onNotify('Не удалось скопировать.', 'error');
    }
  };

  const handleCheckConnection = async () => {
    setCheckingStatus(true);
    try {
      const ok = await onRefreshDriveStatus();
      if (ok) {
        onNotify('Google Drive подключён через серверный скрипт.');
        if (isOwner) await loadDriveFiles();
      } else {
        onNotify('GOOGLE_DRIVE_WEBHOOK_URL ещё не задан в настройках хостинга.', 'error');
      }
    } finally {
      setCheckingStatus(false);
    }
  };

  const executeBulkUpload = async () => {
    if (!driveConfigured || !confirmBulk) return;
    setBulkBusy(true);
    try {
      let okCount = 0;

      if (confirmBulk === 'all_users') {
        const activeUsers = users.filter((u) => u.enabled && u.status === 'active');
        for (const u of activeUsers) {
          const cfg = await api.getUserConfig(u.id);
          const allLinksText = cfg.allLinks.map((x) => x.link).join('\n');
          const formatted = formatSubscriptionPayloadForDrive(bulkFormat, {
            happSubscriptionText: cfg.happSubscriptionText,
            allLinksText,
            clashYaml: cfg.clashYaml,
            singboxJson: cfg.singboxJson,
          });
          if (!formatted.content.trim()) continue;
          const existing = driveLinks.find(
            (l) => l.kind === 'user' && l.targetId === u.id && l.format === bulkFormat
          );
          const fileName = sanitizeDriveFileName(
            `sub_${u.name}_${DRIVE_FORMAT_META[bulkFormat].short}`,
            formatted.ext
          );
          await api.uploadToDrive({
            kind: 'user',
            targetId: u.id,
            targetName: u.name,
            format: bulkFormat,
            fileName,
            mimeType: formatted.mimeType,
            content: formatted.content,
            existingFileId: existing?.driveFileId || null,
            makePublic: true,
          });
          okCount++;
        }
        onNotify(`Выгружено подписок клиентов в Google Drive: ${okCount}`);
      } else if (confirmBulk === 'all_servers') {
        const activeServers = servers.filter((s) => s.enabled);
        for (const srv of activeServers) {
          const share = await api.getServerShare(srv.id);
          const allLinksText = share.allLinks.map((x) => x.link).join('\n');
          const formatted = formatSubscriptionPayloadForDrive(bulkFormat, {
            happSubscriptionText: share.happSubscriptionText,
            allLinksText,
            clashYaml: share.clashYaml,
            singboxJson: share.singboxJson,
          });
          if (!formatted.content.trim()) continue;
          const existing = driveLinks.find(
            (l) => l.kind === 'server' && l.targetId === srv.id && l.format === bulkFormat
          );
          const fileName = sanitizeDriveFileName(
            `srv_${srv.name}_${DRIVE_FORMAT_META[bulkFormat].short}`,
            formatted.ext
          );
          await api.uploadToDrive({
            kind: 'server',
            targetId: srv.id,
            targetName: srv.name,
            format: bulkFormat,
            fileName,
            mimeType: formatted.mimeType,
            content: formatted.content,
            existingFileId: existing?.driveFileId || null,
            makePublic: true,
          });
          okCount++;
        }
        onNotify(`Выгружено подписок серверов в Google Drive: ${okCount}`);
      } else if (confirmBulk === 'panel_bundle') {
        const bundle = await api.exportPortableBundle();
        const existing = driveLinks.find(
          (l) => l.kind === 'bundle' && l.targetId === 'panel-bundle' && l.format === 'bundle_json'
        );
        const fileName = `panel_export_${new Date().toISOString().slice(0, 10)}.json`;
        const res = await api.uploadToDrive({
          kind: 'bundle',
          targetId: 'panel-bundle',
          targetName: 'Сводный экспорт панели',
          format: 'bundle_json',
          fileName,
          mimeType: 'application/json; charset=utf-8',
          content: JSON.stringify(bundle, null, 2),
          existingFileId: existing?.driveFileId || null,
          makePublic: true,
        });
        onNotify(`Экспорт панели загружен на Google Drive: ${res.link.fileName}`);
      }

      setConfirmBulk(null);
      await onRefreshDriveLinks();
      if (isOwner) await loadDriveFiles();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка массовой выгрузки в Google Drive.', 'error');
    } finally {
      setBulkBusy(false);
    }
  };

  const executeDeleteLink = async () => {
    if (!deleteLinkTarget) return;
    setDeleting(true);
    try {
      if (driveConfigured) {
        await api.deleteDriveRemoteFile(deleteLinkTarget.driveFileId);
      } else {
        await api.deleteDriveLink(deleteLinkTarget.id);
      }
      await onRefreshDriveLinks();
      if (isOwner && driveConfigured) await loadDriveFiles();
      setDeleteLinkTarget(null);
      onNotify(`Удалён файл и ссылка: ${deleteLinkTarget.fileName}`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось удалить файл.', 'error');
    } finally {
      setDeleting(false);
    }
  };

  const executeDeleteRawFile = async () => {
    if (!deleteRawFileTarget || !driveConfigured) return;
    setDeleting(true);
    try {
      await api.deleteDriveRemoteFile(deleteRawFileTarget.id);
      await onRefreshDriveLinks();
      await loadDriveFiles();
      setDeleteRawFileTarget(null);
      onNotify(`Файл «${deleteRawFileTarget.name}» удалён из Google Drive.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось удалить файл из Google Drive.', 'error');
    } finally {
      setDeleting(false);
    }
  };

  const activeUsersCount = users.filter((u) => u.enabled && u.status === 'active').length;
  const activeServersCount = servers.filter((s) => s.enabled).length;

  return (
    <div className="liquid-screen space-y-4">
      <div className="liquid-topbar">
        <div className="flex items-center gap-3">
          {onBack && (
            <button type="button" onClick={onBack} className="liquid-btn ghost back">
              Назад
            </button>
          )}
          <div>
            <div className="liquid-muted">Google Drive · {driveLinks.length} ссылок</div>
            <h1 className="liquid-title">Google Drive</h1>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {driveConfigured && isOwner && (
            <button
              type="button"
              disabled={loadingFiles}
              onClick={() => void loadDriveFiles()}
              className="liquid-btn ghost sm"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingFiles ? 'animate-spin' : ''}`} />
              Обновить
            </button>
          )}
        </div>
      </div>

      {!driveConfigured ? (
        <div className="glass space-y-4 p-6">
          <div className="flex items-start gap-3">
            <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-[16px] border border-[var(--edge)] bg-[var(--field-bg)]">
              <Cloud className="h-6 w-6 text-[var(--accent)]" />
            </div>
            <div className="min-w-0 space-y-1">
              <h2 className="text-[19px] font-semibold">Автозагрузка без Firebase и привязки к домену</h2>
              <p className="liquid-muted text-[13px]">
                Работает с любого домена (хоть меняйте каждый день) через ваш собственный Google Apps Script — без всплывающих окон и без Firebase Console.
              </p>
            </div>
          </div>

          <div className="space-y-2.5 text-[13px]">
            <div className="glass small p-3.5 space-y-1.5">
              <div className="font-semibold">1. Создайте веб-приложение Google Apps Script</div>
              <p className="liquid-muted text-[12px]">
                Откройте{' '}
                <a
                  href="https://script.google.com/"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-[var(--accent)] underline underline-offset-2"
                >
                  script.google.com
                </a>{' '}
                → «Новый проект» → вставьте код ниже и сохраните.
              </p>
              <div className="flex flex-wrap gap-2 pt-1">
                <button
                  type="button"
                  onClick={() =>
                    void copyText(
                      'apps-script',
                      GOOGLE_DRIVE_APPS_SCRIPT_CODE,
                      'Код Google Apps Script скопирован.'
                    )
                  }
                  className="liquid-btn sm"
                >
                  {copiedId === 'apps-script' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  {copiedId === 'apps-script' ? 'Скопировано' : 'Скопировать код скрипта'}
                </button>
                <button
                  type="button"
                  onClick={() => setShowScript((v) => !v)}
                  className="liquid-btn ghost sm"
                >
                  {showScript ? 'Скрыть код' : 'Показать код'}
                </button>
              </div>
              {showScript && (
                <pre className="liquid-code mt-2 max-h-60 overflow-auto p-3 text-[11px]">
                  {GOOGLE_DRIVE_APPS_SCRIPT_CODE}
                </pre>
              )}
            </div>

            <div className="glass small p-3.5 space-y-1.5">
              <div className="font-semibold">2. Разверните скрипт как веб-приложение</div>
              <p className="liquid-muted text-[12px]">
                «Начать развёртывание» → «Новое развёртывание» → тип «Веб-приложение» → Запуск от имени: <strong>Меня</strong> → У кого есть доступ: <strong>Все</strong>. Скопируйте полученный URL вида <code className="font-mono text-[var(--ink)]">https://script.google.com/macros/s/…/exec</code>.
              </p>
            </div>

            <div className="glass small p-3.5 space-y-1.5">
              <div className="font-semibold">3. Добавьте переменную на хостинге (Netlify / VPS)</div>
              <p className="liquid-muted text-[12px]">
                Укажите в переменных окружения сайта и передеплойте:
              </p>
              <div className="space-y-1 pt-0.5 font-mono text-[11px]">
                <div><code className="text-[var(--ink)]">GOOGLE_DRIVE_WEBHOOK_URL</code> — URL вашего веб-приложения</div>
                <div><code className="text-[var(--ink)]">GOOGLE_DRIVE_WEBHOOK_SECRET</code> — необязательный общий пароль (продублируйте в Script Properties)</div>
                <div><code className="text-[var(--ink)]">GOOGLE_DRIVE_FOLDER_NAME</code> — имя папки (по умолчанию «{driveFolderName}»)</div>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-1">
            <button
              type="button"
              disabled={checkingStatus}
              onClick={() => void handleCheckConnection()}
              className="liquid-btn sm"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${checkingStatus ? 'animate-spin' : ''}`} />
              {checkingStatus ? 'Проверяем…' : 'Проверить подключение'}
            </button>
          </div>
        </div>
      ) : (
        <div className="glass space-y-3 p-[18px]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="text-[15px] font-semibold">Google Drive подключён (без Firebase)</div>
              <div className="liquid-muted text-[12px]">
                Серверная выгрузка в папку «{driveFolderName}» — работает на любом домене
              </div>
            </div>
            {folderUrl && (
              <a
                href={folderUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="liquid-chip on"
              >
                <FolderOpen className="h-3.5 w-3.5" />
                Открыть папку
              </a>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <span className="liquid-dim mr-1 text-[11px]">Формат выгрузки:</span>
            {(['happ_base64', 'links_txt', 'clash_yaml', 'singbox_json'] as const).map((fmt) => (
              <button
                key={fmt}
                type="button"
                onClick={() => setBulkFormat(fmt)}
                className={`liquid-chip py-1 text-[11px] ${bulkFormat === fmt ? 'on' : ''}`}
              >
                {DRIVE_FORMAT_META[fmt].short}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <button
              type="button"
              disabled={bulkBusy || activeUsersCount === 0}
              onClick={() => setConfirmBulk('all_users')}
              className="liquid-btn sm block"
            >
              <Users className="h-4 w-4" />
              Клиенты ({activeUsersCount})
            </button>
            <button
              type="button"
              disabled={bulkBusy || activeServersCount === 0}
              onClick={() => setConfirmBulk('all_servers')}
              className="liquid-btn ghost sm block"
            >
              <Server className="h-4 w-4" />
              Серверы ({activeServersCount})
            </button>
            {isOwner && (
              <button
                type="button"
                disabled={bulkBusy}
                onClick={() => setConfirmBulk('panel_bundle')}
                className="liquid-btn ghost sm block"
              >
                <CloudUpload className="h-4 w-4" />
                Экспорт панели
              </button>
            )}
          </div>
        </div>
      )}

      <div className="glass space-y-3 p-[18px]">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="liquid-section-title">Опубликованные ссылки Google Drive</div>
            <p className="liquid-muted mt-0.5 text-[12px]">
              Обновляются автоматически при любых изменениях клиентов и серверов — ссылка и QR не меняются.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {driveConfigured && pendingOrFailedCount > 0 && (
              <button
                type="button"
                disabled={syncingPending || syncingAll}
                onClick={() => void handleSyncPending()}
                className="liquid-btn ghost sm"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${syncingPending ? 'animate-spin' : ''}`} />
                Синхр. очередь ({pendingOrFailedCount})
              </button>
            )}
            {driveConfigured && syncableCount > 0 && (
              <button
                type="button"
                disabled={syncingAll || syncingPending}
                onClick={() => void handleSyncAll()}
                className="liquid-btn ghost sm"
                title="Перезалить актуальные данные во все существующие файлы Google Drive без смены ссылок"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${syncingAll ? 'animate-spin' : ''}`} />
                {syncingAll ? 'Обновляем…' : 'Обновить все'}
              </button>
            )}
            <span className="liquid-dim text-[12px] tabular-nums">{driveLinks.length}</span>
          </div>
        </div>

        {driveLinks.length === 0 ? (
          <div className="liquid-muted py-6 text-center text-[13px]">
            Пока ни одна подписка не выгружена на Google Drive.
          </div>
        ) : (
          <div className="liquid-list px-0">
            {driveLinks.map((item) => (
              <div key={item.id} className="liquid-item flex-wrap sm:flex-nowrap">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="truncate text-[15px] font-semibold">{item.targetName}</span>
                    <span className="liquid-chip py-0.5 text-[10px]">
                      {item.kind === 'user' ? 'Клиент' : item.kind === 'server' ? 'Сервер' : 'Панель'}
                    </span>
                    <span className="liquid-chip on py-0.5 text-[10px]">
                      {DRIVE_FORMAT_META[item.format].short}
                    </span>
                  </div>
                  <div className="liquid-dim truncate font-mono text-[11px]">{item.directUrl}</div>
                  <div className="liquid-muted text-[11px] tabular-nums">
                    {item.fileName} · обновлено {formatRelativeTime(item.updatedAt)}
                    {item.syncStatus === 'pending' && (
                      <span className="ml-1.5 text-amber-300">· В очереди</span>
                    )}
                    {item.syncStatus === 'failed' && (
                      <span className="ml-1.5 text-rose-400">
                        · Ошибка{item.syncError ? `: ${item.syncError}` : ''}
                      </span>
                    )}
                    {(!item.syncStatus || item.syncStatus === 'synced') && (
                      <span className="ml-1.5 text-emerald-300/90">· Синхронизировано</span>
                    )}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {driveConfigured && item.kind !== 'bundle' && (
                    <button
                      type="button"
                      disabled={syncingLinkId === item.id || syncingPending}
                      onClick={() => void handleSyncSingleLink(item)}
                      className="liquid-chip"
                      title="Синхронизировать этот файл сейчас"
                    >
                      <RefreshCw className={`h-3.5 w-3.5 ${syncingLinkId === item.id ? 'animate-spin' : ''}`} />
                      Синхр.
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => void copyText(item.id, item.directUrl, 'Ссылка скопирована')}
                    className="liquid-chip on"
                  >
                    {copiedId === item.id ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedId === item.id ? 'Готово' : 'Копировать'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setQrLink(item)}
                    className="liquid-chip"
                    title="QR-код"
                  >
                    <QrCode className="h-3.5 w-3.5" />
                  </button>
                  {item.kind !== 'bundle' && (
                    <a href={item.happDeepLink} className="liquid-chip">
                      Happ
                    </a>
                  )}
                  <a
                    href={item.viewUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="liquid-chip"
                    title="Открыть в Drive"
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                  </a>
                  <button
                    type="button"
                    disabled={deleting}
                    onClick={() => setDeleteLinkTarget(item)}
                    className="liquid-chip"
                    title="Удалить с Диска"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {driveConfigured && isOwner && (
        <div className="glass space-y-3 p-[18px]">
          <div className="flex items-center justify-between gap-2">
            <div>
              <div className="liquid-section-title">Файлы в папке Google Drive</div>
              <p className="liquid-muted mt-0.5 text-[12px]">{driveFolderName}</p>
            </div>
            <span className="liquid-chip tabular-nums">{files.length}</span>
          </div>

          {filesError && (
            <div className="glass small flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-[13px]">
              <span>{filesError}</span>
              <button type="button" onClick={() => void loadDriveFiles()} className="liquid-chip on">
                Повторить
              </button>
            </div>
          )}

          {loadingFiles ? (
            <div className="space-y-2">
              <Skeleton className="h-12 w-full rounded-[14px]" />
              <Skeleton className="h-12 w-full rounded-[14px]" />
            </div>
          ) : files.length === 0 ? (
            <div className="liquid-muted py-5 text-center text-[13px]">
              В папке пока нет файлов.
            </div>
          ) : (
            <div className="liquid-list px-0">
              {files.map((f) => (
                <div key={f.id} className="liquid-item">
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[14px] font-medium">{f.name}</div>
                    <div className="liquid-dim text-[11px] tabular-nums">
                      {f.size ? formatBytes(Number(f.size)) : '—'}
                      {f.modifiedTime ? ` · ${formatRelativeTime(f.modifiedTime)}` : ''}
                      {f.shared ? ' · доступен по ссылке' : ''}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5">
                    {f.webViewLink && (
                      <a
                        href={f.webViewLink}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="liquid-chip"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                      </a>
                    )}
                    <button
                      type="button"
                      disabled={deleting}
                      onClick={() => setDeleteRawFileTarget(f)}
                      className="liquid-chip"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      <ConfirmModal
        open={Boolean(confirmBulk)}
        title={
          confirmBulk === 'all_users'
            ? `Выгрузить подписки ${activeUsersCount} клиентов?`
            : confirmBulk === 'all_servers'
              ? `Выгрузить подписки ${activeServersCount} серверов?`
              : 'Выгрузить сводный экспорт панели?'
        }
        description={
          confirmBulk === 'panel_bundle'
            ? `Файл JSON с тарифами, объявлениями и профилями будет загружен в папку «${driveFolderName}» и станет доступен для чтения по прямой ссылке.`
            : `Существующие файлы формата ${DRIVE_FORMAT_META[bulkFormat].label} будут обновлены, новые — созданы в папке «${driveFolderName}» с доступом «Чтение по ссылке».`
        }
        confirmLabel="Выгрузить в Drive"
        cancelLabel="Отмена"
        busy={bulkBusy}
        onConfirm={() => void executeBulkUpload()}
        onCancel={() => !bulkBusy && setConfirmBulk(null)}
      />

      <ConfirmModal
        open={Boolean(deleteLinkTarget)}
        title={`Удалить «${deleteLinkTarget?.fileName || ''}»?`}
        description="Файл будет отправлен в корзину Google Drive и удалён из списка опубликованных ссылок панели. Старая ссылка перестанет работать."
        confirmLabel="Удалить"
        cancelLabel="Отмена"
        busy={deleting}
        onConfirm={() => void executeDeleteLink()}
        onCancel={() => !deleting && setDeleteLinkTarget(null)}
      />

      <ConfirmModal
        open={Boolean(deleteRawFileTarget)}
        title={`Удалить файл «${deleteRawFileTarget?.name || ''}» из Drive?`}
        description="Файл будет отправлен в корзину в папке Google Drive."
        confirmLabel="Удалить"
        cancelLabel="Отмена"
        busy={deleting}
        onConfirm={() => void executeDeleteRawFile()}
        onCancel={() => !deleting && setDeleteRawFileTarget(null)}
      />

      <Sheet
        open={Boolean(qrLink)}
        onClose={() => setQrLink(null)}
        center
        title="QR · Google Drive"
        description={qrLink ? `${qrLink.targetName} · ${qrLink.fileName}` : undefined}
      >
        {qrLink && (
          <div className="flex flex-col items-center gap-3">
            {qrDataUrl && (
              <img
                src={qrDataUrl}
                alt={`QR ${qrLink.targetName}`}
                className="h-52 w-52 rounded-[20px] bg-white p-2.5 shadow-lg"
              />
            )}
            <input readOnly value={qrLink.directUrl} className="liquid-input font-mono text-[11px]" />
            <input readOnly value={qrLink.altDirectUrl} className="liquid-input font-mono text-[11px]" />
            <div className="grid w-full grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => void copyText('qr-direct', qrLink.directUrl, 'Ссылка скопирована')}
                className="liquid-btn ghost sm block"
              >
                <Copy className="h-3.5 w-3.5" />
                Копировать
              </button>
              <a href={qrLink.happDeepLink} className="liquid-btn sm block">
                Открыть в Happ
              </a>
            </div>
          </div>
        )}
      </Sheet>
    </div>
  );
}
