import { useEffect, useState } from 'react';
import { Check, CloudUpload, Copy, ExternalLink, QrCode, RefreshCw, Trash2 } from 'lucide-react';
import QRCode from 'qrcode';
import { api } from '../api';
import type { DriveLinkFormat, DriveLinkKind, DrivePublishedLink } from '../types';
import {
  DRIVE_FORMAT_META,
  DriveApiError,
  deleteDriveFile,
  formatSubscriptionPayloadForDrive,
  sanitizeDriveFileName,
  uploadOrUpdateDriveFile,
} from '../lib/googleDriveApi';
import { ConfirmModal } from './ConfirmModal';
import { GoogleSignInButton } from './GoogleSignInButton';
import { Sheet } from './ui';

export interface GoogleDrivePublishPayload {
  kind: Exclude<DriveLinkKind, 'bundle'>;
  targetId: string;
  targetName: string;
  happSubscriptionText: string;
  allLinksText: string;
  clashYaml: string;
  singboxJson: string;
}

interface GoogleDrivePublishCardProps {
  payload: GoogleDrivePublishPayload;
  driveLinks: DrivePublishedLink[];
  driveToken: string | null;
  driveUserEmail?: string | null;
  isSigningIn: boolean;
  onSignIn: () => Promise<string | null>;
  onDriveUnauthorized: () => void;
  onRefreshDriveLinks: () => Promise<void>;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
}

const FORMAT_OPTIONS: DriveLinkFormat[] = ['happ_base64', 'links_txt', 'clash_yaml', 'singbox_json'];

export function GoogleDrivePublishCard({
  payload,
  driveLinks,
  driveToken,
  driveUserEmail,
  isSigningIn,
  onSignIn,
  onDriveUnauthorized,
  onRefreshDriveLinks,
  onNotify,
}: GoogleDrivePublishCardProps) {
  const [format, setFormat] = useState<DriveLinkFormat>('happ_base64');
  const [confirmUploadOpen, setConfirmUploadOpen] = useState(false);
  const [confirmDeleteTarget, setConfirmDeleteTarget] = useState<DrivePublishedLink | null>(null);
  const [busy, setBusy] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [qrLink, setQrLink] = useState<DrivePublishedLink | null>(null);
  const [qrDataUrl, setQrDataUrl] = useState<string>('');

  const matchingLinks = driveLinks.filter(
    (item) => item.kind === payload.kind && item.targetId === payload.targetId
  );
  const currentLink = matchingLinks.find((item) => item.format === format) || null;
  const primaryLink = currentLink || matchingLinks[0] || null;

  useEffect(() => {
    if (!qrLink) {
      setQrDataUrl('');
      return;
    }
    let active = true;
    void QRCode.toDataURL(qrLink.directUrl, {
      margin: 1,
      width: 320,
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

  const copyText = async (id: string, value: string, msg = 'Ссылка Google Drive скопирована') => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      onNotify(msg);
      setTimeout(() => setCopiedId(null), 1800);
    } catch {
      onNotify('Не удалось скопировать ссылку.', 'error');
    }
  };

  const handleRequestUpload = async () => {
    if (!driveToken) {
      const token = await onSignIn();
      if (!token) return;
    }
    setConfirmUploadOpen(true);
  };

  const executeUpload = async () => {
    const token = driveToken;
    if (!token) {
      setConfirmUploadOpen(false);
      return;
    }
    setBusy(true);
    try {
      const formatted = formatSubscriptionPayloadForDrive(format, {
        happSubscriptionText: payload.happSubscriptionText,
        allLinksText: payload.allLinksText,
        clashYaml: payload.clashYaml,
        singboxJson: payload.singboxJson,
      });
      if (!formatted.content.trim()) {
        throw new Error('Нет активных ссылок для выгрузки в Google Drive.');
      }
      const fileName = sanitizeDriveFileName(
        `${payload.kind === 'server' ? 'srv' : 'sub'}_${payload.targetName}_${DRIVE_FORMAT_META[format].short}`,
        formatted.ext
      );
      const uploaded = await uploadOrUpdateDriveFile(token, {
        existingFileId: currentLink?.driveFileId || null,
        folderId: currentLink?.folderId || null,
        fileName,
        mimeType: formatted.mimeType,
        content: formatted.content,
        makePublic: true,
      });
      await api.saveDriveLink({
        kind: payload.kind,
        targetId: payload.targetId,
        targetName: payload.targetName,
        format,
        driveFileId: uploaded.fileId,
        folderId: uploaded.folderId,
        fileName: uploaded.fileName,
        isPublic: uploaded.isPublic,
      });
      await onRefreshDriveLinks();
      setConfirmUploadOpen(false);
      onNotify(
        currentLink
          ? `Файл «${uploaded.fileName}» обновлён на Google Drive.`
          : `Выгружено в Google Drive: ${uploaded.fileName}`
      );
    } catch (err) {
      if (err instanceof DriveApiError && err.status === 401) {
        onDriveUnauthorized();
        onNotify('Сессия Google Drive истекла. Войдите снова.', 'error');
      } else {
        onNotify(err instanceof Error ? err.message : 'Ошибка выгрузки в Google Drive.', 'error');
      }
    } finally {
      setBusy(false);
    }
  };

  const executeDelete = async () => {
    if (!confirmDeleteTarget) return;
    setBusy(true);
    try {
      if (driveToken) {
        await deleteDriveFile(driveToken, confirmDeleteTarget.driveFileId);
      }
      await api.deleteDriveLink(confirmDeleteTarget.id);
      await onRefreshDriveLinks();
      setConfirmDeleteTarget(null);
      onNotify(`Ссылка Google Drive удалена (${confirmDeleteTarget.fileName}).`);
    } catch (err) {
      if (err instanceof DriveApiError && err.status === 401) {
        onDriveUnauthorized();
        onNotify('Сессия Google Drive истекла. Войдите снова.', 'error');
      } else {
        onNotify(err instanceof Error ? err.message : 'Не удалось удалить файл из Google Drive.', 'error');
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="glass small space-y-3 p-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="flex items-center gap-1.5 text-[13px] font-semibold">
            <CloudUpload className="h-4 w-4 text-[var(--accent)]" />
            <span>Ссылка через Google Drive</span>
          </div>
          <div className="liquid-dim text-[11px]">
            {driveToken
              ? `Подключено: ${driveUserEmail || 'Google аккаунт'}`
              : 'Выгрузка подписки на Диск — прямая ссылка вместо адреса панели'}
          </div>
        </div>
        {primaryLink && (
          <span className="liquid-chip on py-0.5 text-[10px]">
            На Диске ({matchingLinks.length})
          </span>
        )}
      </div>

      <div className="flex flex-wrap gap-1.5">
        {FORMAT_OPTIONS.map((opt) => {
          const exists = matchingLinks.some((l) => l.format === opt);
          return (
            <button
              key={opt}
              type="button"
              onClick={() => setFormat(opt)}
              className={`liquid-chip py-1 text-[11px] ${format === opt ? 'on' : ''}`}
            >
              {DRIVE_FORMAT_META[opt].short}
              {exists ? ' •' : ''}
            </button>
          );
        })}
      </div>

      {primaryLink && (
        <div className="space-y-2 rounded-[14px] border border-[var(--edge-soft)] bg-[var(--field-bg)] p-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="truncate text-[11px] font-medium">
              {primaryLink.fileName} · {DRIVE_FORMAT_META[primaryLink.format].short}
            </span>
            <div className="flex flex-wrap gap-1">
              <button
                type="button"
                onClick={() => void copyText(primaryLink.id, primaryLink.directUrl)}
                className="liquid-chip on py-0.5 text-[11px]"
              >
                {copiedId === primaryLink.id ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                {copiedId === primaryLink.id ? 'Готово' : 'Копировать'}
              </button>
              <button
                type="button"
                onClick={() => setQrLink(primaryLink)}
                className="liquid-chip py-0.5 text-[11px]"
                title="QR-код ссылки Google Drive"
              >
                <QrCode className="h-3 w-3" />
              </button>
              <a
                href={primaryLink.happDeepLink}
                className="liquid-chip py-0.5 text-[11px]"
                title="Открыть Google Drive ссылку в Happ"
              >
                Happ
              </a>
              <a
                href={primaryLink.viewUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="liquid-chip py-0.5 text-[11px]"
                title="Открыть файл в Google Drive"
              >
                <ExternalLink className="h-3 w-3" />
              </a>
              <button
                type="button"
                disabled={busy}
                onClick={() => setConfirmDeleteTarget(primaryLink)}
                className="liquid-chip py-0.5 text-[11px]"
                title="Удалить файл с Google Drive"
              >
                <Trash2 className="h-3 w-3" />
              </button>
            </div>
          </div>
          <input
            readOnly
            value={primaryLink.directUrl}
            className="liquid-input font-mono text-[11px]"
          />
        </div>
      )}

      {!driveToken ? (
        <div className="flex flex-wrap items-center justify-between gap-2 pt-0.5">
          <GoogleSignInButton
            onClick={() => void onSignIn()}
            disabled={isSigningIn}
            label={isSigningIn ? 'Подключение…' : 'Подключить Google Drive'}
            className="h-9 px-4 text-[13px]"
          />
        </div>
      ) : (
        <button
          type="button"
          disabled={busy}
          onClick={() => void handleRequestUpload()}
          className="liquid-btn ghost sm block"
        >
          {currentLink ? <RefreshCw className="h-3.5 w-3.5" /> : <CloudUpload className="h-3.5 w-3.5" />}
          {currentLink
            ? `Обновить ${DRIVE_FORMAT_META[format].short} на Google Drive`
            : `Выгрузить ${DRIVE_FORMAT_META[format].short} в Google Drive`}
        </button>
      )}

      <ConfirmModal
        open={confirmUploadOpen}
        title={
          currentLink
            ? `Обновить файл на Google Drive?`
            : `Выгрузить подписку в Google Drive?`
        }
        description={
          currentLink
            ? `Файл «${currentLink.fileName}» для «${payload.targetName}» будет перезаписан актуальной версией (${DRIVE_FORMAT_META[format].label}) и останется доступен по прямой ссылке для всех, у кого она есть.`
            : `В папке «VPN Panel Subscriptions» на вашем Google Drive будет создан файл (${DRIVE_FORMAT_META[format].label}) для «${payload.targetName}» с доступом «Чтение по ссылке», чтобы VPN-клиенты могли скачивать его напрямую.`
        }
        confirmLabel={currentLink ? 'Обновить файл' : 'Выгрузить и открыть ссылку'}
        cancelLabel="Отмена"
        busy={busy}
        onConfirm={() => void executeUpload()}
        onCancel={() => !busy && setConfirmUploadOpen(false)}
      />

      <ConfirmModal
        open={Boolean(confirmDeleteTarget)}
        title={`Удалить «${confirmDeleteTarget?.fileName || ''}»?`}
        description={
          driveToken
            ? 'Файл будет удалён из вашего Google Drive и из списка ссылок панели. Старая ссылка перестанет работать.'
            : 'Запись будет удалена из панели. Чтобы удалить сам файл с Google Drive, сначала подключите Google-аккаунт.'
        }
        confirmLabel="Удалить"
        cancelLabel="Отмена"
        busy={busy}
        onConfirm={() => void executeDelete()}
        onCancel={() => !busy && setConfirmDeleteTarget(null)}
      />

      <Sheet
        open={Boolean(qrLink)}
        onClose={() => setQrLink(null)}
        center
        title={qrLink ? `QR · Google Drive` : ''}
        description={qrLink ? `${qrLink.targetName} · ${qrLink.fileName}` : undefined}
      >
        {qrLink && (
          <div className="flex flex-col items-center gap-3">
            {qrDataUrl && (
              <img
                src={qrDataUrl}
                alt={`QR Google Drive для ${qrLink.targetName}`}
                className="h-52 w-52 rounded-[20px] bg-white p-2.5 shadow-lg"
              />
            )}
            <input readOnly value={qrLink.directUrl} className="liquid-input font-mono text-[11px]" />
            <div className="grid w-full grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => void copyText('qr-url', qrLink.directUrl)}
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
