import { useEffect, useMemo, useState } from 'react';
import { Check, Cloud, Copy, Download, ExternalLink, Search, Smartphone, Trash2 } from 'lucide-react';
import { api } from '../api';
import type { DrivePublishedLink, SubProfile, UserConfigPayload, UserSubscriptionInfo } from '../types';
import { buildClientDeepLinks, detectClientApp, downloadTextFile, formatRelativeTime, getStatusLabel } from '../utils';
import { ConfirmModal } from './ConfirmModal';
import { GoogleDrivePublishCard } from './GoogleDrivePublishButton';
import { Sheet } from './ui';

interface SubscriptionsViewProps {
  subscriptions: UserSubscriptionInfo[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  embedded?: boolean;
  onBack?: () => void;
  driveLinks?: DrivePublishedLink[];
  driveToken?: string | null;
  driveUserEmail?: string | null;
  isSigningInDrive?: boolean;
  onDriveSignIn?: () => Promise<string | null>;
  onDriveUnauthorized?: () => void;
  onRefreshDriveLinks?: () => Promise<void>;
}

type PreviewTab = 'happ' | 'all' | 'vless' | 'vmess' | 'trojan' | 'ss' | 'hysteria2' | 'clash' | 'singbox';
type SubFilter = 'all' | 'active' | 'device_full' | 'revoked' | 'never';

const SUB_FILTERS: Array<{ id: SubFilter; label: string }> = [
  { id: 'all', label: 'Все' },
  { id: 'active', label: 'Активные' },
  { id: 'device_full', label: 'Лимит устр.' },
  { id: 'never', label: 'Не открывались' },
  { id: 'revoked', label: 'Отозваны' },
];

const DEVICE_LIMIT_PRESETS = [1, 2, 3, 5, 10] as const;

export function SubscriptionsView({
  subscriptions,
  onRefresh,
  onNotify,
  embedded = false,
  onBack,
  driveLinks = [],
  driveToken = null,
  driveUserEmail = null,
  isSigningInDrive = false,
  onDriveSignIn,
  onDriveUnauthorized,
  onRefreshDriveLinks,
}: SubscriptionsViewProps) {
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<SubFilter>('all');
  const [sortBy, setSortBy] = useState<'name' | 'fetches' | 'recent'>('name');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [rotateTarget, setRotateTarget] = useState<UserSubscriptionInfo | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<UserSubscriptionInfo | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<UserSubscriptionInfo | null>(null);
  const [happEditTarget, setHappEditTarget] = useState<UserSubscriptionInfo | null>(null);
  const [happTitleInput, setHappTitleInput] = useState('');
  const [happIntervalInput, setHappIntervalInput] = useState('');
  const [busy, setBusy] = useState(false);

  const [previewPayload, setPreviewPayload] = useState<UserConfigPayload | null>(null);
  const [previewTab, setPreviewTab] = useState<PreviewTab>('happ');
  const [selectedProfileId, setSelectedProfileId] = useState<string>('');
  const [profiles, setProfiles] = useState<SubProfile[]>([]);
  const [appFilter, setAppFilter] = useState<string>('all');
  const [showQr, setShowQr] = useState(true);
  const [devicesUserId, setDevicesUserId] = useState<string | null>(null);
  const [devicesBusy, setDevicesBusy] = useState(false);
  const [resetDevicesTarget, setResetDevicesTarget] = useState<UserSubscriptionInfo | null>(null);

  useEffect(() => {
    api
      .listSubProfiles()
      .then((res) => setProfiles(res.profiles || []))
      .catch(() => {});
  }, []);

  const appCounts = useMemo(() => {
    const map = new Map<string, number>();
    for (const s of subscriptions) {
      const app = detectClientApp(s.lastUserAgent);
      if (app) map.set(app, (map.get(app) || 0) + 1);
    }
    return Array.from(map.entries()).sort((a, b) => b[1] - a[1]);
  }, [subscriptions]);

  const devicesSub = devicesUserId
    ? subscriptions.find((s) => s.userId === devicesUserId) || null
    : null;

  useEffect(() => {
    if (!previewPayload && !devicesUserId) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (previewPayload) setPreviewPayload(null);
      else if (devicesUserId) setDevicesUserId(null);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [previewPayload, devicesUserId]);

  const filtered = subscriptions
    .filter((sub) => {
      if (filter === 'active' && (sub.revoked || sub.userStatus !== 'active')) return false;
      if (
        filter === 'device_full' &&
        (sub.revoked || !sub.maxDevices || (sub.deviceCount ?? 0) < sub.maxDevices)
      ) {
        return false;
      }
      if (filter === 'revoked' && !sub.revoked) return false;
      if (filter === 'never' && sub.fetchCount > 0) return false;
      const client = detectClientApp(sub.lastUserAgent) || '';
      if (appFilter !== 'all' && client !== appFilter) return false;
      const q = search.trim().toLowerCase();
      if (!q) return true;
      return (
        (sub.userName || '').toLowerCase().includes(q) ||
        (sub.ownerUsername || '').toLowerCase().includes(q) ||
        client.toLowerCase().includes(q) ||
        (sub.lastUserAgent || '').toLowerCase().includes(q) ||
        sub.tokenPreview.toLowerCase().includes(q)
      );
    })
    .slice()
    .sort((a, b) => {
      if (sortBy === 'fetches') return (b.fetchCount || 0) - (a.fetchCount || 0);
      if (sortBy === 'recent') {
        const ta = a.lastFetchedAt ? Date.parse(a.lastFetchedAt) : 0;
        const tb = b.lastFetchedAt ? Date.parse(b.lastFetchedAt) : 0;
        return tb - ta;
      }
      return (a.userName || '').localeCompare(b.userName || '', 'ru');
    });

  const getUserDriveLink = (userId: string) => {
    const matches = driveLinks.filter((d) => d.kind === 'user' && d.targetId === userId);
    return matches.find((d) => d.format === 'happ_base64') || matches[0] || null;
  };

  const getPrimarySubUrl = (sub: UserSubscriptionInfo) =>
    getUserDriveLink(sub.userId)?.directUrl || sub.subscriptionUrl;

  const exportableSubs = filtered.filter((s) => !s.revoked && Boolean(s.subscriptionUrl));

  const handleCopyAllSubs = async () => {
    if (exportableSubs.length === 0) {
      onNotify('Нет активных ссылок для копирования.', 'error');
      return;
    }
    const text = exportableSubs.map((s) => `${s.userName || s.userId}: ${getPrimarySubUrl(s)}`).join('\n');
    try {
      await navigator.clipboard.writeText(text);
      onNotify(`Скопировано ссылок: ${exportableSubs.length}`);
    } catch {
      onNotify('Не удалось скопировать ссылки.', 'error');
    }
  };

  const handleExportSubsTxt = () => {
    if (exportableSubs.length === 0) {
      onNotify('Нет активных ссылок для экспорта.', 'error');
      return;
    }
    const text = exportableSubs.map((s) => `${s.userName || s.userId}: ${getPrimarySubUrl(s)}`).join('\n');
    downloadTextFile(`vpn-subscriptions-${new Date().toISOString().slice(0, 10)}.txt`, text, 'text/plain;charset=utf-8');
    onNotify(`Экспортировано ссылок: ${exportableSubs.length}`);
  };

  const copyText = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      onNotify('Ссылка скопирована');
      setTimeout(() => setCopiedId(null), 1800);
    } catch {
      onNotify('Не удалось скопировать.', 'error');
    }
  };

  const openPreview = async (sub: UserSubscriptionInfo) => {
    try {
      const data = await api.getUserConfig(sub.userId);
      setPreviewTab('happ');
      setSelectedProfileId('');
      setShowQr(true);
      setPreviewPayload(data);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось загрузить превью.', 'error');
    }
  };

  const confirmRotate = async () => {
    if (!rotateTarget) return;
    setBusy(true);
    try {
      await api.rotateSubscription(rotateTarget.userId);
      onNotify(`Токен обновлён для ${rotateTarget.userName}. Старая ссылка отключена.`);
      setRotateTarget(null);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка смены токена.', 'error');
    } finally {
      setBusy(false);
    }
  };

  const confirmRevoke = async () => {
    if (!revokeTarget) return;
    setBusy(true);
    try {
      await api.revokeSubscription(revokeTarget.userId, 'revoke');
      onNotify(`Подписка отозвана: ${revokeTarget.userName}.`);
      setRevokeTarget(null);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка отзыва.', 'error');
    } finally {
      setBusy(false);
    }
  };

  const confirmDeleteSubscription = async () => {
    if (!deleteTarget) return;
    setBusy(true);
    try {
      await api.revokeSubscription(deleteTarget.userId, 'delete');
      onNotify(`Подписка удалена, устройства сброшены: ${deleteTarget.userName}.`);
      setDeleteTarget(null);
      await onRefresh();
      await onRefreshDriveLinks?.();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка удаления подписки.', 'error');
    } finally {
      setBusy(false);
    }
  };

  const openHappEdit = (sub: UserSubscriptionInfo) => {
    setHappEditTarget(sub);
    setHappTitleInput(sub.subTitle || '');
    setHappIntervalInput(sub.subUpdateIntervalHours ? String(sub.subUpdateIntervalHours) : '');
  };

  const saveHappSettings = async () => {
    if (!happEditTarget) return;
    setBusy(true);
    try {
      const nextTitle = happTitleInput.trim() === '' ? null : happTitleInput.trim().slice(0, 25);
      const nextInterval =
        happIntervalInput.trim() === ''
          ? null
          : Math.max(1, Math.min(168, Math.round(Number(happIntervalInput) || 1)));
      await api.updateUser(happEditTarget.userId, {
        subTitle: nextTitle,
        subUpdateIntervalHours: nextInterval,
      });
      onNotify(`Настройки Happ сохранены для «${happEditTarget.userName || happEditTarget.userId}».`);
      setHappEditTarget(null);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось сохранить настройки Happ.', 'error');
    } finally {
      setBusy(false);
    }
  };

  const handleSetSubMaxDevices = async (sub: UserSubscriptionInfo, value: number | null) => {
    setDevicesBusy(true);
    try {
      await api.updateUser(sub.userId, { maxDevices: value });
      onNotify(
        value === null
          ? `${sub.userName}: лимит устройств снят (∞).`
          : `${sub.userName}: лимит устройств — ${value}.`
      );
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось изменить лимит устройств.', 'error');
    } finally {
      setDevicesBusy(false);
    }
  };

  const handleRemoveSubDevice = async (sub: UserSubscriptionInfo, deviceId: string) => {
    setDevicesBusy(true);
    try {
      await api.removeUserDevice(sub.userId, deviceId);
      onNotify('Устройство отвязано.');
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось отвязать устройство.', 'error');
    } finally {
      setDevicesBusy(false);
    }
  };

  const confirmResetDevices = async () => {
    if (!resetDevicesTarget) return;
    setDevicesBusy(true);
    try {
      const res = await api.resetUserDevices(resetDevicesTarget.userId);
      onNotify(`Сброшено устройств: ${res.clearedCount}.`);
      setResetDevicesTarget(null);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось сбросить устройства.', 'error');
    } finally {
      setDevicesBusy(false);
    }
  };

  const previewText = previewPayload
    ? previewTab === 'happ'
      ? previewPayload.happSubscriptionText
      : previewTab === 'all'
        ? previewPayload.allLinks.map((l) => l.link).join('\n\n')
        : previewTab === 'vmess'
          ? (previewPayload.vmessLinks || []).map((l) => l.link).join('\n\n')
          : previewTab === 'trojan'
            ? (previewPayload.trojanLinks || []).map((l) => l.link).join('\n\n')
            : previewTab === 'ss'
            ? previewPayload.ssLinks.map((l) => l.link).join('\n\n')
            : previewTab === 'hysteria2'
              ? previewPayload.hy2Links.map((l) => l.link).join('\n\n')
              : previewTab === 'clash'
                ? previewPayload.clashYaml
                : previewTab === 'singbox'
                  ? previewPayload.singboxJson
                  : previewPayload.vlessLinks.map((l) => l.link).join('\n\n')
    : '';

  const getPortalUrl = (subUrl: string) => subUrl.replace('/api/sub/', '/sub/');

  const body = (
    <div className="glass p-[18px] space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="liquid-section-title">Подписки</div>
          <p className="liquid-muted mt-0.5 text-[13px]">
            Одна ссылка на пользователя: Happ, VLESS, VMess, Trojan, SS-2022, Hysteria2, Clash и sing-box.
          </p>
        </div>
        <span className="liquid-chip tabular-nums">{filtered.length} из {subscriptions.length}</span>
      </div>

      {subscriptions.length > 0 && (
        <div className="space-y-2.5">
          <div className="relative">
            <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ink-3)]" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Поиск по имени, админу или клиенту (Happ, v2rayNG…)"
              className="liquid-input pl-10"
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex gap-1.5 overflow-x-auto pb-0.5">
              {SUB_FILTERS.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setFilter(f.id)}
                  className={`liquid-chip whitespace-nowrap ${filter === f.id ? 'on' : ''}`}
                >
                  {f.label}
                </button>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {([
                ['name', 'Имя'],
                ['fetches', 'Запросы'],
                ['recent', 'Активность'],
              ] as const).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setSortBy(key)}
                  className={`liquid-chip ${sortBy === key ? 'on' : ''}`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          {appCounts.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="liquid-dim text-[11px] mr-1">Приложения:</span>
              <button
                type="button"
                onClick={() => setAppFilter('all')}
                className={`liquid-chip py-0.5 text-[11px] ${appFilter === 'all' ? 'on' : ''}`}
              >
                Все
              </button>
              {appCounts.map(([appName, cnt]) => (
                <button
                  key={appName}
                  type="button"
                  onClick={() => setAppFilter(appFilter === appName ? 'all' : appName)}
                  className={`liquid-chip py-0.5 text-[11px] tabular-nums ${appFilter === appName ? 'on' : ''}`}
                >
                  {appName} ({cnt})
                </button>
              ))}
            </div>
          )}
          {exportableSubs.length > 0 && (
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => void handleCopyAllSubs()}
                className="liquid-btn ghost sm"
              >
                <Copy className="h-3.5 w-3.5" />
                Копировать все ({exportableSubs.length})
              </button>
              <button
                type="button"
                onClick={handleExportSubsTxt}
                className="liquid-btn ghost sm"
              >
                <Download className="h-3.5 w-3.5" />
                Экспорт TXT
              </button>
            </div>
          )}
        </div>
      )}

      {filtered.length === 0 ? (
        <div className="liquid-muted py-6 text-center text-[13px]">
          {subscriptions.length === 0 ? 'Подписок пока нет.' : 'Нет подписок по выбранному фильтру.'}
        </div>
      ) : (
        <div className="liquid-list px-0">
          {filtered.map((sub) => {
            const clientApp = detectClientApp(sub.lastUserAgent);
            return (
              <div key={sub.id} className="liquid-item flex-wrap sm:flex-nowrap">
                <span
                  className={`liquid-dot ${!sub.revoked && sub.userStatus === 'active' ? '' : 'off'}`}
                />
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="truncate text-[15px] font-semibold">{sub.userName}</span>
                    {clientApp && (
                      <span className="liquid-chip py-0.5 text-[11px]">{clientApp}</span>
                    )}
                    <span className="liquid-dim text-[12px]">
                      {sub.revoked ? 'отозвана' : sub.userStatus ? getStatusLabel(sub.userStatus) : 'активна'}
                    </span>
                  </div>
                  <div className="liquid-muted truncate text-[12px] tabular-nums">
                    {sub.lastFetchedAt
                      ? `Обновлена ${formatRelativeTime(sub.lastFetchedAt)}`
                      : 'Ни разу не открывали'}{' '}
                    · {sub.serverCount ?? 0} серв. · {sub.fetchCount} запр.
                    {(sub.maxDevices || (sub.deviceCount ?? 0) > 0) && (
                      <>
                        {' · '}
                        {sub.deviceCount ?? 0}/{sub.maxDevices ?? '∞'} устр.
                      </>
                    )}
                    {sub.subTitle ? ` · «${sub.subTitle}»` : ''}
                    {sub.subUpdateIntervalHours ? ` · авто ${sub.subUpdateIntervalHours} ч` : ''}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {!sub.revoked && (() => {
                    const drv = getUserDriveLink(sub.userId);
                    const primaryUrl = drv?.directUrl || sub.subscriptionUrl;
                    const driveStale =
                      Boolean(drv && sub.userUpdatedAt && Date.parse(sub.userUpdatedAt) > Date.parse(drv.updatedAt));
                    return (
                      <>
                        {driveStale && (
                          <button
                            type="button"
                            onClick={() => openPreview(sub)}
                            className="liquid-chip py-0.5 text-[10px]"
                            title="Подписка в панели обновилась — перевыгрузите файл на Google Drive"
                          >
                            Drive устарел
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => copyText(sub.id, primaryUrl)}
                          className="liquid-chip on"
                          title={drv ? `Скопировать ссылку Google Drive (${drv.fileName})` : 'Скопировать ссылку панели'}
                        >
                          {copiedId === sub.id ? (
                            <Check className="h-3.5 w-3.5" />
                          ) : drv ? (
                            <Cloud className="h-3.5 w-3.5" />
                          ) : (
                            <Copy className="h-3.5 w-3.5" />
                          )}
                          {copiedId === sub.id ? 'Готово' : drv ? 'Drive' : 'Копировать'}
                        </button>
                        <a
                          href={getPortalUrl(sub.subscriptionUrl)}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="liquid-chip"
                          title="Открыть портал клиента"
                        >
                          <ExternalLink className="h-3.5 w-3.5" />
                        </a>
                      </>
                    );
                  })()}
                  <button
                    type="button"
                    onClick={() => setDevicesUserId(sub.userId)}
                    className={`liquid-chip tabular-nums ${
                      sub.maxDevices && (sub.deviceCount ?? 0) >= sub.maxDevices ? 'on' : ''
                    }`}
                  >
                    <Smartphone className="h-3.5 w-3.5" />
                    {sub.deviceCount ?? 0}/{sub.maxDevices ?? '∞'}
                  </button>
                  <button type="button" onClick={() => openHappEdit(sub)} className="liquid-chip">
                    Happ
                  </button>
                  <button type="button" onClick={() => openPreview(sub)} className="liquid-chip">
                    Форматы
                  </button>
                  <button type="button" onClick={() => setRotateTarget(sub)} className="liquid-chip">
                    Токен
                  </button>
                  {!sub.revoked && (
                    <button type="button" onClick={() => setRevokeTarget(sub)} className="liquid-chip">
                      Отозвать
                    </button>
                  )}
                  <button type="button" onClick={() => setDeleteTarget(sub)} className="liquid-chip">
                    Удалить
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );

  return (
    <div className={embedded ? '' : 'liquid-screen space-y-3.5'}>
      {!embedded && (
        <div className="liquid-topbar">
          <div className="flex items-center gap-3">
            {onBack && (
              <button type="button" onClick={onBack} className="liquid-btn ghost back">
                Назад
              </button>
            )}
            <div>
              <div className="liquid-muted">{subscriptions.length} ссылок</div>
              <h1 className="liquid-title">Подписки</h1>
            </div>
          </div>
        </div>
      )}

      {body}

      <Sheet
        open={Boolean(previewPayload)}
        onClose={() => setPreviewPayload(null)}
        wide
        title={previewPayload ? `Подписка · ${previewPayload.name}` : ''}
        description={
          previewPayload
            ? `${previewPayload.vlessLinks.length} VLESS · ${(previewPayload.vmessLinks || []).length} VMess · ${(previewPayload.trojanLinks || []).length} Trojan · ${previewPayload.ssLinks.length} SS-2022 · ${previewPayload.hy2Links.length} Hysteria2`
            : undefined
        }
      >
        {previewPayload && (() => {
          const previewDriveLink = selectedProfileId ? null : getUserDriveLink(previewPayload.userId);
          const activeSubUrl = selectedProfileId
            ? `${previewPayload.subscriptionUrl}${previewPayload.subscriptionUrl.includes('?') ? '&' : '?'}profile=${encodeURIComponent(selectedProfileId)}`
            : previewDriveLink?.directUrl || previewPayload.subscriptionUrl;
          const activePortalUrl = getPortalUrl(
            selectedProfileId
              ? `${previewPayload.subscriptionUrl}${previewPayload.subscriptionUrl.includes('?') ? '&' : '?'}profile=${encodeURIComponent(selectedProfileId)}`
              : previewPayload.subscriptionUrl
          );
          const deepLinks = buildClientDeepLinks(activeSubUrl, previewPayload.name);
          const activeHappLink = selectedProfileId
            ? `happ://add/${encodeURIComponent(activeSubUrl)}`
            : previewDriveLink?.happDeepLink || previewPayload.happDeepLink;
          return (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              {profiles.length > 0 ? (
                <div className="flex flex-wrap items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setSelectedProfileId('')}
                    className={`liquid-chip py-1 text-[11px] ${selectedProfileId === '' ? 'on' : ''}`}
                  >
                    Все узлы
                  </button>
                  {profiles.map((prof) => (
                    <button
                      key={prof.id}
                      type="button"
                      onClick={() => setSelectedProfileId(prof.id)}
                      className={`liquid-chip py-1 text-[11px] ${selectedProfileId === prof.id ? 'on' : ''}`}
                    >
                      {prof.name}
                    </button>
                  ))}
                </div>
              ) : <span />}
              <button
                type="button"
                onClick={() => setShowQr((v) => !v)}
                className={`liquid-chip ${showQr ? 'on' : ''}`}
              >
                QR
              </button>
            </div>

            {selectedProfileId && (
              <div className="glass small flex items-center justify-between gap-2 px-3 py-2">
                <span className="truncate font-mono text-[11px] liquid-muted">{activeSubUrl}</span>
                <button
                  type="button"
                  onClick={() => void copyText('prof-sub', activeSubUrl)}
                  className="liquid-chip on shrink-0 py-0.5 text-[11px]"
                >
                  {copiedId === 'prof-sub' ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  Копировать
                </button>
              </div>
            )}

            {showQr && previewPayload.happQrDataUrl && (
              <div className="flex flex-col items-center rounded-[18px] border border-[var(--edge-soft)] bg-[var(--field-bg)] p-4">
                <img
                  src={previewPayload.happQrDataUrl}
                  alt={`QR-код подписки ${previewPayload.name}`}
                  className="h-44 w-44 rounded-[18px] bg-white p-2 shadow-lg"
                />
                <div className="liquid-muted mt-2 text-center text-[12px]">
                  Сканируйте в Happ, v2rayNG, Shadowrocket или Streisand
                </div>
              </div>
            )}

            <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
              <a href={activeHappLink} className="liquid-btn sm block">
                Открыть в Happ
              </a>
              <a href={previewPayload.happRoutingDeepLink} className="liquid-btn ghost sm block">
                Роутинг Happ
              </a>
              <a
                href={activePortalUrl}
                target="_blank"
                rel="noopener noreferrer"
                className="liquid-btn ghost sm block"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                Портал клиента
              </a>
            </div>

            <div className="flex flex-wrap gap-1.5">
              {deepLinks.clients.map((c) => (
                <a key={c.id} href={c.href} className="liquid-chip">
                  {c.label}
                </a>
              ))}
            </div>

            {onDriveSignIn && onDriveUnauthorized && onRefreshDriveLinks && (
              <GoogleDrivePublishCard
                payload={{
                  kind: 'user',
                  targetId: previewPayload.userId,
                  targetName: previewPayload.name,
                  happSubscriptionText: previewPayload.happSubscriptionText,
                  allLinksText: previewPayload.allLinks.map((l) => l.link).join('\n'),
                  clashYaml: previewPayload.clashYaml,
                  singboxJson: previewPayload.singboxJson,
                }}
                driveLinks={driveLinks}
                driveToken={driveToken}
                driveUserEmail={driveUserEmail}
                isSigningIn={isSigningInDrive}
                onSignIn={onDriveSignIn}
                onDriveUnauthorized={onDriveUnauthorized}
                onRefreshDriveLinks={onRefreshDriveLinks}
                onNotify={onNotify}
              />
            )}

            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap gap-1.5">
                {([
                  ['happ', 'Happ'],
                  ['all', 'Все'],
                  ['vless', 'VLESS'],
                  ['vmess', 'VMess'],
                  ['trojan', 'Trojan'],
                  ['ss', 'SS-2022'],
                  ['hysteria2', 'Hy2'],
                  ['clash', 'Clash'],
                  ['singbox', 'sing-box'],
                ] as const).map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => setPreviewTab(id)}
                    className={`liquid-chip ${previewTab === id ? 'on' : ''}`}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <button type="button" onClick={() => copyText('preview', previewText)} className="liquid-chip">
                {copiedId === 'preview' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedId === 'preview' ? 'Скопировано' : 'Копировать'}
              </button>
            </div>

            <pre className="liquid-code max-h-64 overflow-auto p-3.5 text-[11px]">
              {previewText || '# Нет активных узлов для этого формата'}
            </pre>
          </div>
          );
        })()}
      </Sheet>

      <ConfirmModal
        open={Boolean(rotateTarget)}
        title={`Сменить токен для «${rotateTarget?.userName || ''}»?`}
        description="Прежняя ссылка подписки сразу перестанет работать. Выдаётся новая ссылка (отозванные подписки активируются снова)."
        confirmLabel="Сменить токен"
        cancelLabel="Отмена"
        busy={busy}
        onConfirm={confirmRotate}
        onCancel={() => setRotateTarget(null)}
      />

      <ConfirmModal
        open={Boolean(revokeTarget)}
        title={`Отозвать подписку «${revokeTarget?.userName || ''}»?`}
        description="Текущая ссылка перестанет отдавать конфиги до смены токена."
        confirmLabel="Отозвать"
        cancelLabel="Оставить"
        busy={busy}
        onConfirm={confirmRevoke}
        onCancel={() => setRevokeTarget(null)}
      />

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title={`Удалить подписку «${deleteTarget?.userName || ''}»?`}
        description="Старая ссылка и токен будут полностью аннулированы, привязанные устройства сброшены, а запись ссылки Google Drive удалена из панели."
        confirmLabel="Удалить подписку"
        cancelLabel="Отмена"
        busy={busy}
        onConfirm={confirmDeleteSubscription}
        onCancel={() => setDeleteTarget(null)}
      />

      <Sheet
        open={Boolean(happEditTarget)}
        onClose={() => !busy && setHappEditTarget(null)}
        center
        title={happEditTarget ? `Happ · ${happEditTarget.userName || happEditTarget.userId}` : ''}
        description="Индивидуальное название подписки и автообновление (часов)."
      >
        <div className="space-y-3.5">
          <label className="liquid-field">
            <span>Название подписки в Happ (до 25 символов)</span>
            <input
              type="text"
              maxLength={25}
              value={happTitleInput}
              onChange={(e) => setHappTitleInput(e.target.value)}
              placeholder="По умолчанию из настроек панели"
              className="liquid-input"
            />
          </label>
          <div>
            <label className="liquid-field">
              <span>Автообновление (часов, 1–168)</span>
              <input
                type="number"
                min={1}
                max={168}
                value={happIntervalInput}
                onChange={(e) => setHappIntervalInput(e.target.value)}
                placeholder="По умолчанию"
                className="liquid-input tabular-nums"
              />
            </label>
            <div className="mt-1.5 flex flex-wrap gap-1.5">
              {[1, 2, 6, 12, 24].map((h) => (
                <button
                  key={h}
                  type="button"
                  onClick={() => setHappIntervalInput(String(h))}
                  className={`liquid-chip py-1 text-[11px] tabular-nums ${happIntervalInput === String(h) ? 'on' : ''}`}
                >
                  {h} ч
                </button>
              ))}
              <button
                type="button"
                onClick={() => setHappIntervalInput('')}
                className={`liquid-chip py-1 text-[11px] ${happIntervalInput === '' ? 'on' : ''}`}
              >
                Общее
              </button>
            </div>
          </div>
          <p className="liquid-dim text-[12px]">
            Изменения сразу применяются к ссылке подписки панели (/api/sub/…). Если вы используете статическую ссылку Google Drive — перевыгрузите файл на Диск после сохранения.
          </p>
          <div className="flex gap-2">
            <button type="button" disabled={busy} onClick={() => void saveHappSettings()} className="liquid-btn block">
              Сохранить
            </button>
            <button type="button" disabled={busy} onClick={() => setHappEditTarget(null)} className="liquid-btn ghost block">
              Отмена
            </button>
          </div>
        </div>
      </Sheet>

      {devicesSub && (() => {
        const devices = devicesSub.devices || [];
        const count = devicesSub.deviceCount ?? devices.length;
        const cap = devicesSub.maxDevices ?? null;
        const devPct = cap && cap > 0 ? Math.min(100, (count / cap) * 100) : 0;
        const isFull = cap !== null && count >= cap;
        return (
          <Sheet
            open={true}
            onClose={() => setDevicesUserId(null)}
            wide
            title={`Устройства · ${devicesSub.userName}`}
            description="Лимит привязан к этой ссылке подписки (HWID или отпечаток)."
          >
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="liquid-label">Подключено</span>
                <span className={`liquid-chip tabular-nums ${isFull ? 'on' : ''}`}>
                  {count} / {cap ?? '∞'}
                </span>
              </div>

              {cap !== null && (
                <div className="liquid-meter">
                  <i style={{ width: `${Math.max(count > 0 ? 4 : 0, devPct)}%` }} />
                </div>
              )}

              <div>
                <div className="liquid-label mb-2">Лимит для этого кода</div>
                <div className="flex flex-wrap gap-1.5">
                  {DEVICE_LIMIT_PRESETS.map((n) => (
                    <button
                      key={n}
                      type="button"
                      disabled={devicesBusy}
                      onClick={() => handleSetSubMaxDevices(devicesSub, n)}
                      className={`liquid-chip tabular-nums ${cap === n ? 'on' : ''}`}
                    >
                      {n}
                    </button>
                  ))}
                  <button
                    type="button"
                    disabled={devicesBusy}
                    onClick={() => handleSetSubMaxDevices(devicesSub, null)}
                    className={`liquid-chip ${cap === null ? 'on' : ''}`}
                  >
                    ∞
                  </button>
                </div>
              </div>

              {devices.length === 0 ? (
                <div className="rounded-[16px] border border-[var(--edge-soft)] bg-[var(--field-bg)] px-3.5 py-4 text-center text-[13px] liquid-muted">
                  По этой ссылке ещё не подключалось ни одно устройство.
                </div>
              ) : (
                <div className="max-h-64 overflow-auto rounded-[16px] border border-[var(--edge-soft)] bg-[var(--field-bg)] divide-y divide-[var(--edge-soft)]">
                  {devices.map((dev) => (
                    <div key={dev.id} className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5">
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="truncate text-[14px] font-semibold">{dev.label}</span>
                          <span className={`liquid-chip py-0.5 text-[10px] ${dev.source === 'hwid' ? 'on' : ''}`}>
                            {dev.source === 'hwid' ? 'HWID' : 'Отпечаток'}
                          </span>
                        </div>
                        <div className="liquid-dim truncate text-[12px] tabular-nums">
                          {dev.os} · {dev.ip} · {dev.fetchCount} запр. · {formatRelativeTime(dev.lastSeenAt)}
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={devicesBusy}
                        onClick={() => handleRemoveSubDevice(devicesSub, dev.id)}
                        className="liquid-chip text-[12px]"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        Отвязать
                      </button>
                    </div>
                  ))}
                </div>
              )}

              <div className="flex gap-2.5 pt-1">
                {devices.length > 0 && (
                  <button
                    type="button"
                    disabled={devicesBusy}
                    onClick={() => setResetDevicesTarget(devicesSub)}
                    className="liquid-btn ghost block"
                  >
                    Сбросить все ({devices.length})
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setDevicesUserId(null)}
                  className="liquid-btn block"
                >
                  Готово
                </button>
              </div>
            </div>
          </Sheet>
        );
      })()}

      <ConfirmModal
        open={Boolean(resetDevicesTarget)}
        title={`Сбросить устройства «${resetDevicesTarget?.userName || ''}»?`}
        description="Все привязанные устройства будут отвязаны от ссылки подписки, и слоты снова станут свободны."
        confirmLabel="Сбросить все"
        cancelLabel="Отмена"
        busy={devicesBusy}
        onConfirm={confirmResetDevices}
        onCancel={() => setResetDevicesTarget(null)}
      />
    </div>
  );
}

