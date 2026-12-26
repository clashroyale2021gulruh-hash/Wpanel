import { useEffect, useState, type FormEvent } from 'react';
import { Activity, Check, Copy, Download, Filter, Flag, Globe, Link2, Pause, PenLine, Play, Plus, QrCode, RefreshCw, Trash2 } from 'lucide-react';
import QRCode from 'qrcode';
import { api } from '../api';
import type { AdminRole, DrivePublishedLink, ExternalSubscriptionSource, ServerSharePayload, VpnServer } from '../types';
import {
  buildClientDeepLinks,
  downloadTextFile,
  formatBytes,
  formatRelativeTime,
  getHealthLabel,
  getMetricsSourceLabel,
} from '../utils';
import { ConfirmModal } from './ConfirmModal';
import { GoogleDrivePublishCard } from './GoogleDrivePublishButton';
import { Sheet } from './ui';

interface ServersViewProps {
  servers: VpnServer[];
  role: AdminRole;
  canImportNodes?: boolean;
  canSyncServers?: boolean;
  hideUnreachableInSub?: boolean;
  onToggleHideUnreachable?: (next: boolean) => Promise<void>;
  initialServerId?: string | null;
  onConsumeInitial?: () => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  driveLinks?: DrivePublishedLink[];
  driveConfigured?: boolean;
  onRefreshDriveLinks?: () => Promise<void>;
}

const REALITY_SNI_PRESETS = [
  'www.microsoft.com',
  'www.apple.com',
  'dl.google.com',
  'www.samsung.com',
  'swdist.apple.com',
  'www.cloudflare.com',
  'www.yahoo.com',
];

export function ServersView({
  servers,
  role,
  canImportNodes,
  canSyncServers,
  hideUnreachableInSub = false,
  onToggleHideUnreachable,
  initialServerId,
  onConsumeInitial,
  onRefresh,
  onNotify,
  driveLinks = [],
  driveConfigured = false,
  onRefreshDriveLinks,
}: ServersViewProps) {
  const isOwner = role === 'owner';
  const allowImport = isOwner || Boolean(canImportNodes);
  const allowSync = isOwner || Boolean(canSyncServers);
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState('');
  const [importing, setImporting] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);
  const [importResultErrors, setImportResultErrors] = useState<Array<{ line: number; input: string; error: string }>>([]);

  const [bulkChecking, setBulkChecking] = useState(false);
  const [togglingHideDead, setTogglingHideDead] = useState(false);
  const [deduping, setDeduping] = useState(false);
  const [exportingUris, setExportingUris] = useState(false);
  const [syncingAllSources, setSyncingAllSources] = useState(false);
  const [pruneOpen, setPruneOpen] = useState(false);
  const [pruning, setPruning] = useState(false);
  const [serverFilter, setServerFilter] = useState<
    'all' | 'healthy' | 'unreachable' | 'auto_disabled' | 'external'
  >('all');
  const [protocolFilter, setProtocolFilter] = useState<string>('all');
  const [tagFilter, setTagFilter] = useState<string>('all');
  const [sortByPing, setSortByPing] = useState(false);
  const [sourcesOpen, setSourcesOpen] = useState(false);
  const [sources, setSources] = useState<ExternalSubscriptionSource[]>([]);
  const [sourcesLoading, setSourcesLoading] = useState(false);
  const [sourceBusyId, setSourceBusyId] = useState<string | null>(null);
  const [newSourceName, setNewSourceName] = useState('');
  const [newSourceUrl, setNewSourceUrl] = useState('');
  const [sourceError, setSourceError] = useState<string | null>(null);

  const [renameOpen, setRenameOpen] = useState(false);
  const [renamePrefix, setRenamePrefix] = useState('');
  const [renameSuffix, setRenameSuffix] = useState('');
  const [renameFind, setRenameFind] = useState('');
  const [renameReplace, setRenameReplace] = useState('');
  const [renaming, setRenaming] = useState(false);

  // v1.5 Mega: Auto-tag countries
  const [autoTagOpen, setAutoTagOpen] = useState(false);
  const [autoTagBusy, setAutoTagBusy] = useState(false);
  const [autoTagPreview, setAutoTagPreview] = useState<
    Array<{ id: string; name: string; from: string; to: string }>
  >([]);

  // v1.5 Mega: Smart filter cleaner
  const [smartFilterOpen, setSmartFilterOpen] = useState(false);
  const [sfAction, setSfAction] = useState<'disable' | 'enable' | 'delete'>('disable');
  const [sfProtocol, setSfProtocol] = useState('');
  const [sfCountry, setSfCountry] = useState('');
  const [sfName, setSfName] = useState('');
  const [sfMinLatency, setSfMinLatency] = useState('');
  const [sfOnlyDead, setSfOnlyDead] = useState(false);
  const [sfBusy, setSfBusy] = useState(false);
  const [sfPreview, setSfPreview] = useState<{
    matchedCount: number;
    sample: Array<{ id: string; name: string; country: string; latencyMs: number | null }>;
  } | null>(null);

  const openAutoTagSheet = async () => {
    setAutoTagOpen(true);
    setAutoTagBusy(true);
    setAutoTagPreview([]);
    try {
      const res = await api.autoTagCountries(true);
      setAutoTagPreview(res.preview || []);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось определить страны.', 'error');
    } finally {
      setAutoTagBusy(false);
    }
  };

  const applyAutoTags = async () => {
    setAutoTagBusy(true);
    try {
      const res = await api.autoTagCountries(false);
      setAutoTagOpen(false);
      await onRefresh();
      onNotify(`Обновлено стран/флагов у серверов: ${res.updatedCount}.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось применить флаги.', 'error');
    } finally {
      setAutoTagBusy(false);
    }
  };

  const runSmartFilter = async (dryRun: boolean) => {
    setSfBusy(true);
    try {
      const res = await api.bulkFilterServers({
        action: sfAction,
        dryRun,
        protocol: sfProtocol.trim() || undefined,
        countryQuery: sfCountry.trim() || undefined,
        nameQuery: sfName.trim() || undefined,
        minLatencyMs: sfMinLatency.trim() ? Number(sfMinLatency) : null,
        onlyUnreachable: sfOnlyDead,
      });
      if (dryRun) {
        setSfPreview({ matchedCount: res.matchedCount, sample: res.sample });
      } else {
        setSmartFilterOpen(false);
        setSfPreview(null);
        await onRefresh();
        const verb = sfAction === 'delete' ? 'удалено' : sfAction === 'disable' ? 'отключено' : 'включено';
        onNotify(`Умный фильтр: ${verb} узлов — ${res.matchedCount}.`);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка умного фильтра.', 'error');
    } finally {
      setSfBusy(false);
    }
  };

  const handleBulkRename = async (e: FormEvent) => {
    e.preventDefault();
    if (!renamePrefix && !renameSuffix && !renameFind) {
      onNotify('Укажите префикс, суффикс или текст для замены.', 'error');
      return;
    }
    setRenaming(true);
    try {
      const res = await api.bulkRenameServers({
        scope: 'all_external',
        prefix: renamePrefix || undefined,
        suffix: renameSuffix || undefined,
        find: renameFind || undefined,
        replace: renameReplace,
        trimSpaces: true,
      });
      setRenameOpen(false);
      await onRefresh();
      onNotify(`Переименовано узлов: ${res.updatedCount}.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось переименовать узлы.', 'error');
    } finally {
      setRenaming(false);
    }
  };

  const previewRenamedName = (original: string) => {
    let next = original;
    if (renameFind) next = next.split(renameFind).join(renameReplace);
    next = next.replace(/\s+/g, ' ').trim();
    if (renamePrefix) next = `${renamePrefix}${next}`;
    if (renameSuffix) next = `${next}${renameSuffix}`;
    return next.replace(/\s+/g, ' ').trim().slice(0, 64) || original;
  };

  const loadSources = async () => {
    setSourcesLoading(true);
    try {
      const data = await api.listSubSources();
      setSources(data.sources);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось загрузить источники подписок.', 'error');
    } finally {
      setSourcesLoading(false);
    }
  };

  const openSourcesSheet = () => {
    setSourceError(null);
    setSourcesOpen(true);
    void loadSources();
  };

  const handleAddSource = async (e: FormEvent) => {
    e.preventDefault();
    setSourceError(null);
    const nameTrim = newSourceName.trim();
    const urlTrim = newSourceUrl.trim();
    if (!nameTrim || !urlTrim) {
      setSourceError('Введите название и ссылку подписки.');
      return;
    }
    setSourceBusyId('new');
    try {
      const res = await api.createSubSource({ name: nameTrim, url: urlTrim, enabled: true });
      setNewSourceName('');
      setNewSourceUrl('');
      await loadSources();
      await onRefresh();
      if (res.error) {
        setSourceError(`Источник добавлен, но синхронизация завершилась ошибкой: ${res.error}`);
      } else {
        onNotify(`Добавлено узлов: ${res.createdCount} (дубликатов пропущено: ${res.duplicatesRemoved}).`);
      }
    } catch (err) {
      setSourceError(err instanceof Error ? err.message : 'Не удалось добавить источник.');
    } finally {
      setSourceBusyId(null);
    }
  };

  const handleSyncSource = async (id: string) => {
    setSourceBusyId(id);
    try {
      const res = await api.syncSubSource(id);
      await loadSources();
      await onRefresh();
      if (res.error) {
        onNotify(`Ошибка обновления: ${res.error}`, 'error');
      } else {
        onNotify(`Обновлено: +${res.createdCount}, изм. ${res.updatedCount}, удал. ${res.removedCount} (дубл.: ${res.duplicatesRemoved}).`);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось обновить источник.', 'error');
    } finally {
      setSourceBusyId(null);
    }
  };

  const handleToggleSource = async (src: ExternalSubscriptionSource) => {
    setSourceBusyId(src.id);
    try {
      await api.updateSubSource(src.id, { enabled: !src.enabled });
      await loadSources();
      await onRefresh();
      onNotify(!src.enabled ? `Источник «${src.name}» включён.` : `Источник «${src.name}» выключен.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось изменить статус источника.', 'error');
    } finally {
      setSourceBusyId(null);
    }
  };

  const handleDeleteSource = async (src: ExternalSubscriptionSource) => {
    setSourceBusyId(src.id);
    try {
      const res = await api.deleteSubSource(src.id);
      await loadSources();
      await onRefresh();
      onNotify(`Источник «${src.name}» удалён (узлов снято: ${res.removedNodes}).`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось удалить источник.', 'error');
    } finally {
      setSourceBusyId(null);
    }
  };

  const handleBulkHealthCheck = async () => {
    setBulkChecking(true);
    try {
      const res = await api.healthCheckAllServers();
      await onRefresh();
      onNotify(
        `Проверено: ${res.checked} · Живых: ${res.healthy} · С перебоями: ${res.degraded} · Недоступных: ${res.unreachable}`,
        res.unreachable > 0 ? 'error' : 'success'
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка массовой проверки серверов.', 'error');
    } finally {
      setBulkChecking(false);
    }
  };

  const handleToggleHideDead = async () => {
    if (!onToggleHideUnreachable) return;
    setTogglingHideDead(true);
    try {
      await onToggleHideUnreachable(!hideUnreachableInSub);
    } finally {
      setTogglingHideDead(false);
    }
  };

  const handleDeduplicate = async () => {
    setDeduping(true);
    try {
      const res = await api.deduplicateServers();
      await loadSources();
      await onRefresh();
      onNotify(
        res.removed > 0
          ? `Удалено дубликатов: ${res.removed}. Осталось внешних узлов: ${res.remaining}.`
          : 'Дубликатов не найдено.'
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка очистки дубликатов.', 'error');
    } finally {
      setDeduping(false);
    }
  };

  const handleExportUris = async () => {
    setExportingUris(true);
    try {
      const res = await api.exportServerUris();
      if (!res.count || !res.text) {
        onNotify('Нет импортированных URI-узлов для экспорта.', 'error');
        return;
      }
      await navigator.clipboard.writeText(res.text);
      onNotify(`Скопировано ${res.count} ссылок узлов в буфер обмена.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось экспортировать URI.', 'error');
    } finally {
      setExportingUris(false);
    }
  };

  const handleSyncAllSources = async () => {
    setSyncingAllSources(true);
    try {
      const res = await api.syncAllSubSources();
      await loadSources();
      await onRefresh();
      onNotify(
        `Обновлено источников: ${res.synced}/${res.total} (+${res.createdCount}, ~${res.updatedCount}, -${res.removedCount}, дубл.: ${res.duplicatesRemoved})`,
        res.failed > 0 ? 'error' : 'success'
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось обновить источники.', 'error');
    } finally {
      setSyncingAllSources(false);
    }
  };

  const handleConfirmPruneUnreachable = async () => {
    setPruning(true);
    try {
      const res = await api.pruneUnreachableServers();
      setPruneOpen(false);
      await loadSources();
      await onRefresh();
      onNotify(
        res.removed > 0
          ? `Удалено недоступных узлов: ${res.removed}.`
          : 'Недоступных внешних узлов не найдено.'
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось удалить недоступные узлы.', 'error');
    } finally {
      setPruning(false);
    }
  };

  const handleDownloadUrisFile = async () => {
    setExportingUris(true);
    try {
      const res = await api.exportServerUris();
      if (!res.count || !res.text) {
        onNotify('Нет импортированных URI-узлов для скачивания.', 'error');
        return;
      }
      downloadTextFile(`vpn-nodes-${new Date().toISOString().slice(0, 10)}.txt`, res.text, 'text/plain;charset=utf-8');
      onNotify(`Скачано узлов: ${res.count}`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось скачать URI.', 'error');
    } finally {
      setExportingUris(false);
    }
  };

  const getServerPrimaryProto = (srv: VpnServer): string => {
    if (srv.nodeMode === 'external' && srv.externalProtocol) return srv.externalProtocol;
    return 'vless-reality';
  };

  const availableProtocols = Array.from(new Set(servers.map(getServerPrimaryProto)));
  const availableTags = Array.from(
    new Set(servers.flatMap((s) => s.tags || []).filter(Boolean))
  ).sort((a, b) => a.localeCompare(b));

  const unreachableExternalCount = servers.filter(
    (s) => s.nodeMode === 'external' && s.healthStatus === 'unreachable'
  ).length;

  const autoDisabledCount = servers.filter((s) => Boolean(s.autoDisabled)).length;

  const visibleServers = servers
    .filter((srv) => {
      if (serverFilter === 'healthy' && srv.healthStatus !== 'healthy') return false;
      if (serverFilter === 'unreachable' && srv.healthStatus !== 'unreachable') return false;
      if (serverFilter === 'auto_disabled' && !srv.autoDisabled) return false;
      if (serverFilter === 'external' && srv.nodeMode !== 'external') return false;
      if (protocolFilter !== 'all' && getServerPrimaryProto(srv) !== protocolFilter) return false;
      if (tagFilter !== 'all' && !(srv.tags || []).includes(tagFilter)) return false;
      return true;
    })
    .slice()
    .sort((a, b) => {
      if (!sortByPing) return 0;
      const pa = typeof a.latencyMs === 'number' && Number.isFinite(a.latencyMs) ? a.latencyMs : Number.POSITIVE_INFINITY;
      const pb = typeof b.latencyMs === 'number' && Number.isFinite(b.latencyMs) ? b.latencyMs : Number.POSITIVE_INFINITY;
      return pa - pb;
    });
  const [detailServerId, setDetailServerId] = useState<string | null>(null);
  const [tagDraft, setTagDraft] = useState('');
  const [savingTags, setSavingTags] = useState(false);

  const handleSaveServerTags = async (srv: VpnServer, nextTags: string[]) => {
    setSavingTags(true);
    try {
      const cleaned = Array.from(
        new Set(nextTags.map((t) => t.trim().toLowerCase().slice(0, 24)).filter(Boolean))
      ).slice(0, 12);
      await api.updateServerTags(srv.id, cleaned);
      setTagDraft('');
      await onRefresh();
      onNotify(`Теги для «${srv.name}» обновлены.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось сохранить теги.', 'error');
    } finally {
      setSavingTags(false);
    }
  };
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<VpnServer | null>(null);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const [name, setName] = useState('');
  const [address, setAddress] = useState('');
  const [country, setCountry] = useState('DE');
  const [port, setPort] = useState('443');
  const [endpointUrl, setEndpointUrl] = useState('');
  const [credentials, setCredentials] = useState('');
  const [sni, setSni] = useState('www.microsoft.com');
  const [maxUsers, setMaxUsers] = useState('100');
  const [maxMonthlyTrafficGb, setMaxMonthlyTrafficGb] = useState('1000');
  const [enabled, setEnabled] = useState(true);
  const [ssEnabled, setSsEnabled] = useState(true);
  const [ssPort, setSsPort] = useState('8388');
  const [ssCipher, setSsCipher] = useState<VpnServer['ssCipher']>('2022-blake3-aes-256-gcm');
  const [hy2Enabled, setHy2Enabled] = useState(true);
  const [hy2Port, setHy2Port] = useState('8443');
  const [hy2Sni, setHy2Sni] = useState('www.microsoft.com');
  const [hy2Insecure, setHy2Insecure] = useState(false);
  const [vmessEnabled, setVmessEnabled] = useState(false);
  const [vmessPort, setVmessPort] = useState('10086');
  const [vmessNetwork, setVmessNetwork] = useState<'ws' | 'tcp'>('ws');
  const [vmessSecurity, setVmessSecurity] = useState<VpnServer['vmessSecurity']>('auto');
  const [vmessPath, setVmessPath] = useState('/vmess');
  const [vmessHost, setVmessHost] = useState('');
  const [vmessTls, setVmessTls] = useState(false);
  const [trojanEnabled, setTrojanEnabled] = useState(false);
  const [trojanPort, setTrojanPort] = useState('8444');
  const [trojanSni, setTrojanSni] = useState('');
  const [trojanAllowInsecure, setTrojanAllowInsecure] = useState(false);

  const [hy2Modal, setHy2Modal] = useState<{ serverName: string; yaml: string } | null>(null);
  const [hy2Copied, setHy2Copied] = useState(false);
  const [setupTarget, setSetupTarget] = useState<VpnServer | null>(null);
  const [setupCopied, setSetupCopied] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<VpnServer | null>(null);
  const [rotateTarget, setRotateTarget] = useState<VpnServer | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const [shareModal, setShareModal] = useState<ServerSharePayload | null>(null);
  const [serverDriveQrUrl, setServerDriveQrUrl] = useState<string>('');
  const [shareQrMode, setShareQrMode] = useState<'sub' | 'node'>('sub');
  const [shareTab, setShareTab] = useState<'happ' | 'vless' | 'vmess' | 'trojan' | 'ss' | 'hy2' | 'clash' | 'singbox'>('happ');
  const [shareCopied, setShareCopied] = useState<string | null>(null);
  const [shareBusy, setShareBusy] = useState(false);
  const [rotateShareTarget, setRotateShareTarget] = useState<ServerSharePayload | null>(null);

  const detailServer = detailServerId ? servers.find((s) => s.id === detailServerId) || null : null;

  useEffect(() => {
    if (initialServerId) {
      setDetailServerId(initialServerId);
      onConsumeInitial?.();
    }
  }, [initialServerId, onConsumeInitial]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (rotateShareTarget) setRotateShareTarget(null);
      else if (shareModal) setShareModal(null);
      else if (hy2Modal) setHy2Modal(null);
      else if (setupTarget) setSetupTarget(null);
      else if (modalOpen && !saving) setModalOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [rotateShareTarget, shareModal, hy2Modal, setupTarget, modalOpen, saving]);

  const activeShareDriveUrl = shareModal
    ? (() => {
        const matches = driveLinks.filter(
          (d) => d.kind === 'server' && d.targetId === shareModal.serverId
        );
        return (matches.find((d) => d.format === 'happ_base64') || matches[0])?.directUrl || '';
      })()
    : '';

  useEffect(() => {
    if (!activeShareDriveUrl) {
      setServerDriveQrUrl('');
      return;
    }
    let alive = true;
    void QRCode.toDataURL(activeShareDriveUrl, {
      margin: 1,
      width: 340,
      color: { dark: '#0c0f13', light: '#ffffff' },
    })
      .then((url) => {
        if (alive) setServerDriveQrUrl(url);
      })
      .catch(() => {
        if (alive) setServerDriveQrUrl('');
      });
    return () => {
      alive = false;
    };
  }, [activeShareDriveUrl]);

  const openCreate = () => {
    setEditing(null);
    setName('');
    setAddress('');
    setCountry('FI');
    setPort('443');
    setEndpointUrl('');
    setCredentials('');
    setSni('www.microsoft.com');
    setMaxUsers('100');
    setMaxMonthlyTrafficGb('1000');
    setEnabled(true);
    setSsEnabled(true);
    setSsPort('8388');
    setSsCipher('2022-blake3-aes-256-gcm');
    setHy2Enabled(true);
    setHy2Port('8443');
    setHy2Sni('www.microsoft.com');
    setHy2Insecure(false);
    setVmessEnabled(false);
    setVmessPort('10086');
    setVmessNetwork('ws');
    setVmessSecurity('auto');
    setVmessPath('/vmess');
    setVmessHost('');
    setVmessTls(false);
    setTrojanEnabled(false);
    setTrojanPort('8444');
    setTrojanSni('');
    setTrojanAllowInsecure(false);
    setFormError(null);
    setModalOpen(true);
  };

  const openEdit = (srv: VpnServer) => {
    setEditing(srv);
    setName(srv.name);
    setAddress(srv.address);
    setCountry(srv.country);
    setPort(String(srv.port));
    setEndpointUrl(srv.endpointUrl);
    setCredentials('');
    setSni(srv.sni);
    setMaxUsers(srv.maxUsers !== null ? String(srv.maxUsers) : '');
    setMaxMonthlyTrafficGb(srv.maxMonthlyTrafficGb !== null ? String(srv.maxMonthlyTrafficGb) : '');
    setEnabled(srv.enabled);
    setSsEnabled(Boolean(srv.ssEnabled));
    setSsPort(String(srv.ssPort || 8388));
    setSsCipher(srv.ssCipher || '2022-blake3-aes-256-gcm');
    setHy2Enabled(Boolean(srv.hy2Enabled));
    setHy2Port(String(srv.hy2Port || 8443));
    setHy2Sni(srv.hy2Sni || srv.sni);
    setHy2Insecure(Boolean(srv.hy2Insecure));
    setVmessEnabled(Boolean(srv.vmessEnabled));
    setVmessPort(String(srv.vmessPort || 10086));
    setVmessNetwork(srv.vmessNetwork === 'tcp' ? 'tcp' : 'ws');
    setVmessSecurity(srv.vmessSecurity || 'auto');
    setVmessPath(srv.vmessPath || '/vmess');
    setVmessHost(srv.vmessHost || '');
    setVmessTls(Boolean(srv.vmessTls));
    setTrojanEnabled(Boolean(srv.trojanEnabled));
    setTrojanPort(String(srv.trojanPort || 8444));
    setTrojanSni(srv.trojanSni || '');
    setTrojanAllowInsecure(Boolean(srv.trojanAllowInsecure));
    setFormError(null);
    setModalOpen(true);
  };

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setSaving(true);
    try {
      const payload: Record<string, unknown> = {
        name: name.trim(),
        address: address.trim(),
        country: country.trim().toUpperCase(),
        port: Number(port),
        endpointUrl: endpointUrl.trim(),
        sni: sni.trim(),
        dest: `${sni.trim()}:443`,
        maxUsers: maxUsers.trim() === '' ? null : Number(maxUsers),
        maxMonthlyTrafficGb: maxMonthlyTrafficGb.trim() === '' ? null : Number(maxMonthlyTrafficGb),
        enabled,
        ssEnabled,
        ssPort: Number(ssPort) || 8388,
        ssCipher,
        hy2Enabled,
        hy2Port: Number(hy2Port) || 8443,
        hy2Sni: hy2Sni.trim() || sni.trim(),
        hy2Insecure,
        vmessEnabled,
        vmessPort: Number(vmessPort) || 10086,
        vmessNetwork,
        vmessSecurity,
        vmessPath: vmessPath.trim() || '/vmess',
        vmessHost: vmessHost.trim(),
        vmessTls,
        trojanEnabled,
        trojanPort: Number(trojanPort) || 8444,
        trojanSni: trojanSni.trim() || sni.trim(),
        trojanAllowInsecure,
      };
      if (credentials.trim()) payload.credentials = credentials.trim();

      if (editing) {
        await api.updateServer(editing.id, payload);
        onNotify(`Сервер «${name.trim()}» обновлён.`);
        setModalOpen(false);
        await onRefresh();
      } else {
        const res = await api.createServer(payload);
        setModalOpen(false);
        await onRefresh();
        if (res.share) {
          setShareQrMode('sub');
          setShareTab('happ');
          setShareCopied(null);
          setShareModal(res.share);
          onNotify(`Сервер «${name.trim()}» добавлен. Ссылка подписки готова.`);
        } else {
          onNotify(`Сервер «${name.trim()}» добавлен.`);
        }
      }
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Не удалось сохранить сервер.');
    } finally {
      setSaving(false);
    }
  };

  const handleHealthCheck = async (srv: VpnServer) => {
    setBusyId(`hc:${srv.id}`);
    try {
      await api.healthCheckServer(srv.id);
      await onRefresh();
      onNotify(`Проверка завершена: ${srv.name}`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка проверки.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleSync = async (srv: VpnServer) => {
    setBusyId(`sync:${srv.id}`);
    try {
      await api.syncServer(srv.id);
      await onRefresh();
      onNotify(`Конфиг Xray синхронизирован: ${srv.name}`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка синхронизации.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleServerEnabled = async (srv: VpnServer) => {
    setBusyId(`toggle:${srv.id}`);
    const nextEnabled = !srv.enabled;
    try {
      await api.updateServer(srv.id, { enabled: nextEnabled });
      await onRefresh();
      onNotify(
        nextEnabled
          ? `Сервер «${srv.name}» снова включён в подписки.`
          : srv.nodeMode === 'external'
            ? `Сервер «${srv.name}» остановлен в подписках (внешний узел больше не выдаётся клиентам).`
            : `Сервер «${srv.name}» приостановлен и исключён из подписок.`
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось изменить статус сервера.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const openHy2Yaml = async (srv: VpnServer) => {
    setBusyId(`hy2:${srv.id}`);
    try {
      const res = await api.getServerHysteriaConfig(srv.id);
      setHy2Copied(false);
      setHy2Modal({ serverName: res.serverName, yaml: res.hysteria2Yaml });
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось загрузить Hysteria2 YAML.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setConfirmBusy(true);
    try {
      await api.deleteServer(deleteTarget.id);
      onNotify(`Удалён сервер «${deleteTarget.name}».`);
      if (detailServerId === deleteTarget.id) setDetailServerId(null);
      setDeleteTarget(null);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось удалить сервер.', 'error');
    } finally {
      setConfirmBusy(false);
    }
  };

  const confirmRotate = async () => {
    if (!rotateTarget) return;
    setConfirmBusy(true);
    try {
      const res = await api.rotateServerKeys(rotateTarget.id);
      onNotify(`Ключи Reality обновлены для ${rotateTarget.name} (${res.method}).`);
      setRotateTarget(null);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка смены ключей.', 'error');
    } finally {
      setConfirmBusy(false);
    }
  };

  const openServerShare = async (srv: VpnServer) => {
    setBusyId(`share:${srv.id}`);
    try {
      const data = await api.getServerShare(srv.id);
      setShareQrMode('sub');
      setShareTab('happ');
      setShareCopied(null);
      setShareModal(data);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось загрузить подписку сервера.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleShare = async (enabled: boolean) => {
    if (!shareModal) return;
    setShareBusy(true);
    try {
      const data = await api.toggleServerShare(shareModal.serverId, enabled);
      setShareModal(data.share);
      onNotify(enabled ? 'Подписка сервера включена.' : 'Подписка сервера отключена.');
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось изменить статус ссылки.', 'error');
    } finally {
      setShareBusy(false);
    }
  };

  const handleConfirmRotateShare = async () => {
    if (!rotateShareTarget) return;
    setShareBusy(true);
    try {
      const data = await api.rotateServerShare(rotateShareTarget.serverId);
      setShareModal(data.share);
      setRotateShareTarget(null);
      onNotify('Выдана новая ссылка подписки сервера. Прежняя больше не работает.');
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось сменить ссылку сервера.', 'error');
    } finally {
      setShareBusy(false);
    }
  };

  const copyShareText = async (id: string, value: string, label = 'Скопировано') => {
    try {
      await navigator.clipboard.writeText(value);
      setShareCopied(id);
      onNotify(label);
      setTimeout(() => setShareCopied(null), 1800);
    } catch {
      onNotify('Не удалось скопировать.', 'error');
    }
  };

  const renderFormAndModals = () => (
    <>
      <Sheet
        open={modalOpen}
        onClose={() => !saving && setModalOpen(false)}
        busy={saving}
        title={editing ? `Редактировать: ${editing.name}` : 'Новый сервер'}
      >
        <form onSubmit={handleSave} className="space-y-3.5">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <label className="liquid-field sm:col-span-2">
                  <span>Название</span>
                  <input
                    required
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Например, Амстердам"
                    className="liquid-input"
                  />
                </label>
                <label className="liquid-field">
                  <span>Страна</span>
                  <input
                    required
                    maxLength={8}
                    value={country}
                    onChange={(e) => setCountry(e.target.value)}
                    placeholder="NL"
                    className="liquid-input font-mono uppercase"
                  />
                </label>
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <label className="liquid-field sm:col-span-2">
                  <span>Адрес сервера / IP</span>
                  <input
                    required
                    value={address}
                    onChange={(e) => setAddress(e.target.value)}
                    placeholder="203.0.113.10"
                    className="liquid-input font-mono"
                  />
                </label>
                <label className="liquid-field">
                  <span>Порт VLESS</span>
                  <input
                    required
                    type="number"
                    min={1}
                    max={65535}
                    value={port}
                    onChange={(e) => setPort(e.target.value)}
                    className="liquid-input font-mono tabular-nums"
                  />
                </label>
              </div>

              <div className="space-y-2">
                <label className="liquid-field">
                  <span>Reality SNI</span>
                  <input
                    required
                    value={sni}
                    onChange={(e) => setSni(e.target.value)}
                    className="liquid-input font-mono"
                  />
                </label>
                <div className="flex gap-1.5 overflow-x-auto pb-0.5">
                  {REALITY_SNI_PRESETS.map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => {
                        setHy2Sni((prev) => (!prev || prev === sni ? preset : prev));
                        setSni(preset);
                      }}
                      className={`liquid-chip whitespace-nowrap font-mono text-[11px] ${sni === preset ? 'on' : ''}`}
                    >
                      {preset}
                    </button>
                  ))}
                </div>
              </div>

              <label className="liquid-field">
                <span>Endpoint удалённой ноды (необязательно)</span>
                <input
                  value={endpointUrl}
                  onChange={(e) => setEndpointUrl(e.target.value)}
                  placeholder="https://nl.example.com:8443"
                  className="liquid-input font-mono"
                />
              </label>

              <label className="liquid-field">
                <span>API-токен ноды (шифруется при хранении)</span>
                <input
                  type="password"
                  value={credentials}
                  onChange={(e) => setCredentials(e.target.value)}
                  placeholder={editing?.hasCredentials ? 'Оставьте пустым, чтобы сохранить текущий' : 'Секретный токен'}
                  className="liquid-input font-mono"
                />
              </label>

              <div className="grid grid-cols-2 gap-3">
                <label className="liquid-field">
                  <span>Макс. пользователей</span>
                  <input
                    type="number"
                    min={1}
                    value={maxUsers}
                    onChange={(e) => setMaxUsers(e.target.value)}
                    placeholder="∞"
                    className="liquid-input font-mono tabular-nums"
                  />
                </label>
                <label className="liquid-field">
                  <span>Трафик / мес., ГБ</span>
                  <input
                    type="number"
                    min={1}
                    value={maxMonthlyTrafficGb}
                    onChange={(e) => setMaxMonthlyTrafficGb(e.target.value)}
                    placeholder="∞"
                    className="liquid-input font-mono tabular-nums"
                  />
                </label>
              </div>

              {/* Shadowsocks 2022 */}
              <div className="glass small p-3.5 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-[14px] font-medium">Shadowsocks 2022 (ss://)</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={ssEnabled}
                    onClick={() => setSsEnabled((v) => !v)}
                    className="liquid-switch"
                  />
                </div>
                {ssEnabled && (
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <label className="liquid-field">
                      <span>Порт</span>
                      <input
                        type="number"
                        min={1}
                        max={65535}
                        value={ssPort}
                        onChange={(e) => setSsPort(e.target.value)}
                        className="liquid-input font-mono tabular-nums"
                      />
                    </label>
                    <label className="liquid-field sm:col-span-2">
                      <span>Шифр</span>
                      <select
                        value={ssCipher}
                        onChange={(e) => setSsCipher(e.target.value as VpnServer['ssCipher'])}
                        className="liquid-input font-mono text-[12px]"
                      >
                        <option value="2022-blake3-aes-256-gcm">2022-blake3-aes-256-gcm</option>
                        <option value="2022-blake3-aes-128-gcm">2022-blake3-aes-128-gcm</option>
                        <option value="2022-blake3-chacha20-poly1305">2022-blake3-chacha20-poly1305</option>
                        <option value="aes-256-gcm">aes-256-gcm (классический AEAD)</option>
                        <option value="aes-128-gcm">aes-128-gcm (классический AEAD)</option>
                        <option value="chacha20-poly1305">chacha20-poly1305 (классический AEAD)</option>
                      </select>
                    </label>
                  </div>
                )}
              </div>

              {/* Hysteria2 */}
              <div className="glass small p-3.5 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-[14px] font-medium">Hysteria2 QUIC (hysteria2://)</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={hy2Enabled}
                    onClick={() => setHy2Enabled((v) => !v)}
                    className="liquid-switch"
                  />
                </div>
                {hy2Enabled && (
                  <div className="space-y-3">
                    <div className="grid grid-cols-2 gap-3">
                      <label className="liquid-field">
                        <span>Порт UDP</span>
                        <input
                          type="number"
                          min={1}
                          max={65535}
                          value={hy2Port}
                          onChange={(e) => setHy2Port(e.target.value)}
                          className="liquid-input font-mono tabular-nums"
                        />
                      </label>
                      <label className="liquid-field">
                        <span>TLS SNI</span>
                        <input
                          value={hy2Sni}
                          onChange={(e) => setHy2Sni(e.target.value)}
                          className="liquid-input font-mono"
                        />
                      </label>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="liquid-muted text-[13px]">Самоподписанный сертификат (insecure=1)</span>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={hy2Insecure}
                        onClick={() => setHy2Insecure((v) => !v)}
                        className="liquid-switch"
                      />
                    </div>
                  </div>
                )}
              </div>

              {/* VMess */}
              <div className="glass small p-3.5 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="text-[14px] font-medium">VMess (vmess://)</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={vmessEnabled}
                    onClick={() => setVmessEnabled((v) => !v)}
                    className="liquid-switch"
                  />
                </div>
                {vmessEnabled && (
                  <div className="space-y-3">
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                      <label className="liquid-field">
                        <span>Порт</span>
                        <input
                          type="number"
                          min={1}
                          max={65535}
                          value={vmessPort}
                          onChange={(e) => setVmessPort(e.target.value)}
                          className="liquid-input font-mono tabular-nums"
                        />
                      </label>
                      <label className="liquid-field">
                        <span>Транспорт</span>
                        <select
                          value={vmessNetwork}
                          onChange={(e) => setVmessNetwork(e.target.value === 'tcp' ? 'tcp' : 'ws')}
                          className="liquid-input font-mono text-[12px]"
                        >
                          <option value="ws">WebSocket (ws)</option>
                          <option value="tcp">TCP</option>
                        </select>
                      </label>
                      <label className="liquid-field">
                        <span>Шифрование</span>
                        <select
                          value={vmessSecurity}
                          onChange={(e) => setVmessSecurity(e.target.value as VpnServer['vmessSecurity'])}
                          className="liquid-input font-mono text-[12px]"
                        >
                          <option value="auto">auto</option>
                          <option value="aes-128-gcm">aes-128-gcm</option>
                          <option value="chacha20-poly1305">chacha20-poly1305</option>
                          <option value="none">none</option>
                        </select>
                      </label>
                    </div>
                    {vmessNetwork === 'ws' && (
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <label className="liquid-field">
                          <span>WS Path</span>
                          <input
                            value={vmessPath}
                            onChange={(e) => setVmessPath(e.target.value)}
                            placeholder="/vmess"
                            className="liquid-input font-mono text-[12px]"
                          />
                        </label>
                        <label className="liquid-field">
                          <span>Host / SNI</span>
                          <input
                            value={vmessHost}
                            onChange={(e) => setVmessHost(e.target.value)}
                            placeholder={sni || 'example.com'}
                            className="liquid-input font-mono text-[12px]"
                          />
                        </label>
                      </div>
                    )}
                    <div className="flex items-center justify-between">
                      <span className="liquid-muted text-[13px]">Включить TLS для VMess</span>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={vmessTls}
                        onClick={() => setVmessTls((v) => !v)}
                        className="liquid-switch"
                      />
                    </div>
                  </div>
                )}
              </div>

              {/* Trojan */}
              <div className="glass small p-3.5 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[14px] font-medium">Trojan (trojan:// · TLS)</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={trojanEnabled}
                    onClick={() => setTrojanEnabled((v) => !v)}
                    className="liquid-switch"
                  />
                </div>
                {trojanEnabled && (
                  <div className="space-y-2.5 pt-1">
                    <div className="grid grid-cols-2 gap-2.5">
                      <label className="liquid-field">
                        <span>Порт Trojan</span>
                        <input
                          type="number"
                          min={1}
                          max={65535}
                          value={trojanPort}
                          onChange={(e) => setTrojanPort(e.target.value)}
                          className="liquid-input font-mono tabular-nums"
                        />
                      </label>
                      <label className="liquid-field">
                        <span>SNI (TLS)</span>
                        <input
                          value={trojanSni}
                          onChange={(e) => setTrojanSni(e.target.value)}
                          placeholder={sni || 'example.com'}
                          className="liquid-input font-mono text-[12px]"
                        />
                      </label>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="liquid-muted text-[13px]">Разрешить самоподписанный TLS</span>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={trojanAllowInsecure}
                        onClick={() => setTrojanAllowInsecure((v) => !v)}
                        className="liquid-switch"
                      />
                    </div>
                  </div>
                )}
              </div>

              <div className="flex items-center justify-between py-1">
                <span className="text-[14px]">Сервер включён в подписки</span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={enabled}
                  onClick={() => setEnabled((v) => !v)}
                  className="liquid-switch"
                />
              </div>

              {formError && (
                <div className="glass small px-3.5 py-2.5 text-[12px]">
                  <span className="liquid-dot off mr-2 align-middle" />
                  {formError}
                </div>
              )}

              <div className="flex gap-2.5 pt-2">
                <button type="button" onClick={() => setModalOpen(false)} className="liquid-btn ghost block">
                  Отмена
                </button>
                <button type="submit" disabled={saving} className="liquid-btn block">
                  {saving ? 'Сохраняем…' : editing ? 'Сохранить' : 'Добавить'}
                </button>
              </div>
        </form>
      </Sheet>

      <Sheet
        open={Boolean(hy2Modal)}
        onClose={() => setHy2Modal(null)}
        wide
        title={hy2Modal ? `Hysteria2 config.yaml · ${hy2Modal.serverName}` : ''}
        description="Обфускация Salamander и активные userpass записи."
      >
        {hy2Modal && (
          <div>
            <button
              type="button"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(hy2Modal.yaml);
                  setHy2Copied(true);
                  onNotify('YAML скопирован');
                  setTimeout(() => setHy2Copied(false), 1600);
                } catch {
                  onNotify('Не удалось скопировать YAML.', 'error');
                }
              }}
              className="liquid-chip mb-3"
            >
              {hy2Copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {hy2Copied ? 'Скопировано' : 'Копировать YAML'}
            </button>
            <pre className="liquid-code max-h-80 overflow-auto p-4 text-[11px]">{hy2Modal.yaml}</pre>
          </div>
        )}
      </Sheet>

      {setupTarget && (() => {
        const cmds = [
          `# Порты Ubuntu 24.04 (UFW) для ${setupTarget.name} (${setupTarget.address})`,
          'sudo ufw allow 22/tcp',
          `sudo ufw allow ${setupTarget.port}/tcp   # VLESS + Reality`,
          setupTarget.vmessEnabled ? `sudo ufw allow ${setupTarget.vmessPort || 10086}/tcp   # VMess (${setupTarget.vmessNetwork || 'ws'})` : '# VMess выключен',
          setupTarget.trojanEnabled ? `sudo ufw allow ${setupTarget.trojanPort || 8444}/tcp   # Trojan (TLS)` : '# Trojan выключен',
          setupTarget.ssEnabled ? `sudo ufw allow ${setupTarget.ssPort}/tcp   # Shadowsocks 2022` : '# Shadowsocks 2022 выключен',
          setupTarget.ssEnabled ? `sudo ufw allow ${setupTarget.ssPort}/udp   # Shadowsocks 2022 UDP` : null,
          setupTarget.hy2Enabled ? `sudo ufw allow ${setupTarget.hy2Port}/udp   # Hysteria2 QUIC` : '# Hysteria2 выключен',
          'sudo ufw --force enable',
          '',
          '# Проверка конфига Xray перед перезапуском:',
          'xray run -test -config /etc/xray/config.json',
          'sudo systemctl restart xray',
        ].filter((line): line is string => line !== null).join('\n');

        return (
          <Sheet
            open={true}
            onClose={() => setSetupTarget(null)}
            wide
            title={`Настройка VPS · ${setupTarget.name}`}
            description="Откройте порты на Ubuntu 24.04 и проверьте конфиг Xray."
          >
            <div>
              <button
                type="button"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(cmds);
                    setSetupCopied(true);
                    onNotify('Команды скопированы');
                    setTimeout(() => setSetupCopied(false), 1600);
                  } catch {
                    onNotify('Не удалось скопировать команды.', 'error');
                  }
                }}
                className="liquid-chip mb-3"
              >
                {setupCopied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {setupCopied ? 'Скопировано' : 'Копировать команды'}
              </button>
              <pre className="liquid-code max-h-80 overflow-auto p-4 text-[11px]">{cmds}</pre>
            </div>
          </Sheet>
        );
      })()}

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title={`Удалить сервер «${deleteTarget?.name || ''}»?`}
        description="Сервер удалится из реестра и будет отвязан от пользователей и прав администраторов."
        confirmLabel="Удалить"
        cancelLabel="Оставить"
        busy={confirmBusy}
        onConfirm={confirmDelete}
        onCancel={() => setDeleteTarget(null)}
      />

      <ConfirmModal
        open={Boolean(rotateTarget)}
        title={`Сменить ключи Reality для «${rotateTarget?.name || ''}»?`}
        description="Новый приватный ключ шифруется в базе, а подписки обновятся автоматически. После смены синхронизируйте конфиг сервера."
        confirmLabel="Сменить ключи"
        cancelLabel="Отмена"
        busy={confirmBusy}
        onConfirm={confirmRotate}
        onCancel={() => setRotateTarget(null)}
      />

      {shareModal && (() => {
        const shareContent =
          shareTab === 'happ'
            ? shareModal.happSubscriptionText
            : shareTab === 'vless'
              ? shareModal.vlessLink
              : shareTab === 'vmess'
                ? shareModal.vmessLink || ''
                : shareTab === 'trojan'
                  ? shareModal.trojanLink || ''
                  : shareTab === 'ss'
                  ? shareModal.ssLink || ''
                  : shareTab === 'hy2'
                    ? shareModal.hy2Link || ''
                    : shareTab === 'clash'
                      ? shareModal.clashYaml
                      : shareModal.singboxJson;

        const serverDriveMatches = driveLinks.filter(
          (d) => d.kind === 'server' && d.targetId === shareModal.serverId
        );
        const activeServerDriveLink =
          serverDriveMatches.find((d) => d.format === 'happ_base64') || serverDriveMatches[0] || null;
        const primaryShareUrl = activeServerDriveLink?.directUrl || '';
        const primaryShareHapp = activeServerDriveLink?.happDeepLink || '';
        const clientLinks = primaryShareUrl
          ? buildClientDeepLinks(primaryShareUrl, shareModal.serverName)
          : null;

        return (
          <Sheet
            open={true}
            onClose={() => setShareModal(null)}
            wide
            title={`Подписка сервера · ${shareModal.serverName}`}
            description={`${shareModal.country} · ${shareModal.address}:${shareModal.port} · ${shareModal.allLinks.length} протокол(а)`}
          >
            <div className="space-y-3.5">

              <div className="glass small flex flex-col items-center p-4">
                <div className="mb-3 flex gap-2">
                  <button
                    type="button"
                    onClick={() => setShareQrMode('sub')}
                    className={`liquid-chip ${shareQrMode === 'sub' ? 'on' : ''}`}
                  >
                    Google Drive QR
                  </button>
                  <button
                    type="button"
                    onClick={() => setShareQrMode('node')}
                    className={`liquid-chip ${shareQrMode === 'node' ? 'on' : ''}`}
                  >
                    Прямой узел
                  </button>
                </div>
                {shareQrMode === 'sub' ? (
                  activeServerDriveLink && serverDriveQrUrl ? (
                    <>
                      <img
                        src={serverDriveQrUrl}
                        alt={`QR Google Drive сервера ${shareModal.serverName}`}
                        className="h-48 w-48 rounded-[20px] bg-white p-2.5 shadow-lg"
                      />
                      <p className="liquid-muted mt-2.5 text-center text-[12px]">
                        Прямой QR-код на файл подписки сервера в Google Drive (без адреса панели).
                      </p>
                    </>
                  ) : (
                    <div className="flex h-36 w-full flex-col items-center justify-center rounded-[18px] border border-dashed border-[var(--edge)] px-4 text-center">
                      <p className="text-[13px] font-medium">Сервер ещё не загружен в Google Drive</p>
                      <p className="liquid-muted mt-1 text-[12px]">
                        Загрузите подписку сервера ниже — появятся ссылка Drive и QR-код.
                      </p>
                    </div>
                  )
                ) : (
                  <>
                    <img
                      src={shareModal.nodeQrDataUrl}
                      alt={`QR узла сервера ${shareModal.serverName}`}
                      className="h-48 w-48 rounded-[20px] bg-white p-2.5 shadow-lg"
                    />
                    <p className="liquid-muted mt-2.5 text-center text-[12px]">
                      Прямой QR узла (без адреса панели).
                    </p>
                  </>
                )}
              </div>

              {activeServerDriveLink && clientLinks ? (
                <>
                  <a href={primaryShareHapp} className="liquid-btn sm block">
                    Открыть в Happ
                  </a>

                  <div>
                    <div className="liquid-label mb-1.5">Импорт в клиент</div>
                    <div className="flex flex-wrap gap-1.5">
                      {clientLinks.clients.map((c) => (
                        <a key={c.id} href={c.href} className="liquid-chip">
                          {c.label}
                        </a>
                      ))}
                    </div>
                  </div>

                  <div>
                    <div className="mb-1.5 flex items-center justify-between gap-2">
                      <span className="liquid-label">Ссылка подписки сервера · Google Drive</span>
                      <button
                        type="button"
                        onClick={() =>
                          copyShareText('url', primaryShareUrl, 'Ссылка Google Drive скопирована')
                        }
                        className="liquid-chip on"
                      >
                        {shareCopied === 'url' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                        {shareCopied === 'url' ? 'Скопировано' : 'Копировать'}
                      </button>
                    </div>
                    <input
                      readOnly
                      value={primaryShareUrl}
                      className="liquid-input font-mono text-[12px]"
                    />
                  </div>
                </>
              ) : (
                <div className="glass small px-3.5 py-2.5 text-[12px] text-[var(--ink-2)]">
                  Ссылки с доменом панели отключены. Загрузите подписку сервера на Google Drive ниже, чтобы получить ссылку и QR-код.
                </div>
              )}

              {onRefreshDriveLinks && (
                <GoogleDrivePublishCard
                  payload={{
                    kind: 'server',
                    targetId: shareModal.serverId,
                    targetName: shareModal.serverName,
                    happSubscriptionText: shareModal.happSubscriptionText,
                    allLinksText: shareModal.allLinks.map((l) => l.link).join('\n'),
                    clashYaml: shareModal.clashYaml,
                    singboxJson: shareModal.singboxJson,
                  }}
                  driveLinks={driveLinks}
                  driveConfigured={driveConfigured}
                  onRefreshDriveLinks={onRefreshDriveLinks}
                  onNotify={onNotify}
                />
              )}

              <div className="glass small flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5">
                <div className="flex items-center gap-3">
                  <button
                    type="button"
                    role="switch"
                    disabled={shareBusy}
                    aria-checked={shareModal.shareEnabled}
                    onClick={() => handleToggleShare(!shareModal.shareEnabled)}
                    className="liquid-switch"
                  />
                  <div>
                    <div className="text-[13px] font-medium">Доступ по ссылке</div>
                    <div className="liquid-dim text-[11px] font-mono">{shareModal.shareTokenPreview}</div>
                  </div>
                </div>
                <button
                  type="button"
                  disabled={shareBusy}
                  onClick={() => setRotateShareTarget(shareModal)}
                  className="liquid-chip"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Сменить ссылку
                </button>
              </div>

              <div>
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap gap-1.5">
                    {([
                      ['happ', 'Happ'],
                      ['vless', 'VLESS'],
                      ['vmess', 'VMess'],
                      ['trojan', 'Trojan'],
                      ['ss', 'SS-2022'],
                      ['hy2', 'Hy2'],
                      ['clash', 'Clash'],
                      ['singbox', 'sing-box'],
                    ] as const).map(([id, label]) => (
                      <button
                        key={id}
                        type="button"
                        onClick={() => setShareTab(id)}
                        className={`liquid-chip ${shareTab === id ? 'on' : ''}`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                  <button
                    type="button"
                    onClick={() => copyShareText('fmt', shareContent, 'Конфиг скопирован')}
                    className="liquid-chip"
                  >
                    {shareCopied === 'fmt' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {shareCopied === 'fmt' ? 'Готово' : 'Копировать'}
                  </button>
                </div>
                <pre className="liquid-code max-h-52 overflow-auto p-3.5 text-[11px]">
                  {shareContent || '# Этот протокол выключен на сервере'}
                </pre>
              </div>
            </div>
          </Sheet>
        );
      })()}

      <ConfirmModal
        open={Boolean(rotateShareTarget)}
        title={`Сменить ссылку подписки «${rotateShareTarget?.serverName || ''}»?`}
        description="Прежний URL подписки этого сервера сразу перестанет работать. Серверные ключи и пользователи останутся прежними."
        confirmLabel="Сменить ссылку"
        cancelLabel="Отмена"
        busy={shareBusy}
        onConfirm={handleConfirmRotateShare}
        onCancel={() => setRotateShareTarget(null)}
      />

      <Sheet
        open={importOpen}
        onClose={() => !importing && setImportOpen(false)}
        busy={importing}
        title="Импорт серверов по ссылкам"
        description="Вставьте одну или несколько ссылок (по одной на строку): ss://, vless://, vmess://, trojan://, hysteria2://, hy2://, tuic://, wireguard://, socks5://, http://, https://"
      >
        <form
          className="space-y-3.5"
          onSubmit={async (e) => {
            e.preventDefault();
            setImportError(null);
            setImportResultErrors([]);
            if (!importText.trim()) {
              setImportError('Вставьте хотя бы одну ссылку узла.');
              return;
            }
            setImporting(true);
            try {
              const res = await api.importServers(importText, true);
              setImportResultErrors(res.errors || []);
              if (res.created.length > 0) {
                onNotify(
                  `Импортировано узлов: ${res.created.length}${res.errors.length ? ` (ошибок: ${res.errors.length})` : ''}.`
                );
                await onRefresh();
                if (res.errors.length === 0) {
                  setImportText('');
                  setImportOpen(false);
                }
              }
            } catch (err) {
              setImportError(err instanceof Error ? err.message : 'Не удалось импортировать ссылки.');
            } finally {
              setImporting(false);
            }
          }}
        >
          <label className="liquid-field">
            <span>
              Ссылки узлов (распознано строк:{' '}
              {importText
                .split(/\r?\n/)
                .map((l) => l.trim())
                .filter((l) => l && !l.startsWith('#') && !l.startsWith('//')).length}
              )
            </span>
            <textarea
              rows={7}
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              placeholder={`ss://aes-256-gcm:PASS@67.220.67.58:19999#US%20🇺🇸\nvless://uuid@host:443?security=reality&pbk=...#DE\ntrojan://pass@host:443?sni=host#NL\nhy2://pass@host:443#FI\ntuic://uuid:pass@host:443#SE\nwireguard://privkey@host:51820?publickey=...#WG`}
              className="liquid-input font-mono text-[12px]"
            />
          </label>
          <p className="liquid-dim text-[12px]">
            Ключи и пароли шифруются на сервере и автоматически включаются в подписки Happ, Clash и sing-box без искажения шифров.
          </p>
          {importError && (
            <div className="glass small px-3.5 py-2.5 text-[12px]">
              <span className="liquid-dot off mr-2 align-middle" />
              {importError}
            </div>
          )}
          {importResultErrors.length > 0 && (
            <div className="glass small max-h-32 space-y-1 overflow-auto px-3.5 py-2.5 text-[12px]">
              {importResultErrors.map((er, idx) => (
                <div key={`${er.line}-${idx}`} className="text-[var(--ink-2)]">
                  Строка {er.line}: {er.error}
                </div>
              ))}
            </div>
          )}
          <div className="flex gap-2.5 pt-1">
            <button
              type="button"
              onClick={() => setImportOpen(false)}
              className="liquid-btn ghost block"
            >
              Отмена
            </button>
            <button type="submit" disabled={importing} className="liquid-btn block">
              {importing ? 'Импорт…' : 'Импортировать'}
            </button>
          </div>
        </form>
      </Sheet>

      <Sheet
        open={sourcesOpen}
        onClose={() => !sourceBusyId && setSourcesOpen(false)}
        busy={Boolean(sourceBusyId)}
        title="Подписки URL (агрегатор)"
        description="Внешние URL-подписки автоматически парсятся, очищаются от дубликатов и обновляются в одну кнопку."
      >
        <div className="space-y-4">
          <form onSubmit={handleAddSource} className="space-y-2.5">
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
              <label className="liquid-field">
                <span>Название</span>
                <input
                  required
                  value={newSourceName}
                  onChange={(e) => setNewSourceName(e.target.value)}
                  placeholder="Донор EU"
                  className="liquid-input"
                />
              </label>
              <label className="liquid-field sm:col-span-2">
                <span>URL подписки (http/https)</span>
                <input
                  required
                  type="url"
                  value={newSourceUrl}
                  onChange={(e) => setNewSourceUrl(e.target.value)}
                  placeholder="https://provider.example/sub/..."
                  className="liquid-input font-mono text-[13px]"
                />
              </label>
            </div>
            {sourceError && (
              <div className="glass small px-3.5 py-2.5 text-[12px]">
                <span className="liquid-dot off mr-2 align-middle" />
                {sourceError}
              </div>
            )}
            <div className="flex flex-wrap gap-2">
              <button
                type="submit"
                disabled={sourceBusyId === 'new'}
                className="liquid-btn sm flex-1"
              >
                {sourceBusyId === 'new' ? 'Загрузка и парсинг…' : 'Добавить и синхронизировать'}
              </button>
              {sources.length > 0 && (
                <button
                  type="button"
                  disabled={syncingAllSources}
                  onClick={() => void handleSyncAllSources()}
                  className="liquid-btn ghost sm"
                >
                  <RefreshCw className={`h-3.5 w-3.5 ${syncingAllSources ? 'animate-spin' : ''}`} />
                  Обновить все
                </button>
              )}
              <button
                type="button"
                disabled={deduping}
                onClick={() => void handleDeduplicate()}
                className="liquid-btn ghost sm"
              >
                {deduping ? 'Чистка…' : 'Удалить дубликаты'}
              </button>
            </div>
          </form>

          <div className="space-y-2">
            {sourcesLoading ? (
              <div className="liquid-muted py-4 text-center text-[13px]">Загрузка источников…</div>
            ) : sources.length === 0 ? (
              <div className="liquid-muted py-4 text-center text-[13px]">
                Внешних источников подписок пока нет.
              </div>
            ) : (
              sources.map((src) => (
                <div key={src.id} className="glass small space-y-2 p-3.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate text-[14px] font-semibold">{src.name}</span>
                        <span className={`liquid-chip ${src.enabled ? 'on' : ''}`}>
                          {src.nodeCount} узл.
                        </span>
                        {src.lastDuplicatesRemoved > 0 && (
                          <span className="liquid-dim text-[11px]">
                            дубл. отсеяно: {src.lastDuplicatesRemoved}
                          </span>
                        )}
                      </div>
                      <div className="liquid-muted truncate font-mono text-[11px]">
                        {src.urlPreview}
                      </div>
                      <div className="liquid-dim text-[11px]">
                        {src.lastSyncedAt
                          ? `Синхр.: ${formatRelativeTime(src.lastSyncedAt)}`
                          : 'Ещё не синхронизирован'}
                      </div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={src.enabled}
                      aria-label="Включить источник"
                      disabled={sourceBusyId === src.id}
                      className="liquid-switch shrink-0"
                      onClick={() => void handleToggleSource(src)}
                    />
                  </div>
                  {src.lastError && (
                    <div className="text-[12px] text-rose-400">{src.lastError}</div>
                  )}
                  <div className="flex gap-2">
                    <button
                      type="button"
                      disabled={sourceBusyId === src.id}
                      onClick={() => void handleSyncSource(src.id)}
                      className="liquid-btn ghost sm"
                    >
                      <RefreshCw className={`h-3.5 w-3.5 ${sourceBusyId === src.id ? 'animate-spin' : ''}`} />
                      Обновить
                    </button>
                    <button
                      type="button"
                      disabled={sourceBusyId === src.id}
                      onClick={() => void handleDeleteSource(src)}
                      className="liquid-btn ghost sm text-rose-400"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      Удалить
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </Sheet>

      <Sheet
        open={renameOpen}
        onClose={() => !renaming && setRenameOpen(false)}
        busy={renaming}
        title="Массовое переименование узлов"
        description="Применяется ко всем внешним узлам (добавьте бренд, тег или замените текст)."
      >
        <form onSubmit={handleBulkRename} className="space-y-3">
          <div className="grid grid-cols-2 gap-2">
            <label className="liquid-field">
              <span>Префикс в начало</span>
              <input
                type="text"
                maxLength={24}
                value={renamePrefix}
                onChange={(e) => setRenamePrefix(e.target.value)}
                placeholder="Например: [PRO] "
                className="liquid-input"
              />
            </label>
            <label className="liquid-field">
              <span>Суффикс в конец</span>
              <input
                type="text"
                maxLength={24}
                value={renameSuffix}
                onChange={(e) => setRenameSuffix(e.target.value)}
                placeholder="Например:  ⚡"
                className="liquid-input"
              />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <label className="liquid-field">
              <span>Найти текст</span>
              <input
                type="text"
                maxLength={48}
                value={renameFind}
                onChange={(e) => setRenameFind(e.target.value)}
                placeholder="@old_tag"
                className="liquid-input"
              />
            </label>
            <label className="liquid-field">
              <span>Заменить на</span>
              <input
                type="text"
                maxLength={48}
                value={renameReplace}
                onChange={(e) => setRenameReplace(e.target.value)}
                placeholder="(пусто — удалить)"
                className="liquid-input"
              />
            </label>
          </div>
          <div className="glass small p-3 space-y-1.5">
            <div className="liquid-dim text-[11px] font-semibold uppercase tracking-wide">
              Предпросмотр ({servers.filter((s) => s.nodeMode === 'external').length} узлов)
            </div>
            {servers
              .filter((s) => s.nodeMode === 'external')
              .slice(0, 3)
              .map((s) => (
                <div key={s.id} className="truncate text-[12px]">
                  <span className="liquid-dim">{s.name}</span>
                  <span className="mx-1.5 text-[var(--accent)]">→</span>
                  <span className="font-semibold">{previewRenamedName(s.name)}</span>
                </div>
              ))}
          </div>
          <div className="flex gap-2 pt-1">
            <button
              type="button"
              disabled={renaming}
              onClick={() => setRenameOpen(false)}
              className="liquid-btn ghost block"
            >
              Отмена
            </button>
            <button type="submit" disabled={renaming} className="liquid-btn block">
              {renaming ? 'Применяем…' : 'Переименовать'}
            </button>
          </div>
        </form>
      </Sheet>

      <Sheet
        open={autoTagOpen}
        onClose={() => !autoTagBusy && setAutoTagOpen(false)}
        busy={autoTagBusy}
        title="Авто-определение стран и флагов"
        description="Анализирует названия серверов и проставляет код страны (DE, NL, US, FI…) для 35+ регионов."
      >
        <div className="space-y-3">
          {autoTagBusy && autoTagPreview.length === 0 ? (
            <div className="liquid-muted py-6 text-center text-[13px]">Сканируем названия узлов…</div>
          ) : autoTagPreview.length === 0 ? (
            <div className="liquid-muted py-6 text-center text-[13px]">
              Все распознанные серверы уже имеют корректные коды стран.
            </div>
          ) : (
            <>
              <div className="glass small divide-y divide-[var(--hairline)] max-h-64 overflow-auto">
                {autoTagPreview.slice(0, 30).map((item) => (
                  <div key={item.id} className="flex items-center justify-between gap-2 px-3.5 py-2.5 text-[12px]">
                    <span className="truncate font-medium">{item.name}</span>
                    <span className="shrink-0 font-mono">
                      <span className="liquid-dim">{item.from || '—'}</span>
                      <span className="mx-1.5 text-[var(--accent)]">→</span>
                      <span className="font-semibold">{item.to}</span>
                    </span>
                  </div>
                ))}
              </div>
              <div className="liquid-muted text-[12px]">
                Найдено для обновления: {autoTagPreview.length} узлов.
              </div>
            </>
          )}
          <div className="flex gap-2 pt-1">
            <button
              type="button"
              disabled={autoTagBusy}
              onClick={() => setAutoTagOpen(false)}
              className="liquid-btn ghost block"
            >
              Закрыть
            </button>
            {autoTagPreview.length > 0 && (
              <button
                type="button"
                disabled={autoTagBusy}
                onClick={() => void applyAutoTags()}
                className="liquid-btn block"
              >
                {autoTagBusy ? 'Применяем…' : `Применить (${autoTagPreview.length})`}
              </button>
            )}
          </div>
        </div>
      </Sheet>

      <Sheet
        open={smartFilterOpen}
        onClose={() => !sfBusy && setSmartFilterOpen(false)}
        busy={sfBusy}
        title="Умный фильтр внешних узлов"
        description="Массовое включение, отключение или удаление внешних узлов по критериям с предпросмотром."
      >
        <div className="space-y-3">
          <div>
            <div className="liquid-label mb-1.5">Действие</div>
            <div className="flex flex-wrap gap-2">
              {([
                ['disable', 'Отключить'],
                ['enable', 'Включить'],
                ['delete', 'Удалить'],
              ] as const).map(([val, label]) => (
                <button
                  key={val}
                  type="button"
                  onClick={() => {
                    setSfAction(val);
                    setSfPreview(null);
                  }}
                  className={`liquid-chip cursor-pointer ${sfAction === val ? 'on' : ''}`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <label className="liquid-field">
              <span>Протокол (опц.)</span>
              <input
                type="text"
                value={sfProtocol}
                onChange={(e) => {
                  setSfProtocol(e.target.value);
                  setSfPreview(null);
                }}
                placeholder="shadowsocks"
                className="liquid-input"
              />
            </label>
            <label className="liquid-field">
              <span>Страна (опц.)</span>
              <input
                type="text"
                value={sfCountry}
                onChange={(e) => {
                  setSfCountry(e.target.value);
                  setSfPreview(null);
                }}
                placeholder="US, DE…"
                className="liquid-input"
              />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <label className="liquid-field">
              <span>Текст в названии</span>
              <input
                type="text"
                value={sfName}
                onChange={(e) => {
                  setSfName(e.target.value);
                  setSfPreview(null);
                }}
                placeholder="test / relay"
                className="liquid-input"
              />
            </label>
            <label className="liquid-field">
              <span>Пинг ≥ (мс)</span>
              <input
                type="number"
                min={1}
                value={sfMinLatency}
                onChange={(e) => {
                  setSfMinLatency(e.target.value);
                  setSfPreview(null);
                }}
                placeholder="300"
                className="liquid-input"
              />
            </label>
          </div>
          <div className="glass small flex items-center justify-between gap-3 px-3.5 py-2.5">
            <span className="text-[13px]">Только недоступные (unreachable)</span>
            <button
              type="button"
              role="switch"
              aria-checked={sfOnlyDead}
              aria-label="Только недоступные"
              onClick={() => {
                setSfOnlyDead((v) => !v);
                setSfPreview(null);
              }}
              className="liquid-switch"
            />
          </div>

          {sfPreview && (
            <div className="glass small p-3 space-y-1.5">
              <div className="text-[12px] font-semibold">
                Попадает под фильтр: {sfPreview.matchedCount} узлов
              </div>
              {sfPreview.sample.slice(0, 5).map((s) => (
                <div key={s.id} className="truncate text-[12px] liquid-muted">
                  • {s.name} ({s.country}{s.latencyMs !== null ? `, ${s.latencyMs} мс` : ''})
                </div>
              ))}
            </div>
          )}

          <div className="flex gap-2 pt-1">
            <button
              type="button"
              disabled={sfBusy}
              onClick={() => void runSmartFilter(true)}
              className="liquid-btn ghost block"
            >
              {sfBusy ? 'Ищем…' : 'Предпросмотр'}
            </button>
            <button
              type="button"
              disabled={sfBusy || (sfPreview !== null && sfPreview.matchedCount === 0)}
              onClick={() => void runSmartFilter(false)}
              className="liquid-btn block"
            >
              {sfAction === 'delete' ? 'Удалить' : 'Применить'}
            </button>
          </div>
        </div>
      </Sheet>

      <ConfirmModal
        open={pruneOpen}
        title="Удалить недоступные узлы?"
        description={`Будут удалены все внешние узлы со статусом «недоступен» (${unreachableExternalCount} шт.). Управляемые VPS-серверы останутся нетронутыми.`}
        confirmLabel="Удалить недоступные"
        destructive
        busy={pruning}
        onCancel={() => !pruning && setPruneOpen(false)}
        onConfirm={() => void handleConfirmPruneUnreachable()}
      />
    </>
  );

  // SERVER DETAIL SUB-SCREEN
  if (detailServer) {
    const monthlyLimit = detailServer.maxMonthlyTrafficGb ? detailServer.maxMonthlyTrafficGb * 1024 ** 3 : 0;
    const trafficPct = monthlyLimit > 0 ? Math.min(100, (detailServer.monthlyUsedBytes / monthlyLimit) * 100) : 0;
    const usersPct =
      detailServer.maxUsers && detailServer.maxUsers > 0
        ? Math.min(100, ((detailServer.activeUserCount ?? 0) / detailServer.maxUsers) * 100)
        : 0;
    const healthy = detailServer.healthStatus === 'healthy';

    return (
      <div className="liquid-screen space-y-3.5">
        <div className="liquid-topbar">
          <button type="button" onClick={() => setDetailServerId(null)} className="liquid-btn ghost back">
            Назад
          </button>
          <span className="liquid-status">
            <span className={`liquid-dot ${!detailServer.enabled || !healthy ? 'off' : ''}`} />
            {detailServer.autoDisabled
              ? 'Автооткл.'
              : !detailServer.enabled
                ? 'Остановлен'
                : getHealthLabel(detailServer.healthStatus)}
          </span>
        </div>

        <div className="glass p-[18px]">
          <h2 className="text-[24px] font-bold tracking-tight">
            {detailServer.name}{' '}
            <span className="liquid-dim font-mono text-[14px] font-normal">{detailServer.country}</span>
            {detailServer.nodeMode === 'external' && (
              <span className="liquid-chip on ml-2 align-middle text-[11px]">
                внешний · {(detailServer.externalProtocol || 'node').toUpperCase()}
              </span>
            )}
          </h2>
          {detailServer.nodeMode === 'external' ? (
            <p className="liquid-muted mt-1 font-mono text-[13px]">
              {(detailServer.externalProtocol || 'node').toUpperCase()}
              {detailServer.externalCipher ? ` (${detailServer.externalCipher})` : ''} · {detailServer.address}:{detailServer.port}
            </p>
          ) : (
            <p className="liquid-muted mt-1 font-mono text-[13px]">
              VLESS :{detailServer.port} · VMess{' '}
              {detailServer.vmessEnabled ? `:${detailServer.vmessPort || 10086}` : 'выкл'} · Trojan{' '}
              {detailServer.trojanEnabled ? `:${detailServer.trojanPort || 8444}` : 'выкл'} · SS{' '}
              {detailServer.ssEnabled ? `:${detailServer.ssPort}` : 'выкл'} · Hy2{' '}
              {detailServer.hy2Enabled ? `:${detailServer.hy2Port}` : 'выкл'}
            </p>
          )}
          <p className="liquid-dim mt-1 font-mono text-[12px] tabular-nums">
            {detailServer.nodeMode === 'external'
              ? `Проверен ${formatRelativeTime(detailServer.lastCheckedAt)} · ссылка передаётся напрямую в подписку`
              : `${detailServer.address} · SNI ${detailServer.sni} · проверен ${formatRelativeTime(detailServer.lastCheckedAt)}`}
            {(detailServer.consecutiveFailures ?? 0) > 0 && ` · Сбоев: ${detailServer.consecutiveFailures}`}
            {detailServer.autoDisabled && ' · Автооткл.'}
          </p>
        </div>

        <div className="glass p-[18px] space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="liquid-label">Показатели сервера</span>
            <span className="liquid-chip py-0.5 text-[11px]">
              {getMetricsSourceLabel(detailServer.metricsSource)}
              {detailServer.latencyMs !== null ? ` · ${detailServer.latencyMs} мс` : ''}
            </span>
          </div>
          <div>
            <div className="flex justify-between text-[14px]">
              <span className="liquid-muted">Процессор</span>
              <span className="liquid-num">
                {detailServer.cpuPercent !== null ? `${detailServer.cpuPercent.toFixed(0)}%` : '—'}
              </span>
            </div>
            <div className="liquid-meter mt-2">
              <i style={{ width: `${detailServer.cpuPercent !== null ? Math.max(2, detailServer.cpuPercent) : 0}%` }} />
            </div>
          </div>
          <div>
            <div className="flex justify-between text-[14px]">
              <span className="liquid-muted">Память</span>
              <span className="liquid-num">
                {detailServer.ramPercent !== null ? `${detailServer.ramPercent.toFixed(0)}%` : '—'}
              </span>
            </div>
            <div className="liquid-meter mt-2">
              <i style={{ width: `${detailServer.ramPercent !== null ? Math.max(2, detailServer.ramPercent) : 0}%` }} />
            </div>
          </div>
          <div>
            <div className="flex justify-between text-[14px]">
              <span className="liquid-muted">Диск</span>
              <span className="liquid-num">
                {detailServer.diskPercent !== null ? `${detailServer.diskPercent.toFixed(0)}%` : '—'}
              </span>
            </div>
            <div className="liquid-meter mt-2">
              <i style={{ width: `${detailServer.diskPercent !== null ? Math.max(2, detailServer.diskPercent) : 0}%` }} />
            </div>
          </div>
          {detailServer.lastProbeError && (
            <p className="liquid-dim text-[12px]">{detailServer.lastProbeError}</p>
          )}
        </div>

        <div className="glass p-[18px] space-y-4">
          <div>
            <div className="flex justify-between text-[14px]">
              <span className="liquid-muted">Пользователей</span>
              <span className="liquid-num">
                {detailServer.activeUserCount ?? 0} из {detailServer.maxUsers ?? '∞'}
              </span>
            </div>
            {detailServer.maxUsers ? (
              <div className="liquid-meter mt-2">
                <i style={{ width: `${Math.max(2, usersPct)}%` }} />
              </div>
            ) : null}
          </div>
          <div>
            <div className="flex justify-between text-[14px]">
              <span className="liquid-muted">Трафик за месяц</span>
              <span className="liquid-num">
                {formatBytes(detailServer.monthlyUsedBytes)}
                {detailServer.maxMonthlyTrafficGb ? ` из ${detailServer.maxMonthlyTrafficGb} ГБ` : ''}
              </span>
            </div>
            {monthlyLimit > 0 && (
              <div className="liquid-meter mt-2">
                <i style={{ width: `${Math.max(2, trafficPct)}%` }} />
              </div>
            )}
          </div>
        </div>

        {allowImport && (
          <div className="glass p-[18px] space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="liquid-label">Теги узла (для профилей подписок)</div>
              <span className="liquid-dim text-[11px]">{(detailServer.tags || []).length} / 12</span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(['gaming', 'streaming', 'vip', 'eu-fast', 'relay', 'mobile'] as const).map((preset) => {
                const currentTags = detailServer.tags || [];
                const active = currentTags.includes(preset);
                return (
                  <button
                    key={preset}
                    type="button"
                    disabled={savingTags}
                    onClick={() =>
                      void handleSaveServerTags(
                        detailServer,
                        active
                          ? currentTags.filter((t) => t !== preset)
                          : [...currentTags, preset]
                      )
                    }
                    className={`liquid-chip cursor-pointer ${active ? 'on' : ''}`}
                  >
                    #{preset}
                  </button>
                );
              })}
              {(detailServer.tags || [])
                .filter((t) => !['gaming', 'streaming', 'vip', 'eu-fast', 'relay', 'mobile'].includes(t))
                .map((tag) => (
                  <button
                    key={tag}
                    type="button"
                    disabled={savingTags}
                    onClick={() =>
                      void handleSaveServerTags(
                        detailServer,
                        (detailServer.tags || []).filter((t) => t !== tag)
                      )
                    }
                    className="liquid-chip on cursor-pointer"
                    title="Нажмите, чтобы удалить тег"
                  >
                    #{tag} ×
                  </button>
                ))}
            </div>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!tagDraft.trim()) return;
                void handleSaveServerTags(detailServer, [...(detailServer.tags || []), tagDraft]);
              }}
              className="flex gap-2"
            >
              <input
                type="text"
                maxLength={24}
                value={tagDraft}
                onChange={(e) => setTagDraft(e.target.value)}
                placeholder="Свой тег (например: netflix)"
                className="liquid-input flex-1 text-[13px]"
              />
              <button
                type="submit"
                disabled={savingTags || !tagDraft.trim()}
                className="liquid-btn ghost sm shrink-0"
              >
                Добавить
              </button>
            </form>
          </div>
        )}

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            disabled={busyId === `share:${detailServer.id}`}
            onClick={() => openServerShare(detailServer)}
            className="liquid-btn sm"
          >
            <QrCode className="h-4 w-4" />
            {busyId === `share:${detailServer.id}` ? 'Загрузка…' : 'Подписка / QR'}
          </button>
          <button
            type="button"
            disabled={busyId === `toggle:${detailServer.id}`}
            onClick={() => void handleToggleServerEnabled(detailServer)}
            className={`liquid-btn sm ${detailServer.enabled ? 'ghost' : ''}`}
          >
            {detailServer.enabled ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
            {busyId === `toggle:${detailServer.id}`
              ? 'Обновление…'
              : detailServer.enabled
                ? detailServer.nodeMode === 'external'
                  ? 'Остановить в подписках'
                  : 'Остановить'
                : 'Включить'}
          </button>
          <button
            type="button"
            disabled={busyId === `hc:${detailServer.id}`}
            onClick={() => handleHealthCheck(detailServer)}
            className="liquid-btn ghost sm"
          >
            Проверить сейчас
          </button>
          {detailServer.nodeMode !== 'external' && (
            <>
              <button
                type="button"
                disabled={busyId === `sync:${detailServer.id}`}
                onClick={() => handleSync(detailServer)}
                className="liquid-btn ghost sm"
              >
                Синхронизировать
              </button>
              <button
                type="button"
                onClick={() => {
                  setSetupCopied(false);
                  setSetupTarget(detailServer);
                }}
                className="liquid-btn ghost sm"
              >
                Порты UFW
              </button>
              {detailServer.hy2Enabled && (
                <button
                  type="button"
                  disabled={busyId === `hy2:${detailServer.id}`}
                  onClick={() => openHy2Yaml(detailServer)}
                  className="liquid-btn ghost sm"
                >
                  Hy2 YAML
                </button>
              )}
            </>
          )}
          {isOwner && (
            <>
              {detailServer.nodeMode !== 'external' && (
                <>
                  <button type="button" onClick={() => setRotateTarget(detailServer)} className="liquid-btn ghost sm">
                    Ключи Reality
                  </button>
                  <button type="button" onClick={() => openEdit(detailServer)} className="liquid-btn ghost sm">
                    Изменить
                  </button>
                </>
              )}
              {!detailServer.isPrimary && (
                <button type="button" onClick={() => setDeleteTarget(detailServer)} className="liquid-btn ghost sm">
                  Удалить
                </button>
              )}
            </>
          )}
        </div>

        {renderFormAndModals()}
      </div>
    );
  }

  return (
    <div className="liquid-screen space-y-3.5">
      <div className="liquid-topbar">
        <div>
          <div className="liquid-muted">{servers.length} серв.</div>
          <h1 className="liquid-title">Серверы</h1>
        </div>
        <div className="flex flex-wrap items-center justify-end gap-2">
          {allowSync && servers.length > 0 && (
            <button
              type="button"
              disabled={bulkChecking}
              onClick={() => void handleBulkHealthCheck()}
              className="liquid-btn ghost sm"
            >
              <Activity className={`h-4 w-4 ${bulkChecking ? 'animate-pulse' : ''}`} />
              {bulkChecking ? 'Проверка…' : 'Проверить все'}
            </button>
          )}
          {allowImport && (
            <button
              type="button"
              onClick={openSourcesSheet}
              className="liquid-btn ghost sm"
            >
              <Globe className="h-4 w-4" />
              Подписки URL
            </button>
          )}
          {allowImport && unreachableExternalCount > 0 && (
            <button
              type="button"
              onClick={() => setPruneOpen(true)}
              className="liquid-btn ghost sm text-rose-400"
            >
              <Trash2 className="h-4 w-4" />
              Удалить мёртвые ({unreachableExternalCount})
            </button>
          )}
          {allowImport && servers.some((s) => s.nodeMode === 'external') && (
            <>
              <button
                type="button"
                disabled={exportingUris}
                onClick={() => void handleExportUris()}
                className="liquid-btn ghost sm"
              >
                <Copy className="h-4 w-4" />
                {exportingUris ? 'Экспорт…' : 'Копировать URI'}
              </button>
              <button
                type="button"
                disabled={exportingUris}
                onClick={() => void handleDownloadUrisFile()}
                className="liquid-btn ghost sm"
              >
                <Download className="h-4 w-4" />
                TXT
              </button>
              <button
                type="button"
                onClick={() => setRenameOpen(true)}
                className="liquid-btn ghost sm"
              >
                <PenLine className="h-4 w-4" />
                Теги / имена
              </button>
              <button
                type="button"
                onClick={() => void openAutoTagSheet()}
                className="liquid-btn ghost sm"
                title="Автоматически распознать страны по названиям"
              >
                <Flag className="h-4 w-4" />
                Авто-флаги
              </button>
              <button
                type="button"
                onClick={() => {
                  setSfPreview(null);
                  setSmartFilterOpen(true);
                }}
                className="liquid-btn ghost sm"
                title="Массовый умный фильтр внешних узлов"
              >
                <Filter className="h-4 w-4" />
                Фильтр
              </button>
            </>
          )}
          {allowImport && (
            <button
              type="button"
              onClick={() => {
                setImportError(null);
                setImportResultErrors([]);
                setImportOpen(true);
              }}
              className="liquid-btn ghost sm"
            >
              <Link2 className="h-4 w-4" />
              Импорт URI
            </button>
          )}
          {isOwner && (
            <button type="button" onClick={openCreate} className="liquid-btn sm">
              <Plus className="h-4 w-4" />
              Сервер
            </button>
          )}
        </div>
      </div>

      {isOwner && onToggleHideUnreachable && servers.length > 0 && (
        <div className="glass small flex items-center justify-between gap-3 px-4 py-3">
          <div className="min-w-0">
            <div className="text-[14px] font-semibold">Скрывать недоступные узлы в подписках</div>
            <div className="liquid-muted text-[12px]">
              Узлы со статусом «недоступен» после проверки автоматически исключаются из Happ, Clash и sing-box
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={hideUnreachableInSub}
            aria-label="Скрывать недоступные узлы в подписках"
            disabled={togglingHideDead}
            className="liquid-switch shrink-0"
            onClick={() => void handleToggleHideDead()}
          />
        </div>
      )}

      {servers.length === 0 ? (
        <div className="glass p-6 text-center space-y-3">
          <div className="text-[17px] font-semibold">Серверов пока нет</div>
          <p className="liquid-muted mx-auto max-w-md text-[13px]">
            Добавьте свой реальный VPS или импортируйте готовые ссылки (ss://, vless://, vmess://, trojan://, hy2://, tuic://, wireguard://, socks5://, http://) — панель сразу соберёт рабочую подписку для Happ.
          </p>
          <div className="flex flex-wrap justify-center gap-2">
            {allowImport && (
              <button
                type="button"
                onClick={() => {
                  setImportError(null);
                  setImportResultErrors([]);
                  setImportOpen(true);
                }}
                className="liquid-btn ghost sm"
              >
                <Link2 className="h-4 w-4" />
                Импорт по ссылке
              </button>
            )}
            {isOwner && (
              <button type="button" onClick={openCreate} className="liquid-btn sm">
                <Plus className="h-4 w-4" />
                Добавить сервер
              </button>
            )}
          </div>
        </div>
      ) : (
        <div className="space-y-3.5">
          {servers.length > 1 && (
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                {([
                  ['all', 'Все'],
                  ['healthy', 'Живые'],
                  ['unreachable', 'Недоступные'],
                  ...(autoDisabledCount > 0
                    ? [['auto_disabled', `Автооткл. (${autoDisabledCount})`] as const]
                    : []),
                  ['external', 'Внешние'],
                ] as const).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setServerFilter(key)}
                    className={`liquid-chip cursor-pointer ${serverFilter === key ? 'on' : ''}`}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <button
                type="button"
                onClick={() => setSortByPing((v) => !v)}
                className={`liquid-chip cursor-pointer ${sortByPing ? 'on' : ''}`}
              >
                {sortByPing ? 'По пингу ↑' : 'Сортировать по пингу'}
              </button>
            </div>
          )}
          {availableProtocols.length > 1 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => setProtocolFilter('all')}
                className={`liquid-chip cursor-pointer ${protocolFilter === 'all' ? 'on' : ''}`}
              >
                Все протоколы
              </button>
              {availableProtocols.map((proto) => (
                <button
                  key={proto}
                  type="button"
                  onClick={() => setProtocolFilter(proto)}
                  className={`liquid-chip cursor-pointer uppercase ${protocolFilter === proto ? 'on' : ''}`}
                >
                  {proto}
                </button>
              ))}
            </div>
          )}
          {availableTags.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                onClick={() => setTagFilter('all')}
                className={`liquid-chip cursor-pointer ${tagFilter === 'all' ? 'on' : ''}`}
              >
                Все теги
              </button>
              {availableTags.map((tag) => (
                <button
                  key={tag}
                  type="button"
                  onClick={() => setTagFilter(tag)}
                  className={`liquid-chip cursor-pointer ${tagFilter === tag ? 'on' : ''}`}
                >
                  #{tag}
                </button>
              ))}
            </div>
          )}
          {visibleServers.length === 0 ? (
            <div className="glass small p-5 text-center text-[13px] liquid-muted">
              Нет серверов по выбранному фильтру.
            </div>
          ) : (
            visibleServers.map((srv) => {
          const usersPct =
            srv.maxUsers && srv.maxUsers > 0
              ? Math.min(100, ((srv.activeUserCount ?? 0) / srv.maxUsers) * 100)
              : 0;
          const healthy = srv.healthStatus === 'healthy';
          return (
            <div
              key={srv.id}
              className="glass cursor-pointer p-[18px] transition-transform active:scale-[0.992]"
              onClick={() => setDetailServerId(srv.id)}
            >
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="truncate text-[18px] font-semibold">{srv.name}</span>
                    <span className="liquid-dim font-mono text-[12px]">{srv.country}</span>
                    {srv.isPrimary && <span className="liquid-chip on py-0.5 text-[11px]">основной</span>}
                    {srv.nodeMode === 'external' && (
                      <span className="liquid-chip on py-0.5 text-[11px]">
                        {(srv.externalProtocol || 'uri').toUpperCase()}
                      </span>
                    )}
                  </div>
                  <div className="liquid-muted mt-0.5 text-[13px]">
                    {srv.nodeMode === 'external' ? (
                      <>
                        Внешний узел · {srv.address}:{srv.port}
                        {srv.externalCipher ? ` · ${srv.externalCipher}` : ''}
                      </>
                    ) : (
                      <>
                        VLESS · Reality :{srv.port}
                        {srv.vmessEnabled ? ` · VMess :${srv.vmessPort || 10086}` : ''}
                        {srv.trojanEnabled ? ` · Trojan :${srv.trojanPort || 8444}` : ''}
                        {srv.ssEnabled ? ` · SS :${srv.ssPort}` : ''}
                        {srv.hy2Enabled ? ` · Hy2 :${srv.hy2Port}` : ''}
                      </>
                    )}
                  </div>
                  <div className="liquid-dim mt-1 text-[12px] tabular-nums">
                    {srv.cpuPercent !== null ? `CPU ${srv.cpuPercent.toFixed(0)}%` : 'CPU —'} ·{' '}
                    {srv.ramPercent !== null ? `RAM ${srv.ramPercent.toFixed(0)}%` : 'RAM —'}
                    {srv.latencyMs !== null ? ` · ${srv.latencyMs} мс` : ''} ·{' '}
                    {getMetricsSourceLabel(srv.metricsSource)}
                    {(srv.consecutiveFailures ?? 0) > 0 && (
                      <span className="text-amber-300"> · Сбоев: {srv.consecutiveFailures}</span>
                    )}
                    {srv.autoDisabled && <span className="text-rose-400"> · Автооткл.</span>}
                  </div>
                  {(srv.tags || []).length > 0 && (
                    <div className="mt-1.5 flex flex-wrap gap-1">
                      {(srv.tags || []).slice(0, 4).map((tag) => (
                        <span key={tag} className="liquid-chip text-[10px] py-0.5 px-2">
                          #{tag}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
                <span className="liquid-status">
                  <span className={`liquid-dot ${!srv.enabled || !healthy ? 'off' : ''}`} />
                  {srv.autoDisabled
                    ? 'Автооткл.'
                    : !srv.enabled
                      ? 'Остановлен'
                      : getHealthLabel(srv.healthStatus)}
                </span>
              </div>

              <div className="mt-4 flex items-center justify-between text-[13px]">
                <span className="liquid-muted">Пользователей</span>
                <span className="liquid-num">
                  {srv.activeUserCount ?? 0} из {srv.maxUsers ?? '∞'}
                </span>
              </div>
              <div className="liquid-meter mt-2">
                <i style={{ width: `${Math.max(srv.maxUsers ? 2 : 0, usersPct)}%` }} />
              </div>

              <div
                className="mt-4 flex flex-wrap gap-2"
                onClick={(e) => e.stopPropagation()}
              >
                <button
                  type="button"
                  disabled={busyId === `share:${srv.id}`}
                  onClick={() => openServerShare(srv)}
                  className="liquid-chip on"
                >
                  <QrCode className="h-3.5 w-3.5" />
                  {busyId === `share:${srv.id}` ? 'Загрузка…' : 'Подписка / QR'}
                </button>
                <button
                  type="button"
                  disabled={busyId === `toggle:${srv.id}`}
                  onClick={() => void handleToggleServerEnabled(srv)}
                  className={`liquid-chip ${!srv.enabled ? 'on' : ''}`}
                  title={
                    srv.nodeMode === 'external'
                      ? 'Внешний узел: пауза сразу убирает его из всех подписок'
                      : 'Остановить или включить сервер'
                  }
                >
                  {srv.enabled ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
                  {srv.enabled ? 'Остановить' : 'Включить'}
                </button>
                <button
                  type="button"
                  disabled={busyId === `hc:${srv.id}`}
                  onClick={() => handleHealthCheck(srv)}
                  className="liquid-chip"
                >
                  {busyId === `hc:${srv.id}` ? 'Проверка…' : 'Проверить'}
                </button>
                {srv.nodeMode !== 'external' && (
                  <button
                    type="button"
                    disabled={busyId === `sync:${srv.id}`}
                    onClick={() => handleSync(srv)}
                    className="liquid-chip"
                  >
                    {busyId === `sync:${srv.id}` ? 'Синхронизация…' : 'Синк'}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => {
                    setSetupCopied(false);
                    setSetupTarget(srv);
                  }}
                  className="liquid-chip"
                >
                  UFW
                </button>
                {isOwner && (
                  <button type="button" onClick={() => setRotateTarget(srv)} className="liquid-chip">
                    Ключи
                  </button>
                )}
              </div>
            </div>
          );
        })
          )}
        </div>
      )}

      {renderFormAndModals()}
    </div>
  );
}
