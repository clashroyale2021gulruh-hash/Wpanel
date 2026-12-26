import { useEffect, useState, type FormEvent } from 'react';
import {
  Check,
  Copy,
  CopyPlus,
  Download,
  MessageSquare,
  Plus,
  QrCode,
  Search,
  Smartphone,
  Trash2,
  Upload,
} from 'lucide-react';
import QRCode from 'qrcode';
import { api, type UserWithMeta } from '../api';
import type {
  AccessSquad,
  DrivePublishedLink,
  ProtocolType,
  ServicePlan,
  TrafficResetStrategy,
  UserConfigPayload,
  UserStatus,
  VpnServer,
} from '../types';
import {
  buildClientDeepLinks,
  formatBytes,
  formatRelativeTime,
  getInitials,
  getStatusLabel,
} from '../utils';
import { ConfirmModal } from './ConfirmModal';
import { GoogleDrivePublishCard } from './GoogleDrivePublishButton';
import { Sheet, Skeleton } from './ui';

interface UsersViewProps {
  users: UserWithMeta[];
  servers: VpnServer[];
  squads?: AccessSquad[];
  allowedProtocols: ProtocolType[];
  loading: boolean;
  initialUserId?: string | null;
  initialFilter?: 'all' | 'expiring' | UserStatus;
  onConsumeInitial?: () => void;
  onOpenSearch?: () => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  welcomeMessageTemplate?: string;
  driveLinks?: DrivePublishedLink[];
  driveConfigured?: boolean;
  onRefreshDriveLinks?: () => Promise<void>;
}

const STATUS_TABS: Array<{ id: 'all' | 'expiring' | UserStatus; label: string }> = [
  { id: 'all', label: 'Все' },
  { id: 'active', label: 'Активные' },
  { id: 'expiring', label: 'Истекают' },
  { id: 'disabled', label: 'Отключены' },
  { id: 'expired', label: 'Истекли' },
  { id: 'over_limit', label: 'Лимит' },
];

const USER_PRESETS: Array<{
  id: string;
  label: string;
  hint: string;
  days: number;
  limitGb: number | null;
}> = [
  { id: 'trial', label: 'Триал', hint: '3 дн · 10 ГБ', days: 3, limitGb: 10 },
  { id: 'start', label: 'Старт', hint: '30 дн · 50 ГБ', days: 30, limitGb: 50 },
  { id: 'basic', label: 'Базовый', hint: '30 дн · 100 ГБ', days: 30, limitGb: 100 },
  { id: 'pro', label: 'Про', hint: '90 дн · 300 ГБ', days: 90, limitGb: 300 },
  { id: 'year', label: 'Год ∞', hint: '365 дн · безлимит', days: 365, limitGb: null },
];

const DEVICE_LIMIT_PRESETS = [1, 2, 3, 5, 10] as const;

function addDaysIso(days: number): string {
  const d = new Date(Date.now() + days * 86400 * 1000);
  return d.toISOString().slice(0, 10);
}

function csvCell(value: string | number | boolean | null | undefined): string {
  let text = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  if (/[",\n\r]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

function isExpiringWithinDays(expiresAt: string | null, days = 7): boolean {
  if (!expiresAt) return false;
  const target = Date.parse(`${expiresAt}T23:59:59Z`);
  if (Number.isNaN(target)) return false;
  const now = Date.now();
  return target >= now && target - now <= days * 86400 * 1000;
}

export function UsersView({
  users,
  servers,
  squads = [],
  allowedProtocols,
  loading,
  initialUserId,
  initialFilter,
  onConsumeInitial,
  onOpenSearch,
  onRefresh,
  onNotify,
  welcomeMessageTemplate,
  driveLinks = [],
  driveConfigured = false,
  onRefreshDriveLinks,
}: UsersViewProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'expiring' | UserStatus>('all');
  const [sortBy, setSortBy] = useState<'name' | 'traffic' | 'expiry'>('name');
  const [selectMode, setSelectMode] = useState(false);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkDeleteOpen, setBulkDeleteOpen] = useState(false);
  const [bulkHappOpen, setBulkHappOpen] = useState(false);
  const [bulkPlanOpen, setBulkPlanOpen] = useState(false);
  const [bulkHappHours, setBulkHappHours] = useState<string>('6');
  const [bulkPlanId, setBulkPlanId] = useState<string>('');

  const [detailUserId, setDetailUserId] = useState<string | null>(null);
  const [detailBusy, setDetailBusy] = useState(false);

  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<UserWithMeta | null>(null);
  const [saving, setSaving] = useState(false);

  const [name, setName] = useState('');
  const [limitGb, setLimitGb] = useState('');
  const [expiresAt, setExpiresAt] = useState('');
  const [notes, setNotes] = useState('');
  const [enabled, setEnabled] = useState(true);
  const [selectedServers, setSelectedServers] = useState<string[]>([]);
  const [protocol, setProtocol] = useState<ProtocolType>('vless-reality');
  const [maxDevices, setMaxDevices] = useState('');
  const [subTitle, setSubTitle] = useState('');
  const [subUpdateInterval, setSubUpdateInterval] = useState('');
  const [onHold, setOnHold] = useState(false);
  const [onHoldDays, setOnHoldDays] = useState('30');
  const [resetStrategy, setResetStrategy] = useState<TrafficResetStrategy>('no_reset');
  const [selectedSquadIds, setSelectedSquadIds] = useState<string[]>([]);
  const [activePresetId, setActivePresetId] = useState<string | null>(null);
  const [batchMode, setBatchMode] = useState(false);
  const [batchCount, setBatchCount] = useState(3);
  const [batchProgress, setBatchProgress] = useState<string | null>(null);
  const [batchResults, setBatchResults] = useState<{
    items: Array<{ name: string }>;
    errors: string[];
  } | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const [configDrawer, setConfigDrawer] = useState<UserConfigPayload | null>(null);
  const [driveQrDataUrl, setDriveQrDataUrl] = useState<string>('');
  const [drawerTab, setDrawerTab] = useState<'happ' | 'vless' | 'vmess' | 'trojan' | 'ss' | 'hysteria2' | 'clash' | 'singbox' | 'hy2yaml'>('happ');
  const [qrMode, setQrMode] = useState<'happ' | 'node'>('happ');
  const [configLoading, setConfigLoading] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const [deleteTarget, setDeleteTarget] = useState<UserWithMeta | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [resetDevicesTarget, setResetDevicesTarget] = useState<UserWithMeta | null>(null);
  const [resettingDevices, setResettingDevices] = useState(false);
  const [servicePlans, setServicePlans] = useState<ServicePlan[]>([]);
  const [bulkImportOpen, setBulkImportOpen] = useState(false);
  const [bulkImportText, setBulkImportText] = useState('');
  const [bulkImportLimitGb, setBulkImportLimitGb] = useState('100');
  const [bulkImportDays, setBulkImportDays] = useState('30');
  const [bulkImporting, setBulkImporting] = useState(false);
  const [bulkImportResult, setBulkImportResult] = useState<{
    created: Array<{ name: string; subscriptionUrl: string }>;
    errors: Array<{ line: number; input: string; error: string }>;
  } | null>(null);

  const handleBulkImportSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!bulkImportText.trim()) {
      onNotify('Вставьте хотя бы одну строку для импорта.', 'error');
      return;
    }
    setBulkImporting(true);
    try {
      const res = await api.importUsersBulk({
        rawText: bulkImportText,
        defaultTrafficLimitGb: bulkImportLimitGb.trim() ? Number(bulkImportLimitGb) : null,
        defaultDurationDays: bulkImportDays.trim() ? Number(bulkImportDays) : null,
        protocol: allowedProtocols[0] || 'vless-reality',
      });
      setBulkImportResult(res);
      await onRefresh();
      onNotify(`Импортировано клиентов: ${res.created.length}${res.errors.length ? ` (ошибок: ${res.errors.length})` : ''}.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка массового импорта.', 'error');
    } finally {
      setBulkImporting(false);
    }
  };

  const getUserDriveLink = (userId: string) => {
    const matches = driveLinks.filter((d) => d.kind === 'user' && d.targetId === userId);
    return matches.find((d) => d.format === 'happ_base64') || matches[0] || null;
  };

  const activeDrawerDriveUrl = configDrawer
    ? getUserDriveLink(configDrawer.userId)?.directUrl || ''
    : '';

  useEffect(() => {
    if (!activeDrawerDriveUrl) {
      setDriveQrDataUrl('');
      return;
    }
    let alive = true;
    void QRCode.toDataURL(activeDrawerDriveUrl, {
      margin: 1,
      width: 340,
      color: { dark: '#0c0f13', light: '#ffffff' },
    })
      .then((url) => {
        if (alive) setDriveQrDataUrl(url);
      })
      .catch(() => {
        if (alive) setDriveQrDataUrl('');
      });
    return () => {
      alive = false;
    };
  }, [activeDrawerDriveUrl]);

  const copyWelcomeMessage = async (u: UserWithMeta) => {
    const drv = getUserDriveLink(u.id);
    if (!drv) {
      onNotify('Сначала загрузите подписку клиента на Google Drive.', 'error');
      void openConfig(u);
      return;
    }
    const subUrl = drv.directUrl;
    const happUrl = drv.happDeepLink;
    const template =
      welcomeMessageTemplate ||
      'Привет, {name}!\n\nТвой VPN-доступ готов:\n• Лимит трафика: {limit}\n• Срок: {expires}\n\nСсылка подписки (Google Drive):\n{sub_url}\n\nОткрыть в Happ:\n{happ_url}';
    const text = template
      .replaceAll('{name}', u.name)
      .replaceAll('{limit}', u.trafficLimitGb ? `${u.trafficLimitGb} ГБ` : 'безлимит')
      .replaceAll('{expires}', u.expiresAt || 'бессрочно')
      .replaceAll('{sub_url}', subUrl)
      .replaceAll('{happ_url}', happUrl);
    await copyText('welcome-msg', text);
    onNotify('Приветственное сообщение (Google Drive) скопировано.');
  };

  useEffect(() => {
    api
      .listPlans()
      .then((res) => setServicePlans(res.plans || []))
      .catch(() => {
        // non-blocking
      });
  }, []);

  useEffect(() => {
    if (initialUserId) {
      setDetailUserId(initialUserId);
      onConsumeInitial?.();
    } else if (initialFilter) {
      setStatusFilter(initialFilter);
      onConsumeInitial?.();
    }
  }, [initialUserId, initialFilter, onConsumeInitial]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      if (batchResults) {
        setBatchResults(null);
      } else if (configDrawer || configLoading) {
        setConfigDrawer(null);
        setConfigLoading(false);
      } else if (modalOpen && !saving) {
        setModalOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [batchResults, configDrawer, configLoading, modalOpen, saving]);

  const detailUser = detailUserId ? users.find((u) => u.id === detailUserId) || null : null;

  const filtered = users
    .filter((u) => {
      if (statusFilter === 'expiring') {
        if (!isExpiringWithinDays(u.expiresAt, 7)) return false;
      } else if (statusFilter !== 'all' && u.status !== statusFilter) {
        return false;
      }
      const q = search.trim().toLowerCase();
      if (!q) return true;
      return (
        u.name.toLowerCase().includes(q) ||
        u.uuid.toLowerCase().includes(q) ||
        u.notes.toLowerCase().includes(q) ||
        (u.ownerUsername || '').toLowerCase().includes(q)
      );
    })
    .slice()
    .sort((a, b) => {
      if (sortBy === 'traffic') return b.usedBytes - a.usedBytes;
      if (sortBy === 'expiry') {
        const ea = a.expiresAt ? Date.parse(`${a.expiresAt}T00:00:00Z`) : Number.POSITIVE_INFINITY;
        const eb = b.expiresAt ? Date.parse(`${b.expiresAt}T00:00:00Z`) : Number.POSITIVE_INFINITY;
        return ea - eb;
      }
      return a.name.localeCompare(b.name, 'ru');
    });

  const toggleSelectMode = () => {
    setSelectMode((prev) => {
      if (prev) setSelectedIds([]);
      return !prev;
    });
  };

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const toggleSelectAllFiltered = () => {
    const filteredIds = filtered.map((u) => u.id);
    const allSelected = filteredIds.length > 0 && filteredIds.every((id) => selectedIds.includes(id));
    if (allSelected) {
      setSelectedIds((prev) => prev.filter((id) => !filteredIds.includes(id)));
    } else {
      setSelectedIds((prev) => Array.from(new Set([...prev, ...filteredIds])));
    }
  };

  const handleBulk = async (
    action:
      | 'disable'
      | 'enable'
      | 'extend_expiry'
      | 'reset_traffic'
      | 'delete'
      | 'set_happ_interval'
      | 'apply_plan'
      | 'reset_devices',
    opts?: { days?: number; subUpdateIntervalHours?: number | null; planId?: string }
  ) => {
    if (selectedIds.length === 0) return;
    setBulkBusy(true);
    try {
      const res = await api.bulkUsers({
        userIds: selectedIds,
        action,
        days: action === 'extend_expiry' ? opts?.days ?? 30 : undefined,
        subUpdateIntervalHours:
          action === 'set_happ_interval' ? opts?.subUpdateIntervalHours : undefined,
        planId: action === 'apply_plan' ? opts?.planId : undefined,
      });
      onNotify(
        action === 'delete'
          ? `Удалено клиентов: ${res.updatedCount}`
          : action === 'reset_devices'
            ? `Сброшены устройства у клиентов: ${res.updatedCount}`
            : action === 'apply_plan'
              ? `Тариф применён к клиентам: ${res.updatedCount}`
              : action === 'set_happ_interval'
                ? `Интервал Happ обновлён у клиентов: ${res.updatedCount}`
                : `Обновлено пользователей: ${res.updatedCount}`
      );
      setBulkDeleteOpen(false);
      setBulkHappOpen(false);
      setBulkPlanOpen(false);
      setSelectedIds([]);
      setSelectMode(false);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка массового действия.', 'error');
    } finally {
      setBulkBusy(false);
    }
  };

  const applyPreset = (preset: (typeof USER_PRESETS)[number]) => {
    setActivePresetId(preset.id);
    setLimitGb(preset.limitGb !== null ? String(preset.limitGb) : '');
    setExpiresAt(addDaysIso(preset.days));
    setOnHold(false);
  };

  const applyServicePlan = (plan: ServicePlan) => {
    setActivePresetId(`plan:${plan.id}`);
    setLimitGb(plan.trafficLimitGb !== null ? String(plan.trafficLimitGb) : '');
    if (plan.onHold) {
      setOnHold(true);
      setOnHoldDays(String(plan.durationDays ?? 30));
      setExpiresAt('');
    } else {
      setOnHold(false);
      setExpiresAt(plan.durationDays ? addDaysIso(plan.durationDays) : '');
    }
    setMaxDevices(plan.maxDevices !== null ? String(plan.maxDevices) : '');
    setResetStrategy(plan.trafficResetStrategy || 'no_reset');
    if (allowedProtocols.includes(plan.protocol)) {
      setProtocol(plan.protocol);
    }
    if (plan.serverIds.length > 0) {
      const validIds = plan.serverIds.filter((id) => servers.some((s) => s.id === id));
      if (validIds.length > 0) setSelectedServers(validIds);
    }
  };

  const openCreate = () => {
    setEditing(null);
    setName('');
    setLimitGb('');
    setExpiresAt('');
    setNotes('');
    setEnabled(true);
    setSelectedServers(servers.slice(0, 1).map((s) => s.id));
    setProtocol(allowedProtocols[0] || 'vless-reality');
    setMaxDevices('');
    setSubTitle('');
    setSubUpdateInterval('');
    setOnHold(false);
    setOnHoldDays('30');
    setResetStrategy('no_reset');
    setSelectedSquadIds([]);
    setActivePresetId(null);
    setBatchMode(false);
    setBatchCount(3);
    setBatchProgress(null);
    setFormError(null);
    setModalOpen(true);
  };

  const openEdit = (user: UserWithMeta) => {
    setEditing(user);
    setName(user.name);
    setLimitGb(user.trafficLimitGb ? String(user.trafficLimitGb) : '');
    setExpiresAt(user.expiresAt || '');
    setNotes(user.notes || '');
    setEnabled(user.enabled);
    setSelectedServers([...(user.allowedServerIds || [])]);
    setProtocol(user.protocol || 'vless-reality');
    setMaxDevices(user.maxDevices ? String(user.maxDevices) : '');
    setSubTitle(user.subTitle || '');
    setSubUpdateInterval(user.subUpdateIntervalHours ? String(user.subUpdateIntervalHours) : '');
    setOnHold(Boolean(user.onHold));
    setOnHoldDays(user.onHoldDays ? String(user.onHoldDays) : '30');
    setResetStrategy(user.trafficResetStrategy || 'no_reset');
    setSelectedSquadIds(Array.isArray(user.squadIds) ? [...user.squadIds] : []);
    setActivePresetId(null);
    setBatchMode(false);
    setBatchProgress(null);
    setFormError(null);
    setModalOpen(true);
  };

  const toggleModalServer = (id: string) => {
    setSelectedServers((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const parsedLimit = limitGb.trim() === '' ? null : Number(limitGb);
    if (parsedLimit !== null && (!Number.isFinite(parsedLimit) || parsedLimit <= 0)) {
      setFormError('Лимит трафика должен быть положительным числом ГБ (или пусто для безлимита).');
      return;
    }
    if (servers.length > 0 && selectedServers.length === 0) {
      setFormError('Выберите хотя бы один сервер.');
      return;
    }

    const parsedDevices = maxDevices.trim() === '' ? null : Math.max(1, Math.round(Number(maxDevices)));
    const parsedSubTitle = subTitle.trim() === '' ? null : subTitle.trim().slice(0, 25);
    const parsedSubInterval =
      subUpdateInterval.trim() === ''
        ? null
        : Math.max(1, Math.min(168, Math.round(Number(subUpdateInterval) || 1)));
    const parsedOnHoldDays = onHold ? Math.max(1, Math.round(Number(onHoldDays) || 30)) : null;

    setSaving(true);
    try {
      if (editing) {
        await api.updateUser(editing.id, {
          name: name.trim(),
          trafficLimitGb: parsedLimit,
          expiresAt: onHold ? null : expiresAt.trim() || null,
          notes,
          enabled,
          allowedServerIds: selectedServers,
          protocol,
          maxDevices: parsedDevices,
          subTitle: parsedSubTitle,
          subUpdateIntervalHours: parsedSubInterval,
          onHold,
          onHoldDays: parsedOnHoldDays,
          trafficResetStrategy: resetStrategy,
          squadIds: selectedSquadIds,
        });
        onNotify(`Пользователь «${name.trim()}» обновлён.`);
        setModalOpen(false);
        await onRefresh();
      } else if (batchMode) {
        const prefix = name.trim();
        const total = Math.max(2, Math.min(20, Math.round(batchCount) || 2));
        const items: Array<{ name: string }> = [];
        const errors: string[] = [];
        for (let i = 1; i <= total; i += 1) {
          const itemName = `${prefix}-${String(i).padStart(2, '0')}`;
          setBatchProgress(`${i} / ${total}`);
          try {
            await api.createUser({
              name: itemName,
              trafficLimitGb: parsedLimit,
              expiresAt: onHold ? null : expiresAt.trim() || null,
              notes,
              enabled,
              allowedServerIds: selectedServers,
              protocol,
              maxDevices: parsedDevices,
              subTitle: parsedSubTitle,
              subUpdateIntervalHours: parsedSubInterval,
              onHold,
              onHoldDays: parsedOnHoldDays,
              trafficResetStrategy: resetStrategy,
              squadIds: selectedSquadIds,
            });
            items.push({ name: itemName });
          } catch (err) {
            errors.push(`${itemName}: ${err instanceof Error ? err.message : 'ошибка'}`);
          }
        }
        setBatchProgress(null);
        await onRefresh();
        if (items.length === 0) {
          setFormError(errors[0] || 'Не удалось создать пользователей.');
          return;
        }
        setModalOpen(false);
        setBatchResults({ items, errors });
        onNotify(`Создано пользователей: ${items.length} из ${total}`);
      } else {
        await api.createUser({
          name: name.trim(),
          trafficLimitGb: parsedLimit,
          expiresAt: onHold ? null : expiresAt.trim() || null,
          notes,
          enabled,
          allowedServerIds: selectedServers,
          protocol,
          maxDevices: parsedDevices,
          subTitle: parsedSubTitle,
          subUpdateIntervalHours: parsedSubInterval,
          onHold,
          onHoldDays: parsedOnHoldDays,
          trafficResetStrategy: resetStrategy,
          squadIds: selectedSquadIds,
        });
        onNotify(`Пользователь «${name.trim()}» создан.`);
        setModalOpen(false);
        await onRefresh();
      }
    } catch (err) {
      setBatchProgress(null);
      setFormError(err instanceof Error ? err.message : 'Не удалось сохранить пользователя.');
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async (user: UserWithMeta) => {
    try {
      await api.updateUser(user.id, { enabled: !user.enabled });
      onNotify(`${!user.enabled ? 'Включён' : 'Отключён'}: ${user.name}`);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка обновления.', 'error');
    }
  };

  const handleToggleUserServer = async (user: UserWithMeta, serverId: string) => {
    const current = user.allowedServerIds || [];
    const next = current.includes(serverId)
      ? current.filter((id) => id !== serverId)
      : [...current, serverId];
    if (next.length === 0) {
      onNotify('Нужен хотя бы один доступный сервер.', 'error');
      return;
    }
    setDetailBusy(true);
    try {
      await api.updateUser(user.id, { allowedServerIds: next });
      onNotify('Доступ к серверам обновлён.');
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось обновить серверы.', 'error');
    } finally {
      setDetailBusy(false);
    }
  };

  const handleExtendDays = async (user: UserWithMeta, days: number) => {
    setDetailBusy(true);
    try {
      await api.bulkUsers({ userIds: [user.id], action: 'extend_expiry', days });
      onNotify(`${user.name}: продлён на ${days} дн.`);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось продлить.', 'error');
    } finally {
      setDetailBusy(false);
    }
  };

  const handleAddTrafficGb = async (user: UserWithMeta, addGb: number) => {
    setDetailBusy(true);
    try {
      const nextLimit = Number(((user.trafficLimitGb || 0) + addGb).toFixed(1));
      await api.updateUser(user.id, { trafficLimitGb: nextLimit });
      onNotify(`${user.name}: новый лимит ${nextLimit} ГБ.`);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось увеличить лимит.', 'error');
    } finally {
      setDetailBusy(false);
    }
  };

  const handleCloneUser = async (user: UserWithMeta) => {
    setDetailBusy(true);
    try {
      const copyName = `${user.name} (копия)`;
      const res = await api.createUser({
        name: copyName,
        trafficLimitGb: user.trafficLimitGb,
        expiresAt: user.onHold ? null : user.expiresAt,
        notes: user.notes || '',
        enabled: true,
        allowedServerIds: user.allowedServerIds || [],
        protocol: user.protocol || 'vless-reality',
        maxDevices: user.maxDevices,
        onHold: Boolean(user.onHold),
        onHoldDays: user.onHoldDays,
      });
      await onRefresh();
      setDetailUserId(res.user.id);
      onNotify(`Создана копия «${copyName}» с новым ключом и подпиской.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось дублировать пользователя.', 'error');
    } finally {
      setDetailBusy(false);
    }
  };

  const handleExportCsv = () => {
    if (filtered.length === 0) {
      onNotify('Нет пользователей для экспорта.', 'error');
      return;
    }
    const headers = [
      'Имя',
      'Статус',
      'Админ',
      'Протокол',
      'Использовано (ГБ)',
      'Лимит (ГБ)',
      'Действует до',
      'On Hold',
      'Устройства',
      'Серверов',
      'Ссылка подписки',
      'Заметки',
    ];
    const rows = filtered.map((u) => [
      u.name,
      getStatusLabel(u.status),
      u.ownerUsername || 'admin',
      u.protocol,
      (u.usedBytes / 1024 ** 3).toFixed(2),
      u.trafficLimitGb ?? '∞',
      u.expiresAt || (u.onHold ? `On Hold ${u.onHoldDays || 30}д` : 'бессрочно'),
      u.onHold ? 'да' : 'нет',
      u.maxDevices ? `${u.subscription?.deviceCount ?? 0}/${u.maxDevices}` : `${u.subscription?.deviceCount ?? 0}/∞`,
      (u.allowedServerIds || []).length,
      getUserDriveLink(u.id)?.directUrl || '',
      u.notes || '',
    ]);
    const csv = `\uFEFF${[headers, ...rows].map((row) => row.map(csvCell).join(',')).join('\n')}`;
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `vpn-users-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    onNotify(`Экспортировано в CSV: ${filtered.length}`);
  };

  const buildClientMessage = (cfg: UserConfigPayload): string => {
    const drv = getUserDriveLink(cfg.userId);
    if (!drv) {
      return `VPN доступ — ${cfg.name}\nСерверов доступно: ${cfg.vlessLinks.length}\n\nЗагрузите подписку на Google Drive, чтобы получить ссылку.`;
    }
    const lines = [
      `VPN доступ — ${cfg.name}`,
      `Серверов доступно: ${cfg.vlessLinks.length}`,
      cfg.onHold
        ? `Срок: ${cfg.onHoldDays || 30} дн. (начнётся при первом подключении)`
        : null,
      '',
      `Быстрый импорт в Happ: ${drv.happDeepLink}`,
      `Ссылка подписки (Google Drive): ${drv.directUrl}`,
    ].filter((line): line is string => line !== null);
    return lines.join('\n');
  };

  const handleResetTraffic = async (user: UserWithMeta) => {
    setDetailBusy(true);
    try {
      await api.updateUser(user.id, { resetTraffic: true });
      onNotify(`Трафик сброшен для «${user.name}».`);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка сброса трафика.', 'error');
    } finally {
      setDetailBusy(false);
    }
  };

  const handleSetMaxDevices = async (user: UserWithMeta, value: number | null) => {
    setDetailBusy(true);
    try {
      await api.updateUser(user.id, { maxDevices: value });
      onNotify(
        value === null
          ? `${user.name}: лимит устройств снят (∞).`
          : `${user.name}: лимит устройств — ${value}.`
      );
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось изменить лимит устройств.', 'error');
    } finally {
      setDetailBusy(false);
    }
  };

  const handleRemoveDevice = async (user: UserWithMeta, deviceId: string) => {
    setDetailBusy(true);
    try {
      await api.removeUserDevice(user.id, deviceId);
      onNotify('Устройство отвязано от кода подписки.');
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось отвязать устройство.', 'error');
    } finally {
      setDetailBusy(false);
    }
  };

  const handleConfirmResetDevices = async () => {
    if (!resetDevicesTarget) return;
    setResettingDevices(true);
    try {
      const res = await api.resetUserDevices(resetDevicesTarget.id);
      onNotify(`Сброшено устройств: ${res.clearedCount}. Все слоты снова свободны.`);
      setResetDevicesTarget(null);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось сбросить устройства.', 'error');
    } finally {
      setResettingDevices(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      const res = await api.deleteUser(deleteTarget.id);
      onNotify(`Удалён «${deleteTarget.name}», подписка отозвана, синк ${res.syncedServers} серв.`);
      if (configDrawer?.userId === deleteTarget.id) setConfigDrawer(null);
      if (detailUserId === deleteTarget.id) setDetailUserId(null);
      setSelectedIds((prev) => prev.filter((id) => id !== deleteTarget.id));
      setDeleteTarget(null);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка удаления.', 'error');
    } finally {
      setDeleting(false);
    }
  };

  const openConfig = async (user: UserWithMeta) => {
    setConfigLoading(true);
    setConfigDrawer(null);
    setDrawerTab('happ');
    setQrMode('happ');
    try {
      const payload = await api.getUserConfig(user.id);
      setConfigDrawer(payload);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось собрать конфиг.', 'error');
    } finally {
      setConfigLoading(false);
    }
  };

  const copyText = async (key: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      onNotify('Скопировано в буфер');
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      onNotify('Не удалось скопировать.', 'error');
    }
  };

  // Config Sheet (reused from list & detail)
  const renderConfigSheet = () => {
    const isOpen = Boolean(configDrawer || configLoading);
    const close = () => {
      setConfigDrawer(null);
      setConfigLoading(false);
    };
    return (
      <Sheet
        open={isOpen}
        onClose={close}
        wide
        title={configDrawer ? configDrawer.name : 'Генерация конфига…'}
        description={
          configDrawer
            ? `${getStatusLabel(configDrawer.status)} · ${configDrawer.vlessLinks.length} серв.`
            : 'Собираем ключи, QR и профили клиентов…'
        }
      >
        {configLoading && !configDrawer && <Skeleton className="h-48 w-full rounded-[18px]" />}

        {configDrawer && (() => {
            const drawerContent =
              drawerTab === 'happ'
                ? configDrawer.happSubscriptionText
                : drawerTab === 'vmess'
                  ? (configDrawer.vmessLinks || []).map((x) => x.link).join('\n\n')
                  : drawerTab === 'trojan'
                    ? (configDrawer.trojanLinks || []).map((x) => x.link).join('\n\n')
                    : drawerTab === 'ss'
                    ? configDrawer.ssLinks.map((x) => x.link).join('\n\n')
                    : drawerTab === 'hysteria2'
                      ? configDrawer.hy2Links.map((x) => x.link).join('\n\n')
                      : drawerTab === 'clash'
                        ? configDrawer.clashYaml
                        : drawerTab === 'singbox'
                          ? configDrawer.singboxJson
                          : drawerTab === 'hy2yaml'
                            ? configDrawer.hysteria2ServerYaml
                            : configDrawer.vlessLinks.map((x) => x.link).join('\n\n');

            const activeDriveLink = getUserDriveLink(configDrawer.userId);
            const primarySubUrl = activeDriveLink?.directUrl || '';
            const primaryHappLink = activeDriveLink?.happDeepLink || '';
            return (
              <div className="space-y-4">
                <div className="glass small flex flex-col items-center p-5">
                  <div className="mb-3 flex gap-2">
                    <button
                      type="button"
                      onClick={() => setQrMode('happ')}
                      className={`liquid-chip ${qrMode === 'happ' ? 'on' : ''}`}
                    >
                      Google Drive QR
                    </button>
                    <button
                      type="button"
                      onClick={() => setQrMode('node')}
                      className={`liquid-chip ${qrMode === 'node' ? 'on' : ''}`}
                    >
                      Основной узел
                    </button>
                  </div>
                  {qrMode === 'happ' ? (
                    activeDriveLink && driveQrDataUrl ? (
                      <>
                        <img
                          src={driveQrDataUrl}
                          alt={`QR-код Google Drive для ${configDrawer.name}`}
                          className="h-52 w-52 rounded-[20px] bg-white p-2.5 shadow-lg"
                        />
                        <p className="liquid-muted mt-3 text-center text-[12px]">
                          Прямой QR-код на файл подписки в Google Drive (без адреса панели).
                        </p>
                      </>
                    ) : (
                      <div className="flex h-40 w-full flex-col items-center justify-center rounded-[20px] border border-dashed border-[var(--edge)] px-4 text-center">
                        <p className="text-[13px] font-medium">Ссылка ещё не загружена в Google Drive</p>
                        <p className="liquid-muted mt-1 text-[12px]">
                          Загрузите подписку ниже — здесь сразу появятся прямая ссылка Drive и QR-код.
                        </p>
                      </div>
                    )
                  ) : (
                    <>
                      <img
                        src={configDrawer.qrDataUrl}
                        alt={`QR-код узла для ${configDrawer.name}`}
                        className="h-52 w-52 rounded-[20px] bg-white p-2.5 shadow-lg"
                      />
                      <p className="liquid-muted mt-3 text-center text-[12px]">
                        Прямой QR для основного узла (без адреса панели).
                      </p>
                    </>
                  )}
                </div>

                {activeDriveLink ? (
                  <>
                    <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                      <a href={primaryHappLink} className="liquid-btn sm block">
                        Открыть в Happ
                      </a>
                      <button
                        type="button"
                        onClick={() => copyText('client-msg', buildClientMessage(configDrawer))}
                        className="liquid-btn ghost sm block"
                      >
                        {copiedKey === 'client-msg' ? <Check className="h-3.5 w-3.5" /> : <MessageSquare className="h-3.5 w-3.5" />}
                        {copiedKey === 'client-msg' ? 'Сообщение скопировано' : 'Сообщение клиенту'}
                      </button>
                    </div>

                    <div>
                      <div className="liquid-label mb-1.5">Быстрый импорт в клиент</div>
                      <div className="flex flex-wrap gap-1.5">
                        {buildClientDeepLinks(primarySubUrl, configDrawer.name).clients.map((c) => (
                          <a key={c.id} href={c.href} className="liquid-chip">
                            {c.label}
                          </a>
                        ))}
                      </div>
                    </div>

                    <div>
                      <div className="mb-1.5 flex items-center justify-between gap-2">
                        <span className="liquid-label">Ссылка подписки · Google Drive</span>
                        <button
                          type="button"
                          onClick={() => copyText('sub', primarySubUrl)}
                          className="liquid-chip on"
                        >
                          {copiedKey === 'sub' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                          {copiedKey === 'sub' ? 'Скопировано' : 'Копировать'}
                        </button>
                      </div>
                      <input readOnly value={primarySubUrl} className="liquid-input font-mono text-[12px]" />
                    </div>
                  </>
                ) : (
                  <div className="glass small px-3.5 py-2.5 text-[12px] text-[var(--ink-2)]">
                    Ссылки с доменом панели отключены. Выгрузите подписку клиента на Google Drive ниже, чтобы получить ссылку, кнопку Happ и QR-код.
                  </div>
                )}

                {configDrawer.onHold && (
                  <p className="liquid-muted text-[12px]">
                    Отложенный старт: срок {configDrawer.onHoldDays || 30} дн. начнётся при первом подключении.
                  </p>
                )}
                {configDrawer.subscriptionRevoked && (
                  <p className="text-[12px] text-[var(--ink-2)]">
                    Подписка отозвана.
                  </p>
                )}

                {onRefreshDriveLinks && (
                  <GoogleDrivePublishCard
                    payload={{
                      kind: 'user',
                      targetId: configDrawer.userId,
                      targetName: configDrawer.name,
                      happSubscriptionText: configDrawer.happSubscriptionText,
                      allLinksText: configDrawer.allLinks.map((l) => l.link).join('\n'),
                      clashYaml: configDrawer.clashYaml,
                      singboxJson: configDrawer.singboxJson,
                    }}
                    driveLinks={driveLinks}
                    driveConfigured={driveConfigured}
                    onRefreshDriveLinks={onRefreshDriveLinks}
                    onNotify={onNotify}
                  />
                )}

                <div>
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap gap-1.5">
                      {([
                        ['happ', 'Happ'],
                        ['vless', 'VLESS'],
                        ['vmess', 'VMess'],
                        ['trojan', 'Trojan'],
                        ['ss', 'SS-2022'],
                        ['hysteria2', 'Hy2'],
                        ['clash', 'Clash'],
                        ['singbox', 'sing-box'],
                        ['hy2yaml', 'Hy2 YAML'],
                      ] as const).map(([t, label]) => (
                        <button
                          key={t}
                          type="button"
                          onClick={() => setDrawerTab(t)}
                          className={`liquid-chip ${drawerTab === t ? 'on' : ''}`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                    <button
                      type="button"
                      onClick={() => copyText('fmt', drawerContent)}
                      className="liquid-chip"
                    >
                      {copiedKey === 'fmt' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                      {copiedKey === 'fmt' ? 'Готово' : 'Копировать'}
                    </button>
                  </div>
                  <pre className="liquid-code max-h-56 overflow-auto p-3.5 text-[11px]">
                    {drawerContent || '# Нет ссылок для этого протокола на выбранных серверах'}
                  </pre>
                </div>
              </div>
            );
          })()}
      </Sheet>
    );
  };

  // Create / Edit bottom sheet
  const renderFormSheet = () => {
    return (
      <Sheet
        open={modalOpen}
        onClose={() => !saving && setModalOpen(false)}
        busy={saving}
        title={editing ? `Редактировать: ${editing.name}` : 'Новый пользователь'}
      >
        <form onSubmit={handleSave} className="space-y-3.5">
            {!editing && (
              <div className="space-y-2">
                <div className="liquid-label">Быстрый тариф</div>
                <div className="flex gap-1.5 overflow-x-auto pb-0.5">
                  {servicePlans.map((plan) => (
                    <button
                      key={plan.id}
                      type="button"
                      onClick={() => applyServicePlan(plan)}
                      className={`liquid-chip whitespace-nowrap ${activePresetId === `plan:${plan.id}` ? 'on' : ''}`}
                    >
                      <span>{plan.name}</span>
                      <span className="opacity-70">
                        · {plan.trafficLimitGb ? `${plan.trafficLimitGb} ГБ` : '∞'}
                      </span>
                    </button>
                  ))}
                  {USER_PRESETS.map((preset) => (
                    <button
                      key={preset.id}
                      type="button"
                      onClick={() => applyPreset(preset)}
                      className={`liquid-chip whitespace-nowrap ${activePresetId === preset.id ? 'on' : ''}`}
                    >
                      <span>{preset.label}</span>
                      <span className="opacity-70">· {preset.hint}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}

            {!editing && (
              <div className="glass small p-3.5">
                <div className="flex items-center justify-between gap-3">
                  <div>
                    <div className="text-[14px] font-medium">Массовое создание</div>
                    <div className="liquid-dim text-[12px]">Создаст {batchCount} аккаунтов с префиксом (01..{String(batchCount).padStart(2, '0')})</div>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={batchMode}
                    onClick={() => setBatchMode((v) => !v)}
                    className="liquid-switch"
                  />
                </div>
                {batchMode && (
                  <div className="mt-3 flex items-center gap-3">
                    <input
                      type="range"
                      min={2}
                      max={20}
                      step={1}
                      value={batchCount}
                      onChange={(e) => setBatchCount(Number(e.target.value))}
                      className="liquid-range flex-1"
                    />
                    <input
                      type="number"
                      min={2}
                      max={20}
                      value={batchCount}
                      onChange={(e) => setBatchCount(Math.max(2, Math.min(20, Number(e.target.value) || 2)))}
                      className="liquid-input max-w-[74px] min-h-[38px] text-center tabular-nums"
                    />
                  </div>
                )}
              </div>
            )}

            <label className="liquid-field">
              <span>{batchMode && !editing ? 'Префикс имени' : 'Имя'}</span>
              <input
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder={batchMode && !editing ? 'Например, client' : 'Например, Анна'}
                className="liquid-input"
              />
            </label>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="liquid-field">
                <span>Лимит трафика, ГБ</span>
                <input
                  type="number"
                  step="0.1"
                  min="0.1"
                  value={limitGb}
                  onChange={(e) => setLimitGb(e.target.value)}
                  placeholder="Безлимит"
                  className="liquid-input tabular-nums"
                />
              </label>
              <label className="liquid-field">
                <span>Действует до</span>
                <input
                  type="date"
                  value={expiresAt}
                  disabled={onHold}
                  onChange={(e) => setExpiresAt(e.target.value)}
                  className="liquid-input tabular-nums disabled:opacity-50"
                />
              </label>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="liquid-field">
                <span>Основной протокол</span>
                <select
                  value={protocol}
                  onChange={(e) => setProtocol(e.target.value as ProtocolType)}
                  className="liquid-input"
                >
                  {allowedProtocols.map((p) => {
                    const labels: Record<ProtocolType, string> = {
                      'vless-reality': 'VLESS-Reality',
                      vmess: 'VMess',
                      trojan: 'Trojan',
                      shadowsocks: 'Shadowsocks',
                      hysteria2: 'Hysteria2',
                      tuic: 'TUIC v5',
                      wireguard: 'WireGuard',
                      socks: 'SOCKS5',
                      http: 'HTTP/HTTPS',
                    };
                    return (
                      <option key={p} value={p}>
                        {labels[p] || p}
                      </option>
                    );
                  })}
                </select>
              </label>
              <div className="liquid-field">
                <label className="liquid-field">
                  <span>Лимит устройств (пусто = ∞)</span>
                  <input
                    type="number"
                    min={1}
                    max={100}
                    value={maxDevices}
                    onChange={(e) => setMaxDevices(e.target.value)}
                    placeholder="Например, 3"
                    className="liquid-input tabular-nums"
                  />
                </label>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {DEVICE_LIMIT_PRESETS.map((n) => (
                    <button
                      key={n}
                      type="button"
                      onClick={() => setMaxDevices(String(n))}
                      className={`liquid-chip py-1 text-[12px] tabular-nums ${maxDevices === String(n) ? 'on' : ''}`}
                    >
                      {n}
                    </button>
                  ))}
                  <button
                    type="button"
                    onClick={() => setMaxDevices('')}
                    className={`liquid-chip py-1 text-[12px] ${maxDevices === '' ? 'on' : ''}`}
                  >
                    ∞
                  </button>
                </div>
              </div>
            </div>

            <div className="glass small space-y-3 p-3.5">
              <div>
                <div className="text-[14px] font-medium">Отображение и обновление в Happ</div>
                <div className="liquid-dim text-[12px]">
                  Индивидуальное название подписки и частота автообновления (пусто = общие настройки панели).
                </div>
              </div>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="liquid-field">
                  <span>Название в Happ (до 25 символов)</span>
                  <input
                    type="text"
                    maxLength={25}
                    value={subTitle}
                    onChange={(e) => setSubTitle(e.target.value)}
                    placeholder="Например, VIP Europe"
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
                      value={subUpdateInterval}
                      onChange={(e) => setSubUpdateInterval(e.target.value)}
                      placeholder="По умолчанию"
                      className="liquid-input tabular-nums"
                    />
                  </label>
                  <div className="mt-1.5 flex flex-wrap gap-1">
                    {[1, 2, 6, 12, 24].map((h) => (
                      <button
                        key={h}
                        type="button"
                        onClick={() => setSubUpdateInterval(String(h))}
                        className={`liquid-chip py-0.5 text-[11px] tabular-nums ${subUpdateInterval === String(h) ? 'on' : ''}`}
                      >
                        {h} ч
                      </button>
                    ))}
                    <button
                      type="button"
                      onClick={() => setSubUpdateInterval('')}
                      className={`liquid-chip py-0.5 text-[11px] ${subUpdateInterval === '' ? 'on' : ''}`}
                    >
                      Общ.
                    </button>
                  </div>
                </div>
              </div>
            </div>

            <div className="glass small p-3.5">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <div className="text-[14px] font-medium">Отложенный старт (On Hold)</div>
                  <div className="liquid-dim text-[12px]">Отсчёт срока с первого скачивания подписки</div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={onHold}
                  onClick={() => setOnHold((v) => !v)}
                  className="liquid-switch"
                />
              </div>
              {onHold && (
                <div className="mt-3 flex items-center gap-3">
                  <span className="liquid-muted text-[13px]">Дней после активации:</span>
                  <input
                    type="number"
                    min={1}
                    max={3650}
                    value={onHoldDays}
                    onChange={(e) => setOnHoldDays(e.target.value)}
                    className="liquid-input max-w-[100px] min-h-[38px] tabular-nums"
                  />
                </div>
              )}
            </div>

            <div className="glass small p-3.5 space-y-3">
              <label className="liquid-field">
                <span>Автосброс трафика (Marzban / 3x-ui)</span>
                <select
                  value={resetStrategy}
                  onChange={(e) => setResetStrategy(e.target.value as TrafficResetStrategy)}
                  className="liquid-input"
                >
                  <option value="no_reset">Без автосброса</option>
                  <option value="day">Каждый день (00:00 UTC)</option>
                  <option value="week">Каждую неделю (7 дней)</option>
                  <option value="month">Каждый месяц (1-е число UTC)</option>
                </select>
              </label>

              {squads.length > 0 && (
                <div>
                  <div className="liquid-label mb-1.5">Группа доступа (Squad) — применить пресет</div>
                  <div className="flex flex-wrap gap-1.5">
                    {squads.map((sq) => {
                      const activeSq = selectedSquadIds.includes(sq.id);
                      return (
                        <button
                          key={sq.id}
                          type="button"
                          onClick={() => {
                            if (activeSq) {
                              setSelectedSquadIds((prev) => prev.filter((id) => id !== sq.id));
                            } else {
                              setSelectedSquadIds((prev) => [...prev, sq.id]);
                              if (sq.serverIds.length > 0) setSelectedServers([...sq.serverIds]);
                              if (sq.protocols.length > 0 && allowedProtocols.includes(sq.protocols[0])) {
                                setProtocol(sq.protocols[0]);
                              }
                              setLimitGb(sq.defaultTrafficLimitGb ? String(sq.defaultTrafficLimitGb) : '');
                              setMaxDevices(sq.defaultMaxDevices ? String(sq.defaultMaxDevices) : '');
                              setResetStrategy(sq.defaultResetStrategy || 'no_reset');
                              if (sq.defaultOnHoldDays) {
                                setOnHold(true);
                                setOnHoldDays(String(sq.defaultOnHoldDays));
                              }
                            }
                          }}
                          className={`liquid-chip ${activeSq ? 'on' : ''}`}
                        >
                          {sq.name}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>

            <div>
              <div className="liquid-label mb-2">Доступные серверы</div>
              {servers.length === 0 ? (
                <div className="glass small px-3.5 py-2.5 text-[12px] liquid-muted">
                  Серверов пока нет — добавьте свой VPS в разделе «Серверы», а затем отметьте его у клиента.
                </div>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {servers.map((srv) => {
                    const on = selectedServers.includes(srv.id);
                    return (
                      <button
                        key={srv.id}
                        type="button"
                        onClick={() => toggleModalServer(srv.id)}
                        className={`liquid-chip ${on ? 'on' : ''}`}
                      >
                        {srv.name} ({srv.country})
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            <label className="liquid-field">
              <span>Заметки</span>
              <textarea
                rows={2}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Необязательный комментарий"
                className="liquid-input"
              />
            </label>

            <div className="flex items-center justify-between gap-3 py-1">
              <span className="text-[14px]">Доступ включён</span>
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
                {saving
                  ? batchProgress
                    ? `Создаём ${batchProgress}…`
                    : 'Сохраняем…'
                  : editing
                    ? 'Сохранить'
                    : batchMode
                      ? `Создать ${batchCount} аккаунтов`
                      : 'Создать'}
              </button>
            </div>
          </form>
      </Sheet>
    );
  };

  // Batch creation results sheet (Google Drive links only — no panel-domain URLs)
  const renderBatchResultsSheet = () => {
    if (!batchResults) return null;

    return (
      <Sheet
        open={true}
        onClose={() => setBatchResults(null)}
        wide
        title={`Создано аккаунтов: ${batchResults.items.length}`}
        description="Ссылки выдаются только через Google Drive — выгрузите их в разделе «Google Drive»."
      >
        <div>
          <div className="glass small mb-3 px-3.5 py-2.5 text-[12px] text-[var(--ink-2)]">
            Ссылки с доменом панели отключены. Откройте раздел «Google Drive» → «Клиенты», чтобы загрузить все созданные подписки на Диск и получить прямые ссылки.
          </div>

          <div className="glass small max-h-64 overflow-auto divide-y divide-white/5">
            {batchResults.items.map((item) => (
              <div key={item.name} className="flex items-center justify-between gap-3 px-3.5 py-2.5">
                <div className="min-w-0 flex-1">
                  <div className="text-[14px] font-semibold">{item.name}</div>
                  <div className="liquid-dim text-[11px]">Ожидает выгрузки на Google Drive</div>
                </div>
              </div>
            ))}
          </div>

          {batchResults.errors.length > 0 && (
            <div className="glass small mt-3 p-3 text-[12px]">
              <div className="mb-1 font-semibold">Часть аккаунтов не создана ({batchResults.errors.length}):</div>
              {batchResults.errors.map((errLine) => (
                <div key={errLine} className="liquid-muted">{errLine}</div>
              ))}
            </div>
          )}

          <button type="button" onClick={() => setBatchResults(null)} className="liquid-btn ghost block mt-4">
            Готово
          </button>
        </div>
      </Sheet>
    );
  };

  // USER DETAIL SUB-SCREEN
  if (detailUser) {
    const limitBytes = detailUser.trafficLimitGb ? detailUser.trafficLimitGb * 1024 ** 3 : 0;
    const pct = limitBytes > 0 ? Math.min(100, (detailUser.usedBytes / limitBytes) * 100) : 0;
    const remainingBytes = Math.max(0, limitBytes - detailUser.usedBytes);

    return (
      <div className="liquid-screen space-y-3.5">
        <div className="liquid-topbar">
          <button type="button" onClick={() => setDetailUserId(null)} className="liquid-btn ghost back">
            Назад
          </button>
          <span className={`liquid-chip ${detailUser.status === 'active' ? 'on' : ''}`}>
            {getStatusLabel(detailUser.status)}
          </span>
        </div>

        <div className="glass px-5 py-7 text-center">
          <div className="liquid-avatar big mx-auto mb-3.5">{getInitials(detailUser.name)}</div>
          <h2 className="text-[24px] font-bold tracking-tight">{detailUser.name}</h2>
          <p className="liquid-muted mt-1">
            Добавил(а): {detailUser.ownerUsername || 'admin'} ·{' '}
            {detailUser.onHold
              ? `On Hold (${detailUser.onHoldDays || 30} дн.)`
              : detailUser.expiresAt
                ? `до ${detailUser.expiresAt}`
                : 'бессрочно'}
          </p>
          {detailUser.notes && <p className="liquid-dim mt-1.5">{detailUser.notes}</p>}
          <div className="mt-4 flex items-center justify-center gap-3">
            <span className="liquid-muted text-[13px]">Доступ</span>
            <button
              type="button"
              role="switch"
              aria-checked={detailUser.enabled}
              onClick={() => handleToggleEnabled(detailUser)}
              className="liquid-switch"
            />
          </div>
        </div>

        <div className="glass p-[18px]">
          <div className="flex items-center justify-between gap-2">
            <span className="liquid-muted">Трафик</span>
            <span className="liquid-num">
              {formatBytes(detailUser.usedBytes)}
              {detailUser.trafficLimitGb ? ` из ${detailUser.trafficLimitGb} ГБ` : ' (безлимит)'}
            </span>
          </div>
          {limitBytes > 0 && (
            <>
              <div className="liquid-meter mt-3">
                <i style={{ width: `${Math.max(2, pct)}%` }} />
              </div>
              <div className="mt-3 flex items-center justify-between text-[14px]">
                <span className="liquid-muted">Осталось</span>
                <span className="liquid-num">{formatBytes(remainingBytes)}</span>
              </div>
            </>
          )}
          <div className="liquid-dim mt-2 tabular-nums">
            Был в сети: {formatRelativeTime(detailUser.lastSeenAt)}
            {' · '}
            {detailUser.maxDevices
              ? `${detailUser.subscription?.deviceCount ?? 0} / ${detailUser.maxDevices} устр.`
              : `${detailUser.subscription?.deviceCount ?? 0} / ∞ устр.`}
          </div>
        </div>

        <div className="glass liquid-list">
          {servers.map((srv) => {
            const allowed = (detailUser.allowedServerIds || []).includes(srv.id);
            return (
              <div key={srv.id} className="liquid-item">
                <span className={`liquid-dot ${allowed && srv.healthStatus === 'healthy' ? '' : 'off'}`} />
                <div className="min-w-0 flex-1">
                  <div className="truncate text-[15px] font-semibold">
                    {srv.name}{' '}
                    <span className="liquid-dim font-mono text-[12px] font-normal">{srv.country}</span>
                  </div>
                  <div className="liquid-muted text-[13px]">
                    {allowed ? 'Доступ открыт в подписке' : 'Скрыт из подписки'}
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  disabled={detailBusy}
                  aria-checked={allowed}
                  aria-label={srv.name}
                  onClick={() => handleToggleUserServer(detailUser, srv.id)}
                  className="liquid-switch"
                />
              </div>
            );
          })}
        </div>

        {(() => {
          const devices = detailUser.subscription?.devices || [];
          const count = detailUser.subscription?.deviceCount ?? devices.length;
          const cap = detailUser.maxDevices ?? null;
          const devPct = cap && cap > 0 ? Math.min(100, (count / cap) * 100) : 0;
          const isFull = cap !== null && count >= cap;
          return (
            <div className="glass p-[18px] space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <Smartphone className="h-4 w-4 text-[var(--accent)]" />
                    <div className="liquid-section-title">Устройства</div>
                  </div>
                  <p className="liquid-muted mt-0.5 text-[13px]">
                    Лимит действует на эту ссылку подписки (HWID или отпечаток).
                  </p>
                </div>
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
                      disabled={detailBusy}
                      onClick={() => handleSetMaxDevices(detailUser, n)}
                      className={`liquid-chip tabular-nums ${cap === n ? 'on' : ''}`}
                    >
                      {n}
                    </button>
                  ))}
                  <button
                    type="button"
                    disabled={detailBusy}
                    onClick={() => handleSetMaxDevices(detailUser, null)}
                    className={`liquid-chip ${cap === null ? 'on' : ''}`}
                  >
                    ∞
                  </button>
                </div>
              </div>

              {devices.length === 0 ? (
                <div className="glass small px-3.5 py-3 text-[13px] liquid-muted">
                  По этой ссылке ещё не подключалось ни одно устройство.
                </div>
              ) : (
                <div className="glass small divide-y divide-white/5">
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
                        disabled={detailBusy}
                        onClick={() => handleRemoveDevice(detailUser, dev.id)}
                        className="liquid-chip text-[12px]"
                        title="Освободить слот"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        Отвязать
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {devices.length > 0 && (
                <button
                  type="button"
                  disabled={detailBusy}
                  onClick={() => setResetDevicesTarget(detailUser)}
                  className="liquid-btn ghost sm block"
                >
                  Сбросить все устройства ({devices.length})
                </button>
              )}
            </div>
          );
        })()}

        <div className="glass p-[18px]">
          <div className="liquid-section-title mb-1.5">Подписка и QR · Google Drive</div>
          <p className="liquid-muted mb-3.5 text-[13px]">
            Ссылки выдаются только через загрузку в Google Drive (без адреса панели).
          </p>
          <div className="flex flex-wrap gap-2">
            {(() => {
              const drv = getUserDriveLink(detailUser.id);
              if (drv) {
                return (
                  <button
                    type="button"
                    onClick={() => copyText('detail-sub', drv.directUrl)}
                    className="liquid-btn"
                  >
                    <Copy className="h-4 w-4" />
                    Копировать (Google Drive)
                  </button>
                );
              }
              return (
                <button
                  type="button"
                  onClick={() => openConfig(detailUser)}
                  className="liquid-btn"
                >
                  <Upload className="h-4 w-4" />
                  Загрузить в Google Drive
                </button>
              );
            })()}
            <button type="button" onClick={() => openConfig(detailUser)} className="liquid-btn ghost">
              <QrCode className="h-4 w-4" />
              QR и Google Drive
            </button>
            {getUserDriveLink(detailUser.id) && (
              <button
                type="button"
                onClick={() => void copyWelcomeMessage(detailUser)}
                className="liquid-btn ghost"
                title="Скопировать готовое сообщение клиенту со ссылкой Google Drive"
              >
                <MessageSquare className="h-4 w-4" />
                {copiedKey === 'welcome-msg' ? 'Скопировано' : 'Сообщение'}
              </button>
            )}
          </div>
        </div>

        <div className="glass p-[18px] space-y-3">
          <div>
            <div className="liquid-label mb-2">Быстрое продление срока</div>
            <div className="flex flex-wrap gap-2">
              {([7, 30, 90, 365] as const).map((d) => (
                <button
                  key={d}
                  type="button"
                  disabled={detailBusy}
                  onClick={() => handleExtendDays(detailUser, d)}
                  className="liquid-chip"
                >
                  +{d} дн.
                </button>
              ))}
              <button
                type="button"
                disabled={detailBusy}
                onClick={() => handleAddTrafficGb(detailUser, 50)}
                className="liquid-chip on"
              >
                +50 ГБ
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <button
              type="button"
              disabled={detailBusy}
              onClick={() => handleResetTraffic(detailUser)}
              className="liquid-btn ghost sm"
            >
              Сбросить трафик
            </button>
            <button
              type="button"
              onClick={() => openEdit(detailUser)}
              className="liquid-btn ghost sm"
            >
              Изменить лимит
            </button>
            <button
              type="button"
              disabled={detailBusy}
              onClick={() => handleCloneUser(detailUser)}
              className="liquid-btn ghost sm"
            >
              <CopyPlus className="h-3.5 w-3.5" />
              Дублировать
            </button>
          </div>
          <button
            type="button"
            onClick={() => setDeleteTarget(detailUser)}
            className="liquid-btn ghost block"
          >
            Удалить пользователя
          </button>
        </div>

        {renderFormSheet()}
        {renderBatchResultsSheet()}
        {renderConfigSheet()}

        <ConfirmModal
          open={Boolean(deleteTarget)}
          title={`Удалить «${deleteTarget?.name || ''}»?`}
          description={`Доступ будет удалён со всех ${(deleteTarget?.allowedServerIds || []).length} серверов, ссылка подписки перестанет работать. Запись останется в журнале аудита.`}
          confirmLabel="Удалить"
          cancelLabel="Оставить"
          busy={deleting}
          onConfirm={handleDelete}
          onCancel={() => setDeleteTarget(null)}
        />

        <ConfirmModal
          open={Boolean(resetDevicesTarget)}
          title={`Сбросить устройства «${resetDevicesTarget?.name || ''}»?`}
          description="Все привязанные устройства будут отвязаны от ссылки подписки, и слоты снова станут свободны."
          confirmLabel="Сбросить все"
          cancelLabel="Отмена"
          busy={resettingDevices}
          onConfirm={handleConfirmResetDevices}
          onCancel={() => setResetDevicesTarget(null)}
        />
      </div>
    );
  }

  return (
    <div className="liquid-screen space-y-3.5">
      {/* Header */}
      <div className="liquid-topbar flex-wrap">
        <div>
          <div className="liquid-muted">Всего {users.length}</div>
          <h1 className="liquid-title">Пользователи</h1>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {onOpenSearch && (
            <button
              type="button"
              onClick={onOpenSearch}
              className="liquid-btn ghost sm"
              aria-label="Поиск"
              title="Глобальный поиск"
            >
              <Search className="h-4 w-4" />
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              setBulkImportResult(null);
              setBulkImportOpen(true);
            }}
            className="liquid-btn ghost sm"
            title="Массовый импорт клиентов списком/CSV"
          >
            <Upload className="h-4 w-4" />
            Импорт
          </button>
          <button
            type="button"
            onClick={handleExportCsv}
            className="liquid-btn ghost sm"
            title="Экспорт списка в CSV"
          >
            <Download className="h-4 w-4" />
            CSV
          </button>
          <button type="button" onClick={toggleSelectMode} className="liquid-btn ghost sm">
            {selectMode ? 'Готово' : 'Выбрать'}
          </button>
          <button type="button" onClick={openCreate} className="liquid-btn sm">
            <Plus className="h-4 w-4" />
            Добавить
          </button>
        </div>
      </div>

      {/* Search + filter chips */}
      <div className="glass p-4">
        <div className="relative">
          <Search className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--ink-3)]" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Поиск по имени, UUID или админу"
            className="liquid-input pl-10"
          />
        </div>
        <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex gap-2 overflow-x-auto pb-0.5">
            {STATUS_TABS.map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setStatusFilter(tab.id)}
                className={`liquid-chip ${statusFilter === tab.id ? 'on' : ''}`}
              >
                {tab.label}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-1.5">
            {([
              ['name', 'Имя'],
              ['traffic', 'Трафик'],
              ['expiry', 'Срок'],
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
      </div>

      {/* Users glass list */}
      <div className="glass liquid-list">
        {loading && users.length === 0 ? (
          <div className="p-8 text-center liquid-muted">Загрузка…</div>
        ) : filtered.length === 0 ? (
          <div className="p-8 text-center liquid-muted">Нет пользователей по выбранному фильтру.</div>
        ) : (
          filtered.map((user) => {
            const limitBytes = user.trafficLimitGb ? user.trafficLimitGb * 1024 ** 3 : 0;
            const pct = limitBytes > 0 ? Math.min(100, (user.usedBytes / limitBytes) * 100) : 0;
            const checked = selectedIds.includes(user.id);
            return (
              <div
                key={user.id}
                className={`liquid-item tappable ${checked ? 'selected' : ''}`}
                onClick={() => {
                  if (selectMode) {
                    toggleSelect(user.id);
                  } else {
                    setDetailUserId(user.id);
                  }
                }}
              >
                {selectMode && (
                  <span className={`liquid-box ${checked ? 'checked' : ''}`}>
                    {checked ? '✓' : ''}
                  </span>
                )}
                <div className="liquid-avatar sm">{getInitials(user.name)}</div>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="truncate text-[16px] font-semibold">{user.name}</span>
                    {user.status !== 'active' && (
                      <span className="liquid-dim text-[12px]">{getStatusLabel(user.status)}</span>
                    )}
                  </div>
                  <div className="liquid-muted truncate text-[13px] tabular-nums">
                    {user.onHold
                      ? `On Hold ${user.onHoldDays || 30} дн.`
                      : user.expiresAt
                        ? `до ${user.expiresAt}`
                        : 'бессрочно'}{' '}
                    · {formatBytes(user.usedBytes)}
                    {user.trafficLimitGb ? ` из ${user.trafficLimitGb} ГБ` : ''}
                    {user.trafficResetStrategy && user.trafficResetStrategy !== 'no_reset'
                      ? ` (${user.trafficResetStrategy === 'day' ? '↻день' : user.trafficResetStrategy === 'week' ? '↻нед' : '↻мес'})`
                      : ''}
                    {(user.maxDevices || (user.subscription?.deviceCount ?? 0) > 0) && (
                      <>
                        {' · '}
                        {user.subscription?.deviceCount ?? 0}/{user.maxDevices ?? '∞'} устр.
                      </>
                    )}{' '}
                    · {user.ownerUsername || 'admin'}
                    {(() => {
                      const drv = getUserDriveLink(user.id);
                      if (drv?.syncStatus === 'pending') {
                        return <span className="text-amber-300"> · Drive в оч.</span>;
                      }
                      if (drv?.syncStatus === 'failed') {
                        return <span className="text-rose-400"> · Drive ош.</span>;
                      }
                      return null;
                    })()}
                  </div>
                  {limitBytes > 0 && (
                    <div className="liquid-meter mt-2">
                      <i style={{ width: `${Math.max(2, pct)}%` }} />
                    </div>
                  )}
                </div>
                {!selectMode && (
                  <button
                    type="button"
                    role="switch"
                    aria-checked={user.enabled}
                    aria-label={`Доступ ${user.name}`}
                    className="liquid-switch"
                    onClick={(e) => {
                      e.stopPropagation();
                      handleToggleEnabled(user);
                    }}
                  />
                )}
              </div>
            );
          })
        )}
      </div>

      {/* Floating Bulk Action Bar */}
      {selectMode && (
        <div className="glass strong liquid-bulk">
          <span className="liquid-num text-[13px] whitespace-nowrap">
            Выбрано: {selectedIds.length}
          </span>
          <div className="flex flex-wrap items-center justify-end gap-1.5">
            <button
              type="button"
              onClick={toggleSelectAllFiltered}
              className="liquid-chip"
            >
              {filtered.length > 0 && filtered.every((u) => selectedIds.includes(u.id)) ? 'Снять все' : 'Все'}
            </button>
            <button
              type="button"
              disabled={bulkBusy || selectedIds.length === 0}
              onClick={() => handleBulk('enable')}
              className="liquid-chip"
            >
              Включить
            </button>
            <button
              type="button"
              disabled={bulkBusy || selectedIds.length === 0}
              onClick={() => handleBulk('disable')}
              className="liquid-chip"
            >
              Отключить
            </button>
            <button
              type="button"
              disabled={bulkBusy || selectedIds.length === 0}
              onClick={() => handleBulk('extend_expiry', { days: 7 })}
              className="liquid-chip"
            >
              +7 дн.
            </button>
            <button
              type="button"
              disabled={bulkBusy || selectedIds.length === 0}
              onClick={() => handleBulk('extend_expiry', { days: 30 })}
              className="liquid-chip"
            >
              +30 дн.
            </button>
            <button
              type="button"
              disabled={bulkBusy || selectedIds.length === 0}
              onClick={() => handleBulk('reset_traffic')}
              className="liquid-chip"
            >
              Сброс
            </button>
            <button
              type="button"
              disabled={bulkBusy || selectedIds.length === 0}
              onClick={() => handleBulk('reset_devices')}
              className="liquid-chip"
            >
              Сброс устр.
            </button>
            <button
              type="button"
              disabled={bulkBusy || selectedIds.length === 0}
              onClick={() => setBulkHappOpen(true)}
              className="liquid-chip"
            >
              Интервал Happ
            </button>
            {servicePlans.length > 0 && (
              <button
                type="button"
                disabled={bulkBusy || selectedIds.length === 0}
                onClick={() => {
                  setBulkPlanId((prev) => prev || servicePlans[0]?.id || '');
                  setBulkPlanOpen(true);
                }}
                className="liquid-chip"
              >
                Тариф
              </button>
            )}
            <button
              type="button"
              disabled={bulkBusy || selectedIds.length === 0}
              onClick={() => setBulkDeleteOpen(true)}
              className="liquid-chip text-rose-400"
            >
              Удалить
            </button>
            <button
              type="button"
              onClick={toggleSelectMode}
              className="liquid-chip on"
            >
              Отмена
            </button>
          </div>
        </div>
      )}

      <ConfirmModal
        open={bulkDeleteOpen}
        title="Удалить выбранных клиентов?"
        description={`Будут безвозвратно удалены ${selectedIds.length} выбранных клиентов вместе с их подписками и статистикой.`}
        confirmLabel="Удалить"
        destructive
        busy={bulkBusy}
        onCancel={() => !bulkBusy && setBulkDeleteOpen(false)}
        onConfirm={() => void handleBulk('delete')}
      />

      <Sheet
        open={bulkHappOpen}
        onClose={() => !bulkBusy && setBulkHappOpen(false)}
        busy={bulkBusy}
        center
        title="Интервал обновления Happ"
        description={`Будет задан для ${selectedIds.length} выбранных клиентов.`}
      >
        <div className="space-y-3">
          <div className="flex flex-wrap gap-1.5">
            {['', '1', '3', '6', '12', '24'].map((val) => (
              <button
                key={val || 'default'}
                type="button"
                onClick={() => setBulkHappHours(val)}
                className={`liquid-chip ${bulkHappHours === val ? 'on' : ''}`}
              >
                {val ? `${val} ч` : 'По умолч.'}
              </button>
            ))}
          </div>
          <div className="flex gap-2 pt-1">
            <button
              type="button"
              disabled={bulkBusy}
              onClick={() => setBulkHappOpen(false)}
              className="liquid-btn ghost block"
            >
              Отмена
            </button>
            <button
              type="button"
              disabled={bulkBusy}
              onClick={() =>
                void handleBulk('set_happ_interval', {
                  subUpdateIntervalHours: bulkHappHours ? Number(bulkHappHours) : null,
                })
              }
              className="liquid-btn block"
            >
              {bulkBusy ? 'Сохраняем…' : 'Применить'}
            </button>
          </div>
        </div>
      </Sheet>

      <Sheet
        open={bulkPlanOpen}
        onClose={() => !bulkBusy && setBulkPlanOpen(false)}
        busy={bulkBusy}
        center
        title="Применить тариф"
        description={`Обновит лимит, срок, протокол и серверы у ${selectedIds.length} клиентов.`}
      >
        <div className="space-y-3">
          <div className="space-y-1.5 max-h-60 overflow-auto">
            {servicePlans.map((plan) => (
              <button
                key={plan.id}
                type="button"
                onClick={() => setBulkPlanId(plan.id)}
                className={`w-full text-left glass small px-3.5 py-2.5 transition-colors ${
                  bulkPlanId === plan.id ? 'border-[var(--accent)]' : ''
                }`}
              >
                <div className="text-[14px] font-semibold">{plan.name}</div>
                <div className="liquid-dim text-[11px] tabular-nums">
                  {plan.trafficLimitGb ? `${plan.trafficLimitGb} ГБ` : '∞ трафик'} ·{' '}
                  {plan.durationDays ? `${plan.durationDays} дн.` : 'бессрочно'} · {plan.protocol}
                </div>
              </button>
            ))}
          </div>
          <div className="flex gap-2 pt-1">
            <button
              type="button"
              disabled={bulkBusy}
              onClick={() => setBulkPlanOpen(false)}
              className="liquid-btn ghost block"
            >
              Отмена
            </button>
            <button
              type="button"
              disabled={bulkBusy || !bulkPlanId}
              onClick={() => void handleBulk('apply_plan', { planId: bulkPlanId })}
              className="liquid-btn block"
            >
              {bulkBusy ? 'Применяем…' : 'Применить'}
            </button>
          </div>
        </div>
      </Sheet>

      {renderFormSheet()}
      {renderBatchResultsSheet()}
      {renderConfigSheet()}

      <Sheet
        open={bulkImportOpen}
        onClose={() => !bulkImporting && setBulkImportOpen(false)}
        busy={bulkImporting}
        title="Массовый импорт клиентов"
        description="По одному клиенту на строку: Имя, ГБ, Дней, Заметка (поля после имени опциональны)."
      >
        <form onSubmit={handleBulkImportSubmit} className="space-y-3">
          <div className="grid grid-cols-2 gap-2">
            <label className="liquid-field">
              <span>Лимит по умолчанию (ГБ)</span>
              <input
                type="number"
                min={1}
                value={bulkImportLimitGb}
                onChange={(e) => setBulkImportLimitGb(e.target.value)}
                placeholder="100"
                className="liquid-input"
              />
            </label>
            <label className="liquid-field">
              <span>Срок по умолчанию (дней)</span>
              <input
                type="number"
                min={1}
                value={bulkImportDays}
                onChange={(e) => setBulkImportDays(e.target.value)}
                placeholder="30"
                className="liquid-input"
              />
            </label>
          </div>
          <label className="liquid-field">
            <span>Список клиентов (до 100 строк)</span>
            <textarea
              rows={6}
              value={bulkImportText}
              onChange={(e) => setBulkImportText(e.target.value)}
              placeholder={'ivan, 100, 30, Telegram @ivan\nalina, 200, 90, Про-тариф\nartem'}
              className="liquid-input font-mono text-[12px]"
            />
          </label>
          {bulkImportResult && (
            <div className="glass small p-3 space-y-2 text-[12px]">
              <div className="font-semibold">
                Создано: {bulkImportResult.created.length} · Ошибок: {bulkImportResult.errors.length}
              </div>
              {bulkImportResult.created.length > 0 && (
                <div className="liquid-muted text-[12px]">
                  Ссылки подписки создаются только через Google Drive — выгрузите клиентов в разделе «Google Drive».
                </div>
              )}
              {bulkImportResult.errors.length > 0 && (
                <div className="max-h-24 overflow-auto text-rose-300 space-y-0.5">
                  {bulkImportResult.errors.map((errItem) => (
                    <div key={`${errItem.line}-${errItem.input}`}>
                      Строка {errItem.line}: {errItem.error}
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
          <div className="flex gap-2 pt-1">
            <button
              type="button"
              disabled={bulkImporting}
              onClick={() => setBulkImportOpen(false)}
              className="liquid-btn ghost block"
            >
              Закрыть
            </button>
            <button type="submit" disabled={bulkImporting} className="liquid-btn block">
              {bulkImporting ? 'Импортируем…' : 'Импортировать'}
            </button>
          </div>
        </form>
      </Sheet>

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title={`Удалить «${deleteTarget?.name || ''}»?`}
        description={`Доступ будет удалён со всех ${(deleteTarget?.allowedServerIds || []).length} серверов, ссылка подписки перестанет работать.`}
        confirmLabel="Удалить"
        cancelLabel="Оставить"
        busy={deleting}
        onConfirm={handleDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
