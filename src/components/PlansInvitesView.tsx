import { useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  ArrowLeft,
  Check,
  Copy,
  Download,
  ExternalLink,
  Gift,
  Layers,
  Pencil,
  Plus,
  Power,
  Trash2,
  UserPlus,
} from 'lucide-react';
import { api } from '../api';
import type {
  DrivePublishedLink,
  InviteCode,
  ProtocolType,
  ServicePlan,
  TrafficResetStrategy,
  UserConfigPayload,
  VpnServer,
} from '../types';
import { csvCell, downloadTextFile } from '../utils';
import { ConfirmModal } from './ConfirmModal';
import { GoogleDrivePublishCard } from './GoogleDrivePublishButton';
import { Sheet } from './ui';

interface PlansInvitesViewProps {
  servers: VpnServer[];
  allowedProtocols: ProtocolType[];
  canManagePlans: boolean;
  canManageInvites: boolean;
  welcomeMessageTemplate?: string;
  onRefreshCore?: () => Promise<void>;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  onBack: () => void;
  driveLinks?: DrivePublishedLink[];
  driveConfigured?: boolean;
  onRefreshDriveLinks?: () => Promise<void>;
}

type InviteWithUrl = InviteCode & { redeemUrl: string };

const PROTO_OPTIONS: Array<{ id: ProtocolType; label: string }> = [
  { id: 'vless-reality', label: 'VLESS Reality' },
  { id: 'vmess', label: 'VMess' },
  { id: 'trojan', label: 'Trojan' },
  { id: 'shadowsocks', label: 'Shadowsocks' },
  { id: 'hysteria2', label: 'Hysteria2' },
  { id: 'tuic', label: 'TUIC' },
  { id: 'wireguard', label: 'WireGuard' },
];

const RESET_OPTIONS: Array<{ id: TrafficResetStrategy; label: string }> = [
  { id: 'no_reset', label: 'Без сброса' },
  { id: 'day', label: 'Раз в день' },
  { id: 'week', label: 'Раз в неделю' },
  { id: 'month', label: 'Раз в месяц' },
];

function isInviteActive(inv: InviteCode): boolean {
  if (!inv.enabled || inv.usedCount >= inv.maxUses) return false;
  if (inv.expiresAt) {
    const exp = Date.parse(`${inv.expiresAt}T23:59:59Z`);
    if (!Number.isNaN(exp) && exp < Date.now()) return false;
  }
  return true;
}

export function PlansInvitesView({
  servers,
  allowedProtocols,
  canManagePlans,
  canManageInvites,
  welcomeMessageTemplate,
  onRefreshCore,
  onNotify,
  onBack,
  driveLinks = [],
  driveConfigured = false,
  onRefreshDriveLinks,
}: PlansInvitesViewProps) {
  const [tab, setTab] = useState<'plans' | 'invites'>('plans');
  const [plans, setPlans] = useState<ServicePlan[]>([]);
  const [invites, setInvites] = useState<InviteWithUrl[]>([]);
  const [loading, setLoading] = useState(true);

  // Plan editor sheet
  const [planOpen, setPlanOpen] = useState(false);
  const [editingPlan, setEditingPlan] = useState<ServicePlan | null>(null);
  const [planName, setPlanName] = useState('');
  const [planDesc, setPlanDesc] = useState('');
  const [planTraffic, setPlanTraffic] = useState('100');
  const [planDays, setPlanDays] = useState('30');
  const [planDevices, setPlanDevices] = useState('3');
  const [planOnHold, setPlanOnHold] = useState(true);
  const [planReset, setPlanReset] = useState<TrafficResetStrategy>('no_reset');
  const [planProtocol, setPlanProtocol] = useState<ProtocolType>(
    allowedProtocols[0] || 'vless-reality'
  );
  const [planServerIds, setPlanServerIds] = useState<string[]>([]);
  const [savingPlan, setSavingPlan] = useState(false);
  const [deletePlanTarget, setDeletePlanTarget] = useState<ServicePlan | null>(null);

  // Invite generator sheet
  const [genOpen, setGenOpen] = useState(false);
  const [genPlanId, setGenPlanId] = useState<string>('');
  const [genCount, setGenCount] = useState('5');
  const [genPrefix, setGenPrefix] = useState('VIP');
  const [genMaxUses, setGenMaxUses] = useState('1');
  const [genExpiresAt, setGenExpiresAt] = useState('');
  const [genNote, setGenNote] = useState('');
  const [genBusy, setGenBusy] = useState(false);
  const [inviteFilter, setInviteFilter] = useState<'all' | 'active' | 'used' | 'disabled'>('all');
  const [deleteInviteTarget, setDeleteInviteTarget] = useState<InviteWithUrl | null>(null);
  const [pruneOpen, setPruneOpen] = useState(false);
  const [pruning, setPruning] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Quick client creation from plan
  const [quickPlan, setQuickPlan] = useState<ServicePlan | null>(null);
  const [quickName, setQuickName] = useState('');
  const [quickNotes, setQuickNotes] = useState('');
  const [quickBusy, setQuickBusy] = useState(false);
  const [quickResult, setQuickResult] = useState<{
    name: string;
    config: UserConfigPayload;
    limitLabel: string;
    expLabel: string;
  } | null>(null);

  const inactiveInviteCount = useMemo(
    () => invites.filter((inv) => !isInviteActive(inv)).length,
    [invites]
  );

  const handlePruneInvites = async () => {
    setPruning(true);
    try {
      const res = await api.pruneInvites();
      setPruneOpen(false);
      await loadAll();
      onNotify(
        res.removed > 0
          ? `Очищено неактивных кодов: ${res.removed}. Осталось: ${res.remaining}.`
          : 'Неактивных кодов не найдено.'
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось очистить коды.', 'error');
    } finally {
      setPruning(false);
    }
  };

  const loadAll = async () => {
    setLoading(true);
    try {
      const [pRes, iRes] = await Promise.all([api.listPlans(), api.listInvites()]);
      setPlans(pRes.plans);
      setInvites(iRes.invites);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось загрузить тарифы и коды.', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
  }, []);

  const filteredInvites = useMemo(() => {
    return invites.filter((inv) => {
      if (inviteFilter === 'active') return isInviteActive(inv);
      if (inviteFilter === 'used') return inv.usedCount >= inv.maxUses;
      if (inviteFilter === 'disabled') return !inv.enabled;
      return true;
    });
  }, [invites, inviteFilter]);

  const activeInvitesCount = useMemo(() => invites.filter(isInviteActive).length, [invites]);

  const copyText = async (key: string, text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1500);
      onNotify(label);
    } catch {
      onNotify('Не удалось скопировать в буфер.', 'error');
    }
  };

  const openCreatePlan = () => {
    setEditingPlan(null);
    setPlanName('');
    setPlanDesc('');
    setPlanTraffic('100');
    setPlanDays('30');
    setPlanDevices('3');
    setPlanOnHold(true);
    setPlanReset('no_reset');
    setPlanProtocol(allowedProtocols[0] || 'vless-reality');
    setPlanServerIds(servers.filter((s) => s.enabled).map((s) => s.id));
    setPlanOpen(true);
  };

  const openEditPlan = (plan: ServicePlan) => {
    setEditingPlan(plan);
    setPlanName(plan.name);
    setPlanDesc(plan.description || '');
    setPlanTraffic(plan.trafficLimitGb ? String(plan.trafficLimitGb) : '');
    setPlanDays(plan.durationDays ? String(plan.durationDays) : '');
    setPlanDevices(plan.maxDevices ? String(plan.maxDevices) : '');
    setPlanOnHold(Boolean(plan.onHold));
    setPlanReset(plan.trafficResetStrategy || 'no_reset');
    setPlanProtocol(plan.protocol || 'vless-reality');
    setPlanServerIds(plan.serverIds || []);
    setPlanOpen(true);
  };

  const handleSavePlan = async (e: FormEvent) => {
    e.preventDefault();
    if (!planName.trim()) {
      onNotify('Введите название тарифа.', 'error');
      return;
    }
    setSavingPlan(true);
    try {
      const payload = {
        name: planName.trim(),
        description: planDesc.trim(),
        trafficLimitGb: planTraffic.trim() ? Number(planTraffic) : null,
        durationDays: planDays.trim() ? Number(planDays) : null,
        maxDevices: planDevices.trim() ? Number(planDevices) : null,
        onHold: planOnHold,
        trafficResetStrategy: planReset,
        protocol: planProtocol,
        serverIds: planServerIds,
      };
      if (editingPlan) {
        await api.updatePlan(editingPlan.id, payload);
        onNotify(`Тариф «${payload.name}» обновлён.`);
      } else {
        await api.createPlan(payload);
        onNotify(`Тариф «${payload.name}» создан.`);
      }
      setPlanOpen(false);
      await loadAll();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка сохранения тарифа.', 'error');
    } finally {
      setSavingPlan(false);
    }
  };

  const handleDeletePlan = async () => {
    if (!deletePlanTarget) return;
    try {
      await api.deletePlan(deletePlanTarget.id);
      onNotify(`Тариф «${deletePlanTarget.name}» удалён.`);
      setDeletePlanTarget(null);
      await loadAll();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка удаления тарифа.', 'error');
    }
  };

  const openGenerateForPlan = (planId = '') => {
    setGenPlanId(planId || plans[0]?.id || '');
    setGenCount('5');
    setGenPrefix('VIP');
    setGenMaxUses('1');
    setGenExpiresAt('');
    setGenNote('');
    setTab('invites');
    setGenOpen(true);
  };

  const handleGenerateInvites = async (e: FormEvent) => {
    e.preventDefault();
    const count = Math.max(1, Math.min(50, Number(genCount) || 1));
    const maxUses = Math.max(1, Math.min(10000, Number(genMaxUses) || 1));
    setGenBusy(true);
    try {
      const res = await api.createInvites({
        planId: genPlanId || null,
        count,
        prefix: genPrefix.trim() || 'VPN',
        maxUses,
        expiresAt: genExpiresAt || null,
        note: genNote.trim() || undefined,
      });
      setGenOpen(false);
      onNotify(`Создано промокодов: ${res.invites.length}.`);
      await loadAll();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось создать промокоды.', 'error');
    } finally {
      setGenBusy(false);
    }
  };

  const handleToggleInvite = async (inv: InviteWithUrl) => {
    try {
      await api.toggleInvite(inv.id);
      onNotify(inv.enabled ? `Код ${inv.code} отключён.` : `Код ${inv.code} включён.`);
      await loadAll();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка изменения кода.', 'error');
    }
  };

  const handleDeleteInvite = async () => {
    if (!deleteInviteTarget) return;
    try {
      await api.deleteInvite(deleteInviteTarget.id);
      onNotify(`Код ${deleteInviteTarget.code} удалён.`);
      setDeleteInviteTarget(null);
      await loadAll();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка удаления кода.', 'error');
    }
  };

  const handleExportActiveCodes = () => {
    const active = invites.filter(isInviteActive);
    if (active.length === 0) {
      onNotify('Нет активных промокодов для экспорта.', 'error');
      return;
    }
    const text = active
      .map((i) => `${i.code} | ${i.planName} | ${i.usedCount}/${i.maxUses} | ${i.redeemUrl}`)
      .join('\n');
    downloadTextFile(`promo-codes-${new Date().toISOString().slice(0, 10)}.txt`, text);
    onNotify(`Экспортировано кодов: ${active.length}.`);
  };

  const handleExportInvitesCsv = () => {
    if (filteredInvites.length === 0) {
      onNotify('Нет промокодов для экспорта.', 'error');
      return;
    }
    const header = ['Код', 'Тариф', 'Статус', 'Использовано', 'Лимит', 'Действует до', 'Заметка', 'Ссылка'];
    const rows = filteredInvites.map((i) => [
      i.code,
      i.planName,
      isInviteActive(i) ? 'active' : !i.enabled ? 'disabled' : i.usedCount >= i.maxUses ? 'exhausted' : 'expired',
      i.usedCount,
      i.maxUses,
      i.expiresAt || '',
      i.note || '',
      i.redeemUrl,
    ]);
    const csv = `\uFEFF${[header, ...rows].map((r) => r.map(csvCell).join(',')).join('\n')}`;
    downloadTextFile(`promo-codes-${new Date().toISOString().slice(0, 10)}.csv`, csv, 'text/csv;charset=utf-8;');
    onNotify(`Экспортировано в CSV: ${filteredInvites.length}.`);
  };

  const handleCopyTelegramCodes = async () => {
    const active = invites.filter(isInviteActive);
    if (active.length === 0) {
      onNotify('Нет активных промокодов.', 'error');
      return;
    }
    const text = [
      `Промокоды для активации (${active.length} шт.):`,
      '',
      ...active.slice(0, 30).map((i) => `• \`${i.code}\` — ${i.planName}\n  ${i.redeemUrl}`),
    ].join('\n');
    await copyText('tg-codes', text, `Скопировано для Telegram: ${Math.min(30, active.length)}.`);
  };

  const openQuickClient = (plan: ServicePlan) => {
    setQuickPlan(plan);
    setQuickName('');
    setQuickNotes('');
    setQuickResult(null);
  };

  const handleCreateQuickClient = async (e: FormEvent) => {
    e.preventDefault();
    if (!quickPlan || !quickName.trim()) {
      onNotify('Введите имя клиента.', 'error');
      return;
    }
    setQuickBusy(true);
    try {
      const expiresAt =
        !quickPlan.onHold && quickPlan.durationDays && quickPlan.durationDays > 0
          ? new Date(Date.now() + quickPlan.durationDays * 86400 * 1000).toISOString().slice(0, 10)
          : null;
      const created = await api.createUser({
        name: quickName.trim(),
        trafficLimitGb: quickPlan.trafficLimitGb,
        expiresAt,
        notes: quickNotes.trim() || `Тариф: ${quickPlan.name}`,
        enabled: true,
        allowedServerIds:
          quickPlan.serverIds.length > 0
            ? quickPlan.serverIds
            : servers.filter((s) => s.enabled).map((s) => s.id),
        protocol: quickPlan.protocol || allowedProtocols[0] || 'vless-reality',
        maxDevices: quickPlan.maxDevices,
        onHold: Boolean(quickPlan.onHold),
        onHoldDays: quickPlan.onHold ? quickPlan.durationDays || 30 : null,
        trafficResetStrategy: quickPlan.trafficResetStrategy || 'no_reset',
      });
      const cfg = await api.getUserConfig(created.user.id);
      const limitLabel = quickPlan.trafficLimitGb ? `${quickPlan.trafficLimitGb} ГБ` : 'Безлимит';
      const expLabel = quickPlan.onHold
        ? `On Hold (${quickPlan.durationDays || 30} дн.)`
        : expiresAt || 'Бессрочно';
      setQuickResult({
        name: created.user.name,
        config: cfg,
        limitLabel,
        expLabel,
      });
      onNotify(`Клиент «${created.user.name}» создан. Загрузите подписку в Google Drive, чтобы получить ссылку.`);
      if (onRefreshCore) void onRefreshCore();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось создать клиента.', 'error');
    } finally {
      setQuickBusy(false);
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
            <div className="liquid-muted">Тарифы · авто-активация · /redeem</div>
            <h1 className="liquid-title">Тарифы и коды</h1>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {tab === 'plans' && canManagePlans && (
            <button type="button" onClick={openCreatePlan} className="liquid-btn sm">
              <Plus className="h-4 w-4" />
              Тариф
            </button>
          )}
          {tab === 'invites' && canManageInvites && (
            <button type="button" onClick={() => openGenerateForPlan()} className="liquid-btn sm">
              <Gift className="h-4 w-4" />
              Создать коды
            </button>
          )}
        </div>
      </div>

      {/* Mode tabs */}
      <div className="flex items-center gap-2">
        <button
          type="button"
          className={`liquid-chip ${tab === 'plans' ? 'on' : ''}`}
          onClick={() => setTab('plans')}
        >
          <Layers className="mr-1.5 inline h-3.5 w-3.5" />
          Тарифы ({plans.length})
        </button>
        <button
          type="button"
          className={`liquid-chip ${tab === 'invites' ? 'on' : ''}`}
          onClick={() => setTab('invites')}
        >
          <Gift className="mr-1.5 inline h-3.5 w-3.5" />
          Промокоды ({activeInvitesCount}/{invites.length})
        </button>
      </div>

      {loading ? (
        <div className="glass p-8 text-center text-[13px] liquid-muted">Загрузка…</div>
      ) : tab === 'plans' ? (
        plans.length === 0 ? (
          <div className="glass p-8 text-center space-y-3">
            <div className="text-[15px] font-semibold">Тарифных планов пока нет</div>
            <div className="liquid-muted text-[13px]">
              Создайте шаблоны (например, «Старт 50 ГБ», «Про 300 ГБ», «Год ∞»), чтобы в один тап
              создавать клиентов и генерировать подарочные коды активации.
            </div>
            {canManagePlans && (
              <button type="button" onClick={openCreatePlan} className="liquid-btn">
                <Plus className="h-4 w-4" />
                Создать первый тариф
              </button>
            )}
          </div>
        ) : (
          <div className="grid gap-3">
            {plans.map((p) => (
              <div key={p.id} className="glass p-4 space-y-3">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[16px] font-bold">{p.name}</span>
                      {p.onHold && <span className="liquid-chip on">On Hold</span>}
                      <span className="liquid-chip">{p.protocol}</span>
                    </div>
                    {p.description && (
                      <div className="liquid-muted mt-1 text-[13px]">{p.description}</div>
                    )}
                  </div>
                  <div className="flex shrink-0 items-center gap-1.5">
                    {canManagePlans && (
                      <>
                        <button
                          type="button"
                          onClick={() => openEditPlan(p)}
                          className="liquid-btn ghost sm"
                          aria-label="Редактировать тариф"
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setDeletePlanTarget(p)}
                          className="liquid-btn ghost sm"
                          aria-label="Удалить тариф"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </>
                    )}
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-2">
                  <div className="glass small px-3 py-2">
                    <div className="liquid-dim text-[11px]">Трафик</div>
                    <div className="text-[14px] font-semibold">
                      {p.trafficLimitGb ? `${p.trafficLimitGb} ГБ` : '∞'}
                    </div>
                  </div>
                  <div className="glass small px-3 py-2">
                    <div className="liquid-dim text-[11px]">Срок</div>
                    <div className="text-[14px] font-semibold">
                      {p.durationDays ? `${p.durationDays} дн.` : '∞'}
                    </div>
                  </div>
                  <div className="glass small px-3 py-2">
                    <div className="liquid-dim text-[11px]">Устройства</div>
                    <div className="text-[14px] font-semibold">
                      {p.maxDevices ? `до ${p.maxDevices}` : '∞'}
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="liquid-muted text-[12px]">
                    Серверов: {p.serverIds.length || 'все активные'} · Сброс:{' '}
                    {RESET_OPTIONS.find((r) => r.id === p.trafficResetStrategy)?.label || 'Нет'}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {canManagePlans && (
                      <button
                        type="button"
                        onClick={() => openQuickClient(p)}
                        className="liquid-chip"
                      >
                        <UserPlus className="mr-1 inline h-3 w-3" />
                        Выдать клиенту
                      </button>
                    )}
                    {canManageInvites && (
                      <button
                        type="button"
                        onClick={() => openGenerateForPlan(p.id)}
                        className="liquid-chip on"
                      >
                        <Gift className="mr-1 inline h-3 w-3" />
                        Создать коды
                      </button>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )
      ) : (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap gap-1.5">
              {(
                [
                  ['all', 'Все'],
                  ['active', 'Активные'],
                  ['used', 'Исчерпаны'],
                  ['disabled', 'Отключённые'],
                ] as const
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  className={`liquid-chip ${inviteFilter === id ? 'on' : ''}`}
                  onClick={() => setInviteFilter(id)}
                >
                  {label}
                </button>
              ))}
            </div>
            {invites.length > 0 && (
              <div className="flex gap-1.5">
                <button
                  type="button"
                  className="liquid-chip"
                  onClick={() => {
                    const active = invites.filter(isInviteActive);
                    if (active.length === 0) {
                      onNotify('Нет активных кодов.', 'error');
                      return;
                    }
                    void copyText(
                      'all-active',
                      active.map((i) => i.redeemUrl).join('\n'),
                      `Скопировано ссылок: ${active.length}.`
                    );
                  }}
                >
                  <Copy className="mr-1 inline h-3 w-3" />
                  Ссылки
                </button>
                <button type="button" className="liquid-chip" onClick={() => void handleCopyTelegramCodes()}>
                  <Copy className="mr-1 inline h-3 w-3" />
                  Для TG
                </button>
                <button type="button" className="liquid-chip" onClick={handleExportActiveCodes}>
                  <Download className="mr-1 inline h-3 w-3" />
                  TXT
                </button>
                <button type="button" className="liquid-chip" onClick={handleExportInvitesCsv}>
                  <Download className="mr-1 inline h-3 w-3" />
                  CSV
                </button>
                {canManageInvites && inactiveInviteCount > 0 && (
                  <button
                    type="button"
                    className="liquid-chip"
                    onClick={() => setPruneOpen(true)}
                    title="Удалить все использованные, истекшие и отключённые коды"
                  >
                    <Trash2 className="mr-1 inline h-3 w-3" />
                    Очистить ({inactiveInviteCount})
                  </button>
                )}
              </div>
            )}
          </div>

          {filteredInvites.length === 0 ? (
            <div className="glass p-8 text-center space-y-2">
              <div className="text-[15px] font-semibold">Промокоды не найдены</div>
              <div className="liquid-muted text-[13px]">
                Сгенерируйте партию кодов активации — клиент откроет ссылку /redeem/КОД и сразу
                получит QR-код и подписку для Happ.
              </div>
            </div>
          ) : (
            <div className="glass liquid-list">
              {filteredInvites.map((inv) => {
                const active = isInviteActive(inv);
                return (
                  <div key={inv.id} className="liquid-item flex-col items-stretch gap-2.5 sm:flex-row sm:items-center">
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-[15px] font-bold tracking-wide text-[var(--accent)]">
                          {inv.code}
                        </span>
                        <span className={`liquid-chip ${active ? 'on' : ''}`}>
                          {active
                            ? 'активен'
                            : !inv.enabled
                              ? 'откл.'
                              : inv.usedCount >= inv.maxUses
                                ? 'исчерпан'
                                : 'истёк'}
                        </span>
                      </div>
                      <div className="liquid-muted mt-0.5 text-[12px]">
                        {inv.planName} · {inv.usedCount}/{inv.maxUses} активаций
                        {inv.expiresAt ? ` · до ${inv.expiresAt}` : ''}
                        {inv.note ? ` · ${inv.note}` : ''}
                      </div>
                    </div>

                    <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() =>
                          void copyText(`url-${inv.id}`, inv.redeemUrl, `Ссылка для ${inv.code} скопирована.`)
                        }
                        className="liquid-btn ghost sm"
                        title="Скопировать ссылку активации"
                      >
                        {copiedKey === `url-${inv.id}` ? (
                          <Check className="h-3.5 w-3.5" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </button>
                      <a
                        href={inv.redeemUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="liquid-btn ghost sm"
                        title="Открыть портал активации"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                      </a>
                      {canManageInvites && (
                        <>
                          <button
                            type="button"
                            onClick={() => void handleToggleInvite(inv)}
                            className="liquid-btn ghost sm"
                            title={inv.enabled ? 'Отключить код' : 'Включить код'}
                          >
                            <Power className="h-3.5 w-3.5" />
                          </button>
                          <button
                            type="button"
                            onClick={() => setDeleteInviteTarget(inv)}
                            className="liquid-btn ghost sm"
                            title="Удалить код"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Plan Sheet */}
      <Sheet
        open={planOpen}
        onClose={() => !savingPlan && setPlanOpen(false)}
        busy={savingPlan}
        title={editingPlan ? 'Редактировать тариф' : 'Новый тарифный план'}
        description="Используется для быстрого создания клиентов и генерации промокодов."
      >
        <form onSubmit={handleSavePlan} className="space-y-3">
          <label className="liquid-field">
            <span>Название тарифа</span>
            <input
              type="text"
              value={planName}
              onChange={(e) => setPlanName(e.target.value)}
              placeholder="Например, Про 300 ГБ"
              required
              className="liquid-input"
            />
          </label>
          <label className="liquid-field">
            <span>Описание (необязательно)</span>
            <input
              type="text"
              value={planDesc}
              onChange={(e) => setPlanDesc(e.target.value)}
              placeholder="Для семьи и путешествий"
              className="liquid-input"
            />
          </label>
          <div className="grid grid-cols-3 gap-2">
            <label className="liquid-field">
              <span>ГБ (пусто=∞)</span>
              <input
                type="number"
                min="0"
                step="1"
                value={planTraffic}
                onChange={(e) => setPlanTraffic(e.target.value)}
                className="liquid-input"
              />
            </label>
            <label className="liquid-field">
              <span>Дней</span>
              <input
                type="number"
                min="1"
                step="1"
                value={planDays}
                onChange={(e) => setPlanDays(e.target.value)}
                className="liquid-input"
              />
            </label>
            <label className="liquid-field">
              <span>Устройств</span>
              <input
                type="number"
                min="1"
                max="50"
                value={planDevices}
                onChange={(e) => setPlanDevices(e.target.value)}
                className="liquid-input"
              />
            </label>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <label className="liquid-field">
              <span>Протокол</span>
              <select
                value={planProtocol}
                onChange={(e) => setPlanProtocol(e.target.value as ProtocolType)}
                className="liquid-input"
              >
                {PROTO_OPTIONS.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.label}
                  </option>
                ))}
              </select>
            </label>
            <label className="liquid-field">
              <span>Сброс трафика</span>
              <select
                value={planReset}
                onChange={(e) => setPlanReset(e.target.value as TrafficResetStrategy)}
                className="liquid-input"
              >
                {RESET_OPTIONS.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.label}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <div className="glass small flex items-center justify-between px-3.5 py-2.5">
            <div>
              <div className="text-[13px] font-semibold">Отложенный старт (On Hold)</div>
              <div className="liquid-muted text-[11px]">Срок начинается при первом подключении</div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={planOnHold}
              className="liquid-switch"
              onClick={() => setPlanOnHold((v) => !v)}
            />
          </div>
          {servers.length > 0 && (
            <div className="space-y-1.5">
              <div className="liquid-muted text-[12px]">
                Серверы тарифа ({planServerIds.length || 'все активные'})
              </div>
              <div className="flex max-h-36 flex-wrap gap-1.5 overflow-y-auto">
                {servers.map((s) => {
                  const selected = planServerIds.includes(s.id);
                  return (
                    <button
                      key={s.id}
                      type="button"
                      className={`liquid-chip ${selected ? 'on' : ''}`}
                      onClick={() =>
                        setPlanServerIds((prev) =>
                          prev.includes(s.id) ? prev.filter((id) => id !== s.id) : [...prev, s.id]
                        )
                      }
                    >
                      {s.country ? `${s.country} ` : ''}
                      {s.name}
                    </button>
                  );
                })}
              </div>
            </div>
          )}
          <div className="flex gap-2 pt-2">
            <button
              type="button"
              onClick={() => setPlanOpen(false)}
              className="liquid-btn ghost block"
            >
              Отмена
            </button>
            <button type="submit" disabled={savingPlan} className="liquid-btn block">
              {savingPlan ? 'Сохраняем…' : 'Сохранить'}
            </button>
          </div>
        </form>
      </Sheet>

      {/* Generate invites Sheet */}
      <Sheet
        open={genOpen}
        onClose={() => !genBusy && setGenOpen(false)}
        busy={genBusy}
        title="Генератор промокодов"
        description="Создайте до 50 одноразовых или многоразовых кодов для активации через /redeem/КОД."
      >
        <form onSubmit={handleGenerateInvites} className="space-y-3">
          <label className="liquid-field">
            <span>Тарифный план</span>
            <select
              value={genPlanId}
              onChange={(e) => setGenPlanId(e.target.value)}
              className="liquid-input"
            >
              <option value="">По умолчанию (30 дн · безлимит)</option>
              {plans.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.trafficLimitGb ? `${p.trafficLimitGb} ГБ` : '∞'} ·{' '}
                  {p.durationDays ? `${p.durationDays} дн.` : '∞'})
                </option>
              ))}
            </select>
          </label>
          <div className="grid grid-cols-3 gap-2">
            <label className="liquid-field">
              <span>Кол-во</span>
              <input
                type="number"
                min="1"
                max="50"
                value={genCount}
                onChange={(e) => setGenCount(e.target.value)}
                className="liquid-input"
              />
            </label>
            <label className="liquid-field">
              <span>Префикс</span>
              <input
                type="text"
                maxLength={8}
                value={genPrefix}
                onChange={(e) => setGenPrefix(e.target.value.toUpperCase())}
                className="liquid-input font-mono"
              />
            </label>
            <label className="liquid-field">
              <span>Активаций</span>
              <input
                type="number"
                min="1"
                max="10000"
                value={genMaxUses}
                onChange={(e) => setGenMaxUses(e.target.value)}
                className="liquid-input"
              />
            </label>
          </div>
          <label className="liquid-field">
            <span>Действуют до (необязательно)</span>
            <input
              type="date"
              value={genExpiresAt}
              onChange={(e) => setGenExpiresAt(e.target.value)}
              className="liquid-input"
            />
          </label>
          <label className="liquid-field">
            <span>Заметка для админа</span>
            <input
              type="text"
              maxLength={140}
              value={genNote}
              onChange={(e) => setGenNote(e.target.value)}
              placeholder="Например, партия для канала / клиентов"
              className="liquid-input"
            />
          </label>
          <div className="flex gap-2 pt-2">
            <button
              type="button"
              onClick={() => setGenOpen(false)}
              className="liquid-btn ghost block"
            >
              Отмена
            </button>
            <button type="submit" disabled={genBusy} className="liquid-btn block">
              {genBusy ? 'Создаём…' : 'Сгенерировать'}
            </button>
          </div>
        </form>
      </Sheet>

      <ConfirmModal
        open={Boolean(deletePlanTarget)}
        title="Удалить тариф?"
        description={`Тариф «${deletePlanTarget?.name || ''}» будет удалён. Уже созданные клиенты и промокоды сохранят свои параметры.`}
        confirmLabel="Удалить"
        destructive
        onCancel={() => setDeletePlanTarget(null)}
        onConfirm={() => void handleDeletePlan()}
      />

      <ConfirmModal
        open={Boolean(deleteInviteTarget)}
        title="Удалить промокод?"
        description={`Код ${deleteInviteTarget?.code || ''} перестанет работать на портале активации.`}
        confirmLabel="Удалить"
        destructive
        onCancel={() => setDeleteInviteTarget(null)}
        onConfirm={() => void handleDeleteInvite()}
      />

      <Sheet
        open={Boolean(quickPlan)}
        onClose={() => !quickBusy && setQuickPlan(null)}
        busy={quickBusy}
        title={quickPlan ? `Выдать тариф «${quickPlan.name}»` : ''}
        description={
          quickPlan
            ? `${quickPlan.trafficLimitGb ? `${quickPlan.trafficLimitGb} ГБ` : '∞'} · ${quickPlan.durationDays ? `${quickPlan.durationDays} дн.` : '∞'} · ${quickPlan.protocol}${quickPlan.onHold ? ' · On Hold' : ''}`
            : undefined
        }
      >
        {quickResult ? (() => {
          const matches = driveLinks.filter(
            (d) => d.kind === 'user' && d.targetId === quickResult.config.userId
          );
          const drv = matches.find((d) => d.format === 'happ_base64') || matches[0] || null;
          const template =
            welcomeMessageTemplate?.trim() ||
            'Привет, {name}!\n\nТвой VPN-доступ готов:\n• Лимит трафика: {limit}\n• Срок: {expires}\n\nСсылка подписки (Google Drive):\n{sub_url}\n\nОткрыть в Happ:\n{happ_url}';
          const welcomeText = drv
            ? template
                .replace(/\{name\}/g, quickResult.name)
                .replace(/\{limit\}/g, quickResult.limitLabel)
                .replace(/\{expires\}/g, quickResult.expLabel)
                .replace(/\{sub_url\}/g, drv.directUrl)
                .replace(/\{happ_url\}/g, drv.happDeepLink)
            : '';
          return (
            <div className="space-y-3">
              <div className="glass small p-3.5 space-y-1.5">
                <div className="text-[14px] font-semibold">Готово: {quickResult.name}</div>
                {drv ? (
                  <div className="liquid-dim break-all font-mono text-[11px]">{drv.directUrl}</div>
                ) : (
                  <div className="liquid-muted text-[12px]">
                    Ссылки с доменом панели отключены. Выгрузите подписку в Google Drive ниже, чтобы получить ссылку, кнопку Happ и приветствие.
                  </div>
                )}
              </div>

              {onRefreshDriveLinks && (
                <GoogleDrivePublishCard
                  payload={{
                    kind: 'user',
                    targetId: quickResult.config.userId,
                    targetName: quickResult.name,
                    happSubscriptionText: quickResult.config.happSubscriptionText,
                    allLinksText: quickResult.config.allLinks.map((l) => l.link).join('\n'),
                    clashYaml: quickResult.config.clashYaml,
                    singboxJson: quickResult.config.singboxJson,
                  }}
                  driveLinks={driveLinks}
                  driveConfigured={driveConfigured}
                  onRefreshDriveLinks={onRefreshDriveLinks}
                  onNotify={onNotify}
                />
              )}

              {drv && (
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <button
                    type="button"
                    className="liquid-btn sm block"
                    onClick={() =>
                      void copyText(
                        'quick-welcome',
                        welcomeText,
                        'Приветствие (Google Drive) скопировано.'
                      )
                    }
                  >
                    <Copy className="h-4 w-4" />
                    Копировать приветствие
                  </button>
                  <button
                    type="button"
                    className="liquid-btn ghost sm block"
                    onClick={() =>
                      void copyText(
                        'quick-sub',
                        drv.directUrl,
                        'Ссылка Google Drive скопирована.'
                      )
                    }
                  >
                    <Copy className="h-4 w-4" />
                    Только ссылку Drive
                  </button>
                </div>
              )}

              <button
                type="button"
                className="liquid-btn ghost sm block"
                onClick={() => setQuickPlan(null)}
              >
                Закрыть
              </button>
            </div>
          );
        })() : (
          <form onSubmit={handleCreateQuickClient} className="space-y-3">
            <label className="liquid-field">
              <span>Имя клиента</span>
              <input
                type="text"
                value={quickName}
                onChange={(e) => setQuickName(e.target.value)}
                placeholder="Например, alex-iphone"
                className="liquid-input"
                required
                autoFocus
              />
            </label>
            <label className="liquid-field">
              <span>Заметка (необязательно)</span>
              <input
                type="text"
                value={quickNotes}
                onChange={(e) => setQuickNotes(e.target.value)}
                placeholder="Оплачено / Telegram @user"
                className="liquid-input"
              />
            </label>
            <div className="flex gap-2 pt-1">
              <button
                type="button"
                disabled={quickBusy}
                onClick={() => setQuickPlan(null)}
                className="liquid-btn ghost block"
              >
                Отмена
              </button>
              <button type="submit" disabled={quickBusy} className="liquid-btn block">
                {quickBusy ? 'Создаём…' : 'Создать и выдать'}
              </button>
            </div>
          </form>
        )}
      </Sheet>

      <ConfirmModal
        open={pruneOpen}
        title="Очистить неактивные промокоды?"
        description={`Будут удалены ${inactiveInviteCount} использованных, истекших или отключённых кодов. Все активные коды останутся на месте.`}
        confirmLabel="Очистить"
        destructive
        busy={pruning}
        onCancel={() => !pruning && setPruneOpen(false)}
        onConfirm={() => void handlePruneInvites()}
      />
    </div>
  );
}
