import { useEffect, useState, type FormEvent } from 'react';
import { Check, Copy, Plus, Send } from 'lucide-react';
import { api } from '../api';
import type {
  AccessSquad,
  AdminAccount,
  ProtocolType,
  UserSubscriptionInfo,
  VpnServer,
} from '../types';
import { formatBytes, getInitials } from '../utils';
import { ConfirmModal } from './ConfirmModal';
import { SquadsPanel } from './SquadsPanel';
import { SubscriptionsView } from './SubscriptionsView';
import { Sheet } from './ui';

interface AdminsViewProps {
  admins: AdminAccount[];
  servers: VpnServer[];
  squads: AccessSquad[];
  subscriptions: UserSubscriptionInfo[];
  initialAdminId?: string | null;
  onConsumeInitial?: () => void;
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
}

const PROTOCOL_OPTIONS: Array<{ id: ProtocolType; label: string }> = [
  { id: 'vless-reality', label: 'VLESS-Reality' },
  { id: 'vmess', label: 'VMess' },
  { id: 'trojan', label: 'Trojan' },
  { id: 'shadowsocks', label: 'Shadowsocks 2022' },
  { id: 'hysteria2', label: 'Hysteria2' },
];

export function AdminsView({
  admins,
  servers,
  squads,
  subscriptions,
  initialAdminId,
  onConsumeInitial,
  onRefresh,
  onNotify,
}: AdminsViewProps) {
  const [editDetailAdminId, setEditDetailAdminId] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const [username, setUsername] = useState('');
  const [generatePass, setGeneratePass] = useState(true);
  const [password, setPassword] = useState('');
  const [mustChange, setMustChange] = useState(true);
  const [canManageAll, setCanManageAll] = useState(false);
  const [maxUsers, setMaxUsers] = useState('20');
  const [maxTrafficGb, setMaxTrafficGb] = useState('500');
  const [allowedServerIds, setAllowedServerIds] = useState<string[]>([]);
  const [allowedProtocols, setAllowedProtocols] = useState<ProtocolType[]>(['vless-reality']);

  const [oneTimeSecret, setOneTimeSecret] = useState<{ username: string; password: string } | null>(null);
  const [copiedPass, setCopiedPass] = useState(false);
  const [copiedInvite, setCopiedInvite] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<AdminAccount | null>(null);
  const [deleting, setDeleting] = useState(false);

  const detailAdmin = editDetailAdminId ? admins.find((a) => a.id === editDetailAdminId) || null : null;

  const openCreate = () => {
    setUsername('');
    setGeneratePass(true);
    setPassword('');
    setMustChange(true);
    setCanManageAll(false);
    setMaxUsers('20');
    setMaxTrafficGb('500');
    setAllowedServerIds(servers.map((s) => s.id));
    setAllowedProtocols(['vless-reality']);
    setFormError(null);
    setModalOpen(true);
  };

  const openAdminDetail = (adm: AdminAccount) => {
    if (adm.role === 'owner') return;
    setEditDetailAdminId(adm.id);
    setGeneratePass(false);
    setPassword('');
    setMustChange(adm.mustChangePassword);
    setCanManageAll(adm.canManageAllUsers);
    setMaxUsers(adm.limits.maxUsers !== null ? String(adm.limits.maxUsers) : '');
    setMaxTrafficGb(adm.limits.maxTotalTrafficGb !== null ? String(adm.limits.maxTotalTrafficGb) : '');
    setAllowedServerIds([...adm.limits.allowedServerIds]);
    setAllowedProtocols([...adm.limits.allowedProtocols]);
    setFormError(null);
  };

  useEffect(() => {
    if (!initialAdminId) return;
    const target = admins.find((a) => a.id === initialAdminId);
    if (target) openAdminDetail(target);
    onConsumeInitial?.();
  }, [initialAdminId, admins, onConsumeInitial]);

  const toggleServer = (id: string) => {
    setAllowedServerIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const toggleProtocol = (id: ProtocolType) => {
    setAllowedProtocols((prev) =>
      prev.includes(id)
        ? prev.length > 1
          ? prev.filter((x) => x !== id)
          : prev
        : [...prev, id]
    );
  };

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setFormError(null);
    const trimmedName = username.trim();
    if (!/^[a-zA-Z0-9._-]{2,32}$/.test(trimmedName)) {
      setFormError('Логин: только латиница, цифры, точка, «_» или «-» (2–32 символа).');
      return;
    }
    const parsedMaxUsers = maxUsers.trim() === '' ? null : Number(maxUsers);
    const parsedMaxTraffic = maxTrafficGb.trim() === '' ? null : Number(maxTrafficGb);

    if (parsedMaxUsers !== null && (!Number.isInteger(parsedMaxUsers) || parsedMaxUsers < 0)) {
      setFormError('Лимит пользователей должен быть целым числом >= 0.');
      return;
    }
    if (parsedMaxTraffic !== null && (!Number.isFinite(parsedMaxTraffic) || parsedMaxTraffic <= 0)) {
      setFormError('Лимит трафика должен быть положительным числом ГБ.');
      return;
    }
    if (!generatePass && password.length < 8) {
      setFormError('Пароль минимум 8 символов, или включите генерацию.');
      return;
    }

    setSaving(true);
    try {
      const res = await api.createAdmin({
        username: username.trim(),
        role: 'admin',
        generatePassword: generatePass,
        password: !generatePass ? password : undefined,
        mustChangePassword: mustChange,
        canManageAllUsers: canManageAll,
        maxUsers: parsedMaxUsers,
        maxTotalTrafficGb: parsedMaxTraffic,
        allowedServerIds,
        allowedProtocols,
      });
      if (res.oneTimePassword) {
        setOneTimeSecret({ username: res.admin.username, password: res.oneTimePassword });
      }
      onNotify(`Админ «${username.trim()}» создан.`);
      setModalOpen(false);
      await onRefresh();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Не удалось создать админа.');
    } finally {
      setSaving(false);
    }
  };

  const handleSaveLimits = async () => {
    if (!detailAdmin) return;
    setFormError(null);
    const parsedMaxUsers = maxUsers.trim() === '' ? null : Number(maxUsers);
    const parsedMaxTraffic = maxTrafficGb.trim() === '' ? null : Number(maxTrafficGb);
    if (parsedMaxUsers !== null && (!Number.isInteger(parsedMaxUsers) || parsedMaxUsers < 0)) {
      setFormError('Лимит пользователей должен быть целым числом >= 0.');
      return;
    }
    if (parsedMaxTraffic !== null && (!Number.isFinite(parsedMaxTraffic) || parsedMaxTraffic <= 0)) {
      setFormError('Лимит трафика должен быть положительным числом ГБ.');
      return;
    }
    if (!generatePass && password && password.length < 8) {
      setFormError('Новый пароль должен быть не короче 8 символов.');
      return;
    }
    setSaving(true);
    try {
      const res = await api.updateAdmin(detailAdmin.id, {
        mustChangePassword: mustChange,
        canManageAllUsers: canManageAll,
        maxUsers: parsedMaxUsers,
        maxTotalTrafficGb: parsedMaxTraffic,
        allowedServerIds,
        allowedProtocols,
        generatePassword: generatePass || undefined,
        password: !generatePass && password ? password : undefined,
      });
      if (res.oneTimePassword) {
        setOneTimeSecret({ username: res.admin.username, password: res.oneTimePassword });
      }
      setPassword('');
      setGeneratePass(false);
      onNotify(`Настройки сохранены для «${detailAdmin.username}».`);
      setEditDetailAdminId(null);
      await onRefresh();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Не удалось сохранить лимиты.');
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async (adm: AdminAccount) => {
    try {
      await api.updateAdmin(adm.id, { enabled: !adm.enabled });
      onNotify(`${!adm.enabled ? 'Включён' : 'Отключён'} админ «${adm.username}».`);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка обновления.', 'error');
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      const res = await api.deleteAdmin(deleteTarget.id);
      onNotify(
        `Админ «${deleteTarget.username}» удалён${
          res.reassignedUsers > 0 ? ` (${res.reassignedUsers} польз. передано владельцу)` : ''
        }.`
      );
      setDeleteTarget(null);
      setEditDetailAdminId(null);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось удалить админа.', 'error');
    } finally {
      setDeleting(false);
    }
  };

  const copySecret = async () => {
    if (!oneTimeSecret) return;
    try {
      await navigator.clipboard.writeText(oneTimeSecret.password);
      setCopiedPass(true);
      onNotify('Пароль скопирован');
      setTimeout(() => setCopiedPass(false), 1800);
    } catch {
      onNotify('Не удалось скопировать.', 'error');
    }
  };

  const copyInvite = async () => {
    if (!oneTimeSecret) return;
    const text = [
      'Доступ в VPN Панель',
      `Адрес: ${window.location.origin}`,
      `Логин: ${oneTimeSecret.username}`,
      `Одноразовый пароль: ${oneTimeSecret.password}`,
      'При первом входе система попросит задать новый пароль.',
    ].join('\n');
    try {
      await navigator.clipboard.writeText(text);
      setCopiedInvite(true);
      onNotify('Приглашение скопировано');
      setTimeout(() => setCopiedInvite(false), 1800);
    } catch {
      onNotify('Не удалось скопировать.', 'error');
    }
  };

  const renderOneTimeModal = () => (
    <Sheet
      open={Boolean(oneTimeSecret)}
      onClose={() => setOneTimeSecret(null)}
      center
      showClose={false}
      title={oneTimeSecret ? `Одноразовый пароль для ${oneTimeSecret.username}` : ''}
      description="Скопируйте пароль сейчас. На сервере хранится только хэш — повторно он не покажется."
    >
      {oneTimeSecret && (
        <>
          <div className="flex gap-2">
            <input readOnly value={oneTimeSecret.password} className="liquid-input font-mono" />
            <button type="button" onClick={copySecret} className="liquid-btn">
              {copiedPass ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
              {copiedPass ? 'Готово' : 'Копия'}
            </button>
          </div>
          <button
            type="button"
            onClick={copyInvite}
            className="liquid-btn block mt-3"
          >
            {copiedInvite ? <Check className="h-4 w-4" /> : <Send className="h-4 w-4" />}
            {copiedInvite ? 'Приглашение скопировано' : 'Скопировать приглашение'}
          </button>
          <button
            type="button"
            onClick={() => setOneTimeSecret(null)}
            className="liquid-btn ghost block mt-2.5"
          >
            Я сохранил пароль
          </button>
        </>
      )}
    </Sheet>
  );

  // ADMIN LIMITS DETAIL SCREEN
  if (detailAdmin) {
    const usersSliderVal = maxUsers.trim() === '' ? 100 : Math.min(200, Math.max(5, Number(maxUsers) || 20));
    const trafficSliderVal = maxTrafficGb.trim() === '' ? 2000 : Math.min(5000, Math.max(50, Number(maxTrafficGb) || 500));

    return (
      <div className="liquid-screen space-y-3.5">
        <div className="liquid-topbar">
          <button type="button" onClick={() => setEditDetailAdminId(null)} className="liquid-btn ghost back">
            Назад
          </button>
          <button
            type="button"
            role="switch"
            aria-checked={detailAdmin.enabled}
            aria-label="Активен"
            className="liquid-switch"
            onClick={() => handleToggleEnabled(detailAdmin)}
          />
        </div>

        <div className="px-1">
          <h2 className="liquid-title">{detailAdmin.username}</h2>
          <p className="liquid-muted mt-0.5">
            Админ · пользователей: {detailAdmin.userCount ?? 0} · трафик: {formatBytes(detailAdmin.totalTrafficBytes ?? 0)}
          </p>
        </div>

        <div className="glass p-[18px] space-y-4">
          <div>
            <div className="flex items-center justify-between">
              <span className="liquid-muted">Пользователей</span>
              <span className="liquid-num">{maxUsers.trim() === '' ? '∞' : maxUsers}</span>
            </div>
            <input
              type="range"
              min={5}
              max={200}
              step={5}
              value={usersSliderVal}
              onChange={(e) => setMaxUsers(e.target.value)}
              className="liquid-range mt-2"
            />
            <div className="liquid-dim mt-1 flex justify-between text-[12px]">
              <span>5</span>
              <button type="button" onClick={() => setMaxUsers('')} className="underline">
                без лимита
              </button>
              <span>200</span>
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between">
              <span className="liquid-muted">Трафик, ГБ</span>
              <span className="liquid-num">{maxTrafficGb.trim() === '' ? '∞' : maxTrafficGb}</span>
            </div>
            <input
              type="range"
              min={50}
              max={5000}
              step={50}
              value={trafficSliderVal}
              onChange={(e) => setMaxTrafficGb(e.target.value)}
              className="liquid-range mt-2"
            />
            <div className="liquid-dim mt-1 flex justify-between text-[12px]">
              <span>50</span>
              <button type="button" onClick={() => setMaxTrafficGb('')} className="underline">
                без лимита
              </button>
              <span>5000</span>
            </div>
          </div>
        </div>

        <div className="glass p-[18px]">
          <div className="liquid-section-title mb-2.5">Разрешённые серверы</div>
          <div className="flex flex-wrap gap-2">
            {servers.map((srv) => {
              const on = allowedServerIds.includes(srv.id);
              return (
                <button
                  key={srv.id}
                  type="button"
                  onClick={() => toggleServer(srv.id)}
                  className={`liquid-chip ${on ? 'on' : ''}`}
                >
                  {srv.name}
                </button>
              );
            })}
          </div>
        </div>

        <div className="glass p-[18px]">
          <div className="liquid-section-title mb-2.5">Протоколы</div>
          <div className="flex flex-wrap gap-2">
            {PROTOCOL_OPTIONS.map((p) => {
              const on = allowedProtocols.includes(p.id);
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => toggleProtocol(p.id)}
                  className={`liquid-chip ${on ? 'on' : ''}`}
                >
                  {p.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="glass liquid-list">
          <div className="liquid-item">
            <div className="min-w-0 flex-1">
              <div className="text-[15px] font-semibold">Видит всех пользователей</div>
              <div className="liquid-muted text-[13px]">Иначе только своих</div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={canManageAll}
              onClick={() => setCanManageAll((v) => !v)}
              className="liquid-switch"
            />
          </div>
          <div className="liquid-item">
            <div className="min-w-0 flex-1">
              <div className="text-[15px] font-semibold">Смена пароля при входе</div>
              <div className="liquid-muted text-[13px]">Потребовать новый пароль</div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={mustChange}
              onClick={() => setMustChange((v) => !v)}
              className="liquid-switch"
            />
          </div>
          <div className="liquid-item">
            <div className="min-w-0 flex-1">
              <div className="text-[15px] font-semibold">Сгенерировать новый пароль</div>
              <div className="liquid-muted text-[13px]">Покажем один раз после сохранения</div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={generatePass}
              onClick={() => {
                setGeneratePass((v) => !v);
                setPassword('');
              }}
              className="liquid-switch"
            />
          </div>
          {!generatePass && (
            <div className="px-4 pb-4">
              <label className="liquid-field">
                <span>Или задать новый пароль вручную (опционально)</span>
                <input
                  type="password"
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Оставьте пустым, чтобы не менять (мин. 8 символов)"
                  className="liquid-input"
                />
              </label>
            </div>
          )}
        </div>

        {formError && (
          <div className="glass small px-4 py-2.5 text-[12px]">
            <span className="liquid-dot off mr-2 align-middle" />
            {formError}
          </div>
        )}

        <button type="button" disabled={saving} onClick={handleSaveLimits} className="liquid-btn block">
          {saving ? 'Сохраняем…' : 'Сохранить лимиты'}
        </button>
        <button type="button" onClick={() => setDeleteTarget(detailAdmin)} className="liquid-btn ghost block">
          Удалить админа
        </button>

        {renderOneTimeModal()}

        <ConfirmModal
          open={Boolean(deleteTarget)}
          title={`Удалить админа «${deleteTarget?.username || ''}»?`}
          description="Его пользователи перейдут владельцу, активные сессии будут сброшены."
          confirmLabel="Удалить"
          cancelLabel="Оставить"
          busy={deleting}
          onConfirm={handleDelete}
          onCancel={() => setDeleteTarget(null)}
        />
      </div>
    );
  }

  return (
    <div className="liquid-screen space-y-4">
      <div className="liquid-topbar">
        <div>
          <div className="liquid-muted">Доступ и подписки</div>
          <h1 className="liquid-title">Админы</h1>
        </div>
        <button type="button" onClick={openCreate} className="liquid-btn sm">
          <Plus className="h-4 w-4" />
          Админ
        </button>
      </div>

      {(() => {
        const subAdmins = admins.filter((a) => a.role !== 'owner');
        if (subAdmins.length === 0) return null;
        const usedUsers = subAdmins.reduce((sum, a) => sum + (a.userCount ?? 0), 0);
        const hasUnlimitedUsers = subAdmins.some((a) => a.limits.maxUsers === null);
        const userQuota = subAdmins.reduce((sum, a) => sum + (a.limits.maxUsers ?? 0), 0);
        const usedTrafficBytes = subAdmins.reduce((sum, a) => sum + (a.totalTrafficBytes ?? 0), 0);
        const hasUnlimitedTraffic = subAdmins.some((a) => a.limits.maxTotalTrafficGb === null);
        const trafficQuotaGb = subAdmins.reduce((sum, a) => sum + (a.limits.maxTotalTrafficGb ?? 0), 0);

        return (
          <div className="grid grid-cols-2 gap-3">
            <div className="glass small p-4">
              <div className="liquid-dim text-[12px]">Пользователей у админов</div>
              <div className="liquid-num mt-1 text-[20px] font-bold">
                {usedUsers}
                <span className="liquid-muted text-[13px] font-normal">
                  {' '}
                  / {hasUnlimitedUsers ? '∞' : userQuota}
                </span>
              </div>
            </div>
            <div className="glass small p-4">
              <div className="liquid-dim text-[12px]">Трафик админов</div>
              <div className="liquid-num mt-1 text-[20px] font-bold">
                {formatBytes(usedTrafficBytes)}
                <span className="liquid-muted text-[13px] font-normal">
                  {' '}
                  / {hasUnlimitedTraffic ? '∞' : `${trafficQuotaGb} ГБ`}
                </span>
              </div>
            </div>
          </div>
        );
      })()}

      <div className="glass liquid-list">
        {admins.map((adm) => {
          const isOwnerRow = adm.role === 'owner';
          const pct =
            adm.limits.maxUsers && adm.limits.maxUsers > 0
              ? Math.min(100, ((adm.userCount ?? 0) / adm.limits.maxUsers) * 100)
              : 0;
          return (
            <div
              key={adm.id}
              className={`liquid-item ${isOwnerRow ? '' : 'tappable'}`}
              onClick={() => openAdminDetail(adm)}
            >
              <div className="liquid-avatar sm">{getInitials(adm.username)}</div>
              <div className="min-w-0 flex-1">
                <div className="text-[16px] font-semibold">
                  {isOwnerRow ? `Владелец · ${adm.username}` : adm.username}
                </div>
                <div className="liquid-muted truncate text-[13px] tabular-nums">
                  {isOwnerRow
                    ? 'Все пользователи и серверы'
                    : `Лимит ${adm.limits.maxUsers ?? '∞'} польз. · ${adm.limits.maxTotalTrafficGb ?? '∞'} ГБ · ${adm.limits.allowedServerIds.length} серв.`}
                </div>
                {!isOwnerRow && adm.limits.maxUsers ? (
                  <div className="liquid-meter mt-2">
                    <i style={{ width: `${Math.max(2, pct)}%` }} />
                  </div>
                ) : null}
              </div>
              <span className={`liquid-chip ${isOwnerRow ? 'on' : ''}`}>
                {isOwnerRow
                  ? 'владелец'
                  : !adm.enabled
                    ? 'откл.'
                    : adm.mustChangePassword
                      ? 'смена пароля'
                      : 'админ'}
              </span>
            </div>
          );
        })}
      </div>

      {/* Remnawave-style Access Squads */}
      <SquadsPanel
        squads={squads}
        servers={servers}
        onRefresh={onRefresh}
        onNotify={onNotify}
      />

      {/* Embedded Subscriptions card */}
      <SubscriptionsView
        subscriptions={subscriptions}
        onRefresh={onRefresh}
        onNotify={onNotify}
        embedded
      />

      {/* Create admin bottom sheet */}
      <Sheet
        open={modalOpen}
        onClose={() => !saving && setModalOpen(false)}
        busy={saving}
        title="Новый админ"
      >
        <form onSubmit={handleCreate} className="space-y-3.5">
              <label className="liquid-field">
                <span>Логин</span>
                <input
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="vera"
                  className="liquid-input"
                />
              </label>

              <div className="glass small p-3.5 space-y-2.5">
                <div className="flex items-center justify-between">
                  <span className="text-[14px]">Сгенерировать временный пароль</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={generatePass}
                    onClick={() => {
                      setGeneratePass((v) => {
                        const next = !v;
                        setMustChange(next);
                        if (next) setPassword('');
                        return next;
                      });
                    }}
                    className="liquid-switch"
                  />
                </div>
                {!generatePass && (
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="Минимум 8 символов"
                    className="liquid-input"
                  />
                )}
                <div className="flex items-center justify-between pt-1">
                  <span className="text-[13px] text-[var(--ink-2)]">Смена пароля при первом входе</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={mustChange}
                    onClick={() => setMustChange((v) => !v)}
                    className="liquid-switch"
                  />
                </div>
                <div className="flex items-center justify-between pt-1">
                  <span className="text-[13px] text-[var(--ink-2)]">Видит всех пользователей</span>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={canManageAll}
                    onClick={() => setCanManageAll((v) => !v)}
                    className="liquid-switch"
                  />
                </div>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <label className="liquid-field">
                  <span>Макс. пользователей</span>
                  <input
                    type="number"
                    min={0}
                    value={maxUsers}
                    onChange={(e) => setMaxUsers(e.target.value)}
                    placeholder="50"
                    className="liquid-input tabular-nums"
                  />
                </label>
                <label className="liquid-field">
                  <span>Трафик, ГБ</span>
                  <input
                    type="number"
                    min={1}
                    value={maxTrafficGb}
                    onChange={(e) => setMaxTrafficGb(e.target.value)}
                    placeholder="500"
                    className="liquid-input tabular-nums"
                  />
                </label>
              </div>

              <div>
                <div className="liquid-label mb-2">Протоколы</div>
                <div className="flex flex-wrap gap-2">
                  {PROTOCOL_OPTIONS.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => toggleProtocol(p.id)}
                      className={`liquid-chip ${allowedProtocols.includes(p.id) ? 'on' : ''}`}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <div className="liquid-label mb-2">Серверы</div>
                {servers.length === 0 ? (
                  <p className="liquid-dim text-[12px]">Серверы пока не добавлены — их можно назначить позже.</p>
                ) : (
                  <>
                    <div className="flex flex-wrap gap-2">
                      {servers.map((srv) => (
                        <button
                          key={srv.id}
                          type="button"
                          onClick={() => toggleServer(srv.id)}
                          className={`liquid-chip ${allowedServerIds.includes(srv.id) ? 'on' : ''}`}
                        >
                          {srv.name}
                        </button>
                      ))}
                    </div>
                    {allowedServerIds.length === 0 && (
                      <p className="liquid-dim mt-1.5 text-[12px]">
                        Ни один сервер не выбран — админ не сможет создавать пользователей на серверах, пока вы не выберете хотя бы один.
                      </p>
                    )}
                  </>
                )}
              </div>

              <p className="liquid-dim text-[12px]">
                Логин: только латиница, цифры, точка, «_» или «-» (2–32 символа).
              </p>

              {formError && (
                <div className="glass small px-3.5 py-2.5 text-[12px]">
                  <span className="liquid-dot off mr-2 align-middle" />
                  {formError}
                </div>
              )}

              <div className="flex gap-2.5 pt-1">
                <button type="button" onClick={() => setModalOpen(false)} className="liquid-btn ghost block">
                  Отмена
                </button>
                <button type="submit" disabled={saving} className="liquid-btn block">
                  {saving ? 'Создаём…' : 'Создать админа'}
                </button>
              </div>
            </form>
      </Sheet>

      {renderOneTimeModal()}
    </div>
  );
}
