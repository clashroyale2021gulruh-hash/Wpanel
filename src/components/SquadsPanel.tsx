import { useState, type FormEvent } from 'react';
import { Layers, Plus, Trash2 } from 'lucide-react';
import { api } from '../api';
import type { AccessSquad, ProtocolType, TrafficResetStrategy, VpnServer } from '../types';
import { ConfirmModal } from './ConfirmModal';
import { Badge, Button, EmptyState, Sheet } from './ui';

interface SquadsPanelProps {
  squads: AccessSquad[];
  servers: VpnServer[];
  onRefresh: () => Promise<void>;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
}

const PROTOCOL_OPTIONS: Array<{ id: ProtocolType; label: string }> = [
  { id: 'vless-reality', label: 'VLESS' },
  { id: 'vmess', label: 'VMess' },
  { id: 'trojan', label: 'Trojan' },
  { id: 'shadowsocks', label: 'Shadowsocks' },
  { id: 'hysteria2', label: 'Hy2' },
  { id: 'tuic', label: 'TUIC' },
  { id: 'wireguard', label: 'WireGuard' },
  { id: 'socks', label: 'SOCKS5' },
  { id: 'http', label: 'HTTP' },
];

const RESET_LABELS: Record<TrafficResetStrategy, string> = {
  no_reset: 'Без сброса',
  day: 'Каждый день',
  week: 'Каждую неделю',
  month: 'Каждый месяц',
};

export function SquadsPanel({ squads, servers, onRefresh, onNotify }: SquadsPanelProps) {
  const [sheetOpen, setSheetOpen] = useState(false);
  const [editing, setEditing] = useState<AccessSquad | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<AccessSquad | null>(null);
  const [deleting, setDeleting] = useState(false);

  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [serverIds, setServerIds] = useState<string[]>([]);
  const [protocols, setProtocols] = useState<ProtocolType[]>(['vless-reality']);
  const [limitGb, setLimitGb] = useState('');
  const [maxDevices, setMaxDevices] = useState('');
  const [resetStrategy, setResetStrategy] = useState<TrafficResetStrategy>('no_reset');
  const [onHoldDays, setOnHoldDays] = useState('');

  const openCreate = () => {
    setEditing(null);
    setName('');
    setDescription('');
    setServerIds(servers.map((s) => s.id));
    setProtocols(['vless-reality']);
    setLimitGb('100');
    setMaxDevices('3');
    setResetStrategy('month');
    setOnHoldDays('');
    setSheetOpen(true);
  };

  const openEdit = (sq: AccessSquad) => {
    setEditing(sq);
    setName(sq.name);
    setDescription(sq.description || '');
    setServerIds([...sq.serverIds]);
    setProtocols([...sq.protocols]);
    setLimitGb(sq.defaultTrafficLimitGb ? String(sq.defaultTrafficLimitGb) : '');
    setMaxDevices(sq.defaultMaxDevices ? String(sq.defaultMaxDevices) : '');
    setResetStrategy(sq.defaultResetStrategy || 'no_reset');
    setOnHoldDays(sq.defaultOnHoldDays ? String(sq.defaultOnHoldDays) : '');
    setSheetOpen(true);
  };

  const toggleServer = (id: string) => {
    setServerIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const toggleProtocol = (id: ProtocolType) => {
    setProtocols((prev) =>
      prev.includes(id)
        ? prev.length > 1
          ? prev.filter((x) => x !== id)
          : prev
        : [...prev, id]
    );
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setSaving(true);
    try {
      const payload = {
        name: name.trim(),
        description: description.trim(),
        serverIds,
        protocols,
        defaultTrafficLimitGb: limitGb.trim() ? Number(limitGb) : null,
        defaultMaxDevices: maxDevices.trim() ? Number(maxDevices) : null,
        defaultResetStrategy: resetStrategy,
        defaultOnHoldDays: onHoldDays.trim() ? Number(onHoldDays) : null,
      };
      if (editing) {
        await api.updateSquad(editing.id, payload);
        onNotify(`Группа «${payload.name}» обновлена`);
      } else {
        await api.createSquad(payload);
        onNotify(`Группа «${payload.name}» создана`);
      }
      setSheetOpen(false);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось сохранить группу.', 'error');
    } finally {
      setSaving(false);
    }
  };

  const confirmDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      await api.deleteSquad(deleteTarget.id);
      onNotify(`Группа «${deleteTarget.name}» удалена`);
      setDeleteTarget(null);
      await onRefresh();
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка удаления.', 'error');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="space-y-3.5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="liquid-section-title">Группы доступа (Squads)</div>
          <p className="liquid-muted mt-0.5 text-[13px]">
            Пресеты серверов, протоколов и лимитов в стиле Remnawave — применяются в 1 клик при создании клиента.
          </p>
        </div>
        <Button size="sm" onClick={openCreate}>
          <Plus className="h-4 w-4" />
          Создать группу
        </Button>
      </div>

      {squads.length === 0 ? (
        <EmptyState
          icon={<Layers className="h-5 w-5" />}
          title="Групп доступа пока нет"
          description="Создайте пресеты вроде «Standard», «VIP» или «RU Only», чтобы быстро выдавать нужные серверы, лимиты и автосброс трафика."
          action={
            <Button size="sm" onClick={openCreate}>
              <Plus className="h-4 w-4" />
              Новая группа
            </Button>
          }
        />
      ) : (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {squads.map((sq) => (
            <div key={sq.id} className="glass p-4 space-y-2.5">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="truncate text-[16px] font-semibold">{sq.name}</div>
                  {sq.description && (
                    <div className="liquid-muted mt-0.5 text-[12px]">{sq.description}</div>
                  )}
                </div>
                <Badge variant="accent" className="tabular-nums">
                  {sq.memberCount ?? 0} чел.
                </Badge>
              </div>
              <div className="flex flex-wrap gap-1.5">
                <Badge variant="outline">Серверов: {sq.serverIds.length}</Badge>
                <Badge variant="outline">
                  {sq.defaultTrafficLimitGb ? `${sq.defaultTrafficLimitGb} GB` : '∞ GB'}
                </Badge>
                <Badge variant="outline">
                  {sq.defaultMaxDevices ? `до ${sq.defaultMaxDevices} устр.` : '∞ устр.'}
                </Badge>
                <Badge variant="muted">{RESET_LABELS[sq.defaultResetStrategy || 'no_reset']}</Badge>
              </div>
              <div className="flex flex-wrap gap-1">
                {sq.protocols.map((p) => (
                  <span key={p} className="liquid-chip text-[11px] py-0.5">
                    {PROTOCOL_OPTIONS.find((x) => x.id === p)?.label || p}
                  </span>
                ))}
              </div>
              <div className="flex items-center gap-2 pt-1">
                <Button variant="ghost" size="sm" onClick={() => openEdit(sq)}>
                  Изменить
                </Button>
                <button
                  type="button"
                  className="liquid-icon-btn ml-auto"
                  aria-label={`Удалить группу ${sq.name}`}
                  onClick={() => setDeleteTarget(sq)}
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      <Sheet
        open={sheetOpen}
        onClose={() => !saving && setSheetOpen(false)}
        busy={saving}
        title={editing ? `Группа · ${editing.name}` : 'Новая группа доступа (Squad)'}
        description="Выберите серверы, протоколы и значения по умолчанию для новых клиентов."
      >
        <form onSubmit={handleSubmit} className="space-y-3.5">
          <label className="liquid-field">
            <span>Название группы</span>
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Например: VIP Europe"
              className="liquid-input"
            />
          </label>
          <label className="liquid-field">
            <span>Описание (необязательно)</span>
            <input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Все ноды EU, 100 GB/мес"
              className="liquid-input"
            />
          </label>

          <div className="grid grid-cols-2 gap-3">
            <label className="liquid-field">
              <span>Лимит трафика (GB)</span>
              <input
                type="number"
                min={1}
                value={limitGb}
                onChange={(e) => setLimitGb(e.target.value)}
                placeholder="∞"
                className="liquid-input tabular-nums"
              />
            </label>
            <label className="liquid-field">
              <span>Лимит устройств</span>
              <input
                type="number"
                min={1}
                max={100}
                value={maxDevices}
                onChange={(e) => setMaxDevices(e.target.value)}
                placeholder="∞"
                className="liquid-input tabular-nums"
              />
            </label>
            <label className="liquid-field">
              <span>Автосброс трафика</span>
              <select
                value={resetStrategy}
                onChange={(e) => setResetStrategy(e.target.value as TrafficResetStrategy)}
                className="liquid-input"
              >
                <option value="no_reset">Без сброса</option>
                <option value="day">Каждый день</option>
                <option value="week">Каждую неделю</option>
                <option value="month">Каждый месяц</option>
              </select>
            </label>
            <label className="liquid-field">
              <span>On-Hold (дней до активации)</span>
              <input
                type="number"
                min={1}
                max={3650}
                value={onHoldDays}
                onChange={(e) => setOnHoldDays(e.target.value)}
                placeholder="выкл"
                className="liquid-input tabular-nums"
              />
            </label>
          </div>

          <div className="space-y-1.5">
            <div className="liquid-dim text-[12px]">Протоколы</div>
            <div className="flex flex-wrap gap-1.5">
              {PROTOCOL_OPTIONS.map((p) => (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => toggleProtocol(p.id)}
                  className={`liquid-chip ${protocols.includes(p.id) ? 'on' : ''}`}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="liquid-dim text-[12px]">Серверы ({serverIds.length})</div>
            {servers.length === 0 ? (
              <div className="liquid-dim text-[12px]">Сначала добавьте серверы во вкладке «Серверы».</div>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {servers.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => toggleServer(s.id)}
                    className={`liquid-chip ${serverIds.includes(s.id) ? 'on' : ''}`}
                  >
                    {s.country} · {s.name}
                  </button>
                ))}
              </div>
            )}
          </div>

          <Button type="submit" block disabled={saving}>
            {saving ? 'Сохраняем…' : editing ? 'Сохранить изменения' : 'Создать группу'}
          </Button>
        </form>
      </Sheet>

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title={`Удалить группу «${deleteTarget?.name || ''}»?`}
        description="Клиенты сохранят свои серверы и лимиты, но будут отвязаны от этой группы."
        confirmLabel="Удалить"
        cancelLabel="Отмена"
        destructive
        busy={deleting}
        onConfirm={confirmDelete}
        onCancel={() => setDeleteTarget(null)}
      />
    </div>
  );
}
