import { useEffect, useState, type FormEvent } from 'react';
import {
  ArrowLeft,
  Bell,
  CheckCircle2,
  FileBarChart2,
  Megaphone,
  Pencil,
  Pin,
  Plus,
  RotateCcw,
  Send,
  Trash2,
  Webhook,
  XCircle,
} from 'lucide-react';
import { api } from '../api';
import type {
  Announcement,
  WebhookDelivery,
  WebhookEventType,
  WebhookKind,
  WebhookRule,
} from '../types';
import { formatRelativeTime } from '../utils';
import { ConfirmModal } from './ConfirmModal';
import { Sheet, Skeleton } from './ui';

interface NotificationsViewProps {
  isOwner: boolean;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  onBack: () => void;
}

const EVENT_OPTIONS: Array<{ id: WebhookEventType; label: string }> = [
  { id: 'invite.redeemed', label: 'Активация промокода' },
  { id: 'user.created', label: 'Создан клиент' },
  { id: 'user.expired', label: 'Истёк срок клиента' },
  { id: 'user.over_limit', label: 'Превышен лимит трафика' },
  { id: 'server.down', label: 'Сервер недоступен' },
  { id: 'server.recovered', label: 'Сервер восстановился' },
  { id: 'backup.created', label: 'Создан бэкап' },
  { id: 'admin.login', label: 'Вход администратора' },
  { id: 'panel.digest', label: 'Сводка состояния сети' },
  { id: 'panel.test', label: 'Тестовое событие' },
];

const KIND_LABELS: Record<WebhookKind, string> = {
  telegram: 'Telegram Bot',
  discord: 'Discord Webhook',
  generic: 'HTTPS JSON',
};

const TARGET_LABELS: Record<Announcement['target'], string> = {
  all: 'Всем клиентам',
  active: 'Только активным',
  expiring_7d: 'Истекают ≤ 7 дн.',
};

export function NotificationsView({ isOwner, onNotify, onBack }: NotificationsViewProps) {
  const [tab, setTab] = useState<'webhooks' | 'announcements'>(isOwner ? 'webhooks' : 'announcements');
  const [loading, setLoading] = useState(true);
  const [webhooks, setWebhooks] = useState<WebhookRule[]>([]);
  const [deliveries, setDeliveries] = useState<WebhookDelivery[]>([]);
  const [deliveryFilter, setDeliveryFilter] = useState<'all' | 'ok' | 'failed'>('all');
  const [announcements, setAnnouncements] = useState<Announcement[]>([]);
  const [busyId, setBusyId] = useState<string | null>(null);

  // Webhook sheet state
  const [whOpen, setWhOpen] = useState(false);
  const [editingWh, setEditingWh] = useState<WebhookRule | null>(null);
  const [whName, setWhName] = useState('');
  const [whKind, setWhKind] = useState<WebhookKind>('telegram');
  const [whUrl, setWhUrl] = useState('');
  const [whChatId, setWhChatId] = useState('');
  const [whSecret, setWhSecret] = useState('');
  const [whEvents, setWhEvents] = useState<WebhookEventType[]>([
    'invite.redeemed',
    'user.expired',
    'server.down',
  ]);
  const [whSaving, setWhSaving] = useState(false);
  const [whError, setWhError] = useState<string | null>(null);
  const [deleteWhTarget, setDeleteWhTarget] = useState<WebhookRule | null>(null);
  const [clearDelOpen, setClearDelOpen] = useState(false);
  const [digestBusy, setDigestBusy] = useState(false);

  // Announcement sheet state
  const [annOpen, setAnnOpen] = useState(false);
  const [editingAnn, setEditingAnn] = useState<Announcement | null>(null);
  const [annTitle, setAnnTitle] = useState('');
  const [annMessage, setAnnMessage] = useState('');
  const [annTarget, setAnnTarget] = useState<Announcement['target']>('all');
  const [annLinkUrl, setAnnLinkUrl] = useState('');
  const [annPinned, setAnnPinned] = useState(true);
  const [annExpiresAt, setAnnExpiresAt] = useState('');
  const [annSaving, setAnnSaving] = useState(false);
  const [annError, setAnnError] = useState<string | null>(null);
  const [deleteAnnTarget, setDeleteAnnTarget] = useState<Announcement | null>(null);

  const loadAll = async () => {
    setLoading(true);
    try {
      const [whRes, annRes] = await Promise.all([
        isOwner ? api.listWebhooks() : Promise.resolve({ webhooks: [], deliveries: [] }),
        api.listAnnouncements(),
      ]);
      setWebhooks(whRes.webhooks || []);
      setDeliveries(whRes.deliveries || []);
      setAnnouncements(annRes.announcements || []);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось загрузить уведомления.', 'error');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isOwner]);

  const toggleWhEvent = (eventId: WebhookEventType) => {
    setWhEvents((prev) =>
      prev.includes(eventId) ? prev.filter((e) => e !== eventId) : [...prev, eventId]
    );
  };

  const openCreateWebhook = () => {
    setEditingWh(null);
    setWhName('');
    setWhKind('telegram');
    setWhUrl('');
    setWhChatId('');
    setWhSecret('');
    setWhEvents(['invite.redeemed', 'user.expired', 'server.down', 'panel.digest']);
    setWhError(null);
    setWhOpen(true);
  };

  const openEditWebhook = (rule: WebhookRule) => {
    setEditingWh(rule);
    setWhName(rule.name);
    setWhKind(rule.kind);
    setWhUrl('');
    setWhChatId(rule.telegramChatId || '');
    setWhSecret('');
    setWhEvents(rule.events || ['panel.test']);
    setWhError(null);
    setWhOpen(true);
  };

  const handleSaveWebhook = async (e: FormEvent) => {
    e.preventDefault();
    setWhError(null);
    if (!whName.trim() || (!editingWh && !whUrl.trim())) {
      setWhError(editingWh ? 'Укажите название вебхука.' : 'Укажите название и URL вебхука.');
      return;
    }
    if (whKind === 'telegram' && !whChatId.trim()) {
      setWhError('Для Telegram укажите Chat ID.');
      return;
    }
    if (whEvents.length === 0) {
      setWhError('Выберите хотя бы одно событие.');
      return;
    }
    setWhSaving(true);
    try {
      if (editingWh) {
        const patch: Record<string, unknown> = {
          name: whName.trim(),
          kind: whKind,
          telegramChatId: whKind === 'telegram' ? whChatId.trim() : '',
          events: whEvents,
        };
        if (whUrl.trim()) patch.url = whUrl.trim();
        if (whSecret.trim()) patch.secret = whSecret.trim();
        await api.updateWebhook(editingWh.id, patch);
        onNotify('Вебхук обновлён.');
      } else {
        await api.createWebhook({
          name: whName.trim(),
          kind: whKind,
          url: whUrl.trim(),
          telegramChatId: whKind === 'telegram' ? whChatId.trim() : undefined,
          secret: whSecret.trim() || undefined,
          events: whEvents,
          enabled: true,
        });
        onNotify('Вебхук добавлен.');
      }
      setWhOpen(false);
      await loadAll();
    } catch (err) {
      setWhError(err instanceof Error ? err.message : 'Не удалось сохранить вебхук.');
    } finally {
      setWhSaving(false);
    }
  };

  const handleSendDigest = async () => {
    setDigestBusy(true);
    try {
      const res = await api.sendWebhookDigest();
      await loadAll();
      if (res.sent === 0) {
        onNotify('Нет включённых вебхуков для отправки сводки.', 'error');
      } else if (res.failed > 0) {
        onNotify(`Сводка отправлена: успешно ${res.ok}, ошибок ${res.failed}.`, 'error');
      } else {
        onNotify(`Сводка доставлена во все активные каналы (${res.ok}).`);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка отправки сводки.', 'error');
    } finally {
      setDigestBusy(false);
    }
  };

  const handleTestAllWebhooks = async () => {
    setBusyId('test-all');
    try {
      const res = await api.testAllWebhooks();
      await loadAll();
      if (res.total === 0) {
        onNotify('Нет включённых вебхуков для проверки.', 'error');
      } else if (res.failed > 0) {
        onNotify(`Тест всех: успешно ${res.ok} из ${res.total}, ошибок ${res.failed}.`, 'error');
      } else {
        onNotify(`Все активные вебхуки ответили успешно (${res.ok}/${res.total}).`);
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка массового теста.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleClearDeliveries = async () => {
    setBusyId('clear-del');
    try {
      const res = await api.clearWebhookDeliveries();
      setClearDelOpen(false);
      await loadAll();
      onNotify(`История доставок очищена (${res.removed}).`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось очистить историю.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleWebhook = async (rule: WebhookRule) => {
    setBusyId(rule.id);
    try {
      await api.updateWebhook(rule.id, { enabled: !rule.enabled });
      await loadAll();
      onNotify(!rule.enabled ? `Вебхук «${rule.name}» включён.` : `Вебхук «${rule.name}» выключен.`);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка обновления вебхука.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleTestWebhook = async (rule: WebhookRule) => {
    setBusyId(`test-${rule.id}`);
    try {
      const res = await api.testWebhook(rule.id);
      await loadAll();
      if (res.ok) {
        onNotify(`Тест отправлен (HTTP ${res.statusCode ?? 200}).`);
      } else {
        onNotify(`Ошибка отправки: ${res.error || `HTTP ${res.statusCode ?? '—'}`}`, 'error');
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось отправить тест.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleRetryDelivery = async (deliveryId: string) => {
    setBusyId(`retry-${deliveryId}`);
    try {
      const res = await api.retryWebhookDelivery(deliveryId);
      await loadAll();
      if (res.ok) {
        onNotify(`Повторная отправка успешна (HTTP ${res.statusCode ?? 200}).`);
      } else {
        onNotify(`Повтор не удался: ${res.error || `HTTP ${res.statusCode ?? '—'}`}`, 'error');
      }
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Ошибка повторной отправки.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleDeleteWebhook = async () => {
    if (!deleteWhTarget) return;
    setBusyId(deleteWhTarget.id);
    try {
      await api.deleteWebhook(deleteWhTarget.id);
      setDeleteWhTarget(null);
      await loadAll();
      onNotify('Вебхук удалён.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось удалить вебхук.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const openCreateAnnouncement = () => {
    setEditingAnn(null);
    setAnnTitle('');
    setAnnMessage('');
    setAnnTarget('all');
    setAnnLinkUrl('');
    setAnnPinned(true);
    setAnnExpiresAt('');
    setAnnError(null);
    setAnnOpen(true);
  };

  const openEditAnnouncement = (item: Announcement) => {
    setEditingAnn(item);
    setAnnTitle(item.title);
    setAnnMessage(item.message);
    setAnnTarget(item.target);
    setAnnLinkUrl(item.linkUrl || '');
    setAnnPinned(Boolean(item.pinned));
    setAnnExpiresAt(item.expiresAt || '');
    setAnnError(null);
    setAnnOpen(true);
  };

  const handleSaveAnnouncement = async (e: FormEvent) => {
    e.preventDefault();
    setAnnError(null);
    if (!annTitle.trim() || !annMessage.trim()) {
      setAnnError('Введите заголовок и текст объявления.');
      return;
    }
    setAnnSaving(true);
    try {
      const payload = {
        title: annTitle.trim(),
        message: annMessage.trim(),
        target: annTarget,
        linkUrl: annLinkUrl.trim(),
        pinned: annPinned,
        expiresAt: annExpiresAt.trim() || null,
      };
      if (editingAnn) {
        await api.updateAnnouncement(editingAnn.id, payload);
        onNotify('Объявление обновлено.');
      } else {
        await api.createAnnouncement({ ...payload, enabled: true });
        onNotify('Объявление опубликовано на страницах подписок.');
      }
      setAnnOpen(false);
      await loadAll();
    } catch (err) {
      setAnnError(err instanceof Error ? err.message : 'Не удалось сохранить объявление.');
    } finally {
      setAnnSaving(false);
    }
  };

  const handleToggleAnnouncement = async (item: Announcement) => {
    setBusyId(item.id);
    try {
      await api.updateAnnouncement(item.id, { enabled: !item.enabled });
      await loadAll();
      onNotify(!item.enabled ? 'Объявление показано.' : 'Объявление скрыто.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось обновить объявление.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const handleDeleteAnnouncement = async () => {
    if (!deleteAnnTarget) return;
    setBusyId(deleteAnnTarget.id);
    try {
      await api.deleteAnnouncement(deleteAnnTarget.id);
      setDeleteAnnTarget(null);
      await loadAll();
      onNotify('Объявление удалено.');
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Не удалось удалить объявление.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="liquid-screen space-y-4">
      <div className="liquid-topbar flex-wrap">
        <div className="flex items-center gap-3">
          <button
            type="button"
            onClick={onBack}
            className="liquid-btn ghost sm"
            aria-label="Назад"
          >
            <ArrowLeft className="h-4 w-4" />
          </button>
          <div>
            <div className="liquid-muted">Система · v1.5 Mega</div>
            <h1 className="liquid-title">Уведомления и объявления</h1>
          </div>
        </div>
        {isOwner && tab === 'webhooks' && (
          <div className="flex items-center gap-2">
            {webhooks.some((w) => w.enabled) && (
              <button
                type="button"
                disabled={digestBusy}
                onClick={() => void handleSendDigest()}
                className="liquid-btn ghost sm"
                title="Отправить оперативную сводку в активные вебхуки"
              >
                <FileBarChart2 className="h-4 w-4" />
                {digestBusy ? 'Шлём…' : 'Сводка'}
              </button>
            )}
            {webhooks.some((w) => w.enabled) && (
              <button
                type="button"
                disabled={busyId === 'test-all'}
                onClick={() => void handleTestAllWebhooks()}
                className="liquid-btn ghost sm"
                title="Проверить все включённые вебхуки"
              >
                {busyId === 'test-all' ? 'Тест…' : 'Тест всех'}
              </button>
            )}
            <button type="button" onClick={openCreateWebhook} className="liquid-btn sm">
              <Plus className="h-4 w-4" />
              Вебхук
            </button>
          </div>
        )}
        {isOwner && tab === 'announcements' && (
          <button type="button" onClick={openCreateAnnouncement} className="liquid-btn sm">
            <Plus className="h-4 w-4" />
            Объявление
          </button>
        )}
      </div>

      <div className="flex gap-2">
        {isOwner && (
          <button
            type="button"
            onClick={() => setTab('webhooks')}
            className={`liquid-chip cursor-pointer ${tab === 'webhooks' ? 'on' : ''}`}
          >
            <Webhook className="mr-1.5 inline h-3.5 w-3.5" />
            Вебхуки ({webhooks.length})
          </button>
        )}
        <button
          type="button"
          onClick={() => setTab('announcements')}
          className={`liquid-chip cursor-pointer ${tab === 'announcements' ? 'on' : ''}`}
        >
          <Megaphone className="mr-1.5 inline h-3.5 w-3.5" />
          Объявления ({announcements.length})
        </button>
      </div>

      {loading ? (
        <div className="space-y-3">
          <Skeleton className="h-24 w-full rounded-[22px]" />
          <Skeleton className="h-36 w-full rounded-[22px]" />
        </div>
      ) : tab === 'webhooks' && isOwner ? (
        <div className="space-y-4">
          {webhooks.length === 0 ? (
            <div className="glass p-6 text-center space-y-2.5">
              <div className="liquid-avatar mx-auto">
                <Bell className="h-5 w-5" />
              </div>
              <div className="text-[16px] font-semibold">Вебхуков пока нет</div>
              <p className="liquid-muted mx-auto max-w-md text-[13px]">
                Получайте мгновенные уведомления в Telegram, Discord или на свой HTTPS-сервер при активации промокодов, падении узлов и превышении лимитов.
              </p>
              <button type="button" onClick={openCreateWebhook} className="liquid-btn sm mt-1">
                <Plus className="h-4 w-4" />
                Добавить вебхук
              </button>
            </div>
          ) : (
            <div className="glass liquid-list">
              {webhooks.map((rule) => (
                <div key={rule.id} className="liquid-item flex-col items-stretch gap-3 sm:flex-row sm:items-center">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`liquid-dot ${rule.enabled ? '' : 'off'}`} />
                      <span className="text-[15px] font-semibold">{rule.name}</span>
                      <span className="liquid-chip">{KIND_LABELS[rule.kind]}</span>
                      {rule.hasSecret && <span className="liquid-chip">HMAC</span>}
                    </div>
                    <div className="liquid-muted truncate font-mono text-[12px]">{rule.urlPreview}</div>
                    <div className="flex flex-wrap gap-1.5 pt-0.5">
                      {rule.events.map((ev) => (
                        <span key={ev} className="liquid-dim text-[11px]">
                          • {EVENT_OPTIONS.find((o) => o.id === ev)?.label || ev}
                        </span>
                      ))}
                    </div>
                    {rule.lastError && (
                      <div className="text-[12px] text-rose-300">Ошибка: {rule.lastError}</div>
                    )}
                    {rule.lastSentAt && !rule.lastError && (
                      <div className="liquid-dim text-[11px]">
                        Последняя отправка: {formatRelativeTime(rule.lastSentAt)} (HTTP {rule.lastStatus ?? 200})
                      </div>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={busyId === `test-${rule.id}`}
                      onClick={() => void handleTestWebhook(rule)}
                      className="liquid-btn ghost sm"
                    >
                      <Send className="h-3.5 w-3.5" />
                      {busyId === `test-${rule.id}` ? 'Шлём…' : 'Тест'}
                    </button>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={rule.enabled}
                      aria-label={`Переключить вебхук ${rule.name}`}
                      disabled={busyId === rule.id}
                      onClick={() => void handleToggleWebhook(rule)}
                      className="liquid-switch"
                    />
                    <button
                      type="button"
                      onClick={() => openEditWebhook(rule)}
                      className="liquid-btn ghost sm"
                      aria-label="Редактировать вебхук"
                    >
                      <Pencil className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => setDeleteWhTarget(rule)}
                      className="liquid-btn ghost sm"
                      aria-label="Удалить вебхук"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {deliveries.length > 0 && (
            <div className="glass p-[18px] space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="liquid-section-title">История доставок</h2>
                <div className="flex flex-wrap gap-1.5">
                  {([
                    ['all', 'Все'],
                    ['ok', 'Успех'],
                    ['failed', 'Ошибки'],
                  ] as const).map(([key, label]) => (
                    <button
                      key={key}
                      type="button"
                      onClick={() => setDeliveryFilter(key)}
                      className={`liquid-chip cursor-pointer ${deliveryFilter === key ? 'on' : ''}`}
                    >
                      {label}
                    </button>
                  ))}
                  <button
                    type="button"
                    onClick={() => setClearDelOpen(true)}
                    className="liquid-chip cursor-pointer"
                    title="Очистить историю доставок"
                  >
                    <Trash2 className="mr-1 inline h-3 w-3" />
                    Очистить
                  </button>
                </div>
              </div>
              <div className="divide-y divide-[var(--hairline)] max-h-72 overflow-auto">
                {deliveries
                  .filter((d) =>
                    deliveryFilter === 'ok' ? d.ok : deliveryFilter === 'failed' ? !d.ok : true
                  )
                  .slice(0, 30)
                  .map((d) => (
                    <div key={d.id} className="flex items-start justify-between gap-3 py-2.5 text-[12px]">
                      <div className="min-w-0 flex items-start gap-2">
                        {d.ok ? (
                          <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[var(--accent)]" />
                        ) : (
                          <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                        )}
                        <div className="min-w-0">
                          <div className="font-semibold">
                            {d.ruleName} · {EVENT_OPTIONS.find((o) => o.id === d.event)?.label || d.event}
                          </div>
                          <div className="liquid-muted truncate">
                            {d.summary || d.error || (d.ok ? `HTTP ${d.statusCode ?? 200}` : 'Ошибка доставки')}
                          </div>
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-2">
                        {!d.ok && (
                          <button
                            type="button"
                            disabled={busyId === `retry-${d.id}`}
                            onClick={() => void handleRetryDelivery(d.id)}
                            className="liquid-chip cursor-pointer"
                            title="Повторить отправку"
                          >
                            <RotateCcw className={`mr-1 inline h-3 w-3 ${busyId === `retry-${d.id}` ? 'animate-spin' : ''}`} />
                            Повтор
                          </button>
                        )}
                        <span className="liquid-dim tabular-nums">{formatRelativeTime(d.createdAt)}</span>
                      </div>
                    </div>
                  ))}
              </div>
            </div>
          )}
        </div>
      ) : (
        <div className="space-y-3.5">
          {announcements.length === 0 ? (
            <div className="glass p-6 text-center space-y-2.5">
              <div className="liquid-avatar mx-auto">
                <Megaphone className="h-5 w-5" />
              </div>
              <div className="text-[16px] font-semibold">Объявлений пока нет</div>
              <p className="liquid-muted mx-auto max-w-md text-[13px]">
                Публикуйте новости, предупреждения о техработах или акции прямо на клиентских страницах подписки <code>/sub/…</code>.
              </p>
              {isOwner && (
                <button type="button" onClick={openCreateAnnouncement} className="liquid-btn sm mt-1">
                  <Plus className="h-4 w-4" />
                  Создать объявление
                </button>
              )}
            </div>
          ) : (
            <div className="glass liquid-list">
              {announcements.map((item) => (
                <div key={item.id} className="liquid-item flex-col items-stretch gap-3 sm:flex-row sm:items-center">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`liquid-dot ${item.enabled ? '' : 'off'}`} />
                      <span className="text-[15px] font-semibold">{item.title}</span>
                      <span className="liquid-chip">{TARGET_LABELS[item.target]}</span>
                      {item.pinned && (
                        <span className="liquid-chip on">
                          <Pin className="mr-1 inline h-3 w-3" />
                          Закреп
                        </span>
                      )}
                    </div>
                    <div className="liquid-muted text-[13px] leading-relaxed">{item.message}</div>
                    <div className="liquid-dim text-[11px]">
                      {item.expiresAt ? `До ${item.expiresAt}` : 'Без срока окончания'}
                      {item.linkUrl ? ` · Ссылка: ${item.linkUrl}` : ''}
                    </div>
                  </div>
                  {isOwner && (
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        role="switch"
                        aria-checked={item.enabled}
                        aria-label={`Переключить объявление ${item.title}`}
                        disabled={busyId === item.id}
                        onClick={() => void handleToggleAnnouncement(item)}
                        className="liquid-switch"
                      />
                      <button
                        type="button"
                        onClick={() => openEditAnnouncement(item)}
                        className="liquid-btn ghost sm"
                        aria-label="Редактировать объявление"
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
                      <button
                        type="button"
                        onClick={() => setDeleteAnnTarget(item)}
                        className="liquid-btn ghost sm"
                        aria-label="Удалить объявление"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Create Webhook Sheet */}
      <Sheet
        open={whOpen}
        onClose={() => !whSaving && setWhOpen(false)}
        busy={whSaving}
        title={editingWh ? `Редактировать · ${editingWh.name}` : 'Новый вебхук'}
        description="Отправка событий в Telegram, Discord или на собственный HTTPS endpoint (защита SSRF + HMAC-SHA256)."
      >
        <form onSubmit={handleSaveWebhook} className="space-y-3.5">
          <label className="liquid-field">
            <span>Название</span>
            <input
              type="text"
              value={whName}
              onChange={(e) => setWhName(e.target.value)}
              placeholder="Например: Главный Telegram-чат"
              className="liquid-input"
              required
            />
          </label>
          <div>
            <div className="liquid-label mb-1.5">Тип интеграции</div>
            <div className="flex flex-wrap gap-2">
              {(['telegram', 'discord', 'generic'] as const).map((k) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setWhKind(k)}
                  className={`liquid-chip cursor-pointer ${whKind === k ? 'on' : ''}`}
                >
                  {KIND_LABELS[k]}
                </button>
              ))}
            </div>
          </div>
          <label className="liquid-field">
            <span>
              {editingWh
                ? 'Новый URL (оставьте пустым, чтобы сохранить текущий)'
                : whKind === 'telegram'
                  ? 'URL Telegram Bot API (https://api.telegram.org/bot.../sendMessage)'
                  : whKind === 'discord'
                    ? 'Discord Webhook URL'
                    : 'HTTPS URL получателя'}
            </span>
            <input
              type="url"
              value={whUrl}
              onChange={(e) => setWhUrl(e.target.value)}
              placeholder={
                editingWh
                  ? editingWh.urlPreview
                  : whKind === 'telegram'
                    ? 'https://api.telegram.org/bot123:ABC/sendMessage'
                    : whKind === 'discord'
                      ? 'https://discord.com/api/webhooks/...'
                      : 'https://hooks.example.com/vpn-events'
              }
              className="liquid-input font-mono text-[13px]"
              required={!editingWh}
            />
          </label>
          {whKind === 'telegram' && (
            <label className="liquid-field">
              <span>Telegram Chat ID</span>
              <input
                type="text"
                value={whChatId}
                onChange={(e) => setWhChatId(e.target.value)}
                placeholder="-1001234567890 или 123456789"
                className="liquid-input font-mono"
                required
              />
            </label>
          )}
          {whKind === 'generic' && (
            <label className="liquid-field">
              <span>Секрет подписи HMAC-SHA256 (опционально)</span>
              <input
                type="password"
                value={whSecret}
                onChange={(e) => setWhSecret(e.target.value)}
                placeholder="Добавит заголовок X-Panel-Signature"
                className="liquid-input font-mono"
              />
            </label>
          )}
          <div>
            <div className="liquid-label mb-1.5">События</div>
            <div className="flex flex-wrap gap-1.5">
              {EVENT_OPTIONS.map((ev) => {
                const active = whEvents.includes(ev.id);
                return (
                  <button
                    key={ev.id}
                    type="button"
                    onClick={() => toggleWhEvent(ev.id)}
                    className={`liquid-chip cursor-pointer ${active ? 'on' : ''}`}
                  >
                    {ev.label}
                  </button>
                );
              })}
            </div>
          </div>

          {whError && (
            <div className="glass small px-3.5 py-2.5 text-[12px]">
              <span className="liquid-dot off mr-2 align-middle" />
              {whError}
            </div>
          )}

          <div className="flex gap-2.5 pt-1">
            <button type="button" disabled={whSaving} onClick={() => setWhOpen(false)} className="liquid-btn ghost block">
              Отмена
            </button>
            <button type="submit" disabled={whSaving} className="liquid-btn block">
              {whSaving ? 'Сохраняем…' : editingWh ? 'Сохранить' : 'Добавить'}
            </button>
          </div>
        </form>
      </Sheet>

      {/* Create / Edit Announcement Sheet */}
      <Sheet
        open={annOpen}
        onClose={() => !annSaving && setAnnOpen(false)}
        busy={annSaving}
        title={editingAnn ? 'Редактировать объявление' : 'Новое объявление'}
        description="Отображается вверху клиентской страницы подписки /sub/… для выбранной аудитории."
      >
        <form onSubmit={handleSaveAnnouncement} className="space-y-3.5">
          <label className="liquid-field">
            <span>Заголовок</span>
            <input
              type="text"
              value={annTitle}
              onChange={(e) => setAnnTitle(e.target.value)}
              placeholder="Добавлены новые серверы в Европе"
              className="liquid-input"
              required
            />
          </label>
          <label className="liquid-field">
            <span>Текст сообщения</span>
            <textarea
              rows={3}
              value={annMessage}
              onChange={(e) => setAnnMessage(e.target.value)}
              placeholder="Обновите подписку в приложении Happ, чтобы получить свежие узлы с низким пингом."
              className="liquid-input resize-none"
              required
            />
          </label>
          <div>
            <div className="liquid-label mb-1.5">Кому показывать</div>
            <div className="flex flex-wrap gap-2">
              {(['all', 'active', 'expiring_7d'] as const).map((t) => (
                <button
                  key={t}
                  type="button"
                  onClick={() => setAnnTarget(t)}
                  className={`liquid-chip cursor-pointer ${annTarget === t ? 'on' : ''}`}
                >
                  {TARGET_LABELS[t]}
                </button>
              ))}
            </div>
          </div>
          <label className="liquid-field">
            <span>Ссылка-кнопка (опционально)</span>
            <input
              type="url"
              value={annLinkUrl}
              onChange={(e) => setAnnLinkUrl(e.target.value)}
              placeholder="https://t.me/your_channel"
              className="liquid-input font-mono text-[13px]"
            />
          </label>
          <label className="liquid-field">
            <span>Показывать до даты (опционально)</span>
            <input
              type="date"
              value={annExpiresAt}
              onChange={(e) => setAnnExpiresAt(e.target.value)}
              className="liquid-input"
            />
          </label>
          <div className="glass small flex items-center justify-between gap-3 px-3.5 py-2.5">
            <span className="text-[13px] font-medium">Закрепить вверху страницы</span>
            <button
              type="button"
              role="switch"
              aria-checked={annPinned}
              aria-label="Закрепить объявление"
              onClick={() => setAnnPinned((v) => !v)}
              className="liquid-switch"
            />
          </div>

          {annError && (
            <div className="glass small px-3.5 py-2.5 text-[12px]">
              <span className="liquid-dot off mr-2 align-middle" />
              {annError}
            </div>
          )}

          <div className="flex gap-2.5 pt-1">
            <button type="button" disabled={annSaving} onClick={() => setAnnOpen(false)} className="liquid-btn ghost block">
              Отмена
            </button>
            <button type="submit" disabled={annSaving} className="liquid-btn block">
              {annSaving ? 'Публикуем…' : 'Опубликовать'}
            </button>
          </div>
        </form>
      </Sheet>

      <ConfirmModal
        open={Boolean(deleteWhTarget)}
        title={`Удалить вебхук «${deleteWhTarget?.name || ''}»?`}
        description="События панели больше не будут отправляться на этот адрес."
        confirmLabel="Удалить"
        cancelLabel="Отмена"
        destructive
        busy={Boolean(busyId)}
        onConfirm={() => void handleDeleteWebhook()}
        onCancel={() => setDeleteWhTarget(null)}
      />

      <ConfirmModal
        open={Boolean(deleteAnnTarget)}
        title={`Удалить объявление «${deleteAnnTarget?.title || ''}»?`}
        description="Баннер мгновенно исчезнет со страниц подписки клиентов."
        confirmLabel="Удалить"
        cancelLabel="Отмена"
        destructive
        busy={Boolean(busyId)}
        onConfirm={() => void handleDeleteAnnouncement()}
        onCancel={() => setDeleteAnnTarget(null)}
      />

      <ConfirmModal
        open={clearDelOpen}
        title="Очистить историю доставок?"
        description="Все записи об отправке вебхуков будут удалены. Сами правила вебхуков останутся."
        confirmLabel="Очистить"
        cancelLabel="Отмена"
        destructive
        busy={busyId === 'clear-del'}
        onConfirm={() => void handleClearDeliveries()}
        onCancel={() => setClearDelOpen(false)}
      />
    </div>
  );
}
