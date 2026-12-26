import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  Bot,
  Check,
  CloudUpload,
  Copy,
  QrCode,
  Send,
  Sparkles,
} from 'lucide-react';
import QRCode from 'qrcode';
import { api, type UserWithMeta } from '../api';
import {
  DRIVE_FORMAT_META,
  formatSubscriptionPayloadForDrive,
  sanitizeDriveFileName,
} from '../lib/googleDriveApi';
import {
  extractDurationDays,
  extractMaxDevices,
  extractProtocol,
  extractTrafficLimitGb,
  matchServersFromText,
  parseBotCommand,
  type ParsedUserDraft,
} from '../lib/panelBotParser';
import type { DrivePublishedLink, ProtocolType, ServicePlan, VpnServer } from '../types';
import { formatBytes } from '../utils';
import { Sheet } from './ui';

interface BotChoice {
  label: string;
  value: string;
  accent?: boolean;
  danger?: boolean;
}

interface BotActionCard {
  kind: 'created_user';
  userName: string;
  userId: string;
  serverCount: number;
  limitLabel: string;
  expiryLabel: string;
  driveLink?: DrivePublishedLink | null;
}

interface ChatMessage {
  id: string;
  role: 'bot' | 'user';
  text: string;
  choices?: BotChoice[];
  onChoiceContext?:
    | { type: 'ask_name' }
    | { type: 'ask_servers' }
    | { type: 'ask_traffic' }
    | { type: 'ask_duration' }
    | { type: 'ask_protocol' }
    | { type: 'confirm_create' }
    | { type: 'ask_extend_days'; userId: string; userName: string }
    | { type: 'confirm_disable'; userId: string; userName: string }
    | { type: 'confirm_reset_traffic'; userId: string; userName: string }
    | { type: 'pick_user'; intent: 'extend_user' | 'disable_user' | 'enable_user' | 'reset_traffic' | 'reset_devices'; days?: number }
    | { type: 'expiring_list' }
    | { type: 'apply_plan' }
    | { type: 'starter' };
  card?: BotActionCard;
}

interface CommandChatSheetProps {
  open: boolean;
  onClose: () => void;
  users: UserWithMeta[];
  servers: VpnServer[];
  allowedProtocols: ProtocolType[];
  driveConfigured: boolean;
  onRefresh: () => Promise<void>;
  onRefreshDriveLinks: () => Promise<void>;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
}

const STARTER_CHOICES: BotChoice[] = [
  { label: 'Создать VPN', value: 'Создай впн', accent: true },
  { label: 'Кто истекает', value: 'Кто истекает' },
  { label: 'Проверить серверы', value: 'Проверь серверы' },
  { label: 'Обновить Drive', value: 'Обнови драйв' },
  { label: 'Статус', value: 'Статус' },
];

const PROTOCOL_LABELS: Record<ProtocolType, string> = {
  'vless-reality': 'VLESS Reality',
  vmess: 'VMess',
  trojan: 'Trojan',
  shadowsocks: 'Shadowsocks',
  hysteria2: 'Hysteria2',
  tuic: 'TUIC',
  wireguard: 'WireGuard',
  socks: 'SOCKS5',
  http: 'HTTP',
};

function makeId(): string {
  return `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
}

function addDaysIso(days: number): string {
  return new Date(Date.now() + days * 86400 * 1000).toISOString().slice(0, 10);
}

function formatTrafficChoice(val: number | null | undefined): string {
  if (val === null) return 'Безлимит';
  if (typeof val === 'number') return `${val} ГБ`;
  return 'не выбрано';
}

function formatDurationChoice(val: number | null | undefined): string {
  if (val === null) return 'Бессрочно';
  if (typeof val === 'number') return `${val} дн.`;
  return 'не выбрано';
}

export function CommandChatSheet({
  open,
  onClose,
  users,
  servers,
  allowedProtocols,
  driveConfigured,
  onRefresh,
  onRefreshDriveLinks,
  onNotify,
}: CommandChatSheetProps) {
  const [messages, setMessages] = useState<ChatMessage[]>(() => [
    {
      id: makeId(),
      role: 'bot',
      text: 'Привет! Я бот-ассистент панели. Напиши, например: «создай впн для Эмин все сервера» — если чего-то не хватит, я спрошу кнопками.',
      choices: STARTER_CHOICES,
      onChoiceContext: { type: 'starter' },
    },
  ]);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [draft, setDraft] = useState<ParsedUserDraft | null>(null);
  const [awaitingSlot, setAwaitingSlot] = useState<
    null | 'name' | 'servers' | 'traffic' | 'duration' | 'protocol' | 'confirm'
  >(null);
  const [selectedServerIds, setSelectedServerIds] = useState<string[]>([]);
  const [plans, setPlans] = useState<ServicePlan[]>([]);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [qrUrl, setQrUrl] = useState<string>('');
  const [qrLabel, setQrLabel] = useState<string>('');
  const endRef = useRef<HTMLDivElement | null>(null);

  const enabledServers = servers.filter((s) => s.enabled);

  useEffect(() => {
    if (!open) return;
    api
      .listPlans()
      .then((res) => setPlans(res.plans || []))
      .catch(() => {});
  }, [open]);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
  }, [messages, open]);

  const pushMsg = (msg: Omit<ChatMessage, 'id'>) => {
    setMessages((prev) => [...prev, { ...msg, id: makeId() }]);
  };

  const resetDraft = () => {
    setDraft(null);
    setAwaitingSlot(null);
    setSelectedServerIds([]);
  };

  const askNextMissingSlot = (nextDraft: ParsedUserDraft) => {
    setDraft(nextDraft);

    if (!nextDraft.name || !nextDraft.name.trim()) {
      setAwaitingSlot('name');
      pushMsg({
        role: 'bot',
        text: 'Как назвать клиента? Напиши имя в чат (например: Эмин).',
        onChoiceContext: { type: 'ask_name' },
      });
      return;
    }

    if (!nextDraft.serverIds || nextDraft.serverIds.length === 0) {
      setAwaitingSlot('servers');
      if (enabledServers.length === 0) {
        pushMsg({
          role: 'bot',
          text: 'Сейчас нет ни одного активного сервера. Сначала включи или добавь сервер в разделе «Серверы».',
        });
        resetDraft();
        return;
      }
      const countryCodes = Array.from(
        new Set(enabledServers.map((s) => (s.country || '??').toUpperCase()))
      ).slice(0, 6);
      const serverChoices: BotChoice[] = [
        { label: `Все серверы (${enabledServers.length})`, value: '__all__', accent: true },
        ...countryCodes.map((cc) => ({
          label: `Только ${cc} (${enabledServers.filter((s) => (s.country || '').toUpperCase() === cc).length})`,
          value: `__country:${cc}`,
        })),
        ...enabledServers.slice(0, 4).map((s) => ({
          label: s.name.slice(0, 18),
          value: `__srv:${s.id}`,
        })),
      ];
      pushMsg({
        role: 'bot',
        text: `Создаём VPN для «${nextDraft.name}». Какие серверы дать?`,
        choices: serverChoices,
        onChoiceContext: { type: 'ask_servers' },
      });
      return;
    }

    if (nextDraft.trafficLimitGb === undefined) {
      setAwaitingSlot('traffic');
      pushMsg({
        role: 'bot',
        text: `Сколько трафика дать для «${nextDraft.name}»? Выбери кнопкой или напиши (например: 150 гб).`,
        choices: [
          { label: '25 ГБ', value: '25' },
          { label: '50 ГБ', value: '50' },
          { label: '100 ГБ', value: '100', accent: true },
          { label: '250 ГБ', value: '250' },
          { label: '500 ГБ', value: '500' },
          { label: 'Безлимит', value: '__unlimited__' },
        ],
        onChoiceContext: { type: 'ask_traffic' },
      });
      return;
    }

    if (nextDraft.durationDays === undefined) {
      setAwaitingSlot('duration');
      pushMsg({
        role: 'bot',
        text: `На какой срок выдать доступ для «${nextDraft.name}»?`,
        choices: [
          { label: '7 дней', value: '7' },
          { label: '30 дней', value: '30', accent: true },
          { label: '90 дней', value: '90' },
          { label: '180 дней', value: '180' },
          { label: '365 дней', value: '365' },
          { label: 'Бессрочно', value: '__forever__' },
        ],
        onChoiceContext: { type: 'ask_duration' },
      });
      return;
    }

    if (!nextDraft.protocol) {
      if (allowedProtocols.length <= 1) {
        const autoProto = allowedProtocols[0] || 'vless-reality';
        askNextMissingSlot({ ...nextDraft, protocol: autoProto });
        return;
      }
      setAwaitingSlot('protocol');
      pushMsg({
        role: 'bot',
        text: 'Какой протокол выбрать по умолчанию?',
        choices: allowedProtocols.slice(0, 6).map((p, idx) => ({
          label: PROTOCOL_LABELS[p] || p,
          value: p,
          accent: idx === 0,
        })),
        onChoiceContext: { type: 'ask_protocol' },
      });
      return;
    }

    // All required fields gathered → show confirmation card
    setAwaitingSlot('confirm');
    const srvDesc =
      nextDraft.serverMode === 'all' || nextDraft.serverIds.length === enabledServers.length
        ? `Все активные (${nextDraft.serverIds.length})`
        : `${nextDraft.serverIds.length} шт.`;
    const choices: BotChoice[] = [
      ...(driveConfigured
        ? [{ label: 'Создать и в Drive', value: '__create_drive__', accent: true }]
        : []),
      { label: 'Создать VPN', value: '__create__', accent: !driveConfigured },
      { label: 'Отмена', value: '__cancel__', danger: true },
    ];
    pushMsg({
      role: 'bot',
      text: [
        `Проверь настройки для «${nextDraft.name}»:`,
        `• Серверы: ${srvDesc}`,
        `• Трафик: ${formatTrafficChoice(nextDraft.trafficLimitGb)}`,
        `• Срок: ${formatDurationChoice(nextDraft.durationDays)}`,
        `• Протокол: ${PROTOCOL_LABELS[nextDraft.protocol] || nextDraft.protocol}`,
        nextDraft.maxDevices ? `• Устройств: до ${nextDraft.maxDevices}` : null,
      ]
        .filter(Boolean)
        .join('\n'),
      choices,
      onChoiceContext: { type: 'confirm_create' },
    });
  };

  const executeCreateUser = async (finalDraft: ParsedUserDraft, uploadToDrive: boolean) => {
    if (!finalDraft.name || !finalDraft.serverIds?.length) return;
    setBusy(true);
    try {
      const expiresAt =
        typeof finalDraft.durationDays === 'number' ? addDaysIso(finalDraft.durationDays) : null;
      const created = await api.createUser({
        name: finalDraft.name.trim(),
        trafficLimitGb: finalDraft.trafficLimitGb ?? null,
        expiresAt,
        notes: 'Создано через бот-ассистент панели',
        enabled: true,
        allowedServerIds: finalDraft.serverIds,
        protocol: finalDraft.protocol || allowedProtocols[0] || 'vless-reality',
        maxDevices: finalDraft.maxDevices ?? null,
      });

      let driveLink: DrivePublishedLink | null = null;
      if (uploadToDrive && driveConfigured) {
        try {
          const cfg = await api.getUserConfig(created.user.id);
          const formatted = formatSubscriptionPayloadForDrive('happ_base64', {
            happSubscriptionText: cfg.happSubscriptionText,
            allLinksText: cfg.allLinks.map((x) => x.link).join('\n'),
            clashYaml: cfg.clashYaml,
            singboxJson: cfg.singboxJson,
          });
          if (formatted.content.trim()) {
            const fileName = sanitizeDriveFileName(
              `sub_${created.user.name}_${DRIVE_FORMAT_META.happ_base64.short}`,
              formatted.ext
            );
            const up = await api.uploadToDrive({
              kind: 'user',
              targetId: created.user.id,
              targetName: created.user.name,
              format: 'happ_base64',
              fileName,
              mimeType: formatted.mimeType,
              content: formatted.content,
              makePublic: true,
            });
            driveLink = up.link;
            await onRefreshDriveLinks();
          }
        } catch (err) {
          onNotify(
            err instanceof Error
              ? `Клиент создан, но Drive не загрузился: ${err.message}`
              : 'Клиент создан, но ошибка загрузки в Google Drive.',
            'error'
          );
        }
      }

      await onRefresh();
      pushMsg({
        role: 'bot',
        text: driveLink
          ? `Готово! VPN для «${created.user.name}» создан и загружен на Google Drive:`
          : `Готово! VPN для «${created.user.name}» создан.`,
        card: {
          kind: 'created_user',
          userName: created.user.name,
          userId: created.user.id,
          serverCount: finalDraft.serverIds.length,
          limitLabel: formatTrafficChoice(finalDraft.trafficLimitGb),
          expiryLabel: expiresAt ? `до ${expiresAt}` : 'бессрочно',
          driveLink,
        },
        choices: STARTER_CHOICES,
        onChoiceContext: { type: 'starter' },
      });
      onNotify(`Создан VPN для «${created.user.name}»`);
    } catch (err) {
      pushMsg({
        role: 'bot',
        text: err instanceof Error ? `Не удалось создать: ${err.message}` : 'Ошибка создания клиента.',
        choices: STARTER_CHOICES,
        onChoiceContext: { type: 'starter' },
      });
    } finally {
      setBusy(false);
      resetDraft();
    }
  };

  const handleUploadExistingUserToDrive = async (userId: string, userName: string) => {
    setBusy(true);
    try {
      const cfg = await api.getUserConfig(userId);
      const formatted = formatSubscriptionPayloadForDrive('happ_base64', {
        happSubscriptionText: cfg.happSubscriptionText,
        allLinksText: cfg.allLinks.map((x) => x.link).join('\n'),
        clashYaml: cfg.clashYaml,
        singboxJson: cfg.singboxJson,
      });
      const fileName = sanitizeDriveFileName(
        `sub_${userName}_${DRIVE_FORMAT_META.happ_base64.short}`,
        formatted.ext
      );
      const up = await api.uploadToDrive({
        kind: 'user',
        targetId: userId,
        targetName: userName,
        format: 'happ_base64',
        fileName,
        mimeType: formatted.mimeType,
        content: formatted.content,
        makePublic: true,
      });
      await onRefreshDriveLinks();
      pushMsg({
        role: 'bot',
        text: `Загружено на Google Drive для «${userName}»!`,
        card: {
          kind: 'created_user',
          userName,
          userId,
          serverCount: cfg.vlessLinks.length,
          limitLabel: 'активная подписка',
          expiryLabel: 'ссылка Google Drive',
          driveLink: up.link,
        },
      });
      onNotify(`Загружено на Google Drive: ${userName}`);
    } catch (err) {
      pushMsg({
        role: 'bot',
        text: err instanceof Error ? `Ошибка Drive: ${err.message}` : 'Не удалось загрузить в Drive.',
      });
    } finally {
      setBusy(false);
    }
  };

  const handleFindUser = (name?: string) => {
    if (!name) return undefined;
    const lower = name.toLowerCase();
    return (
      users.find((u) => u.name.toLowerCase() === lower) ||
      users.find((u) => u.name.toLowerCase().includes(lower))
    );
  };

  const processUserText = async (raw: string) => {
    const text = raw.trim();
    if (!text || busy) return;
    pushMsg({ role: 'user', text });
    setInput('');

    // If user says cancel during a guided draft
    if (draft && /^(отмена|стоп|cancel|не\s+надо)$/i.test(text)) {
      resetDraft();
      pushMsg({
        role: 'bot',
        text: 'Отменено. Чем ещё помочь?',
        choices: STARTER_CHOICES,
        onChoiceContext: { type: 'starter' },
      });
      return;
    }

    // Handle active slot answer first
    if (draft && awaitingSlot) {
      if (awaitingSlot === 'name') {
        const cleanName = text.replace(/[^\p{L}\p{N}._\- ]+/gu, '').trim().slice(0, 32);
        if (cleanName.length < 2) {
          pushMsg({ role: 'bot', text: 'Имя слишком короткое. Введи минимум 2 символа.' });
          return;
        }
        askNextMissingSlot({ ...draft, name: cleanName });
        return;
      }
      if (awaitingSlot === 'servers') {
        const sm = matchServersFromText(text, servers);
        if (!sm.serverIds?.length) {
          pushMsg({ role: 'bot', text: 'Не понял, какие серверы выбрать. Нажми кнопку выше или напиши «все сервера».' });
          return;
        }
        askNextMissingSlot({ ...draft, ...sm });
        return;
      }
      if (awaitingSlot === 'traffic') {
        const numOnly = /^\d+(?:[.,]\d+)?$/.test(text) ? Number(text.replace(',', '.')) : undefined;
        const gb = numOnly !== undefined ? numOnly : extractTrafficLimitGb(text);
        if (gb === undefined) {
          pushMsg({ role: 'bot', text: 'Укажи число ГБ (например «100 гб») или напиши «безлимит».' });
          return;
        }
        askNextMissingSlot({ ...draft, trafficLimitGb: gb });
        return;
      }
      if (awaitingSlot === 'duration') {
        const numOnly = /^\d+$/.test(text) ? Number(text) : undefined;
        const days = numOnly !== undefined ? numOnly : extractDurationDays(text);
        if (days === undefined) {
          pushMsg({ role: 'bot', text: 'Укажи срок (например «30 дней», «3 месяца») или «бессрочно».' });
          return;
        }
        askNextMissingSlot({ ...draft, durationDays: days });
        return;
      }
      if (awaitingSlot === 'protocol') {
        const proto = extractProtocol(text, allowedProtocols);
        if (!proto) {
          pushMsg({ role: 'bot', text: 'Выбери один из протоколов кнопкой выше.' });
          return;
        }
        askNextMissingSlot({ ...draft, protocol: proto });
        return;
      }
      if (awaitingSlot === 'confirm' && /^(да|создай|го|ok|ок|yes)/i.test(text)) {
        await executeCreateUser(draft, driveConfigured);
        return;
      }
    }

    // Parse fresh command
    const cmd = parseBotCommand(text, {
      servers,
      userNames: users.map((u) => u.name),
      allowedProtocols,
    });

    if (cmd.intent === 'create_user') {
      const nextDraft: ParsedUserDraft = {
        ...cmd.draft,
        maxDevices: cmd.draft.maxDevices ?? extractMaxDevices(text),
      };
      askNextMissingSlot(nextDraft);
      return;
    }

    if (cmd.intent === 'status') {
      const activeUsers = users.filter((u) => u.status === 'active').length;
      const healthySrv = servers.filter((s) => s.healthStatus === 'healthy').length;
      const autoDis = servers.filter((s) => s.autoDisabled).length;
      pushMsg({
        role: 'bot',
        text: [
          'Текущая сводка панели:',
          `• Клиенты: ${activeUsers} актив. из ${users.length}`,
          `• Серверы: ${healthySrv} живых из ${servers.length}${autoDis > 0 ? ` (${autoDis} автооткл.)` : ''}`,
          `• Google Drive: ${driveConfigured ? 'подключён' : 'не настроен'}`,
        ].join('\n'),
        choices: STARTER_CHOICES,
        onChoiceContext: { type: 'starter' },
      });
      return;
    }

    if (cmd.intent === 'list_plans') {
      if (plans.length === 0) {
        pushMsg({ role: 'bot', text: 'Сохранённых тарифов пока нет.' });
        return;
      }
      pushMsg({
        role: 'bot',
        text: 'Выбери тариф, чтобы быстро создать клиента с его параметрами:',
        choices: plans.slice(0, 6).map((p) => ({
          label: `${p.name} · ${p.trafficLimitGb ? `${p.trafficLimitGb} ГБ` : '∞'}`,
          value: `__plan:${p.id}`,
        })),
        onChoiceContext: { type: 'apply_plan' },
      });
      return;
    }

    if (cmd.intent === 'list_expiring') {
      const now = Date.now();
      const soon = users.filter((u) => {
        if (!u.enabled || !u.expiresAt) return false;
        const ms = Date.parse(`${u.expiresAt}T23:59:59Z`);
        return !Number.isNaN(ms) && ms >= now && ms - now <= 7 * 86400 * 1000;
      });
      if (soon.length === 0) {
        pushMsg({
          role: 'bot',
          text: 'В ближайшие 7 дней ни у кого подписка не истекает.',
          choices: STARTER_CHOICES,
          onChoiceContext: { type: 'starter' },
        });
        return;
      }
      pushMsg({
        role: 'bot',
        text: `Истекают в ближайшие 7 дней (${soon.length}):\n${soon
          .slice(0, 8)
          .map((u) => `• ${u.name} — до ${u.expiresAt} (${formatBytes(u.usedBytes)})`)
          .join('\n')}`,
        choices: soon.slice(0, 5).map((u) => ({
          label: `+30 дн. ${u.name}`,
          value: `__renew30:${u.id}`,
          accent: true,
        })),
        onChoiceContext: { type: 'expiring_list' },
      });
      return;
    }

    if (cmd.intent === 'check_servers') {
      setBusy(true);
      try {
        const res = await api.healthCheckAllServers();
        await onRefresh();
        pushMsg({
          role: 'bot',
          text: `Проверка завершена (${res.checked}): живых ${res.healthy}, деградация ${res.degraded}, недоступных ${res.unreachable}.`,
          choices: STARTER_CHOICES,
          onChoiceContext: { type: 'starter' },
        });
      } catch (err) {
        pushMsg({
          role: 'bot',
          text: err instanceof Error ? `Ошибка проверки: ${err.message}` : 'Не удалось проверить серверы.',
        });
      } finally {
        setBusy(false);
      }
      return;
    }

    if (cmd.intent === 'sync_drive') {
      if (!driveConfigured) {
        pushMsg({
          role: 'bot',
          text: 'Google Drive пока не подключён. Задай GOOGLE_DRIVE_WEBHOOK_URL в настройках хостинга.',
        });
        return;
      }
      setBusy(true);
      try {
        const res = await api.syncAllDriveLinks();
        await onRefreshDriveLinks();
        pushMsg({
          role: 'bot',
          text: `Синхронизация Drive завершена: обновлено ${res.synced}/${res.total}${res.failed > 0 ? `, ошибок: ${res.failed}` : ''}.`,
          choices: STARTER_CHOICES,
          onChoiceContext: { type: 'starter' },
        });
      } catch (err) {
        pushMsg({
          role: 'bot',
          text: err instanceof Error ? `Ошибка Drive: ${err.message}` : 'Не удалось обновить Drive.',
        });
      } finally {
        setBusy(false);
      }
      return;
    }

    if (
      cmd.intent === 'extend_user' ||
      cmd.intent === 'disable_user' ||
      cmd.intent === 'enable_user' ||
      cmd.intent === 'reset_traffic' ||
      cmd.intent === 'reset_devices'
    ) {
      const target = handleFindUser(cmd.targetName);
      if (!target) {
        if (users.length === 0) {
          pushMsg({ role: 'bot', text: 'В панели пока нет клиентов.' });
          return;
        }
        pushMsg({
          role: 'bot',
          text: 'Для какого клиента выполнить действие? Выбери кнопкой:',
          choices: users.slice(0, 6).map((u) => ({ label: u.name, value: u.id })),
          onChoiceContext: { type: 'pick_user', intent: cmd.intent, days: cmd.days },
        });
        return;
      }

      if (cmd.intent === 'extend_user') {
        if (cmd.days) {
          setBusy(true);
          try {
            await api.bulkUsers({ userIds: [target.id], action: 'extend_expiry', days: cmd.days });
            await onRefresh();
            pushMsg({
              role: 'bot',
              text: `Подписка «${target.name}» продлена на ${cmd.days} дн.`,
              choices: STARTER_CHOICES,
              onChoiceContext: { type: 'starter' },
            });
          } catch (err) {
            pushMsg({ role: 'bot', text: err instanceof Error ? err.message : 'Ошибка продления.' });
          } finally {
            setBusy(false);
          }
        } else {
          pushMsg({
            role: 'bot',
            text: `На сколько дней продлить «${target.name}»?`,
            choices: [
              { label: '+7 дней', value: '7' },
              { label: '+30 дней', value: '30', accent: true },
              { label: '+90 дней', value: '90' },
              { label: '+365 дней', value: '365' },
            ],
            onChoiceContext: { type: 'ask_extend_days', userId: target.id, userName: target.name },
          });
        }
        return;
      }

      if (cmd.intent === 'disable_user') {
        pushMsg({
          role: 'bot',
          text: `Отключить клиента «${target.name}»?`,
          choices: [
            { label: 'Да, отключить', value: '__confirm__', danger: true },
            { label: 'Отмена', value: '__cancel__' },
          ],
          onChoiceContext: { type: 'confirm_disable', userId: target.id, userName: target.name },
        });
        return;
      }

      if (cmd.intent === 'reset_traffic') {
        pushMsg({
          role: 'bot',
          text: `Сбросить трафик у «${target.name}»?`,
          choices: [
            { label: 'Да, сбросить', value: '__confirm__', accent: true },
            { label: 'Отмена', value: '__cancel__' },
          ],
          onChoiceContext: { type: 'confirm_reset_traffic', userId: target.id, userName: target.name },
        });
        return;
      }

      setBusy(true);
      try {
        await api.bulkUsers({
          userIds: [target.id],
          action: cmd.intent === 'enable_user' ? 'enable' : 'reset_devices',
        });
        await onRefresh();
        pushMsg({
          role: 'bot',
          text:
            cmd.intent === 'enable_user'
              ? `Клиент «${target.name}» включён.`
              : `Привязанные устройства для «${target.name}» сброшены.`,
          choices: STARTER_CHOICES,
          onChoiceContext: { type: 'starter' },
        });
      } catch (err) {
        pushMsg({ role: 'bot', text: err instanceof Error ? err.message : 'Ошибка действия.' });
      } finally {
        setBusy(false);
      }
      return;
    }

    pushMsg({
      role: 'bot',
      text: [
        'Понимаю такие команды:',
        '• «создай впн для Эмин все сервера 100 гб 30 дней»',
        '• «продли Эмин на 30 дней»',
        '• «отключи Эмин» / «включи Эмин»',
        '• «сбрось трафик Эмин» / «сбрось устройства Эмин»',
        '• «кто истекает» / «проверь серверы» / «обнови драйв»',
      ].join('\n'),
      choices: STARTER_CHOICES,
      onChoiceContext: { type: 'starter' },
    });
  };

  const handleChoiceClick = async (msg: ChatMessage, choice: BotChoice) => {
    if (busy) return;
    const ctx = msg.onChoiceContext;
    if (!ctx) return;

    if (ctx.type === 'starter') {
      await processUserText(choice.value);
      return;
    }

    if (ctx.type === 'apply_plan' && choice.value.startsWith('__plan:')) {
      const planId = choice.value.slice('__plan:'.length);
      const plan = plans.find((p) => p.id === planId);
      if (!plan) return;
      pushMsg({ role: 'user', text: `Тариф: ${plan.name}` });
      const srvIds =
        Array.isArray(plan.serverIds) && plan.serverIds.length > 0
          ? plan.serverIds.filter((sid) => enabledServers.some((s) => s.id === sid))
          : enabledServers.map((s) => s.id);
      askNextMissingSlot({
        serverMode: srvIds.length === enabledServers.length ? 'all' : 'specific',
        serverIds: srvIds,
        trafficLimitGb: plan.trafficLimitGb,
        durationDays: plan.durationDays,
        protocol: plan.protocol,
        maxDevices: plan.maxDevices ?? null,
      });
      return;
    }

    if (ctx.type === 'expiring_list' && choice.value.startsWith('__renew30:')) {
      const uid = choice.value.slice('__renew30:'.length);
      const target = users.find((u) => u.id === uid);
      if (!target) return;
      pushMsg({ role: 'user', text: choice.label });
      setBusy(true);
      try {
        await api.bulkUsers({ userIds: [target.id], action: 'extend_expiry', days: 30 });
        await onRefresh();
        pushMsg({ role: 'bot', text: `Продлил «${target.name}» на 30 дней.` });
      } catch (err) {
        pushMsg({ role: 'bot', text: err instanceof Error ? err.message : 'Ошибка продления.' });
      } finally {
        setBusy(false);
      }
      return;
    }

    if (ctx.type === 'pick_user') {
      const target = users.find((u) => u.id === choice.value);
      if (!target) return;
      const cmdVerb =
        ctx.intent === 'extend_user'
          ? `продли ${target.name}${ctx.days ? ` на ${ctx.days} дней` : ''}`
          : ctx.intent === 'disable_user'
            ? `отключи ${target.name}`
            : ctx.intent === 'enable_user'
              ? `включи ${target.name}`
              : ctx.intent === 'reset_traffic'
                ? `сбрось трафик ${target.name}`
                : `сбрось устройства ${target.name}`;
      await processUserText(cmdVerb);
      return;
    }

    if (ctx.type === 'ask_extend_days') {
      const days = Number(choice.value);
      pushMsg({ role: 'user', text: choice.label });
      setBusy(true);
      try {
        await api.bulkUsers({ userIds: [ctx.userId], action: 'extend_expiry', days });
        await onRefresh();
        pushMsg({
          role: 'bot',
          text: `Подписка «${ctx.userName}» продлена на ${days} дн.`,
          choices: STARTER_CHOICES,
          onChoiceContext: { type: 'starter' },
        });
      } catch (err) {
        pushMsg({ role: 'bot', text: err instanceof Error ? err.message : 'Ошибка продления.' });
      } finally {
        setBusy(false);
      }
      return;
    }

    if (ctx.type === 'confirm_disable' || ctx.type === 'confirm_reset_traffic') {
      pushMsg({ role: 'user', text: choice.label });
      if (choice.value === '__cancel__') {
        pushMsg({ role: 'bot', text: 'Отменено.' });
        return;
      }
      setBusy(true);
      try {
        await api.bulkUsers({
          userIds: [ctx.userId],
          action: ctx.type === 'confirm_disable' ? 'disable' : 'reset_traffic',
        });
        await onRefresh();
        pushMsg({
          role: 'bot',
          text:
            ctx.type === 'confirm_disable'
              ? `Клиент «${ctx.userName}» отключён.`
              : `Трафик клиента «${ctx.userName}» сброшен.`,
          choices: STARTER_CHOICES,
          onChoiceContext: { type: 'starter' },
        });
      } catch (err) {
        pushMsg({ role: 'bot', text: err instanceof Error ? err.message : 'Ошибка операции.' });
      } finally {
        setBusy(false);
      }
      return;
    }

    if (!draft) return;

    if (ctx.type === 'ask_servers') {
      pushMsg({ role: 'user', text: choice.label });
      if (choice.value === '__all__') {
        askNextMissingSlot({
          ...draft,
          serverMode: 'all',
          serverIds: enabledServers.map((s) => s.id),
        });
      } else if (choice.value.startsWith('__country:')) {
        const cc = choice.value.slice('__country:'.length);
        const ids = enabledServers
          .filter((s) => (s.country || '').toUpperCase() === cc)
          .map((s) => s.id);
        askNextMissingSlot({ ...draft, serverMode: 'specific', serverIds: ids });
      } else if (choice.value.startsWith('__srv:')) {
        const sid = choice.value.slice('__srv:'.length);
        const nextIds = Array.from(new Set([...selectedServerIds, sid]));
        setSelectedServerIds(nextIds);
        askNextMissingSlot({ ...draft, serverMode: 'specific', serverIds: nextIds });
      }
      return;
    }

    if (ctx.type === 'ask_traffic') {
      pushMsg({ role: 'user', text: choice.label });
      const val = choice.value === '__unlimited__' ? null : Number(choice.value);
      askNextMissingSlot({ ...draft, trafficLimitGb: val });
      return;
    }

    if (ctx.type === 'ask_duration') {
      pushMsg({ role: 'user', text: choice.label });
      const val = choice.value === '__forever__' ? null : Number(choice.value);
      askNextMissingSlot({ ...draft, durationDays: val });
      return;
    }

    if (ctx.type === 'ask_protocol') {
      pushMsg({ role: 'user', text: choice.label });
      askNextMissingSlot({ ...draft, protocol: choice.value as ProtocolType });
      return;
    }

    if (ctx.type === 'confirm_create') {
      pushMsg({ role: 'user', text: choice.label });
      if (choice.value === '__cancel__') {
        resetDraft();
        pushMsg({
          role: 'bot',
          text: 'Создание отменено.',
          choices: STARTER_CHOICES,
          onChoiceContext: { type: 'starter' },
        });
        return;
      }
      await executeCreateUser(draft, choice.value === '__create_drive__');
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    void processUserText(input);
  };

  const copyLink = async (key: string, val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedKey(key);
      onNotify('Ссылка скопирована');
      setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      onNotify('Не удалось скопировать.', 'error');
    }
  };

  const openQr = async (label: string, url: string) => {
    try {
      const dataUrl = await QRCode.toDataURL(url, {
        margin: 1,
        width: 300,
        color: { dark: '#0c0f13', light: '#ffffff' },
      });
      setQrLabel(label);
      setQrUrl(dataUrl);
    } catch {
      onNotify('Не удалось создать QR-код.', 'error');
    }
  };

  return (
    <>
      <Sheet
        open={open}
        onClose={onClose}
        title="Бот-ассистент панели"
        description="Пиши задачи обычным текстом — недостающие параметры бот спросит кнопками."
      >
        <div className="flex flex-col h-[66vh] max-h-[560px]">
          <div className="flex-1 overflow-y-auto space-y-3 pr-1 pb-3">
            {messages.map((msg) => (
              <div
                key={msg.id}
                className={`flex ${msg.role === 'user' ? 'justify-end' : 'justify-start'}`}
              >
                <div
                  className={`max-w-[92%] space-y-2 rounded-[18px] px-3.5 py-2.5 text-[13px] leading-relaxed ${
                    msg.role === 'user'
                      ? 'bg-[var(--accent)] text-[var(--accent-ink)] font-medium'
                      : 'glass small'
                  }`}
                >
                  {msg.role === 'bot' && (
                    <div className="flex items-center gap-1.5 text-[11px] liquid-dim">
                      <Bot className="h-3.5 w-3.5 text-[var(--accent)]" />
                      <span>Ассистент</span>
                    </div>
                  )}
                  <div className="whitespace-pre-line">{msg.text}</div>

                  {msg.card && msg.card.kind === 'created_user' && (
                    <div className="rounded-[14px] border border-[var(--edge-soft)] bg-black/20 p-2.5 space-y-2 text-[12px]">
                      <div className="flex flex-wrap items-center justify-between gap-1">
                        <span className="font-semibold">{msg.card.userName}</span>
                        <span className="liquid-dim tabular-nums">
                          {msg.card.serverCount} серв. · {msg.card.limitLabel} · {msg.card.expiryLabel}
                        </span>
                      </div>
                      {msg.card.driveLink ? (
                        <>
                          <div className="truncate font-mono text-[11px] liquid-muted">
                            {msg.card.driveLink.directUrl}
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            <button
                              type="button"
                              onClick={() =>
                                void copyLink(msg.card!.userId, msg.card!.driveLink!.directUrl)
                              }
                              className="liquid-chip on"
                            >
                              {copiedKey === msg.card.userId ? (
                                <Check className="h-3 w-3" />
                              ) : (
                                <Copy className="h-3 w-3" />
                              )}
                              {copiedKey === msg.card.userId ? 'Готово' : 'Копировать'}
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                void openQr(msg.card!.userName, msg.card!.driveLink!.directUrl)
                              }
                              className="liquid-chip"
                            >
                              <QrCode className="h-3 w-3" />
                              QR
                            </button>
                            <a href={msg.card.driveLink.happDeepLink} className="liquid-chip">
                              Happ
                            </a>
                          </div>
                        </>
                      ) : driveConfigured ? (
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() =>
                            void handleUploadExistingUserToDrive(
                              msg.card!.userId,
                              msg.card!.userName
                            )
                          }
                          className="liquid-chip on"
                        >
                          <CloudUpload className="h-3 w-3" />
                          Загрузить на Google Drive
                        </button>
                      ) : null}
                    </div>
                  )}

                  {msg.choices && msg.choices.length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-0.5">
                      {msg.choices.map((ch) => (
                        <button
                          key={`${msg.id}-${ch.value}`}
                          type="button"
                          disabled={busy}
                          onClick={() => void handleChoiceClick(msg, ch)}
                          className={`liquid-chip cursor-pointer text-[12px] ${
                            ch.accent ? 'on' : ''
                          } ${ch.danger ? 'text-rose-400' : ''}`}
                        >
                          {ch.label}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            ))}
            {busy && (
              <div className="flex justify-start">
                <div className="glass small rounded-[16px] px-3.5 py-2 text-[12px] liquid-muted flex items-center gap-1.5">
                  <Sparkles className="h-3.5 w-3.5 animate-pulse text-[var(--accent)]" />
                  Выполняю…
                </div>
              </div>
            )}
            <div ref={endRef} />
          </div>

          <form onSubmit={handleSubmit} className="flex items-center gap-2 pt-2 border-t border-[var(--hairline)]">
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Напиши: создай впн для Эмин все сервера"
              className="liquid-input flex-1 text-[13px]"
              autoComplete="off"
              disabled={busy}
            />
            <button
              type="submit"
              disabled={busy || !input.trim()}
              className="liquid-btn sm shrink-0"
              aria-label="Отправить"
            >
              <Send className="h-4 w-4" />
            </button>
          </form>
        </div>
      </Sheet>

      <Sheet
        open={Boolean(qrUrl)}
        onClose={() => setQrUrl('')}
        center
        title={`QR · ${qrLabel}`}
        description="Прямая ссылка Google Drive"
      >
        {qrUrl && (
          <div className="flex flex-col items-center gap-3">
            <img
              src={qrUrl}
              alt={`QR ${qrLabel}`}
              className="h-52 w-52 rounded-[20px] bg-white p-2.5 shadow-lg"
            />
          </div>
        )}
      </Sheet>
    </>
  );
}
