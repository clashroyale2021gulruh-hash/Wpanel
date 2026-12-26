import type { ProtocolType, VpnServer } from '../types';

export type BotIntentKind =
  | 'create_user'
  | 'extend_user'
  | 'disable_user'
  | 'enable_user'
  | 'reset_traffic'
  | 'reset_devices'
  | 'check_servers'
  | 'sync_drive'
  | 'list_expiring'
  | 'status'
  | 'list_plans'
  | 'help'
  | 'unknown';

export interface ParsedUserDraft {
  name?: string;
  serverMode?: 'all' | 'specific';
  serverIds?: string[];
  trafficLimitGb?: number | null; // undefined = not specified, null = unlimited
  durationDays?: number | null; // undefined = not specified, null = forever
  protocol?: ProtocolType;
  maxDevices?: number | null;
}

export interface ParsedBotCommand {
  intent: BotIntentKind;
  draft: ParsedUserDraft;
  targetName?: string;
  days?: number;
  rawText: string;
}

const COUNTRY_ALIASES: Record<string, string[]> = {
  DE: ['de', 'германия', 'германии', 'германию', 'немецкий', 'франкфурт', 'берлин', 'germany'],
  NL: ['nl', 'нидерланды', 'голландия', 'амстердам', 'netherlands', 'holland'],
  FI: ['fi', 'финляндия', 'хельсинки', 'finland'],
  SE: ['se', 'швеция', 'стокгольм', 'sweden'],
  PL: ['pl', 'польша', 'варшава', 'poland'],
  FR: ['fr', 'франция', 'париж', 'france'],
  GB: ['gb', 'uk', 'британия', 'англи', 'лондон', 'britain', 'england'],
  US: ['us', 'usa', 'сша', 'америк', 'нью-йорк', 'ньюйорк', 'america'],
  TR: ['tr', 'турция', 'стамбул', 'turkey'],
  KZ: ['kz', 'казахстан', 'алматы', 'астана', 'kazakhstan'],
  EE: ['ee', 'эстония', 'таллин', 'estonia'],
  LV: ['lv', 'латвия', 'рига', 'latvia'],
  LT: ['lt', 'литва', 'вильнюс', 'lithuania'],
  CH: ['ch', 'швейцария', 'цюрих', 'switzerland'],
  AT: ['at', 'австрия', 'вена', 'austria'],
  SG: ['sg', 'сингапур', 'singapore'],
  JP: ['jp', 'япония', 'токио', 'japan'],
};

const PROTOCOL_KEYWORDS: Array<{ proto: ProtocolType; patterns: RegExp[] }> = [
  {
    proto: 'vless-reality',
    patterns: [
      /\bvless\b/i,
      /\breality\b/i,
      /(?:^|[^a-zа-яё])влес(?:$|[^a-zа-яё])/i,
      /(?:^|[^a-zа-яё])реалити(?:$|[^a-zа-яё])/i,
    ],
  },
  { proto: 'hysteria2', patterns: [/\bhysteria2?\b/i, /\bhy2\b/i, /(?:^|[^a-zа-яё])хистери/i] },
  { proto: 'shadowsocks', patterns: [/\bshadowsocks\b/i, /\bss-?2022\b/i, /(?:^|[^a-zа-яё])шадоу/i] },
  { proto: 'vmess', patterns: [/\bvmess\b/i, /(?:^|[^a-zа-яё])вмесс(?:$|[^a-zа-яё])/i] },
  { proto: 'trojan', patterns: [/\btrojan\b/i, /(?:^|[^a-zа-яё])троян(?:$|[^a-zа-яё])/i] },
  { proto: 'tuic', patterns: [/\btuic\b/i] },
  { proto: 'wireguard', patterns: [/\bwireguard\b/i, /\bwg\b/i] },
];

const STOP_WORDS = new Set([
  'создай', 'создать', 'мозадй', 'создой', 'создй', 'сделай', 'сделать', 'добавь', 'добавить',
  'новый', 'нового', 'выдай', 'дай', 'оформи', 'подключи', 'подключить', 'create', 'add', 'make',
  'new', 'vpn', 'впн', 'ключ', 'подписку', 'подписка', 'доступ', 'профиль', 'аккаунт', 'клиента',
  'клиент', 'клиенту', 'юзера', 'юзер', 'юзеру', 'пользователя', 'пользователю', 'для', 'на',
  'под', 'с', 'со', 'и', 'по', 'в', 'к', 'от', 'все', 'всех', 'сервера', 'серверы', 'серверов',
  'сервер', 'узлы', 'узлов', 'ноды', 'all', 'servers', 'server', 'гб', 'gb', 'гиг', 'гига',
  'гигов', 'гигабайт', 'дней', 'день', 'дня', 'дн', 'day', 'days', 'd', 'мес', 'месяц', 'месяца',
  'месяцев', 'год', 'года', 'лет', 'неделю', 'недель', 'недели', 'безлимит', 'безлимитный',
  'unlimited', 'бессрочно', 'навсегда', 'forever', 'продли', 'продлить', 'продление', 'отключи',
  'отключить', 'выключи', 'выключить', 'включи', 'включить', 'разблокируй', 'заблокируй',
  'сбрось', 'сбросить', 'трафик', 'устройства', 'девайсы', 'устр', 'пожалуйста', 'плиз', 'мне',
  'ему', 'ей', 'типа', 'короче', 'только', 'или', 'макс', 'уст', 'устройств', 'устройство',
  'vless', 'reality', 'vmess', 'trojan', 'shadowsocks', 'hysteria', 'hysteria2', 'hy2', 'tuic',
  'wireguard', 'wg', 'влес', 'реалити', 'вмесс', 'троян', 'хистерия', 'шадоу',
]);

function isKnownCountryToken(token: string): boolean {
  const lower = token.toLowerCase();
  for (const [code, aliases] of Object.entries(COUNTRY_ALIASES)) {
    if (lower === code.toLowerCase()) return true;
    if (aliases.some((a) => lower === a || (a.length >= 5 && lower.startsWith(a)))) return true;
  }
  return false;
}

export function extractTrafficLimitGb(text: string): number | null | undefined {
  const lower = text.toLowerCase();
  if (/(безлимит\w*|анлим\w*|unlimited|infinite|∞)/i.test(lower)) {
    return null;
  }
  const m = lower.match(/(\d+(?:[.,]\d+)?)\s*(гб|гиг\w*|gb|g\b|тб|tb)/i);
  if (m) {
    const rawNum = Number(m[1].replace(',', '.'));
    if (!Number.isFinite(rawNum) || rawNum <= 0) return undefined;
    const isTb = /^(тб|tb)$/i.test(m[2]);
    return Math.min(100000, Math.round((isTb ? rawNum * 1024 : rawNum) * 10) / 10);
  }
  return undefined;
}

export function extractDurationDays(text: string): number | null | undefined {
  const lower = text.toLowerCase();
  if (/(бессрочн\w*|навсегда|без\s*срока|forever|lifetime)/i.test(lower)) {
    return null;
  }
  const dayMatch = lower.match(/(\d+)\s*(дн\w*|день|дня|days?|d\b)/i);
  if (dayMatch) {
    const n = Number(dayMatch[1]);
    if (Number.isFinite(n) && n >= 1 && n <= 3650) return n;
  }
  const weekMatch = lower.match(/(\d+)\s*(нед\w*|weeks?|w\b)/i);
  if (weekMatch) {
    const n = Number(weekMatch[1]) * 7;
    if (Number.isFinite(n) && n >= 1 && n <= 3650) return n;
  }
  const monthMatch = lower.match(/(\d+)\s*(мес\w*|months?)/i);
  if (monthMatch) {
    const n = Number(monthMatch[1]) * 30;
    if (Number.isFinite(n) && n >= 1 && n <= 3650) return n;
  }
  const yearMatch = lower.match(/(\d+)\s*(год\w*|лет|years?|y\b)/i);
  if (yearMatch) {
    const n = Number(yearMatch[1]) * 365;
    if (Number.isFinite(n) && n >= 1 && n <= 3650) return n;
  }
  if (/(?:^|[^a-zа-яё])(на\s+)?год(?:$|[^a-zа-яё])/i.test(lower)) return 365;
  if (/(?:^|[^a-zа-яё])(на\s+)?месяц(?:$|[^a-zа-яё])/i.test(lower)) return 30;
  if (/(?:^|[^a-zа-яё])(на\s+)?недел[юя](?:$|[^a-zа-яё])/i.test(lower)) return 7;
  return undefined;
}

export function extractMaxDevices(text: string): number | undefined {
  const m = text.toLowerCase().match(/(\d+)\s*(устройств\w*|девайс\w*|устр\.?|devices?)/i);
  if (!m) return undefined;
  const n = Number(m[1]);
  return Number.isFinite(n) && n >= 1 && n <= 100 ? n : undefined;
}

export function extractProtocol(text: string, allowedProtocols?: ProtocolType[]): ProtocolType | undefined {
  for (const entry of PROTOCOL_KEYWORDS) {
    if (entry.patterns.some((p) => p.test(text))) {
      if (!allowedProtocols || allowedProtocols.length === 0 || allowedProtocols.includes(entry.proto)) {
        return entry.proto;
      }
    }
  }
  return undefined;
}

export function matchServersFromText(
  text: string,
  servers: VpnServer[]
): { serverMode?: 'all' | 'specific'; serverIds?: string[] } {
  const lower = text.toLowerCase();
  const enabled = servers.filter((s) => s.enabled);

  if (/(все\s+(сервер\w*|узл\w*|нод\w*|локац\w*)|all\s+servers|везде)/i.test(lower)) {
    return { serverMode: 'all', serverIds: enabled.map((s) => s.id) };
  }

  const matched = new Set<string>();

  for (const srv of enabled) {
    const cleanName = srv.name.toLowerCase().trim();
    if (cleanName.length >= 3 && lower.includes(cleanName)) {
      matched.add(srv.id);
    }
  }

  for (const [code, aliases] of Object.entries(COUNTRY_ALIASES)) {
    const hit = aliases.some((alias) => {
      if (alias.length <= 2) {
        return new RegExp(`(?:^|[^a-zа-яё])${alias}(?:$|[^a-zа-яё])`, 'i').test(lower);
      }
      return lower.includes(alias);
    });
    if (hit) {
      for (const srv of enabled) {
        if ((srv.country || '').toUpperCase() === code) {
          matched.add(srv.id);
        }
      }
    }
  }

  if (matched.size > 0) {
    return { serverMode: 'specific', serverIds: Array.from(matched) };
  }
  return {};
}

function capitalizeWord(word: string): string {
  if (!word) return '';
  return word.charAt(0).toUpperCase() + word.slice(1);
}

export function extractUserName(
  text: string,
  knownUserNames: string[] = [],
  servers: VpnServer[] = []
): string | undefined {
  const lower = text.toLowerCase();

  // First try exact match against existing users (great for extend/disable/enable/reset)
  const sortedKnown = [...knownUserNames].sort((a, b) => b.length - a.length);
  for (const uName of sortedKnown) {
    const clean = uName.trim();
    if (clean.length < 2) continue;
    if (lower.includes(clean.toLowerCase())) return clean;
  }

  // Try explicit pattern: "для <Name>" / "клиента <Name>" / "пользователю <Name>"
  const explicitMatch = text.match(
    /(?:для|клиент[ауы]?|юзер[ау]?|пользовател[яю]|for)\s+([a-zа-яё0-9._-]{2,28})/i
  );
  if (explicitMatch) {
    const candidate = explicitMatch[1].replace(/[.,!?;:]+$/g, '');
    if (
      !STOP_WORDS.has(candidate.toLowerCase()) &&
      !isKnownCountryToken(candidate) &&
      !/^\d+$/.test(candidate)
    ) {
      return capitalizeWord(candidate);
    }
  }

  // Fallback: scan tokens excluding stop words, numbers, countries, and server names
  const serverNameTokens = new Set(
    servers.flatMap((s) =>
      s.name
        .toLowerCase()
        .split(/[\s\-_.,|/]+/)
        .filter((t) => t.length >= 2)
    )
  );
  const tokens = text
    .replace(/[^\p{L}\p{N}._-]+/gu, ' ')
    .split(/\s+/)
    .map((t) => t.trim())
    .filter(Boolean);

  for (const token of tokens) {
    const lt = token.toLowerCase();
    if (lt.length < 2 || lt.length > 28) continue;
    if (/^\d+$/.test(lt)) continue;
    if (/^\d+(гб|gb|дн|d|мес|w)$/i.test(lt)) continue;
    if (STOP_WORDS.has(lt)) continue;
    if (isKnownCountryToken(lt)) continue;
    if (serverNameTokens.has(lt)) continue;
    return capitalizeWord(token);
  }

  return undefined;
}

export function parseBotCommand(
  input: string,
  ctx: {
    servers: VpnServer[];
    userNames?: string[];
    allowedProtocols?: ProtocolType[];
  }
): ParsedBotCommand {
  const rawText = input.trim();
  const lower = rawText.toLowerCase();

  if (!rawText) {
    return { intent: 'unknown', draft: {}, rawText };
  }

  // Help
  if (/(помощ|что\s+умеешь|команд|help|\?)/i.test(lower) && rawText.length < 30) {
    return { intent: 'help', draft: {}, rawText };
  }

  // Drive sync
  if (
    /(драйв|drive|гугл\s*диск|синхрониз[a-zа-яё]*\s+(диск|драйв|файл|ссылк)|обнови[a-zа-яё]*\s+(диск|драйв|ссылк))/i.test(
      lower
    )
  ) {
    return { intent: 'sync_drive', draft: {}, rawText };
  }

  // Health check servers
  if (
    /(проверь|проверка|пинг|че[кк]ни|ping|check)\s*(все\s*)?(сервер|узл|нод)?/i.test(lower) &&
    !/(создай|мозадй|сделай|добавь)/i.test(lower)
  ) {
    return { intent: 'check_servers', draft: {}, rawText };
  }

  // Expiring users
  if (/(кто\s+истека|истекающ|скоро\s+законч|expiring)/i.test(lower)) {
    return { intent: 'list_expiring', draft: {}, rawText };
  }

  // Status / overview
  if (/^(статус|сводка|отч[её]т|как\s+дела|status|stats)/i.test(lower)) {
    return { intent: 'status', draft: {}, rawText };
  }

  // Plans
  if (/(тариф|план[ы]?|plans)/i.test(lower) && !/(создай|мозадй|добавь)/i.test(lower)) {
    return { intent: 'list_plans', draft: {}, rawText };
  }

  // Reset devices
  if (/(сброс|очист)[a-zа-яё]*\s+(устройств|девайс|устр)/i.test(lower)) {
    return {
      intent: 'reset_devices',
      draft: {},
      targetName: extractUserName(rawText, ctx.userNames, ctx.servers),
      rawText,
    };
  }

  // Reset traffic
  if (/(сброс|обнул)[a-zа-яё]*\s+(трафик|гиг|лимит)/i.test(lower)) {
    return {
      intent: 'reset_traffic',
      draft: {},
      targetName: extractUserName(rawText, ctx.userNames, ctx.servers),
      rawText,
    };
  }

  // Extend user
  if (/(продл|добавь\s+дн|плюс\s+\d+\s*д|extend|renew)/i.test(lower)) {
    const daysVal = extractDurationDays(rawText);
    return {
      intent: 'extend_user',
      draft: {},
      targetName: extractUserName(rawText, ctx.userNames, ctx.servers),
      days: typeof daysVal === 'number' ? daysVal : undefined,
      rawText,
    };
  }

  // Disable user
  if (/(отключ|выключ|заблок|останов|бан|disable|block)/i.test(lower)) {
    return {
      intent: 'disable_user',
      draft: {},
      targetName: extractUserName(rawText, ctx.userNames, ctx.servers),
      rawText,
    };
  }

  // Enable user
  if (/(включ|разблок|активир|enable|unblock)/i.test(lower)) {
    return {
      intent: 'enable_user',
      draft: {},
      targetName: extractUserName(rawText, ctx.userNames, ctx.servers),
      rawText,
    };
  }

  // Create VPN user (with common Russian typos like "мозадй", "создой", "создй")
  if (
    /(созда\w*|мозад\w*|создой|создй|сдела\w*|добав\w*|выда[йт]|оформ\w*|новый\s+впн|create|add\s+user|new\s+vpn|\bvpn\b)/i.test(
      lower
    ) ||
    /(?:^|[^a-zа-яё])впн(?:$|[^a-zа-яё])/i.test(lower)
  ) {
    const serverMatch = matchServersFromText(rawText, ctx.servers);
    const draft: ParsedUserDraft = {
      name: extractUserName(rawText, [], ctx.servers),
      ...serverMatch,
      trafficLimitGb: extractTrafficLimitGb(rawText),
      durationDays: extractDurationDays(rawText),
      protocol: extractProtocol(rawText, ctx.allowedProtocols),
      maxDevices: extractMaxDevices(rawText),
    };
    return { intent: 'create_user', draft, rawText };
  }

  return { intent: 'unknown', draft: {}, rawText };
}
