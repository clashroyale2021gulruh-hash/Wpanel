import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import type {
  AccentPreset,
  HealthStatus,
  SubProfile,
  WebhookEventType,
  WebhookRule,
} from '../src/types.ts';

export const ACCENT_PALETTES: Record<
  AccentPreset,
  { label: string; accent: string; ink: string; orb: string }
> = {
  mint: { label: 'Мята', accent: '#5EE6C1', ink: '#04221A', orb: 'rgba(94, 230, 193, .24)' },
  cyan: { label: 'Неон', accent: '#38BDF8', ink: '#041C2B', orb: 'rgba(56, 189, 248, .24)' },
  violet: { label: 'Аметист', accent: '#A78BFA', ink: '#180E33', orb: 'rgba(167, 139, 250, .24)' },
  amber: { label: 'Янтарь', accent: '#FBBF24', ink: '#291B02', orb: 'rgba(251, 191, 36, .22)' },
  rose: { label: 'Коралл', accent: '#FB7185', ink: '#2B0710', orb: 'rgba(251, 113, 133, .22)' },
};

export function escapeHtmlSafe(raw: string): string {
  return String(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const COUNTRY_RULES: Array<{ code: string; flag: string; label: string; patterns: RegExp[] }> = [
  { code: 'DE', flag: '🇩🇪', label: 'Германия', patterns: [/🇩🇪/, /\b(de|deu|germany|deutschland|frankfurt|berlin|munich|nuremberg|falkenstein)\b/i] },
  { code: 'NL', flag: '🇳🇱', label: 'Нидерланды', patterns: [/🇳🇱/, /\b(nl|nld|netherlands|holland|amsterdam|rotterdam|dronten)\b/i] },
  { code: 'FI', flag: '🇫🇮', label: 'Финляндия', patterns: [/🇫🇮/, /\b(fi|fin|finland|helsinki|tuusula)\b/i] },
  { code: 'SE', flag: '🇸🇪', label: 'Швеция', patterns: [/🇸🇪/, /\b(se|swe|sweden|stockholm|malmo|gothenburg)\b/i] },
  { code: 'US', flag: '🇺🇸', label: 'США', patterns: [/🇺🇸/, /\b(us|usa|united states|america|new york|nyc|los angeles|dallas|miami|chicago|seattle|ashburn|atlanta|san jose)\b/i] },
  { code: 'GB', flag: '🇬🇧', label: 'Великобритания', patterns: [/🇬🇧/, /\b(gb|uk|britain|england|london|manchester)\b/i] },
  { code: 'FR', flag: '🇫🇷', label: 'Франция', patterns: [/🇫🇷/, /\b(fr|fra|france|paris|marseille|strasbourg|gravelines)\b/i] },
  { code: 'PL', flag: '🇵🇱', label: 'Польша', patterns: [/🇵🇱/, /\b(pl|pol|poland|warsaw|krakow|gdansk)\b/i] },
  { code: 'TR', flag: '🇹🇷', label: 'Турция', patterns: [/🇹🇷/, /\b(tr|tur|turkey|turkiye|istanbul|ankara|izmir)\b/i] },
  { code: 'RU', flag: '🇷🇺', label: 'Россия', patterns: [/🇷🇺/, /\b(ru|rus|russia|moscow|spb|petersburg|novosibirsk|kazan)\b/i] },
  { code: 'KZ', flag: '🇰🇿', label: 'Казахстан', patterns: [/🇰🇿/, /\b(kz|kaz|kazakhstan|almaty|astana)\b/i] },
  { code: 'EE', flag: '🇪🇪', label: 'Эстония', patterns: [/🇪🇪/, /\b(ee|est|estonia|tallinn)\b/i] },
  { code: 'LV', flag: '🇱🇻', label: 'Латвия', patterns: [/🇱🇻/, /\b(lv|lva|latvia|riga)\b/i] },
  { code: 'LT', flag: '🇱🇹', label: 'Литва', patterns: [/🇱🇹/, /\b(lt|ltu|lithuania|vilnius|siauliai)\b/i] },
  { code: 'CH', flag: '🇨🇭', label: 'Швейцария', patterns: [/🇨🇭/, /\b(ch|che|switzerland|zurich|geneva)\b/i] },
  { code: 'AT', flag: '🇦🇹', label: 'Австрия', patterns: [/🇦🇹/, /\b(at|aut|austria|vienna)\b/i] },
  { code: 'IT', flag: '🇮🇹', label: 'Италия', patterns: [/🇮🇹/, /\b(it|ita|italy|milan|rome|turin)\b/i] },
  { code: 'ES', flag: '🇪🇸', label: 'Испания', patterns: [/🇪🇸/, /\b(es|esp|spain|madrid|barcelona)\b/i] },
  { code: 'NO', flag: '🇳🇴', label: 'Норвегия', patterns: [/🇳🇴/, /\b(no|nor|norway|oslo)\b/i] },
  { code: 'CZ', flag: '🇨🇿', label: 'Чехия', patterns: [/🇨🇿/, /\b(cz|cze|czech|prague)\b/i] },
  { code: 'RO', flag: '🇷🇴', label: 'Румыния', patterns: [/🇷🇴/, /\b(ro|rou|romania|bucharest)\b/i] },
  { code: 'BG', flag: '🇧🇬', label: 'Болгария', patterns: [/🇧🇬/, /\b(bg|bgr|bulgaria|sofia)\b/i] },
  { code: 'UA', flag: '🇺🇦', label: 'Украина', patterns: [/🇺🇦/, /\b(ua|ukr|ukraine|kyiv|kiev)\b/i] },
  { code: 'CA', flag: '🇨🇦', label: 'Канада', patterns: [/🇨🇦/, /\b(ca|can|canada|toronto|montreal|vancouver)\b/i] },
  { code: 'JP', flag: '🇯🇵', label: 'Япония', patterns: [/🇯🇵/, /\b(jp|jpn|japan|tokyo|osaka)\b/i] },
  { code: 'SG', flag: '🇸🇬', label: 'Сингапур', patterns: [/🇸🇬/, /\b(sg|sgp|singapore)\b/i] },
  { code: 'HK', flag: '🇭🇰', label: 'Гонконг', patterns: [/🇭🇰/, /\b(hk|hkg|hong ?kong)\b/i] },
  { code: 'KR', flag: '🇰🇷', label: 'Южная Корея', patterns: [/🇰🇷/, /\b(kr|kor|korea|seoul)\b/i] },
  { code: 'IN', flag: '🇮🇳', label: 'Индия', patterns: [/🇮🇳/, /\b(in|ind|india|mumbai|bangalore)\b/i] },
  { code: 'AE', flag: '🇦🇪', label: 'ОАЭ', patterns: [/🇦🇪/, /\b(ae|uae|dubai|abu dhabi)\b/i] },
  { code: 'BR', flag: '🇧🇷', label: 'Бразилия', patterns: [/🇧🇷/, /\b(br|bra|brazil|sao paulo)\b/i] },
  { code: 'AU', flag: '🇦🇺', label: 'Австралия', patterns: [/🇦🇺/, /\b(au|aus|australia|sydney|melbourne)\b/i] },
  { code: 'AM', flag: '🇦🇲', label: 'Армения', patterns: [/🇦🇲/, /\b(am|arm|armenia|yerevan)\b/i] },
  { code: 'GE', flag: '🇬🇪', label: 'Грузия', patterns: [/🇬🇪/, /\b(ge|geo|georgia|tbilisi)\b/i] },
  { code: 'AZ', flag: '🇦🇿', label: 'Азербайджан', patterns: [/🇦🇿/, /\b(az|aze|azerbaijan|baku)\b/i] },
];

export function detectCountryFromName(
  text: string
): { code: string; flag: string; label: string } | null {
  const input = String(text || '').trim();
  if (!input) return null;
  for (const rule of COUNTRY_RULES) {
    if (rule.patterns.some((rx) => rx.test(input))) {
      return { code: rule.code, flag: rule.flag, label: rule.label };
    }
  }
  return null;
}

export interface ParsedBulkUserRow {
  line: number;
  name: string;
  trafficLimitGb: number | null;
  durationDays: number | null;
  notes: string;
}

export function parseBulkUsersInput(
  rawText: string,
  defaults: { trafficLimitGb: number | null; durationDays: number | null }
): { rows: ParsedBulkUserRow[]; errors: Array<{ line: number; input: string; error: string }> } {
  const lines = String(rawText || '').split(/\r?\n/);
  const rows: ParsedBulkUserRow[] = [];
  const errors: Array<{ line: number; input: string; error: string }> = [];

  lines.forEach((rawLine, idx) => {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) return;
    const parts = trimmed.split(/[,;\t|]+/).map((p) => p.trim());
    const name = (parts[0] || '').replace(/[^\p{L}\p{N}._\- ]/gu, '').trim().slice(0, 40);
    if (!name || name.length < 2) {
      errors.push({ line: idx + 1, input: trimmed, error: 'Имя должно содержать минимум 2 символа.' });
      return;
    }

    let trafficLimitGb: number | null = defaults.trafficLimitGb;
    if (parts[1] !== undefined && parts[1] !== '') {
      if (/^(inf|unlimited|∞|0)$/i.test(parts[1])) {
        trafficLimitGb = null;
      } else {
        const num = Number(parts[1]);
        if (!Number.isFinite(num) || num < 0 || num > 100000) {
          errors.push({ line: idx + 1, input: trimmed, error: `Некорректный лимит ГБ: ${parts[1]}` });
          return;
        }
        trafficLimitGb = num === 0 ? null : num;
      }
    }

    let durationDays: number | null = defaults.durationDays;
    if (parts[2] !== undefined && parts[2] !== '') {
      if (/^(inf|forever|∞|0)$/i.test(parts[2])) {
        durationDays = null;
      } else {
        const days = Math.round(Number(parts[2]));
        if (!Number.isFinite(days) || days < 1 || days > 3650) {
          errors.push({ line: idx + 1, input: trimmed, error: `Некорректный срок (дней): ${parts[2]}` });
          return;
        }
        durationDays = days;
      }
    }

    const notes = (parts[3] || '').slice(0, 140);
    rows.push({ line: idx + 1, name, trafficLimitGb, durationDays, notes });
  });

  return { rows, errors };
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

export function isPrivateOrLocalIp(host: string): boolean {
  const lower = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!lower) return true;
  if (lower === 'localhost' || lower.endsWith('.local') || lower.endsWith('.internal')) return true;
  if (lower === 'metadata.google.internal' || lower === 'metadata.goog') return true;
  // Block single-number/hex/octal IPv4 obfuscation (e.g. 2130706433, 0x7f000001, 0177.0.0.1)
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(lower)) return true;
  if (/^\d+(?:\.\d+){1,3}$/.test(lower) && !net.isIPv4(lower)) return true;
  if (lower.split('.').some((seg) => /^0\d+$/.test(seg) || /^0x/i.test(seg))) return true;
  if (net.isIPv4(lower)) {
    return isPrivateOrReservedIpv4(lower);
  }
  if (net.isIPv6(lower)) {
    if (lower === '::1' || lower === '::' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd')) {
      return true;
    }
    if (lower.startsWith('::ffff:')) {
      const mapped = lower.slice('::ffff:'.length);
      if (net.isIPv4(mapped)) return isPrivateOrReservedIpv4(mapped);
      // Hex form like ::ffff:7f00:1 or ::ffff:a9fe:a9fe
      const hexParts = mapped.split(':');
      if (hexParts.length === 2 && /^[0-9a-f]{1,4}$/.test(hexParts[0]) && /^[0-9a-f]{1,4}$/.test(hexParts[1])) {
        const hi = parseInt(hexParts[0], 16);
        const lo = parseInt(hexParts[1], 16);
        const ipv4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
        return isPrivateOrReservedIpv4(ipv4);
      }
      return true;
    }
    return false;
  }
  return false;
}

export function validateWebhookUrl(
  rawUrl: string
): { ok: true; url: URL } | { ok: false; error: string } {
  let parsed: URL;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    return { ok: false, error: 'Некорректный URL вебхука.' };
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, error: 'Разрешены только https:// или http:// адреса.' };
  }
  if (isPrivateOrLocalIp(parsed.hostname)) {
    return { ok: false, error: 'Локальные и приватные адреса заблокированы в целях безопасности.' };
  }
  return { ok: true, url: parsed };
}

export async function validateWebhookUrlAsync(
  rawUrl: string
): Promise<{ ok: true; url: URL } | { ok: false; error: string }> {
  const syncCheck = validateWebhookUrl(rawUrl);
  if (!syncCheck.ok) return syncCheck;
  const host = syncCheck.url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (net.isIP(host)) return syncCheck;
  try {
    const records = await dns.lookup(host, { all: true });
    if (!records.length) {
      return { ok: false, error: 'Не удалось разрешить домен.' };
    }
    for (const rec of records) {
      if (isPrivateOrLocalIp(rec.address)) {
        return { ok: false, error: 'Домен указывает на локальный или приватный IP-адрес.' };
      }
    }
  } catch {
    return { ok: false, error: 'Домен недоступен (ошибка DNS).' };
  }
  return syncCheck;
}

export function maskWebhookUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    const parts = u.pathname.split('/').filter(Boolean);
    if (parts.length === 0) return `${u.origin}/`;
    const masked = parts.map((p) => (p.length > 10 ? `${p.slice(0, 4)}••••${p.slice(-3)}` : p));
    return `${u.origin}/${masked.join('/')}`;
  } catch {
    return '••••';
  }
}

export function signWebhookBody(body: string, secret: string): string {
  return crypto.createHmac('sha256', secret).update(body, 'utf8').digest('hex');
}

const EVENT_LABELS: Record<WebhookEventType, string> = {
  'user.created': 'Создан пользователь',
  'user.expired': 'Истёк срок пользователя',
  'user.over_limit': 'Превышен лимит трафика',
  'invite.redeemed': 'Активирован промокод',
  'server.down': 'Сервер недоступен',
  'server.recovered': 'Сервер восстановлен',
  'backup.created': 'Создан бэкап',
  'admin.login': 'Вход администратора',
  'panel.digest': 'Сводка состояния сети',
  'panel.test': 'Тестовое уведомление',
};

export interface DigestInput {
  brandTitle: string;
  usersTotal: number;
  usersActive: number;
  usersExpiringSoon: number;
  usersOverLimit: number;
  trafficLabel: string;
  serversTotal: number;
  serversHealthy: number;
  serversUnreachable: number;
  avgLatencyMs: number | null;
  invitesActive: number;
}

export function buildPanelDigestText(input: DigestInput): string {
  const latencyPart = input.avgLatencyMs !== null ? `${input.avgLatencyMs} мс` : '—';
  const healthPct =
    input.serversTotal > 0 ? Math.round((input.serversHealthy / input.serversTotal) * 100) : 100;
  return [
    `${input.brandTitle} — оперативная сводка`,
    `• Клиенты: ${input.usersActive} актив. из ${input.usersTotal} (истекают ≤7 дн.: ${input.usersExpiringSoon}, лимит: ${input.usersOverLimit})`,
    `• Трафик: ${input.trafficLabel}`,
    `• Узлы: ${input.serversHealthy}/${input.serversTotal} живых (${healthPct}%), недоступно: ${input.serversUnreachable}, ср. пинг: ${latencyPart}`,
    `• Активные промокоды: ${input.invitesActive}`,
  ].join('\n');
}

export function getWebhookEventLabel(event: WebhookEventType): string {
  return EVENT_LABELS[event] || event;
}

export function buildWebhookPayload(
  rule: Pick<WebhookRule, 'kind' | 'telegramChatId' | 'name'>,
  event: WebhookEventType,
  summary: string,
  details: Record<string, unknown> = {}
): string {
  const title = getWebhookEventLabel(event);
  const ts = new Date().toISOString();

  if (rule.kind === 'telegram') {
    const lines = [
      `<b>${escapeHtmlSafe(title)}</b>`,
      escapeHtmlSafe(summary),
      `<i>${escapeHtmlSafe(rule.name)} · ${escapeHtmlSafe(ts.slice(0, 19).replace('T', ' '))} UTC</i>`,
    ];
    return JSON.stringify({
      chat_id: rule.telegramChatId || undefined,
      text: lines.join('\n'),
      parse_mode: 'HTML',
      disable_web_page_preview: true,
    });
  }

  if (rule.kind === 'discord') {
    return JSON.stringify({
      embeds: [
        {
          title,
          description: summary,
          color: event.includes('down') || event.includes('expired') || event.includes('limit') ? 16216437 : 6219457,
          footer: { text: rule.name },
          timestamp: ts,
        },
      ],
    });
  }

  return JSON.stringify({
    event,
    title,
    summary,
    source: rule.name,
    timestamp: ts,
    data: details,
  });
}

export interface FilterableServerLike {
  id: string;
  country?: string;
  nodeMode?: 'managed' | 'external';
  externalProtocol?: string | null;
  latencyMs?: number | null;
  healthStatus: HealthStatus;
  tags?: string[];
}

export function applySubProfileFilter<T extends FilterableServerLike>(
  servers: T[],
  profile: Pick<
    SubProfile,
    'protocols' | 'countries' | 'maxLatencyMs' | 'sortByPing' | 'maxNodes' | 'includeTags' | 'hideUnreachable'
  >
): T[] {
  const protoSet = new Set((profile.protocols || []).map((p) => p.toLowerCase()));
  const countrySet = new Set((profile.countries || []).map((c) => c.toUpperCase()));
  const tagSet = new Set((profile.includeTags || []).map((t) => t.toLowerCase()));

  let out = servers.filter((s) => {
    if (profile.hideUnreachable && s.healthStatus === 'unreachable') return false;
    if (protoSet.size > 0) {
      const p = (s.nodeMode === 'external' ? s.externalProtocol || 'other' : 'vless-reality').toLowerCase();
      if (!protoSet.has(p)) return false;
    }
    if (countrySet.size > 0) {
      const c = (s.country || '').toUpperCase();
      if (!countrySet.has(c)) return false;
    }
    if (tagSet.size > 0) {
      const sTags = (s.tags || []).map((t) => t.toLowerCase());
      if (!sTags.some((t) => tagSet.has(t))) return false;
    }
    if (profile.maxLatencyMs && profile.maxLatencyMs > 0) {
      if (typeof s.latencyMs !== 'number' || s.latencyMs > profile.maxLatencyMs) return false;
    }
    return true;
  });

  if (profile.sortByPing) {
    out = [...out].sort((a, b) => (a.latencyMs ?? 999999) - (b.latencyMs ?? 999999));
  }
  if (profile.maxNodes && profile.maxNodes > 0) {
    out = out.slice(0, profile.maxNodes);
  }
  return out;
}

export interface PublicStatusData {
  brandTitle: string;
  logoGlyph: string;
  accentPreset: AccentPreset;
  footerText: string;
  supportUrl: string;
  maintenanceMode: boolean;
  maintenanceMessage: string;
  checkedAt: string;
  uptimePercent: number;
  totalNodes: number;
  healthyNodes: number;
  regions: Array<{
    country: string;
    total: number;
    healthy: number;
    degraded: number;
    unreachable: number;
    avgLatencyMs: number | null;
  }>;
  announcements: Array<{
    title: string;
    message: string;
    pinned: boolean;
    createdAt: string;
  }>;
}

export function renderPublicStatusPage(data: PublicStatusData): string {
  const palette = ACCENT_PALETTES[data.accentPreset] || ACCENT_PALETTES.mint;
  const safeTitle = escapeHtmlSafe(data.brandTitle || 'Xray Reality VPN');
  const safeLogo = escapeHtmlSafe((data.logoGlyph || 'V').slice(0, 2));
  const safeFooter = escapeHtmlSafe(data.footerText || 'Мониторинг узлов в реальном времени.');
  const safeSupport =
    data.supportUrl && /^https?:/i.test(data.supportUrl.trim())
      ? escapeHtmlSafe(data.supportUrl.trim())
      : '';

  const statusText = data.maintenanceMode
    ? 'Технические работы'
    : data.totalNodes === 0
      ? 'Узлы не добавлены'
      : data.healthyNodes === data.totalNodes
        ? 'Все системы работают'
        : data.healthyNodes > 0
          ? 'Частичная доступность'
          : 'Проблемы со связью';

  const regionRows = data.regions
    .map((r) => {
      const pct = r.total > 0 ? Math.round((r.healthy / r.total) * 100) : 0;
      const badge =
        r.healthy === r.total
          ? 'Работает'
          : r.healthy > 0
            ? 'Частично'
            : 'Недоступно';
      return `<div class="region">
        <div>
          <div class="reg-name">${escapeHtmlSafe(r.country)}</div>
          <div class="reg-sub">${escapeHtmlSafe(`${r.healthy} из ${r.total} узлов`)} ${r.avgLatencyMs !== null ? `· ${escapeHtmlSafe(String(r.avgLatencyMs))} мс` : ''}</div>
        </div>
        <div class="reg-right">
          <span class="chip ${r.healthy === r.total ? 'on' : ''}">${badge}</span>
          <div class="mini-bar"><i style="width:${Math.max(r.total > 0 ? 4 : 0, pct)}%"></i></div>
        </div>
      </div>`;
    })
    .join('');

  const annRows = data.announcements
    .map(
      (a) => `<div class="ann">
        <div class="ann-head">
          <span class="ann-title">${escapeHtmlSafe(a.title)}</span>
          ${a.pinned ? '<span class="chip on">Важно</span>' : ''}
        </div>
        <div class="ann-msg">${escapeHtmlSafe(a.message)}</div>
      </div>`
    )
    .join('');

  return `<!doctype html>
<html lang="ru" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <meta name="theme-color" content="#0C0F13" />
  <title>${safeTitle} — Статус сети</title>
  <style>
    :root {
      --accent: ${palette.accent};
      --accent-ink: ${palette.ink};
      --orb: ${palette.orb};
      --ink: #EEF2F6;
      --ink-2: rgba(238,242,246,.64);
      --bg: #0C0F13;
      --glass: rgba(255,255,255,.08);
      --glass-strong: rgba(255,255,255,.14);
      --edge: rgba(255,255,255,.18);
      --shadow: 0 20px 50px rgba(0,0,0,.45);
    }
    html[data-theme="light"] {
      --ink: #0E1419;
      --ink-2: rgba(14,20,25,.64);
      --bg: #E7ECF1;
      --glass: rgba(255,255,255,.64);
      --glass-strong: rgba(255,255,255,.84);
      --edge: rgba(255,255,255,.88);
      --shadow: 0 18px 40px rgba(40,60,80,.14);
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif;
      background: var(--bg); color: var(--ink); min-height: 100dvh;
      padding: 24px 16px 48px; -webkit-font-smoothing: antialiased;
    }
    body::before, body::after {
      content: ""; position: fixed; width: 420px; height: 420px; border-radius: 50%;
      filter: blur(72px); z-index: -1; pointer-events: none; background: var(--orb);
    }
    body::before { top: -150px; left: -120px; }
    body::after { bottom: -170px; right: -120px; }
    .wrap { max-width: 680px; margin: 0 auto; display: grid; gap: 14px; }
    .glass {
      background: var(--glass); backdrop-filter: blur(28px) saturate(180%);
      -webkit-backdrop-filter: blur(28px) saturate(180%);
      border: 1px solid var(--edge); border-radius: 26px; padding: 20px; box-shadow: var(--shadow);
    }
    .head { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
    .brand { display: flex; align-items: center; gap: 12px; }
    .logo {
      width: 44px; height: 44px; border-radius: 15px; display: grid; place-items: center;
      background: var(--accent); color: var(--accent-ink); font-weight: 800; font-size: 20px;
    }
    h1 { font-size: 20px; font-weight: 750; letter-spacing: -.02em; }
    .sub { font-size: 13px; color: var(--ink-2); margin-top: 2px; }
    .hero-pct { font-size: 36px; font-weight: 800; letter-spacing: -.03em; margin-top: 8px; font-variant-numeric: tabular-nums; }
    .chip {
      display: inline-flex; align-items: center; font-size: 12px; padding: 5px 11px; border-radius: 99px;
      border: 1px solid var(--edge); background: var(--glass-strong); color: var(--ink-2); cursor: pointer;
    }
    .chip.on { background: var(--accent); color: var(--accent-ink); border-color: transparent; font-weight: 700; }
    .maint {
      border-color: rgba(251,191,36,.45); background: rgba(251,191,36,.12);
      font-size: 13px; line-height: 1.5;
    }
    .region { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 12px 0; }
    .region + .region { border-top: 1px solid rgba(255,255,255,.08); }
    .reg-name { font-size: 15px; font-weight: 650; }
    .reg-sub { font-size: 12px; color: var(--ink-2); margin-top: 2px; }
    .reg-right { display: grid; justify-items: end; gap: 6px; min-width: 110px; }
    .mini-bar { width: 96px; height: 6px; border-radius: 99px; background: rgba(255,255,255,.12); overflow: hidden; }
    .mini-bar > i { display: block; height: 100%; background: var(--accent); border-radius: 99px; }
    .ann { padding: 12px 0; }
    .ann + .ann { border-top: 1px solid rgba(255,255,255,.08); }
    .ann-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
    .ann-title { font-size: 14px; font-weight: 700; }
    .ann-msg { font-size: 13px; color: var(--ink-2); margin-top: 4px; line-height: 1.45; }
    .foot { text-align: center; font-size: 12px; color: var(--ink-2); padding-top: 6px; }
    .foot a { color: var(--accent); text-decoration: none; font-weight: 600; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="glass">
      <div class="head">
        <div class="brand">
          <div class="logo">${safeLogo}</div>
          <div>
            <h1>${safeTitle}</h1>
            <div class="sub">${escapeHtmlSafe(statusText)}</div>
          </div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap">
          <button type="button" class="chip" onclick="toggleAutoRefresh()" id="auto-btn">Авто: 60с</button>
          <button type="button" class="chip" onclick="toggleTheme()" id="theme-btn">Светлая</button>
        </div>
      </div>
      <div class="hero-pct">${escapeHtmlSafe(String(data.uptimePercent))}%</div>
      <div class="sub">Доступно узлов: ${escapeHtmlSafe(`${data.healthyNodes} из ${data.totalNodes}`)} · обновлено ${escapeHtmlSafe(new Date(data.checkedAt).toLocaleString('ru-RU'))}</div>
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-top:12px">
        <img src="/api/public/badge.svg" alt="Статус" style="height:22px;border-radius:6px" />
        <a class="chip" href="/api/public/status" target="_blank" rel="noopener noreferrer" style="text-decoration:none">JSON API</a>
      </div>
    </div>

    ${
      data.maintenanceMode
        ? `<div class="glass maint"><strong>Ведутся технические работы</strong><div style="margin-top:4px">${escapeHtmlSafe(data.maintenanceMessage || 'Скоро всё вернётся в штатный режим.')}</div></div>`
        : ''
    }

    ${
      data.announcements.length > 0
        ? `<div class="glass"><div style="font-size:15px;font-weight:700;margin-bottom:4px">Объявления</div>${annRows}</div>`
        : ''
    }

    <div class="glass">
      <div style="font-size:15px;font-weight:700;margin-bottom:6px">Статус по регионам</div>
      ${regionRows || '<div class="sub">Активные регионы пока не добавлены.</div>'}
    </div>

    <div class="foot">
      ${safeFooter}${safeSupport ? ` · <a href="${safeSupport}" target="_blank" rel="noopener noreferrer">Поддержка</a>` : ''}
    </div>
  </div>
  <script>
    function toggleTheme() {
      var next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', next);
      document.getElementById('theme-btn').textContent = next === 'light' ? 'Тёмная' : 'Светлая';
    }
    var autoOn = true;
    var leftSec = 60;
    try { autoOn = localStorage.getItem('status-auto-refresh') !== '0'; } catch (e) {}
    function paintAuto() {
      var btn = document.getElementById('auto-btn');
      if (!btn) return;
      btn.textContent = autoOn ? ('Авто: ' + leftSec + 'с') : 'Авто: выкл';
      btn.classList.toggle('on', autoOn);
    }
    function toggleAutoRefresh() {
      autoOn = !autoOn;
      leftSec = 60;
      try { localStorage.setItem('status-auto-refresh', autoOn ? '1' : '0'); } catch (e) {}
      paintAuto();
    }
    paintAuto();
    setInterval(function() {
      if (!autoOn) return;
      leftSec -= 1;
      if (leftSec <= 0) { window.location.reload(); return; }
      paintAuto();
    }, 1000);
  </script>
</body>
</html>`;
}

export function renderStatusBadgeSvg(params: {
  label: string;
  value: string;
  accentPreset: AccentPreset;
  maintenanceMode?: boolean;
  tone?: 'ok' | 'warn' | 'bad';
}): string {
  const palette = ACCENT_PALETTES[params.accentPreset] || ACCENT_PALETTES.mint;
  const safeLabel = escapeHtmlSafe((params.label || 'VPN').slice(0, 24));
  const safeValue = escapeHtmlSafe((params.value || 'online').slice(0, 32));
  const valueBg = params.maintenanceMode || params.tone === 'warn'
    ? '#F59E0B'
    : params.tone === 'bad'
      ? '#EF4444'
      : palette.accent;
  const valueInk = params.maintenanceMode || params.tone === 'warn' || params.tone === 'bad'
    ? '#111827'
    : palette.ink;

  const labelW = Math.max(46, safeLabel.length * 7.4 + 18);
  const valueW = Math.max(58, safeValue.length * 7.1 + 18);
  const totalW = Math.round(labelW + valueW);

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="24" role="img" aria-label="${safeLabel}: ${safeValue}">
  <title>${safeLabel}: ${safeValue}</title>
  <rect width="${totalW}" height="24" rx="7" fill="#0C0F13"/>
  <rect x="${Math.round(labelW)}" width="${Math.round(valueW)}" height="24" rx="7" fill="${valueBg}"/>
  <rect x="${Math.round(labelW)}" width="7" height="24" fill="${valueBg}"/>
  <g font-family="-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif" font-size="11.5" font-weight="700" text-anchor="middle">
    <text x="${Math.round(labelW / 2)}" y="16" fill="#EEF2F6">${safeLabel}</text>
    <text x="${Math.round(labelW + valueW / 2)}" y="16" fill="${valueInk}">${safeValue}</text>
  </g>
</svg>`;
}
