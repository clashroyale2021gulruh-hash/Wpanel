import dns from 'node:dns/promises';
import net from 'node:net';
import crypto from 'node:crypto';
import { parseManyNodeUris, type ParsedNodeUri } from './nodeUriParser.ts';

export interface FetchedSubscriptionResult {
  nodes: ParsedNodeUri[];
  totalLines: number;
  duplicatesRemoved: number;
  parseErrors: number;
  error?: string;
}

const MAX_RESPONSE_BYTES = 1024 * 1024; // 1 MB safety cap
const FETCH_TIMEOUT_MS = 8000;
const MAX_NODES_PER_SOURCE = 250;

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true; // link-local & cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isPrivateOrReservedIp(ip: string): boolean {
  const clean = ip.trim().toLowerCase();
  if (net.isIPv4(clean)) return isPrivateOrReservedIpv4(clean);
  if (net.isIPv6(clean)) {
    if (clean === '::1' || clean === '::') return true;
    if (clean.startsWith('fc') || clean.startsWith('fd')) return true; // ULA
    if (clean.startsWith('fe80:')) return true; // link-local
    if (clean.startsWith('::ffff:')) {
      return isPrivateOrReservedIpv4(clean.slice('::ffff:'.length));
    }
    return false;
  }
  return true;
}

export async function validateSubscriptionUrl(rawUrl: string): Promise<{ ok: true; url: URL } | { ok: false; error: string }> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    return { ok: false, error: 'Некорректный URL подписки.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Разрешены только http:// и https:// ссылки.' };
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    return { ok: false, error: 'Локальные адреса запрещены.' };
  }

  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      return { ok: false, error: 'Приватные и системные IP-адреса запрещены.' };
    }
    return { ok: true, url: parsed };
  }

  try {
    const records = await dns.lookup(host, { all: true });
    if (!records.length) {
      return { ok: false, error: 'Не удалось разрешить домен подписки.' };
    }
    for (const rec of records) {
      if (isPrivateOrReservedIp(rec.address)) {
        return { ok: false, error: 'Домен указывает на приватный или запрещённый IP-адрес.' };
      }
    }
  } catch {
    return { ok: false, error: 'Домен подписки недоступен (ошибка DNS).' };
  }

  return { ok: true, url: parsed };
}

export function decodeSubscriptionBody(rawBody: string): string {
  const trimmed = rawBody.trim();
  if (!trimmed) return '';

  // Already contains known proxy URI schemes
  if (/(?:^|\n)\s*(?:ss|vless|vmess|trojan|hysteria2|hy2|tuic|wireguard|wg|socks5?|https?):\/\//i.test(trimmed)) {
    return trimmed;
  }

  // Try decoding base64 subscription payload
  const compact = trimmed.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  if (/^[A-Za-z0-9+/=]+$/.test(compact) && compact.length >= 16) {
    const padded = compact.length % 4 === 0 ? compact : compact + '='.repeat(4 - (compact.length % 4));
    const decoded = Buffer.from(padded, 'base64').toString('utf8').trim();
    if (/(?:ss|vless|vmess|trojan|hysteria2|hy2|tuic|wireguard|wg|socks5?|https?):\/\//i.test(decoded)) {
      return decoded;
    }
  }

  return trimmed;
}

export function computeNodeFingerprint(node: ParsedNodeUri): string {
  const cred = node.uuid || node.password || node.username || '';
  const payload = `${node.protocol}|${node.host.toLowerCase()}|${node.port}|${node.cipher || ''}|${cred}`;
  return crypto.createHash('sha256').update(payload).digest('hex').slice(0, 20);
}

export function deduplicateNodes(nodes: ParsedNodeUri[]): { unique: ParsedNodeUri[]; duplicatesRemoved: number } {
  const seen = new Set<string>();
  const unique: ParsedNodeUri[] = [];
  let duplicatesRemoved = 0;

  for (const node of nodes) {
    const fp = computeNodeFingerprint(node);
    if (seen.has(fp)) {
      duplicatesRemoved++;
      continue;
    }
    seen.add(fp);
    unique.push(node);
    if (unique.length >= MAX_NODES_PER_SOURCE) break;
  }

  return { unique, duplicatesRemoved };
}

export async function fetchAndParseSubscriptionUrl(rawUrl: string): Promise<FetchedSubscriptionResult> {
  const check = await validateSubscriptionUrl(rawUrl);
  if (!check.ok) {
    return { nodes: [], totalLines: 0, duplicatesRemoved: 0, parseErrors: 0, error: check.error };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);

  try {
    let currentUrl = check.url.toString();
    let res: Response | null = null;

    // Manually follow up to 3 redirects, re-checking SSRF on each hop
    for (let hop = 0; hop <= 3; hop++) {
      res = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          'User-Agent': 'Happ/1.0 (VPN Panel Aggregator)',
          Accept: 'text/plain,*/*',
        },
      });
      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get('location');
        if (!loc || hop === 3) {
          return { nodes: [], totalLines: 0, duplicatesRemoved: 0, parseErrors: 0, error: 'Слишком много перенаправлений при загрузке подписки.' };
        }
        const nextUrl = new URL(loc, currentUrl).toString();
        const hopCheck = await validateSubscriptionUrl(nextUrl);
        if (!hopCheck.ok) {
          return { nodes: [], totalLines: 0, duplicatesRemoved: 0, parseErrors: 0, error: hopCheck.error };
        }
        currentUrl = hopCheck.url.toString();
        continue;
      }
      break;
    }

    if (!res || !res.ok) {
      return {
        nodes: [],
        totalLines: 0,
        duplicatesRemoved: 0,
        parseErrors: 0,
        error: `Сервер подписки вернул HTTP ${res?.status ?? 'ошибка'}.`,
      };
    }

    const lenHeader = Number(res.headers.get('content-length') || '0');
    if (lenHeader > MAX_RESPONSE_BYTES) {
      return { nodes: [], totalLines: 0, duplicatesRemoved: 0, parseErrors: 0, error: 'Файл подписки слишком большой (макс. 1 МБ).' };
    }

    const buf = await res.arrayBuffer();
    if (buf.byteLength > MAX_RESPONSE_BYTES) {
      return { nodes: [], totalLines: 0, duplicatesRemoved: 0, parseErrors: 0, error: 'Файл подписки слишком большой (макс. 1 МБ).' };
    }

    const rawBody = Buffer.from(buf).toString('utf8');
    const decodedText = decodeSubscriptionBody(rawBody);
    const lines = decodedText.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#') && !l.trim().startsWith('//'));
    const { parsed, errors } = parseManyNodeUris(decodedText);
    const { unique, duplicatesRemoved } = deduplicateNodes(parsed);

    if (unique.length === 0) {
      return {
        nodes: [],
        totalLines: lines.length,
        duplicatesRemoved,
        parseErrors: errors.length,
        error: 'По ссылке не найдено ни одного поддерживаемого узла.',
      };
    }

    return {
      nodes: unique,
      totalLines: lines.length,
      duplicatesRemoved,
      parseErrors: errors.length,
    };
  } catch (err) {
    const msg =
      err instanceof Error && err.name === 'AbortError'
        ? 'Таймаут загрузки подписки (8 сек).'
        : err instanceof Error
          ? err.message
          : 'Не удалось загрузить подписку.';
    return { nodes: [], totalLines: 0, duplicatesRemoved: 0, parseErrors: 0, error: msg };
  } finally {
    clearTimeout(timer);
  }
}
