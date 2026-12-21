export type ExternalProtocol =
  | 'vless-reality'
  | 'vmess'
  | 'trojan'
  | 'shadowsocks'
  | 'hysteria2'
  | 'tuic'
  | 'wireguard'
  | 'socks'
  | 'http';

export type NodeScheme =
  | 'ss'
  | 'vless'
  | 'vmess'
  | 'trojan'
  | 'hysteria2'
  | 'tuic'
  | 'wireguard'
  | 'socks'
  | 'http';

export interface ParsedNodeUri {
  raw: string;
  scheme: NodeScheme;
  protocol: ExternalProtocol;
  name: string;
  countryCode: string;
  host: string;
  port: number;
  // Protocol-specific details (kept encrypted server-side)
  cipher?: string;
  password?: string;
  uuid?: string;
  username?: string;
  security?: string;
  network?: string;
  sni?: string;
  hostHeader?: string;
  path?: string;
  serviceName?: string;
  publicKey?: string;
  shortId?: string;
  fingerprint?: string;
  flow?: string;
  alpn?: string;
  allowInsecure?: boolean;
  tls?: boolean;
  // Shadowsocks plugin
  plugin?: string;
  // WireGuard
  address?: string;
  dns?: string;
  mtu?: number;
  reserved?: string;
  presharedKey?: string;
  // TUIC
  congestionControl?: string;
  udpRelayMode?: string;
  // Hysteria2
  obfs?: string;
  obfsPassword?: string;
  // VMess JSON extra
  aid?: number;
  vmessJson?: Record<string, unknown>;
  // Extra query params
  params?: Record<string, string>;
}

export interface BatchParseResult {
  parsed: ParsedNodeUri[];
  errors: Array<{ line: number; input: string; error: string }>;
}

const VALID_HOST_RE = /^(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?)$/;
const COUNTRY_CODE_RE = /(?:^|[\s|()[\]{}.,:;/_-])([A-Z]{2})(?:$|[\s|()[\]{}.,:;/_-])/;

function safeDecodeURIComponent(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function decodeBase64Flexible(input: string): string {
  const cleaned = input.trim().replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/');
  const padded = cleaned.length % 4 === 0 ? cleaned : cleaned + '='.repeat(4 - (cleaned.length % 4));
  return Buffer.from(padded, 'base64').toString('utf8');
}

function isProbablyBase64(value: string): boolean {
  if (!value || value.length < 4) return false;
  return /^[A-Za-z0-9+/=_-]+$/.test(value);
}

function encodeBase64Std(value: string): string {
  return Buffer.from(value, 'utf8').toString('base64');
}

function encodeBase64Url(value: string): string {
  return Buffer.from(value, 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function extractCountryFromRemark(remark: string): string {
  if (!remark) return 'UN';

  // Regional indicator symbol pairs (e.g. 🇺🇸 = U+1F1FA U+1F1F8 -> "US")
  const chars = Array.from(remark);
  for (let i = 0; i < chars.length - 1; i++) {
    const c1 = chars[i].codePointAt(0);
    const c2 = chars[i + 1].codePointAt(0);
    if (
      c1 !== undefined &&
      c2 !== undefined &&
      c1 >= 0x1f1e6 &&
      c1 <= 0x1f1ff &&
      c2 >= 0x1f1e6 &&
      c2 <= 0x1f1ff
    ) {
      const a = String.fromCharCode(65 + (c1 - 0x1f1e6));
      const b = String.fromCharCode(65 + (c2 - 0x1f1e6));
      return `${a}${b}`;
    }
  }

  // Known country names in Russian/English
  const lower = remark.toLowerCase();
  const map: Array<[string, string]> = [
    ['united states', 'US'],
    ['usa', 'US'],
    ['сша', 'US'],
    ['америк', 'US'],
    ['germany', 'DE'],
    ['герман', 'DE'],
    ['frankfurt', 'DE'],
    ['netherlands', 'NL'],
    ['нидерланд', 'NL'],
    ['голлан', 'NL'],
    ['amsterdam', 'NL'],
    ['finland', 'FI'],
    ['финлянд', 'FI'],
    ['helsinki', 'FI'],
    ['sweden', 'SE'],
    ['швеци', 'SE'],
    ['stockholm', 'SE'],
    ['france', 'FR'],
    ['франц', 'FR'],
    ['paris', 'FR'],
    ['united kingdom', 'GB'],
    ['england', 'GB'],
    ['великобрит', 'GB'],
    ['london', 'GB'],
    ['poland', 'PL'],
    ['польш', 'PL'],
    ['warsaw', 'PL'],
    ['turkey', 'TR'],
    ['турци', 'TR'],
    ['istanbul', 'TR'],
    ['kazakhstan', 'KZ'],
    ['казахст', 'KZ'],
    ['russia', 'RU'],
    ['росси', 'RU'],
    ['moscow', 'RU'],
    ['japan', 'JP'],
    ['япон', 'JP'],
    ['tokyo', 'JP'],
    ['singapore', 'SG'],
    ['сингапур', 'SG'],
    ['canada', 'CA'],
    ['канад', 'CA'],
    ['switzerland', 'CH'],
    ['швейцар', 'CH'],
    ['austria', 'AT'],
    ['австри', 'AT'],
    ['estonia', 'EE'],
    ['эстони', 'EE'],
    ['latvia', 'LV'],
    ['латви', 'LV'],
    ['lithuania', 'LT'],
    ['литв', 'LT'],
    ['ukraine', 'UA'],
    ['украин', 'UA'],
    ['spain', 'ES'],
    ['испан', 'ES'],
    ['italy', 'IT'],
    ['итал', 'IT'],
    ['hong kong', 'HK'],
    ['гонконг', 'HK'],
    ['korea', 'KR'],
    ['коре', 'KR'],
    ['india', 'IN'],
    ['инди', 'IN'],
    ['brazil', 'BR'],
    ['бразил', 'BR'],
    ['australia', 'AU'],
    ['австрал', 'AU'],
    ['uae', 'AE'],
    ['dubai', 'AE'],
    ['оаэ', 'AE'],
    ['ireland', 'IE'],
    ['ирланд', 'IE'],
    ['norway', 'NO'],
    ['норвег', 'NO'],
    ['denmark', 'DK'],
    ['дани', 'DK'],
    ['czech', 'CZ'],
    ['чехи', 'CZ'],
    ['romania', 'RO'],
    ['румын', 'RO'],
    ['bulgaria', 'BG'],
    ['болгар', 'BG'],
    ['moldova', 'MD'],
    ['молдов', 'MD'],
    ['georgia', 'GE'],
    ['грузи', 'GE'],
    ['armenia', 'AM'],
    ['армени', 'AM'],
    ['israel', 'IL'],
    ['израил', 'IL'],
  ];
  for (const [needle, code] of map) {
    if (lower.includes(needle)) return code;
  }

  // Exact 2-letter uppercase token (skip common non-country tokens)
  const ignored = new Set(['SS', 'WS', 'GR', 'PC', 'IP', 'V2', 'V4', 'V5', 'V6', 'WG', 'H2', 'TX', 'RX', 'OK', 'ON', 'ID', 'NO']);
  const match = remark.match(COUNTRY_CODE_RE);
  if (match && match[1] && !ignored.has(match[1])) {
    return match[1];
  }

  return 'UN';
}

function splitFragment(input: string): { body: string; fragment: string } {
  const idx = input.indexOf('#');
  if (idx === -1) return { body: input, fragment: '' };
  return {
    body: input.slice(0, idx),
    fragment: safeDecodeURIComponent(input.slice(idx + 1)).trim(),
  };
}

function splitQuery(input: string): { body: string; params: Record<string, string> } {
  const idx = input.indexOf('?');
  if (idx === -1) return { body: input, params: {} };
  const params: Record<string, string> = {};
  const qs = input.slice(idx + 1);
  for (const part of qs.split('&')) {
    if (!part) continue;
    const eq = part.indexOf('=');
    if (eq === -1) {
      params[safeDecodeURIComponent(part)] = '';
    } else {
      params[safeDecodeURIComponent(part.slice(0, eq))] = safeDecodeURIComponent(part.slice(eq + 1));
    }
  }
  return { body: input.slice(0, idx), params };
}

function parseHostPort(hostPort: string, defaultPort?: number): { host: string; port: number } | null {
  const trimmed = hostPort.trim().replace(/\/+$/, '');
  if (!trimmed) return null;

  let host = '';
  let portStr = '';

  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx === -1) return null;
    host = trimmed.slice(1, closeIdx);
    const rest = trimmed.slice(closeIdx + 1);
    if (rest.startsWith(':')) {
      portStr = rest.slice(1);
    } else if (rest.length > 0) {
      return null;
    }
  } else {
    const lastColon = trimmed.lastIndexOf(':');
    if (lastColon === -1) {
      host = trimmed;
    } else {
      host = trimmed.slice(0, lastColon);
      portStr = trimmed.slice(lastColon + 1);
    }
  }

  host = host.trim();
  if (!host || !VALID_HOST_RE.test(host) && !host.includes(':')) return null;

  let port = defaultPort ?? 0;
  if (portStr) {
    if (!/^\d+$/.test(portStr)) return null;
    port = Number(portStr);
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;

  return { host, port };
}

function formatHostForUri(host: string): string {
  return host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
}

const KNOWN_SS_CIPHERS = new Set([
  'aes-128-gcm',
  'aes-192-gcm',
  'aes-256-gcm',
  'chacha20-ietf-poly1305',
  'chacha20-poly1305',
  'xchacha20-ietf-poly1305',
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
  'aes-128-cfb',
  'aes-192-cfb',
  'aes-256-cfb',
  'aes-128-ctr',
  'aes-192-ctr',
  'aes-256-ctr',
  'rc4-md5',
  'none',
]);

function normalizeSsCipher(cipher: string): string {
  const c = cipher.trim().toLowerCase();
  if (c === 'chacha20-poly1305') return 'chacha20-ietf-poly1305';
  return c;
}

function parseShadowsocksUri(raw: string): ParsedNodeUri | { error: string } {
  const { body: withoutHash, fragment } = splitFragment(raw.slice('ss://'.length));
  const { body, params } = splitQuery(withoutHash);

  let userinfo = '';
  let hostPort = '';

  const atIdx = body.lastIndexOf('@');
  if (atIdx !== -1) {
    userinfo = body.slice(0, atIdx);
    hostPort = body.slice(atIdx + 1);
  } else {
    // Legacy format: ss://base64(method:password@host:port)
    if (!isProbablyBase64(body)) {
      return { error: 'Некорректная ссылка ss://: отсутствует @host:port' };
    }
    const decoded = decodeBase64Flexible(body);
    const decodedAt = decoded.lastIndexOf('@');
    if (decodedAt === -1) {
      return { error: 'Некорректная ссылка ss:// (legacy base64)' };
    }
    userinfo = decoded.slice(0, decodedAt);
    hostPort = decoded.slice(decodedAt + 1);
  }

  // Strip trailing slash in hostPort (common with /?plugin=...)
  const cleanHostPort = hostPort.replace(/\/+$/, '');
  const hp = parseHostPort(cleanHostPort);
  if (!hp) {
    return { error: 'Некорректный адрес или порт в ссылке ss://' };
  }

  let cipher = '';
  let password = '';

  const rawUserinfo = safeDecodeURIComponent(userinfo);
  const directColon = rawUserinfo.indexOf(':');

  if (directColon !== -1 && KNOWN_SS_CIPHERS.has(rawUserinfo.slice(0, directColon).trim().toLowerCase())) {
    // SIP002 plaintext: method:password@host:port (preserves + and = inside password!)
    cipher = rawUserinfo.slice(0, directColon).trim().toLowerCase();
    password = rawUserinfo.slice(directColon + 1);
  } else if (isProbablyBase64(userinfo)) {
    const decodedUser = decodeBase64Flexible(userinfo);
    const decodedColon = decodedUser.indexOf(':');
    if (decodedColon !== -1) {
      cipher = decodedUser.slice(0, decodedColon).trim().toLowerCase();
      password = decodedUser.slice(decodedColon + 1);
    }
  }

  if (!cipher && directColon !== -1) {
    cipher = rawUserinfo.slice(0, directColon).trim().toLowerCase();
    password = rawUserinfo.slice(directColon + 1);
  }

  if (!cipher || !password) {
    return { error: 'Не удалось извлечь шифр и пароль из ссылки ss://' };
  }

  const name = fragment || `SS ${hp.host}:${hp.port}`;
  const countryCode = extractCountryFromRemark(name);

  return {
    raw,
    scheme: 'ss',
    protocol: 'shadowsocks',
    name,
    countryCode,
    host: hp.host,
    port: hp.port,
    cipher,
    password,
    plugin: params.plugin || undefined,
    params: Object.keys(params).length ? params : undefined,
  };
}

function parseVlessUri(raw: string): ParsedNodeUri | { error: string } {
  const { body: withoutHash, fragment } = splitFragment(raw.slice('vless://'.length));
  const { body, params } = splitQuery(withoutHash);
  const atIdx = body.lastIndexOf('@');
  if (atIdx === -1) return { error: 'Некорректная ссылка vless://: отсутствует @host:port' };

  const uuid = safeDecodeURIComponent(body.slice(0, atIdx)).trim();
  const hp = parseHostPort(body.slice(atIdx + 1));
  if (!uuid) return { error: 'Отсутствует UUID в ссылке vless://' };
  if (!hp) return { error: 'Некорректный адрес или порт в ссылке vless://' };

  const security = (params.security || 'none').toLowerCase();
  const network = (params.type || 'tcp').toLowerCase();
  const name = fragment || `VLESS ${hp.host}:${hp.port}`;

  return {
    raw,
    scheme: 'vless',
    protocol: 'vless-reality',
    name,
    countryCode: extractCountryFromRemark(name),
    host: hp.host,
    port: hp.port,
    uuid,
    security,
    network,
    sni: params.sni || params.servername || undefined,
    hostHeader: params.host || undefined,
    path: params.path || undefined,
    serviceName: params.serviceName || undefined,
    publicKey: params.pbk || undefined,
    shortId: params.sid || undefined,
    fingerprint: params.fp || undefined,
    flow: params.flow || undefined,
    alpn: params.alpn || undefined,
    allowInsecure: params.allowInsecure === '1' || params.allowInsecure === 'true' || params.insecure === '1',
    params: Object.keys(params).length ? params : undefined,
  };
}

function parseVmessUri(raw: string): ParsedNodeUri | { error: string } {
  const b64 = raw.slice('vmess://'.length).trim();
  if (!b64) return { error: 'Пустая ссылка vmess://' };

  let obj: Record<string, unknown>;
  try {
    obj = JSON.parse(decodeBase64Flexible(b64));
  } catch {
    return { error: 'Некорректный JSON в ссылке vmess://' };
  }

  const host = String(obj.add || '').trim();
  const port = Number(obj.port);
  const uuid = String(obj.id || '').trim();
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535 || !uuid) {
    return { error: 'В ссылке vmess:// отсутствуют обязательные поля add/port/id' };
  }

  const name = String(obj.ps || `VMess ${host}:${port}`).trim();
  const tls = String(obj.tls || '').toLowerCase() === 'tls';
  return {
    raw,
    scheme: 'vmess',
    protocol: 'vmess',
    name,
    countryCode: extractCountryFromRemark(name),
    host,
    port,
    uuid,
    cipher: String(obj.scy || 'auto'),
    aid: Number(obj.aid || 0) || 0,
    network: String(obj.net || 'tcp').toLowerCase(),
    tls,
    security: tls ? 'tls' : 'none',
    sni: String(obj.sni || '') || undefined,
    hostHeader: String(obj.host || '') || undefined,
    path: String(obj.path || '') || undefined,
    fingerprint: String(obj.fp || '') || undefined,
    alpn: String(obj.alpn || '') || undefined,
    vmessJson: obj,
  };
}

function parseTrojanUri(raw: string): ParsedNodeUri | { error: string } {
  const { body: withoutHash, fragment } = splitFragment(raw.slice('trojan://'.length));
  const { body, params } = splitQuery(withoutHash);
  const atIdx = body.lastIndexOf('@');
  if (atIdx === -1) return { error: 'Некорректная ссылка trojan://' };

  const password = safeDecodeURIComponent(body.slice(0, atIdx));
  const hp = parseHostPort(body.slice(atIdx + 1), 443);
  if (!password || !hp) return { error: 'Некорректный пароль, адрес или порт в ссылке trojan://' };

  const name = fragment || `Trojan ${hp.host}:${hp.port}`;
  return {
    raw,
    scheme: 'trojan',
    protocol: 'trojan',
    name,
    countryCode: extractCountryFromRemark(name),
    host: hp.host,
    port: hp.port,
    password,
    security: (params.security || 'tls').toLowerCase(),
    network: (params.type || 'tcp').toLowerCase(),
    sni: params.sni || params.peer || hp.host,
    hostHeader: params.host || undefined,
    path: params.path || undefined,
    serviceName: params.serviceName || undefined,
    fingerprint: params.fp || undefined,
    alpn: params.alpn || undefined,
    allowInsecure: params.allowInsecure === '1' || params.allowInsecure === 'true' || params.insecure === '1',
    params: Object.keys(params).length ? params : undefined,
  };
}

function parseHysteria2Uri(raw: string, schemePrefix: string): ParsedNodeUri | { error: string } {
  const { body: withoutHash, fragment } = splitFragment(raw.slice(schemePrefix.length));
  const { body, params } = splitQuery(withoutHash);
  const atIdx = body.lastIndexOf('@');
  if (atIdx === -1) return { error: 'Некорректная ссылка hysteria2://' };

  const password = safeDecodeURIComponent(body.slice(0, atIdx));
  const hp = parseHostPort(body.slice(atIdx + 1), 443);
  if (!password || !hp) return { error: 'Некорректный пароль, адрес или порт в ссылке hysteria2://' };

  const name = fragment || `Hysteria2 ${hp.host}:${hp.port}`;
  return {
    raw,
    scheme: 'hysteria2',
    protocol: 'hysteria2',
    name,
    countryCode: extractCountryFromRemark(name),
    host: hp.host,
    port: hp.port,
    password,
    sni: params.sni || hp.host,
    alpn: params.alpn || undefined,
    obfs: params.obfs || undefined,
    obfsPassword: params['obfs-password'] || undefined,
    allowInsecure: params.insecure === '1' || params.insecure === 'true' || params.allowInsecure === '1',
    params: Object.keys(params).length ? params : undefined,
  };
}

function parseTuicUri(raw: string): ParsedNodeUri | { error: string } {
  const { body: withoutHash, fragment } = splitFragment(raw.slice('tuic://'.length));
  const { body, params } = splitQuery(withoutHash);
  const atIdx = body.lastIndexOf('@');
  if (atIdx === -1) return { error: 'Некорректная ссылка tuic://' };

  const auth = safeDecodeURIComponent(body.slice(0, atIdx));
  const colonIdx = auth.indexOf(':');
  const uuid = (colonIdx === -1 ? auth : auth.slice(0, colonIdx)).trim();
  const password = colonIdx === -1 ? '' : auth.slice(colonIdx + 1);
  const hp = parseHostPort(body.slice(atIdx + 1), 443);
  if (!uuid || !hp) return { error: 'Некорректный UUID, адрес или порт в ссылке tuic://' };

  const name = fragment || `TUIC ${hp.host}:${hp.port}`;
  return {
    raw,
    scheme: 'tuic',
    protocol: 'tuic',
    name,
    countryCode: extractCountryFromRemark(name),
    host: hp.host,
    port: hp.port,
    uuid,
    password,
    sni: params.sni || hp.host,
    alpn: params.alpn || 'h3',
    congestionControl: params.congestion_control || 'bbr',
    udpRelayMode: params.udp_relay_mode || 'native',
    allowInsecure: params.allow_insecure === '1' || params.allowInsecure === '1' || params.insecure === '1',
    params: Object.keys(params).length ? params : undefined,
  };
}

function parseWireguardUri(raw: string, prefix: string): ParsedNodeUri | { error: string } {
  const { body: withoutHash, fragment } = splitFragment(raw.slice(prefix.length));
  const { body, params } = splitQuery(withoutHash);
  const atIdx = body.lastIndexOf('@');
  if (atIdx === -1) return { error: 'Некорректная ссылка wireguard://' };

  const privateKey = safeDecodeURIComponent(body.slice(0, atIdx)).trim();
  const hp = parseHostPort(body.slice(atIdx + 1), 51820);
  if (!privateKey || !hp) return { error: 'Некорректный ключ, адрес или порт в ссылке wireguard://' };

  const name = fragment || `WireGuard ${hp.host}:${hp.port}`;
  return {
    raw,
    scheme: 'wireguard',
    protocol: 'wireguard',
    name,
    countryCode: extractCountryFromRemark(name),
    host: hp.host,
    port: hp.port,
    password: privateKey,
    publicKey: params.publickey || params.publicKey || undefined,
    presharedKey: params.presharedkey || params.presharedKey || undefined,
    address: params.address || '10.66.66.2/32',
    dns: params.dns || '1.1.1.1',
    mtu: params.mtu ? Number(params.mtu) || 1280 : 1280,
    reserved: params.reserved || undefined,
    params: Object.keys(params).length ? params : undefined,
  };
}

function parseProxyUri(raw: string, scheme: 'socks' | 'http', prefix: string, defaultPort: number, tls: boolean): ParsedNodeUri | { error: string } {
  const { body: withoutHash, fragment } = splitFragment(raw.slice(prefix.length));
  const { body, params } = splitQuery(withoutHash);

  let username = '';
  let password = '';
  let hostPort = body;

  const atIdx = body.lastIndexOf('@');
  if (atIdx !== -1) {
    const authRaw = body.slice(0, atIdx);
    hostPort = body.slice(atIdx + 1);
    const decodedAuth = safeDecodeURIComponent(authRaw);
    if (decodedAuth.includes(':')) {
      const ci = decodedAuth.indexOf(':');
      username = decodedAuth.slice(0, ci);
      password = decodedAuth.slice(ci + 1);
    } else if (isProbablyBase64(authRaw)) {
      const b64Auth = decodeBase64Flexible(authRaw);
      const ci = b64Auth.indexOf(':');
      if (ci !== -1) {
        username = b64Auth.slice(0, ci);
        password = b64Auth.slice(ci + 1);
      } else {
        username = decodedAuth;
      }
    } else {
      username = decodedAuth;
    }
  }

  const hp = parseHostPort(hostPort, defaultPort);
  if (!hp) return { error: `Некорректный адрес или порт в ссылке ${prefix}` };

  const label = scheme === 'socks' ? 'SOCKS5' : tls ? 'HTTPS' : 'HTTP';
  const name = fragment || `${label} ${hp.host}:${hp.port}`;

  return {
    raw,
    scheme,
    protocol: scheme,
    name,
    countryCode: extractCountryFromRemark(name),
    host: hp.host,
    port: hp.port,
    username: username || undefined,
    password: password || undefined,
    tls,
    security: tls ? 'tls' : 'none',
    params: Object.keys(params).length ? params : undefined,
  };
}

export function parseNodeUri(input: string): ParsedNodeUri | { error: string } {
  const raw = input.trim();
  if (!raw) return { error: 'Пустая строка' };
  const lower = raw.toLowerCase();

  if (lower.startsWith('javascript:') || lower.startsWith('data:') || lower.startsWith('file:')) {
    return { error: 'Недопустимая схема ссылки' };
  }

  if (lower.startsWith('ss://')) return parseShadowsocksUri(raw);
  if (lower.startsWith('vless://')) return parseVlessUri(raw);
  if (lower.startsWith('vmess://')) return parseVmessUri(raw);
  if (lower.startsWith('trojan://')) return parseTrojanUri(raw);
  if (lower.startsWith('hysteria2://')) return parseHysteria2Uri(raw, 'hysteria2://');
  if (lower.startsWith('hy2://')) return parseHysteria2Uri(raw, 'hy2://');
  if (lower.startsWith('tuic://')) return parseTuicUri(raw);
  if (lower.startsWith('wireguard://')) return parseWireguardUri(raw, 'wireguard://');
  if (lower.startsWith('wg://')) return parseWireguardUri(raw, 'wg://');
  if (lower.startsWith('socks5://')) return parseProxyUri(raw, 'socks', 'socks5://', 1080, false);
  if (lower.startsWith('socks://')) return parseProxyUri(raw, 'socks', 'socks://', 1080, false);
  if (lower.startsWith('https://')) return parseProxyUri(raw, 'http', 'https://', 443, true);
  if (lower.startsWith('http://')) return parseProxyUri(raw, 'http', 'http://', 8080, false);

  return {
    error:
      'Неподдерживаемый протокол. Поддерживаются: ss://, vless://, vmess://, trojan://, hysteria2://, hy2://, tuic://, wireguard://, socks5://, http://, https://',
  };
}

export function parseManyNodeUris(text: string): BatchParseResult {
  const parsed: ParsedNodeUri[] = [];
  const errors: Array<{ line: number; input: string; error: string }> = [];
  const lines = String(text || '').split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;
    const result = parseNodeUri(trimmed);
    if ('error' in result) {
      errors.push({ line: i + 1, input: trimmed.slice(0, 80), error: result.error });
    } else {
      parsed.push(result);
    }
  }

  return { parsed, errors };
}

export function formatExternalNodeUri(node: ParsedNodeUri, tagOverride?: string): string {
  const tag = (tagOverride || node.name || `${node.protocol} ${node.host}:${node.port}`).trim();
  const encTag = encodeURIComponent(tag);

  if (node.scheme === 'ss') {
    const cipher = node.cipher || 'aes-256-gcm';
    const password = node.password || '';
    const userinfo = encodeBase64Url(`${cipher}:${password}`);
    const query = node.plugin ? `/?plugin=${encodeURIComponent(node.plugin)}` : '';
    return `ss://${userinfo}@${formatHostForUri(node.host)}:${node.port}${query}#${encTag}`;
  }

  if (node.scheme === 'vmess') {
    const base: Record<string, unknown> = node.vmessJson
      ? { ...node.vmessJson, ps: tag }
      : {
          v: '2',
          ps: tag,
          add: node.host,
          port: String(node.port),
          id: node.uuid || '',
          aid: String(node.aid || 0),
          scy: node.cipher || 'auto',
          net: node.network || 'tcp',
          type: 'none',
          host: node.hostHeader || '',
          path: node.path || '',
          tls: node.tls ? 'tls' : '',
          sni: node.sni || '',
        };
    return `vmess://${encodeBase64Std(JSON.stringify(base))}`;
  }

  // For other schemes, preserve the exact original URI body and only update the #fragment
  const hashIdx = node.raw.indexOf('#');
  const base = hashIdx === -1 ? node.raw : node.raw.slice(0, hashIdx);
  return `${base}#${encTag}`;
}

export function parsedNodeToClashProxy(node: ParsedNodeUri, nameOverride?: string): Record<string, unknown> {
  const name = (nameOverride || node.name || `${node.protocol}-${node.host}`).trim();

  if (node.scheme === 'ss') {
    const proxy: Record<string, unknown> = {
      name,
      type: 'ss',
      server: node.host,
      port: node.port,
      cipher: normalizeSsCipher(node.cipher || 'aes-256-gcm'),
      password: node.password || '',
      udp: true,
    };
    return proxy;
  }

  if (node.scheme === 'vless') {
    const proxy: Record<string, unknown> = {
      name,
      type: 'vless',
      server: node.host,
      port: node.port,
      uuid: node.uuid || '',
      udp: true,
      tls: node.security === 'tls' || node.security === 'reality',
      network: node.network || 'tcp',
    };
    if (node.flow) proxy.flow = node.flow;
    if (node.sni) proxy.servername = node.sni;
    if (node.fingerprint) proxy['client-fingerprint'] = node.fingerprint;
    if (node.allowInsecure) proxy['skip-cert-verify'] = true;
    if (node.security === 'reality' && node.publicKey) {
      proxy['reality-opts'] = {
        'public-key': node.publicKey,
        'short-id': node.shortId || '',
      };
    }
    if (node.network === 'ws') {
      proxy['ws-opts'] = {
        path: node.path || '/',
        ...(node.hostHeader ? { headers: { Host: node.hostHeader } } : {}),
      };
    }
    if (node.network === 'grpc' && node.serviceName) {
      proxy['grpc-opts'] = { 'grpc-service-name': node.serviceName };
    }
    return proxy;
  }

  if (node.scheme === 'vmess') {
    const proxy: Record<string, unknown> = {
      name,
      type: 'vmess',
      server: node.host,
      port: node.port,
      uuid: node.uuid || '',
      alterId: node.aid || 0,
      cipher: node.cipher || 'auto',
      udp: true,
      tls: Boolean(node.tls),
      network: node.network || 'tcp',
    };
    if (node.sni) proxy.servername = node.sni;
    if (node.network === 'ws') {
      proxy['ws-opts'] = {
        path: node.path || '/',
        ...(node.hostHeader ? { headers: { Host: node.hostHeader } } : {}),
      };
    }
    return proxy;
  }

  if (node.scheme === 'trojan') {
    const proxy: Record<string, unknown> = {
      name,
      type: 'trojan',
      server: node.host,
      port: node.port,
      password: node.password || '',
      sni: node.sni || node.host,
      udp: true,
      'skip-cert-verify': Boolean(node.allowInsecure),
    };
    if (node.network && node.network !== 'tcp') proxy.network = node.network;
    if (node.alpn) proxy.alpn = node.alpn.split(',').map((s) => s.trim()).filter(Boolean);
    return proxy;
  }

  if (node.scheme === 'hysteria2') {
    const proxy: Record<string, unknown> = {
      name,
      type: 'hysteria2',
      server: node.host,
      port: node.port,
      password: node.password || '',
      sni: node.sni || node.host,
      'skip-cert-verify': Boolean(node.allowInsecure),
    };
    if (node.obfs) proxy.obfs = node.obfs;
    if (node.obfsPassword) proxy['obfs-password'] = node.obfsPassword;
    return proxy;
  }

  if (node.scheme === 'tuic') {
    return {
      name,
      type: 'tuic',
      server: node.host,
      port: node.port,
      uuid: node.uuid || '',
      password: node.password || '',
      sni: node.sni || node.host,
      'congestion-controller': node.congestionControl || 'bbr',
      'udp-relay-mode': node.udpRelayMode || 'native',
      'skip-cert-verify': Boolean(node.allowInsecure),
      alpn: (node.alpn || 'h3').split(',').map((s) => s.trim()).filter(Boolean),
    };
  }

  if (node.scheme === 'wireguard') {
    const addr = (node.address || '10.66.66.2/32').split(',')[0].trim();
    const proxy: Record<string, unknown> = {
      name,
      type: 'wireguard',
      server: node.host,
      port: node.port,
      ip: addr.split('/')[0],
      'private-key': node.password || '',
      'public-key': node.publicKey || '',
      udp: true,
      mtu: node.mtu || 1280,
    };
    if (node.presharedKey) proxy['preshared-key'] = node.presharedKey;
    return proxy;
  }

  if (node.scheme === 'socks') {
    const proxy: Record<string, unknown> = {
      name,
      type: 'socks5',
      server: node.host,
      port: node.port,
      udp: true,
    };
    if (node.username) proxy.username = node.username;
    if (node.password) proxy.password = node.password;
    return proxy;
  }

  // http / https
  const proxy: Record<string, unknown> = {
    name,
    type: 'http',
    server: node.host,
    port: node.port,
    tls: Boolean(node.tls),
  };
  if (node.username) proxy.username = node.username;
  if (node.password) proxy.password = node.password;
  return proxy;
}

export function parsedNodeToSingboxOutbound(node: ParsedNodeUri, tagOverride?: string): Record<string, unknown> {
  const tag = (tagOverride || node.name || `${node.protocol}-${node.host}`).trim();

  if (node.scheme === 'ss') {
    return {
      type: 'shadowsocks',
      tag,
      server: node.host,
      server_port: node.port,
      method: normalizeSsCipher(node.cipher || 'aes-256-gcm'),
      password: node.password || '',
    };
  }

  if (node.scheme === 'vless') {
    const out: Record<string, unknown> = {
      type: 'vless',
      tag,
      server: node.host,
      server_port: node.port,
      uuid: node.uuid || '',
    };
    if (node.flow) out.flow = node.flow;
    if (node.security === 'tls' || node.security === 'reality') {
      const tls: Record<string, unknown> = {
        enabled: true,
        server_name: node.sni || node.host,
        insecure: Boolean(node.allowInsecure),
      };
      if (node.fingerprint) tls.utls = { enabled: true, fingerprint: node.fingerprint };
      if (node.security === 'reality' && node.publicKey) {
        tls.reality = {
          enabled: true,
          public_key: node.publicKey,
          short_id: node.shortId || '',
        };
      }
      out.tls = tls;
    }
    if (node.network === 'ws') {
      out.transport = {
        type: 'ws',
        path: node.path || '/',
        ...(node.hostHeader ? { headers: { Host: node.hostHeader } } : {}),
      };
    } else if (node.network === 'grpc' && node.serviceName) {
      out.transport = { type: 'grpc', service_name: node.serviceName };
    }
    return out;
  }

  if (node.scheme === 'vmess') {
    const out: Record<string, unknown> = {
      type: 'vmess',
      tag,
      server: node.host,
      server_port: node.port,
      uuid: node.uuid || '',
      security: node.cipher || 'auto',
      alter_id: node.aid || 0,
    };
    if (node.tls) {
      out.tls = { enabled: true, server_name: node.sni || node.host };
    }
    if (node.network === 'ws') {
      out.transport = {
        type: 'ws',
        path: node.path || '/',
        ...(node.hostHeader ? { headers: { Host: node.hostHeader } } : {}),
      };
    }
    return out;
  }

  if (node.scheme === 'trojan') {
    return {
      type: 'trojan',
      tag,
      server: node.host,
      server_port: node.port,
      password: node.password || '',
      tls: {
        enabled: true,
        server_name: node.sni || node.host,
        insecure: Boolean(node.allowInsecure),
      },
    };
  }

  if (node.scheme === 'hysteria2') {
    const out: Record<string, unknown> = {
      type: 'hysteria2',
      tag,
      server: node.host,
      server_port: node.port,
      password: node.password || '',
      tls: {
        enabled: true,
        server_name: node.sni || node.host,
        insecure: Boolean(node.allowInsecure),
      },
    };
    if (node.obfs) {
      out.obfs = { type: node.obfs, password: node.obfsPassword || '' };
    }
    return out;
  }

  if (node.scheme === 'tuic') {
    return {
      type: 'tuic',
      tag,
      server: node.host,
      server_port: node.port,
      uuid: node.uuid || '',
      password: node.password || '',
      congestion_control: node.congestionControl || 'bbr',
      udp_relay_mode: node.udpRelayMode || 'native',
      tls: {
        enabled: true,
        server_name: node.sni || node.host,
        insecure: Boolean(node.allowInsecure),
        alpn: (node.alpn || 'h3').split(',').map((s) => s.trim()).filter(Boolean),
      },
    };
  }

  if (node.scheme === 'wireguard') {
    const out: Record<string, unknown> = {
      type: 'wireguard',
      tag,
      server: node.host,
      server_port: node.port,
      local_address: (node.address || '10.66.66.2/32').split(',').map((s) => s.trim()).filter(Boolean),
      private_key: node.password || '',
      peer_public_key: node.publicKey || '',
      mtu: node.mtu || 1280,
    };
    if (node.presharedKey) out.pre_shared_key = node.presharedKey;
    return out;
  }

  if (node.scheme === 'socks') {
    const out: Record<string, unknown> = {
      type: 'socks',
      tag,
      server: node.host,
      server_port: node.port,
      version: '5',
    };
    if (node.username) out.username = node.username;
    if (node.password) out.password = node.password;
    return out;
  }

  const out: Record<string, unknown> = {
    type: 'http',
    tag,
    server: node.host,
    server_port: node.port,
  };
  if (node.username) out.username = node.username;
  if (node.password) out.password = node.password;
  if (node.tls) out.tls = { enabled: true, server_name: node.sni || node.host };
  return out;
}
