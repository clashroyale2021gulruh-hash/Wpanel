import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import type {
  PanelSettings,
  RoutingSettings,
  TrafficResetStrategy,
  UserStatus,
  VpnUser,
  WarpSettings,
} from '../src/types.ts';

const GIB = 1024 * 1024 * 1024;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const BASE64URL_32_RE = /^[A-Za-z0-9_-]{42,44}$/;
const HEX_SHORT_ID_RE = /^[0-9a-f]{0,16}$/i;

let cachedBinaryCheck: { checked: boolean; available: boolean; version: string } = {
  checked: false,
  available: false,
  version: '',
};

export function getXrayBinaryPath(): string {
  return process.env.XRAY_BINARY?.trim() || 'xray';
}

export function detectXrayBinary(): { available: boolean; version: string } {
  if (cachedBinaryCheck.checked) {
    return { available: cachedBinaryCheck.available, version: cachedBinaryCheck.version };
  }
  const binary = getXrayBinaryPath();
  try {
    const out = execFileSync(binary, ['version'], {
      encoding: 'utf8',
      timeout: 3000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const firstLine = out.split(/\r?\n/)[0]?.trim() || 'Xray-core';
    cachedBinaryCheck = { checked: true, available: true, version: firstLine };
  } catch {
    cachedBinaryCheck = {
      checked: true,
      available: false,
      version: 'Preview engine (xray binary not installed)',
    };
  }
  return { available: cachedBinaryCheck.available, version: cachedBinaryCheck.version };
}

function toBase64Url(buf: Buffer): string {
  return buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/**
 * Generates an X25519 Reality keypair.
 * Uses `xray x25519` when the Xray binary is present on the host,
 * otherwise uses Node's native RFC 7748 X25519 implementation (identical 32-byte raw base64url keys).
 */
export function generateRealityKeypair(): { privateKey: string; publicKey: string; method: 'xray' | 'crypto' } {
  const { available } = detectXrayBinary();
  if (available) {
    try {
      const out = execFileSync(getXrayBinaryPath(), ['x25519'], {
        encoding: 'utf8',
        timeout: 4000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      const privMatch = out.match(/Private\s*key:\s*([A-Za-z0-9+/=_-]+)/i);
      const pubMatch = out.match(/(?:Public\s*key|Password):\s*([A-Za-z0-9+/=_-]+)/i);
      if (privMatch?.[1] && pubMatch?.[1]) {
        return { privateKey: privMatch[1].trim(), publicKey: pubMatch[1].trim(), method: 'xray' };
      }
    } catch {
      // Fall through to native X25519 generation
    }
  }

  const { privateKey, publicKey } = crypto.generateKeyPairSync('x25519');
  // PKCS#8 DER for X25519 ends with the raw 32-byte scalar.
  const privDer = privateKey.export({ format: 'der', type: 'pkcs8' });
  const rawPriv = privDer.subarray(privDer.length - 32);
  // SPKI DER for X25519 ends with the raw 32-byte public point.
  const pubDer = publicKey.export({ format: 'der', type: 'spki' });
  const rawPub = pubDer.subarray(pubDer.length - 32);

  return {
    privateKey: toBase64Url(rawPriv),
    publicKey: toBase64Url(rawPub),
    method: 'crypto',
  };
}

export function generateShortId(byteLength = 8): string {
  const clamped = Math.max(2, Math.min(8, byteLength));
  return crypto.randomBytes(clamped).toString('hex');
}

export function isUserExpired(user: Pick<VpnUser, 'expiresAt'>, now: Date = new Date()): boolean {
  if (!user.expiresAt) return false;
  const raw = user.expiresAt.trim();
  if (!raw) return false;
  const expiryMs = /^\d{4}-\d{2}-\d{2}$/.test(raw)
    ? Date.parse(`${raw}T23:59:59.999Z`)
    : Date.parse(raw);
  if (Number.isNaN(expiryMs)) return false;
  return now.getTime() > expiryMs;
}

export function isUserOverLimit(
  user: Pick<VpnUser, 'trafficLimitGb' | 'uploadBytes' | 'downloadBytes'>
): boolean {
  if (user.trafficLimitGb === null || user.trafficLimitGb === undefined || user.trafficLimitGb <= 0) {
    return false;
  }
  const limitBytes = user.trafficLimitGb * GIB;
  const usedBytes = Math.max(0, user.uploadBytes) + Math.max(0, user.downloadBytes);
  return usedBytes >= limitBytes;
}

export function getUserStatus(user: VpnUser, now: Date = new Date()): UserStatus {
  if (!user.enabled) {
    if (isUserOverLimit(user)) return 'over_limit';
    if (isUserExpired(user, now)) return 'expired';
    return 'disabled';
  }
  if (isUserOverLimit(user)) return 'over_limit';
  if (isUserExpired(user, now)) return 'expired';
  return 'active';
}

export function isUserEligibleForConfig(user: VpnUser, now: Date = new Date()): boolean {
  return user.enabled && !isUserExpired(user, now) && !isUserOverLimit(user);
}

export function shouldResetUserTraffic(
  user: Pick<VpnUser, 'trafficResetStrategy' | 'lastTrafficResetAt' | 'createdAt'>,
  now: Date = new Date()
): boolean {
  const strategy: TrafficResetStrategy = user.trafficResetStrategy || 'no_reset';
  if (strategy === 'no_reset') return false;
  const anchorIso = user.lastTrafficResetAt || user.createdAt;
  const anchor = new Date(anchorIso);
  if (Number.isNaN(anchor.getTime()) || anchor.getTime() > now.getTime()) return false;

  if (strategy === 'day') {
    return (
      now.getUTCFullYear() !== anchor.getUTCFullYear() ||
      now.getUTCMonth() !== anchor.getUTCMonth() ||
      now.getUTCDate() !== anchor.getUTCDate()
    );
  }
  if (strategy === 'week') {
    return now.getTime() - anchor.getTime() >= 7 * 24 * 3600 * 1000;
  }
  if (strategy === 'month') {
    return (
      now.getUTCFullYear() !== anchor.getUTCFullYear() ||
      now.getUTCMonth() !== anchor.getUTCMonth()
    );
  }
  return false;
}

export function defaultRoutingSettings(): RoutingSettings {
  return {
    blockBitTorrent: true,
    blockPrivateIp: true,
    blockAds: false,
    blockQuic: false,
    directRu: false,
    customRules: [],
  };
}

export function defaultWarpSettings(): WarpSettings {
  return {
    enabled: false,
    endpoint: 'engage.cloudflareclient.com:2408',
    privateKey: '',
    publicKey: 'bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=',
    addresses: ['172.16.0.2/32'],
    mtu: 1280,
  };
}

export function buildVlessLink(
  user: Pick<VpnUser, 'name' | 'uuid'>,
  settings: Pick<
    PanelSettings,
    'serverAddress' | 'port' | 'sni' | 'fingerprint' | 'flow' | 'networkType' | 'publicKey' | 'shortIds'
  >
): string {
  const host = settings.serverAddress.includes(':') && !settings.serverAddress.startsWith('[')
    ? `[${settings.serverAddress}]`
    : settings.serverAddress;

  const params = new URLSearchParams();
  params.set('encryption', 'none');
  if (settings.flow && settings.networkType === 'tcp') {
    params.set('flow', settings.flow);
  }
  params.set('security', 'reality');
  params.set('sni', settings.sni);
  params.set('fp', settings.fingerprint);
  params.set('pbk', settings.publicKey);
  params.set('sid', settings.shortIds[0] || '');
  params.set('type', settings.networkType);
  if (settings.networkType === 'tcp') {
    params.set('headerType', 'none');
  } else if (settings.networkType === 'grpc') {
    params.set('serviceName', 'grpc');
  }

  const fragment = encodeURIComponent(user.name.trim() || 'xray-client');
  return `vless://${user.uuid}@${host}:${settings.port}?${params.toString()}#${fragment}`;
}

export type VmessNetwork = 'ws' | 'tcp';
export type VmessSecurity = 'auto' | 'aes-128-gcm' | 'chacha20-poly1305' | 'none';

/**
 * Builds a standard v2rayN-compatible VMess URI (vmess://<base64 JSON>).
 */
export function buildVmessLink(params: {
  tag: string;
  serverAddress: string;
  port: number;
  uuid: string;
  security?: VmessSecurity;
  network?: VmessNetwork;
  path?: string;
  host?: string;
  tls?: boolean;
  sni?: string;
}): string {
  const net: VmessNetwork = params.network === 'tcp' ? 'tcp' : 'ws';
  const payload = {
    v: '2',
    ps: params.tag.trim() || 'vmess',
    add: params.serverAddress.trim(),
    port: String(params.port),
    id: params.uuid,
    aid: '0',
    scy: params.security || 'auto',
    net,
    type: 'none',
    host: params.host?.trim() || params.sni?.trim() || '',
    path: net === 'ws' ? (params.path?.trim() || '/vmess') : '',
    tls: params.tls ? 'tls' : '',
    sni: params.tls ? (params.sni?.trim() || params.host?.trim() || '') : '',
  };
  return `vmess://${Buffer.from(JSON.stringify(payload), 'utf8').toString('base64')}`;
}

export type ShadowsocksCipher =
  | '2022-blake3-aes-256-gcm'
  | '2022-blake3-aes-128-gcm'
  | '2022-blake3-chacha20-poly1305'
  | 'aes-256-gcm'
  | 'aes-128-gcm'
  | 'chacha20-poly1305';

export const ALL_PROTOCOLS: Array<
  'vless-reality' | 'vmess' | 'trojan' | 'shadowsocks' | 'hysteria2' | 'tuic' | 'wireguard' | 'socks' | 'http'
> = ['vless-reality', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'tuic', 'wireguard', 'socks', 'http'];

export function defaultAdminPermissions(role: 'owner' | 'admin') {
  if (role === 'owner') {
    return {
      canDeleteUsers: true,
      canResetTraffic: true,
      canManageSubscriptions: true,
      canSyncServers: true,
      canViewLogs: true,
      canViewAudit: true,
      canManageSquads: true,
      canImportNodes: true,
    };
  }
  return {
    canDeleteUsers: false,
    canResetTraffic: true,
    canManageSubscriptions: true,
    canSyncServers: false,
    canViewLogs: false,
    canViewAudit: true,
    canManageSquads: false,
    canImportNodes: false,
  };
}

export function generateShadowsocks2022Key(
  cipher: ShadowsocksCipher = '2022-blake3-aes-256-gcm'
): string {
  const bytes = cipher === '2022-blake3-aes-128-gcm' || cipher === 'aes-128-gcm' ? 16 : 32;
  return crypto.randomBytes(bytes).toString('base64');
}

export function generateHysteriaPassword(byteLength = 18): string {
  return crypto.randomBytes(byteLength).toString('base64url');
}

export function generateTrojanPassword(byteLength = 20): string {
  return crypto.randomBytes(byteLength).toString('base64url');
}

/**
 * Builds a standard Trojan URI (trojan://password@host:port?security=tls&sni=...#tag).
 */
export function buildTrojanLink(params: {
  tag: string;
  serverAddress: string;
  port: number;
  password: string;
  sni: string;
  allowInsecure?: boolean;
}): string {
  const host = params.serverAddress.includes(':') && !params.serverAddress.startsWith('[')
    ? `[${params.serverAddress}]`
    : params.serverAddress;
  const qp = new URLSearchParams({
    security: 'tls',
    type: 'tcp',
    sni: params.sni || params.serverAddress,
  });
  if (params.allowInsecure) {
    qp.set('allowInsecure', '1');
  }
  const tag = encodeURIComponent(params.tag.trim() || 'trojan');
  return `trojan://${encodeURIComponent(params.password)}@${host}:${params.port}?${qp.toString()}#${tag}`;
}

function formatHostForUri(address: string): string {
  return address.includes(':') && !address.startsWith('[') ? `[${address}]` : address;
}

/**
 * Builds a SIP002 / SIP022 Shadowsocks URI.
 * For Shadowsocks 2022 ciphers, userinfo MUST remain plaintext method:password
 * with percent-encoding (no base64 wrapping of userinfo).
 * Multi-user Xray SS-2022 combines serverKey:userKey.
 */
export function buildShadowsocksLink(
  params: {
    tag: string;
    serverAddress: string;
    port: number;
    cipher: ShadowsocksCipher;
    serverKey: string;
    userKey: string;
  }
): string {
  const host = formatHostForUri(params.serverAddress);
  const password = params.cipher.startsWith('2022-')
    ? params.serverKey
      ? `${params.serverKey}:${params.userKey}`
      : params.userKey
    : params.userKey;
  const fragment = encodeURIComponent(params.tag.trim() || 'ss-2022');
  if (params.cipher.startsWith('2022-')) {
    const encodedUserInfo = `${params.cipher}:${encodeURIComponent(password)}`;
    return `ss://${encodedUserInfo}@${host}:${params.port}#${fragment}`;
  }
  const b64 = Buffer.from(`${params.cipher}:${password}`, 'utf8').toString('base64url');
  return `ss://${b64}@${host}:${params.port}#${fragment}`;
}

/**
 * Builds a spec-compliant Hysteria2 URI (hysteria2://auth@host:port/?params#tag).
 */
export function buildHysteria2Link(
  params: {
    tag: string;
    serverAddress: string;
    port: number;
    password: string;
    sni: string;
    insecure?: boolean;
    obfsPassword?: string;
  }
): string {
  const host = formatHostForUri(params.serverAddress);
  const q = new URLSearchParams();
  if (params.sni) q.set('sni', params.sni);
  q.set('insecure', params.insecure ? '1' : '0');
  if (params.obfsPassword) {
    q.set('obfs', 'salamander');
    q.set('obfs-password', params.obfsPassword);
  }
  const fragment = encodeURIComponent(params.tag.trim() || 'hysteria2');
  return `hysteria2://${encodeURIComponent(params.password)}@${host}:${params.port}/?${q.toString()}#${fragment}`;
}

/**
 * Generates a ready-to-run Hysteria2 server config.yaml for a server node.
 */
export function buildHysteria2ServerYaml(params: {
  port: number;
  sni: string;
  obfsPassword: string;
  users: Array<{ name: string; password: string }>;
}): string {
  const userpassLines =
    params.users.length > 0
      ? params.users.map((u) => `    ${JSON.stringify(u.name)}: ${JSON.stringify(u.password)}`).join('\n')
      : '    # No active users';
  const obfsBlock = params.obfsPassword
    ? [
        'obfs:',
        '  type: salamander',
        '  salamander:',
        `    password: ${JSON.stringify(params.obfsPassword)}`,
      ].join('\n')
    : '# obfs disabled';

  return [
    `listen: :${params.port}`,
    '',
    'acme:',
    '  domains:',
    `    - ${params.sni}`,
    '  email: admin@example.com',
    '',
    obfsBlock,
    '',
    'auth:',
    '  type: userpass',
    '  userpass:',
    userpassLines,
    '',
    'masquerade:',
    '  type: proxy',
    '  proxy:',
    `    url: https://${params.sni}`,
    '    rewriteHost: true',
    '',
  ].join('\n');
}

export interface ExtraShadowsocksInboundOptions {
  enabled: boolean;
  port: number;
  cipher: ShadowsocksCipher;
  serverKey: string;
}

export interface ExtraVmessInboundOptions {
  enabled: boolean;
  port: number;
  network: VmessNetwork;
  security: VmessSecurity;
  path: string;
  host: string;
  tls: boolean;
}

export interface ExtraTrojanInboundOptions {
  enabled: boolean;
  port: number;
  sni: string;
  allowInsecure: boolean;
}

export function buildXrayConfig(
  users: VpnUser[],
  settings: PanelSettings,
  now: Date = new Date(),
  ssOptions?: ExtraShadowsocksInboundOptions,
  vmessOptions?: ExtraVmessInboundOptions,
  trojanOptions?: ExtraTrojanInboundOptions
) {
  const eligibleUsers = users.filter((u) => isUserEligibleForConfig(u, now));
  const serverNames = settings.serverNames.length > 0 ? settings.serverNames : [settings.sni];
  const shortIds = settings.shortIds.length > 0 ? settings.shortIds : [''];

  const clients = eligibleUsers.map((u) => {
    const client: { id: string; email: string; flow?: string } = {
      id: u.uuid,
      email: u.name,
    };
    if (settings.flow && settings.networkType === 'tcp') {
      client.flow = settings.flow;
    }
    return client;
  });

  const inbounds: Array<Record<string, unknown>> = [
    {
      tag: 'api',
      listen: '127.0.0.1',
      port: settings.statsApiPort || 10085,
      protocol: 'dokodemo-door',
      settings: {
        address: '127.0.0.1',
      },
    },
    {
      tag: 'vless-reality',
      listen: '0.0.0.0',
      port: settings.port,
      protocol: 'vless',
      settings: {
        clients,
        decryption: 'none',
      },
      streamSettings: {
        network: settings.networkType,
        security: 'reality',
        realitySettings: {
          show: false,
          dest: settings.dest || `${settings.sni}:443`,
          xver: 0,
          serverNames,
          privateKey: settings.privateKey,
          shortIds,
        },
      },
      sniffing: {
        enabled: true,
        destOverride: ['http', 'tls', 'quic'],
        routeOnly: true,
      },
    },
  ];

  if (ssOptions?.enabled && ssOptions.port > 0) {
    const cipher = ssOptions.cipher || '2022-blake3-aes-256-gcm';
    const is2022 = cipher.startsWith('2022-');
    if (is2022 ? Boolean(ssOptions.serverKey) : true) {
      const ssClients = eligibleUsers
        .filter((u) => Boolean(u.ssPassword))
        .map((u) => ({
          password: u.ssPassword,
          email: u.name,
          level: 0,
        }));
      const inboundSettings: Record<string, unknown> = {
        method: cipher,
        network: 'tcp,udp',
        clients: ssClients,
      };
      if (is2022 && ssOptions.serverKey) {
        inboundSettings.password = ssOptions.serverKey;
      }
      inbounds.push({
        tag: is2022 ? 'shadowsocks-2022' : 'shadowsocks',
        listen: '0.0.0.0',
        port: ssOptions.port || 8388,
        protocol: 'shadowsocks',
        settings: inboundSettings,
        sniffing: {
          enabled: true,
          destOverride: ['http', 'tls', 'quic'],
          routeOnly: true,
        },
      });
    }
  }

  if (vmessOptions?.enabled && vmessOptions.port > 0) {
    const vmessClients = eligibleUsers.map((u) => ({
      id: u.uuid,
      alterId: 0,
      email: u.name,
      level: 0,
    }));
    const vmessNet: VmessNetwork = vmessOptions.network === 'tcp' ? 'tcp' : 'ws';
    const streamSettings: Record<string, unknown> = {
      network: vmessNet,
      security: vmessOptions.tls ? 'tls' : 'none',
    };
    if (vmessNet === 'ws') {
      const wsSettings: Record<string, unknown> = {
        path: vmessOptions.path?.trim() || '/vmess',
      };
      if (vmessOptions.host?.trim()) {
        wsSettings.headers = { Host: vmessOptions.host.trim() };
      }
      streamSettings.wsSettings = wsSettings;
    }
    inbounds.push({
      tag: 'vmess',
      listen: '0.0.0.0',
      port: vmessOptions.port,
      protocol: 'vmess',
      settings: {
        clients: vmessClients,
      },
      streamSettings,
      sniffing: {
        enabled: true,
        destOverride: ['http', 'tls', 'quic'],
        routeOnly: true,
      },
    });
  }

  if (trojanOptions?.enabled && trojanOptions.port > 0) {
    const trojanClients = eligibleUsers
      .filter((u) => Boolean(u.trojanPassword))
      .map((u) => ({
        password: u.trojanPassword,
        email: u.name,
        level: 0,
      }));
    inbounds.push({
      tag: 'trojan-tls',
      listen: '0.0.0.0',
      port: trojanOptions.port,
      protocol: 'trojan',
      settings: {
        clients: trojanClients,
      },
      streamSettings: {
        network: 'tcp',
        security: 'tls',
        tlsSettings: {
          serverName: trojanOptions.sni || settings.sni,
          alpn: ['h2', 'http/1.1'],
          allowInsecure: Boolean(trojanOptions.allowInsecure),
        },
      },
      sniffing: {
        enabled: true,
        destOverride: ['http', 'tls', 'quic'],
        routeOnly: true,
      },
    });
  }

  const routingCfg: RoutingSettings = {
    ...defaultRoutingSettings(),
    ...(settings.routing || {}),
    customRules: Array.isArray(settings.routing?.customRules) ? settings.routing.customRules : [],
  };
  const warpCfg: WarpSettings = {
    ...defaultWarpSettings(),
    ...(settings.warp || {}),
  };
  const warpActive = Boolean(
    warpCfg.enabled &&
      warpCfg.privateKey.trim() &&
      warpCfg.publicKey.trim() &&
      warpCfg.endpoint.trim()
  );

  const outbounds: Array<Record<string, unknown>> = [
    {
      tag: 'direct',
      protocol: 'freedom',
      settings: {
        domainStrategy: 'UseIPv4',
      },
    },
    {
      tag: 'block',
      protocol: 'blackhole',
    },
  ];

  if (warpActive) {
    outbounds.push({
      tag: 'warp',
      protocol: 'wireguard',
      settings: {
        secretKey: warpCfg.privateKey.trim(),
        address: warpCfg.addresses.length > 0 ? warpCfg.addresses : ['172.16.0.2/32'],
        peers: [
          {
            publicKey: warpCfg.publicKey.trim(),
            endpoint: warpCfg.endpoint.trim(),
          },
        ],
        mtu: warpCfg.mtu || 1280,
      },
    });
  }

  const routingRules: Array<Record<string, unknown>> = [
    {
      type: 'field',
      inboundTag: ['api'],
      outboundTag: 'api',
    },
  ];

  if (routingCfg.blockBitTorrent) {
    routingRules.push({
      type: 'field',
      protocol: ['bittorrent'],
      outboundTag: 'block',
    });
  }
  if (routingCfg.blockPrivateIp) {
    routingRules.push({
      type: 'field',
      ip: ['geoip:private'],
      outboundTag: 'block',
    });
  }
  if (routingCfg.blockAds) {
    routingRules.push({
      type: 'field',
      domain: ['geosite:category-ads-all'],
      outboundTag: 'block',
    });
  }
  if (routingCfg.blockQuic) {
    routingRules.push({
      type: 'field',
      network: 'udp',
      port: '443',
      outboundTag: 'block',
    });
  }
  for (const rule of routingCfg.customRules) {
    if (!rule.enabled || !Array.isArray(rule.values) || rule.values.length === 0) continue;
    const targetTag = rule.outboundTag === 'warp' && !warpActive ? 'direct' : rule.outboundTag;
    const cleanValues = rule.values.map((v) => v.trim()).filter(Boolean);
    if (cleanValues.length === 0) continue;
    if (rule.matchType === 'domain') {
      routingRules.push({ type: 'field', domain: cleanValues, outboundTag: targetTag });
    } else if (rule.matchType === 'ip') {
      routingRules.push({ type: 'field', ip: cleanValues, outboundTag: targetTag });
    } else if (rule.matchType === 'protocol') {
      routingRules.push({ type: 'field', protocol: cleanValues, outboundTag: targetTag });
    }
  }
  if (routingCfg.directRu) {
    routingRules.push({
      type: 'field',
      domain: ['geosite:category-ru'],
      outboundTag: 'direct',
    });
    routingRules.push({
      type: 'field',
      ip: ['geoip:ru'],
      outboundTag: 'direct',
    });
  }

  return {
    log: {
      loglevel: settings.xrayLogLevel || 'warning',
      access: '/var/log/xray/access.log',
      error: '/var/log/xray/error.log',
    },
    stats: {},
    api: {
      tag: 'api',
      services: ['StatsService', 'HandlerService'],
    },
    policy: {
      levels: {
        '0': {
          statsUserUplink: true,
          statsUserDownlink: true,
          statsUserOnline: true,
        },
      },
      system: {
        statsInboundUplink: true,
        statsInboundDownlink: true,
        statsOutboundUplink: true,
        statsOutboundDownlink: true,
      },
    },
    inbounds,
    outbounds,
    routing: {
      domainStrategy: 'IPIfNonMatch',
      rules: routingRules,
    },
  };
}

export function validateXrayConfig(configObj: unknown): {
  valid: boolean;
  mode: 'binary' | 'schema';
  output: string;
  errors: string[];
} {
  const errors: string[] = [];
  if (!configObj || typeof configObj !== 'object') {
    return { valid: false, mode: 'schema', output: 'Config must be a JSON object.', errors: ['Invalid JSON root'] };
  }

  const cfg = configObj as Record<string, unknown>;
  const inbounds = Array.isArray(cfg.inbounds) ? (cfg.inbounds as Array<Record<string, unknown>>) : null;
  const outbounds = Array.isArray(cfg.outbounds) ? (cfg.outbounds as Array<Record<string, unknown>>) : null;

  if (!inbounds || inbounds.length === 0) {
    errors.push('At least one inbound must be configured.');
  }
  if (!outbounds || outbounds.length === 0) {
    errors.push('At least one outbound must be configured.');
  }

  const vlessInbound = inbounds?.find((ib) => ib.protocol === 'vless');
  if (!vlessInbound) {
    errors.push('Missing VLESS inbound block.');
  } else {
    const port = Number(vlessInbound.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      errors.push(`Invalid inbound port: ${String(vlessInbound.port)}.`);
    }
    const settings = vlessInbound.settings as Record<string, unknown> | undefined;
    const clients = Array.isArray(settings?.clients) ? (settings.clients as Array<Record<string, unknown>>) : [];
    const seenUuids = new Set<string>();
    for (const client of clients) {
      const id = String(client.id || '');
      if (!UUID_RE.test(id)) {
        errors.push(`Client "${String(client.email || 'unknown')}" has an invalid UUID.`);
      }
      if (seenUuids.has(id)) {
        errors.push(`Duplicate client UUID detected: ${id}.`);
      }
      seenUuids.add(id);
    }

    const streamSettings = vlessInbound.streamSettings as Record<string, unknown> | undefined;
    const reality = streamSettings?.realitySettings as Record<string, unknown> | undefined;
    if (streamSettings?.security !== 'reality' || !reality) {
      errors.push('VLESS inbound must configure streamSettings.security = "reality".');
    } else {
      const priv = String(reality.privateKey || '');
      if (!BASE64URL_32_RE.test(priv)) {
        errors.push('realitySettings.privateKey must be a valid base64url 32-byte X25519 key.');
      }
      const names = Array.isArray(reality.serverNames) ? reality.serverNames : [];
      if (names.length === 0 || names.some((n) => typeof n !== 'string' || !n.trim())) {
        errors.push('realitySettings.serverNames must include at least one valid domain.');
      }
      const sids = Array.isArray(reality.shortIds) ? reality.shortIds : [];
      for (const sid of sids) {
        if (typeof sid !== 'string' || !HEX_SHORT_ID_RE.test(sid)) {
          errors.push(`Invalid reality shortId: "${String(sid)}" (expected 0-16 hex characters).`);
        }
      }
      if (typeof reality.dest !== 'string' || !reality.dest.includes(':')) {
        errors.push('realitySettings.dest must use host:port format.');
      }
    }
  }

  const serialized = JSON.stringify(configObj, null, 2);

  // If xray binary is present on host, run real `xray run -test -config <tmpFile>`.
  const { available } = detectXrayBinary();
  if (available && errors.length === 0) {
    const tmpFile = path.join(os.tmpdir(), `xray-test-${crypto.randomBytes(6).toString('hex')}.json`);
    try {
      fs.writeFileSync(tmpFile, serialized, { mode: 0o600 });
      const out = execFileSync(getXrayBinaryPath(), ['run', '-test', '-config', tmpFile], {
        encoding: 'utf8',
        timeout: 6000,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      return {
        valid: true,
        mode: 'binary',
        output: out.trim() || 'Configuration OK.',
        errors: [],
      };
    } catch (err: unknown) {
      const msg =
        err && typeof err === 'object' && 'stderr' in err
          ? String((err as { stderr?: unknown; stdout?: unknown }).stderr || (err as { stdout?: unknown }).stdout || '')
          : err instanceof Error
            ? err.message
            : 'xray run -test failed';
      return {
        valid: false,
        mode: 'binary',
        output: msg.trim(),
        errors: [msg.trim() || 'xray run -test failed'],
      };
    } finally {
      try {
        if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
      } catch {
        // Ignore cleanup failures
      }
    }
  }

  const clientCount =
    ((vlessInbound?.settings as Record<string, unknown> | undefined)?.clients as unknown[] | undefined)?.length ?? 0;

  return {
    valid: errors.length === 0,
    mode: 'schema',
    output:
      errors.length === 0
        ? `Schema validation passed (${clientCount} active client${clientCount === 1 ? '' : 's'}, Reality settings OK). Note: xray binary is not installed in this preview container; on Ubuntu VPS this runs \`xray run -test\`.`
        : `Validation failed with ${errors.length} error(s).`,
    errors,
  };
}

export function sha256Hex(content: string): string {
  return crypto.createHash('sha256').update(content).digest('hex');
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, idx);
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(2)} ${units[idx]}`;
}
