import type {
  HappRoutingPreset,
  PanelSettings,
  ProtocolLinkItem,
  VpnUser,
} from '../src/types.ts';
import {
  buildHysteria2Link,
  buildShadowsocksLink,
  buildTrojanLink,
  buildVlessLink,
  buildVmessLink,
  formatBytes,
  type ShadowsocksCipher,
  type VmessNetwork,
  type VmessSecurity,
} from './xrayCore.ts';

import {
  formatExternalNodeUri,
  parsedNodeToClashProxy,
  parsedNodeToSingboxOutbound,
  type ParsedNodeUri,
} from './nodeUriParser.ts';

export interface SubscriptionServerTarget {
  id: string;
  name: string;
  country: string;
  address: string;
  port: number;
  sni: string;
  fingerprint: PanelSettings['fingerprint'];
  flow: PanelSettings['flow'];
  networkType: PanelSettings['networkType'];
  publicKey: string;
  shortIds: string[];
  // Node mode (external imported URI node vs managed Xray node)
  nodeMode?: 'managed' | 'external';
  externalNode?: ParsedNodeUri;
  // Shadowsocks (SIP002 / SIP022)
  ssEnabled: boolean;
  ssPort: number;
  ssCipher: ShadowsocksCipher;
  ssServerKey: string;
  // Hysteria2
  hy2Enabled: boolean;
  hy2Port: number;
  hy2Sni: string;
  hy2Insecure: boolean;
  hy2ObfsPassword: string;
  // VMess (optional for backwards-compat with existing callers/fixtures)
  vmessEnabled?: boolean;
  vmessPort?: number;
  vmessNetwork?: VmessNetwork;
  vmessSecurity?: VmessSecurity;
  vmessPath?: string;
  vmessHost?: string;
  vmessTls?: boolean;
  // Trojan (optional for backwards-compat)
  trojanEnabled?: boolean;
  trojanPort?: number;
  trojanSni?: string;
  trojanAllowInsecure?: boolean;
}

export interface HappMetaOptions {
  profileTitle: string;
  updateIntervalHours: number;
  supportUrl: string;
  webPageUrl: string;
  announceText: string;
  routingPreset: HappRoutingPreset;
  enableFragment: boolean;
  uploadBytes: number;
  downloadBytes: number;
  totalBytes: number;
  expireEpoch: number;
  remarkTemplate?: string;
}

export function countryToFlag(code?: string): string {
  const cc = (code || '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(cc)) return '';
  return String.fromCodePoint(...[...cc].map((ch) => 127397 + ch.charCodeAt(0)));
}

type RemarkUser = Partial<
  Pick<VpnUser, 'name' | 'uploadBytes' | 'downloadBytes' | 'trafficLimitGb' | 'expiresAt' | 'onHold'>
> & { name: string };

export function formatRemarkTemplate(
  template: string | undefined,
  ctx: { user: RemarkUser; srv: SubscriptionServerTarget; proto: string }
): string {
  const rawTpl = (template || '').trim();
  const country = (ctx.srv.country || '').trim().toUpperCase();
  const flag = countryToFlag(country);

  if (!rawTpl) {
    const countryPrefix = country ? `[${country}] ` : '';
    const protoSuffix = ctx.proto ? ` [${ctx.proto}]` : '';
    return `${countryPrefix}${ctx.srv.name}${protoSuffix} - ${ctx.user.name}`;
  }

  const used = (ctx.user.uploadBytes || 0) + (ctx.user.downloadBytes || 0);
  const limitBytes = ctx.user.trafficLimitGb ? ctx.user.trafficLimitGb * 1024 ** 3 : 0;
  const leftText = limitBytes > 0 ? formatBytes(Math.max(0, limitBytes - used)) : '∞';
  const usedText = formatBytes(used);
  const limitText = ctx.user.trafficLimitGb ? `${ctx.user.trafficLimitGb} GB` : '∞';

  let daysText = '∞';
  let expireText = '∞';
  if (ctx.user.onHold) {
    daysText = 'hold';
    expireText = 'hold';
  } else if (ctx.user.expiresAt) {
    expireText = ctx.user.expiresAt;
    const ms = Date.parse(`${ctx.user.expiresAt}T23:59:59Z`) - Date.now();
    if (!Number.isNaN(ms)) {
      daysText = String(Math.max(0, Math.ceil(ms / 86400000)));
    }
  }

  const result = rawTpl
    .replace(/\{FLAG\}/gi, flag)
    .replace(/\{COUNTRY\}/gi, country)
    .replace(/\{NAME\}/gi, ctx.srv.name)
    .replace(/\{PROTO\}/gi, ctx.proto)
    .replace(/\{USER\}/gi, ctx.user.name)
    .replace(/\{LEFT\}/gi, leftText)
    .replace(/\{USED\}/gi, usedText)
    .replace(/\{LIMIT\}/gi, limitText)
    .replace(/\{DAYS\}/gi, daysText)
    .replace(/\{EXPIRE\}/gi, expireText)
    .replace(/\s{2,}/g, ' ')
    .replace(/^[\s·|-]+|[\s·|-]+$/g, '')
    .trim();

  return result || `${ctx.srv.name} - ${ctx.user.name}`;
}

function buildServerTag(
  user: RemarkUser,
  srv: SubscriptionServerTarget,
  suffix = '',
  remarkTemplate?: string
): string {
  return formatRemarkTemplate(remarkTemplate, { user, srv, proto: suffix });
}

function externalProtoLabel(srv: SubscriptionServerTarget): string {
  const proto = srv.externalNode?.protocol || 'shadowsocks';
  switch (proto) {
    case 'vless-reality':
      return 'VLESS';
    case 'vmess':
      return 'VMess';
    case 'trojan':
      return 'Trojan';
    case 'shadowsocks':
      return srv.externalNode?.cipher?.startsWith('2022-') ? 'SS-2022' : 'SS';
    case 'hysteria2':
      return 'Hy2';
    case 'tuic':
      return 'TUIC';
    case 'wireguard':
      return 'WG';
    case 'socks':
      return 'SOCKS5';
    case 'http':
      return 'HTTP';
    default:
      return String(proto).toUpperCase();
  }
}

export function isExternalServer(srv: SubscriptionServerTarget): boolean {
  return srv.nodeMode === 'external' && Boolean(srv.externalNode);
}

export function buildUserVlessLinks(
  user: RemarkUser & Pick<VpnUser, 'uuid'>,
  servers: SubscriptionServerTarget[],
  remarkTemplate?: string
): Array<{ serverId: string; serverName: string; country: string; link: string }> {
  return servers
    .filter((srv) => !isExternalServer(srv))
    .map((srv) => ({
      serverId: srv.id,
      serverName: srv.name,
      country: srv.country,
      link: buildVlessLink(
        { name: buildServerTag(user, srv, 'VLESS', remarkTemplate), uuid: user.uuid },
        {
          serverAddress: srv.address,
          port: srv.port,
          sni: srv.sni,
          fingerprint: srv.fingerprint,
          flow: srv.flow,
          networkType: srv.networkType,
          publicKey: srv.publicKey,
          shortIds: srv.shortIds,
        }
      ),
    }));
}

export function buildUserShadowsocksLinks(
  user: RemarkUser & Pick<VpnUser, 'ssPassword'>,
  servers: SubscriptionServerTarget[],
  remarkTemplate?: string
): ProtocolLinkItem[] {
  const out: ProtocolLinkItem[] = [];
  for (const srv of servers) {
    if (isExternalServer(srv)) {
      if (srv.externalNode?.protocol === 'shadowsocks') {
        out.push({
          serverId: srv.id,
          serverName: srv.name,
          country: srv.country,
          protocol: 'shadowsocks',
          link: formatExternalNodeUri(
            srv.externalNode,
            remarkTemplate ? buildServerTag(user, srv, externalProtoLabel(srv), remarkTemplate) : srv.name
          ),
        });
      }
      continue;
    }
    if (!user.ssPassword || !srv.ssEnabled || srv.ssPort <= 0) continue;
    const cipher = srv.ssCipher || '2022-blake3-aes-256-gcm';
    out.push({
      serverId: srv.id,
      serverName: srv.name,
      country: srv.country,
      protocol: 'shadowsocks',
      link: buildShadowsocksLink({
        tag: buildServerTag(user, srv, cipher.startsWith('2022-') ? 'SS-2022' : 'SS', remarkTemplate),
        serverAddress: srv.address,
        port: srv.ssPort,
        cipher,
        serverKey: srv.ssServerKey || '',
        userKey: user.ssPassword,
      }),
    });
  }
  return out;
}

export function buildUserHysteria2Links(
  user: RemarkUser & Pick<VpnUser, 'hy2Password'>,
  servers: SubscriptionServerTarget[],
  remarkTemplate?: string
): ProtocolLinkItem[] {
  const out: ProtocolLinkItem[] = [];
  for (const srv of servers) {
    if (isExternalServer(srv)) {
      if (srv.externalNode?.protocol === 'hysteria2') {
        out.push({
          serverId: srv.id,
          serverName: srv.name,
          country: srv.country,
          protocol: 'hysteria2',
          link: formatExternalNodeUri(
            srv.externalNode,
            remarkTemplate ? buildServerTag(user, srv, 'Hy2', remarkTemplate) : srv.name
          ),
        });
      }
      continue;
    }
    if (!user.hy2Password || !srv.hy2Enabled || srv.hy2Port <= 0) continue;
    out.push({
      serverId: srv.id,
      serverName: srv.name,
      country: srv.country,
      protocol: 'hysteria2',
      link: buildHysteria2Link({
        tag: buildServerTag(user, srv, 'Hy2', remarkTemplate),
        serverAddress: srv.address,
        port: srv.hy2Port,
        password: `${user.name}:${user.hy2Password}`,
        sni: srv.hy2Sni || srv.sni,
        insecure: srv.hy2Insecure,
        obfsPassword: srv.hy2ObfsPassword || undefined,
      }),
    });
  }
  return out;
}

export function buildUserVmessLinks(
  user: RemarkUser & Pick<VpnUser, 'uuid'>,
  servers: SubscriptionServerTarget[],
  remarkTemplate?: string
): ProtocolLinkItem[] {
  const out: ProtocolLinkItem[] = [];
  for (const srv of servers) {
    if (isExternalServer(srv)) {
      if (srv.externalNode?.protocol === 'vmess') {
        out.push({
          serverId: srv.id,
          serverName: srv.name,
          country: srv.country,
          protocol: 'vmess',
          link: formatExternalNodeUri(
            srv.externalNode,
            remarkTemplate ? buildServerTag(user, srv, 'VMess', remarkTemplate) : srv.name
          ),
        });
      }
      continue;
    }
    if (!srv.vmessEnabled || (srv.vmessPort || 0) <= 0) continue;
    out.push({
      serverId: srv.id,
      serverName: srv.name,
      country: srv.country,
      protocol: 'vmess',
      link: buildVmessLink({
        tag: buildServerTag(user, srv, 'VMess', remarkTemplate),
        serverAddress: srv.address,
        port: srv.vmessPort || 10086,
        uuid: user.uuid,
        security: srv.vmessSecurity || 'auto',
        network: srv.vmessNetwork || 'ws',
        path: srv.vmessPath || '/vmess',
        host: srv.vmessHost || srv.sni,
        tls: Boolean(srv.vmessTls),
        sni: srv.vmessHost || srv.sni,
      }),
    });
  }
  return out;
}

export function buildUserTrojanLinks(
  user: RemarkUser & Pick<VpnUser, 'trojanPassword'>,
  servers: SubscriptionServerTarget[],
  remarkTemplate?: string
): ProtocolLinkItem[] {
  const out: ProtocolLinkItem[] = [];
  for (const srv of servers) {
    if (isExternalServer(srv)) {
      if (srv.externalNode?.protocol === 'trojan') {
        out.push({
          serverId: srv.id,
          serverName: srv.name,
          country: srv.country,
          protocol: 'trojan',
          link: formatExternalNodeUri(
            srv.externalNode,
            remarkTemplate ? buildServerTag(user, srv, 'Trojan', remarkTemplate) : srv.name
          ),
        });
      }
      continue;
    }
    if (!user.trojanPassword || !srv.trojanEnabled || (srv.trojanPort || 0) <= 0) continue;
    out.push({
      serverId: srv.id,
      serverName: srv.name,
      country: srv.country,
      protocol: 'trojan',
      link: buildTrojanLink({
        tag: buildServerTag(user, srv, 'Trojan', remarkTemplate),
        serverAddress: srv.address,
        port: srv.trojanPort || 8444,
        password: user.trojanPassword || '',
        sni: srv.trojanSni || srv.sni,
        allowInsecure: Boolean(srv.trojanAllowInsecure),
      }),
    });
  }
  return out;
}

export function buildAllProtocolLinks(
  user: RemarkUser & Pick<VpnUser, 'uuid' | 'ssPassword' | 'hy2Password' | 'trojanPassword'>,
  servers: SubscriptionServerTarget[],
  remarkTemplate?: string
): ProtocolLinkItem[] {
  const managed = servers.filter((s) => !isExternalServer(s));
  const external = servers.filter((s) => isExternalServer(s));

  const vless: ProtocolLinkItem[] = buildUserVlessLinks(user, managed, remarkTemplate).map((item) => ({
    ...item,
    protocol: 'vless-reality',
  }));
  const vmess = buildUserVmessLinks(user, managed, remarkTemplate);
  const trojan = buildUserTrojanLinks(user, managed, remarkTemplate);
  const ss = buildUserShadowsocksLinks(user, managed, remarkTemplate);
  const hy2 = buildUserHysteria2Links(user, managed, remarkTemplate);

  const extItems: ProtocolLinkItem[] = external.map((srv) => ({
    serverId: srv.id,
    serverName: srv.name,
    country: srv.country,
    protocol: srv.externalNode!.protocol,
    link: formatExternalNodeUri(
      srv.externalNode!,
      remarkTemplate ? buildServerTag(user, srv, externalProtoLabel(srv), remarkTemplate) : srv.name
    ),
  }));

  return [...vless, ...vmess, ...trojan, ...ss, ...hy2, ...extItems];
}

export function buildVlessSubscriptionBase64(
  user: Pick<VpnUser, 'name' | 'uuid'>,
  servers: SubscriptionServerTarget[]
): string {
  const lines = buildUserVlessLinks(user, servers).map((item) => item.link);
  return Buffer.from(lines.join('\n') + (lines.length ? '\n' : ''), 'utf8').toString('base64');
}

export function buildLinesBase64(lines: string[]): string {
  return Buffer.from(lines.join('\n') + (lines.length ? '\n' : ''), 'utf8').toString('base64');
}

export function buildHappRoutingProfile(preset: HappRoutingPreset = 'balanced-ru') {
  if (preset === 'global-proxy') {
    return {
      Name: 'Global-Proxy',
      GlobalProxy: 'true',
      RemoteDNSType: 'DoH',
      RemoteDNSDomain: 'https://1.1.1.1/dns-query',
      RemoteDNSIP: '1.1.1.1',
      DomesticDNSType: 'DoH',
      DomesticDNSDomain: 'https://77.88.8.8/dns-query',
      DomesticDNSIP: '77.88.8.8',
      DomainStrategy: 'IPIfNonMatch',
      RouteOrder: 'block-proxy-direct',
      DirectSites: [],
      DirectIp: ['geoip:private'],
      ProxySites: [],
      ProxyIp: [],
      BlockSites: ['geosite:category-ads-all'],
      BlockIp: [],
      FakeDNS: 'false',
    };
  }
  if (preset === 'privacy-strict') {
    return {
      Name: 'Privacy-Strict',
      GlobalProxy: 'true',
      RemoteDNSType: 'DoH',
      RemoteDNSDomain: 'https://dns.quad9.net/dns-query',
      RemoteDNSIP: '9.9.9.9',
      DomesticDNSType: 'DoH',
      DomesticDNSDomain: 'https://77.88.8.8/dns-query',
      DomesticDNSIP: '77.88.8.8',
      DomainStrategy: 'IPIfNonMatch',
      RouteOrder: 'block-direct-proxy',
      DirectSites: ['geosite:private'],
      DirectIp: ['geoip:private'],
      ProxySites: [],
      ProxyIp: [],
      BlockSites: ['geosite:category-ads-all', 'geosite:win-spy', 'domain:bittorrent.com'],
      BlockIp: [],
      FakeDNS: 'false',
    };
  }
  // balanced-ru (default)
  return {
    Name: 'Smart-RU-Direct',
    GlobalProxy: 'true',
    RemoteDNSType: 'DoH',
    RemoteDNSDomain: 'https://1.1.1.1/dns-query',
    RemoteDNSIP: '1.1.1.1',
    DomesticDNSType: 'DoH',
    DomesticDNSDomain: 'https://77.88.8.8/dns-query',
    DomesticDNSIP: '77.88.8.8',
    DomainStrategy: 'IPIfNonMatch',
    RouteOrder: 'block-direct-proxy',
    DirectSites: ['geosite:category-ru', 'geosite:private', 'domain:.ru', 'domain:.su', 'domain:.рф'],
    DirectIp: ['geoip:ru', 'geoip:private'],
    ProxySites: ['geosite:youtube', 'geosite:telegram', 'geosite:openai', 'geosite:google'],
    ProxyIp: [],
    BlockSites: ['geosite:category-ads-all'],
    BlockIp: [],
    FakeDNS: 'false',
  };
}

export function buildHappRoutingDeepLink(preset: HappRoutingPreset = 'balanced-ru'): string {
  const json = JSON.stringify(buildHappRoutingProfile(preset));
  const b64 = Buffer.from(json, 'utf8').toString('base64');
  return `happ://routing/onadd/${b64}`;
}

export function buildHappAddDeepLink(subscriptionUrl: string): string {
  return `happ://add/${subscriptionUrl}`;
}

function b64Utf8(value: string): string {
  return Buffer.from(value, 'utf8').toString('base64');
}

export function buildHappHeaders(meta: HappMetaOptions): Record<string, string> {
  const safeTitle = (meta.profileTitle || 'Xray Panel').trim().slice(0, 25);
  const routingB64 = Buffer.from(JSON.stringify(buildHappRoutingProfile(meta.routingPreset)), 'utf8').toString('base64');
  const headers: Record<string, string> = {
    'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
    Pragma: 'no-cache',
    Expires: '0',
    Vary: 'User-Agent, X-HWID, X-Device-Id',
    'Profile-Title': `base64:${b64Utf8(safeTitle)}`,
    'Profile-Update-Interval': String(Math.max(1, Math.min(168, Math.round(meta.updateIntervalHours || 6)))),
    'Subscription-Userinfo': `upload=${Math.max(0, Math.round(meta.uploadBytes))}; download=${Math.max(0, Math.round(meta.downloadBytes))}; total=${Math.max(0, Math.round(meta.totalBytes))}; expire=${Math.max(0, Math.round(meta.expireEpoch))}`,
    'Happ-Routing': `happ://routing/onadd/${routingB64}`,
  };
  if (meta.webPageUrl) headers['Profile-Web-Page-Url'] = meta.webPageUrl;
  if (meta.supportUrl) headers['Support-Url'] = meta.supportUrl;
  if (meta.announceText) headers['Announce'] = `base64:${b64Utf8(meta.announceText.slice(0, 240))}`;
  return headers;
}

/**
 * Generates a Happ-native subscription body containing `#` metadata directives
 * plus all protocol links (VLESS-Reality, Shadowsocks 2022, Hysteria2).
 */
export function buildHappSubscriptionBody(
  user: RemarkUser & Pick<VpnUser, 'uuid' | 'ssPassword' | 'hy2Password' | 'trojanPassword'>,
  servers: SubscriptionServerTarget[],
  meta: HappMetaOptions
): string {
  const safeTitle = (meta.profileTitle || 'Xray Panel').trim().slice(0, 25);
  const routingB64 = Buffer.from(JSON.stringify(buildHappRoutingProfile(meta.routingPreset)), 'utf8').toString('base64');
  const directives = [
    `#profile-title: base64:${b64Utf8(safeTitle)}`,
    `#profile-update-interval: ${Math.max(1, Math.min(168, Math.round(meta.updateIntervalHours || 6)))}`,
    `#subscription-userinfo: upload=${Math.max(0, Math.round(meta.uploadBytes))}; download=${Math.max(0, Math.round(meta.downloadBytes))}; total=${Math.max(0, Math.round(meta.totalBytes))}; expire=${Math.max(0, Math.round(meta.expireEpoch))}`,
    `#routing: happ://routing/onadd/${routingB64}`,
  ];
  if (meta.webPageUrl) directives.push(`#profile-web-page-url: ${meta.webPageUrl}`);
  if (meta.supportUrl) directives.push(`#support-url: ${meta.supportUrl}`);
  if (meta.announceText) directives.push(`#announce: base64:${b64Utf8(meta.announceText.slice(0, 240))}`);
  if (meta.enableFragment) directives.push('#enable-fragment: true');

  const links = buildAllProtocolLinks(user, servers, meta.remarkTemplate).map((item) => item.link);
  return [...directives, '', ...links, ''].join('\n');
}

function yamlStr(value: string): string {
  return JSON.stringify(value);
}

export function buildClashYaml(
  user: RemarkUser & Pick<VpnUser, 'uuid' | 'ssPassword' | 'hy2Password' | 'trojanPassword'>,
  servers: SubscriptionServerTarget[],
  remarkTemplate?: string
): string {
  const proxyNames: string[] = [];
  const proxyEntries: string[] = [];

  for (const srv of servers) {
    if (isExternalServer(srv)) {
      const extName = remarkTemplate ? buildServerTag(user, srv, externalProtoLabel(srv), remarkTemplate) : srv.name;
      const obj = parsedNodeToClashProxy(srv.externalNode!, extName);
      proxyNames.push(extName);
      const lines: string[] = [];
      for (const [k, v] of Object.entries(obj)) {
        if (v === undefined) continue;
        const prefix = lines.length === 0 ? '  - ' : '    ';
        if (v && typeof v === 'object' && !Array.isArray(v)) {
          lines.push(`${prefix}${k}:`);
          for (const [sk, sv] of Object.entries(v as Record<string, unknown>)) {
            if (sv && typeof sv === 'object' && !Array.isArray(sv)) {
              lines.push(`      ${sk}:`);
              for (const [tk, tv] of Object.entries(sv as Record<string, unknown>)) {
                lines.push(`        ${tk}: ${typeof tv === 'string' ? yamlStr(tv) : String(tv)}`);
              }
            } else {
              lines.push(`      ${sk}: ${typeof sv === 'string' ? yamlStr(sv) : JSON.stringify(sv)}`);
            }
          }
        } else {
          lines.push(`${prefix}${k}: ${typeof v === 'string' ? yamlStr(v) : JSON.stringify(v)}`);
        }
      }
      proxyEntries.push(lines.join('\n'));
      continue;
    }

    // 1. VLESS-Reality
    const vlessName = buildServerTag(user, srv, 'VLESS', remarkTemplate);
    proxyNames.push(vlessName);
    const vlessLines = [
      `  - name: ${yamlStr(vlessName)}`,
      `    type: vless`,
      `    server: ${yamlStr(srv.address)}`,
      `    port: ${srv.port}`,
      `    uuid: ${yamlStr(user.uuid)}`,
      `    network: ${yamlStr(srv.networkType)}`,
      `    tls: true`,
      `    udp: true`,
      `    servername: ${yamlStr(srv.sni)}`,
      `    client-fingerprint: ${yamlStr(srv.fingerprint)}`,
    ];
    if (srv.flow && srv.networkType === 'tcp') {
      vlessLines.push(`    flow: ${yamlStr(srv.flow)}`);
    }
    vlessLines.push(`    reality-opts:`);
    vlessLines.push(`      public-key: ${yamlStr(srv.publicKey)}`);
    vlessLines.push(`      short-id: ${yamlStr(srv.shortIds[0] || '')}`);
    proxyEntries.push(vlessLines.join('\n'));

    // 1b. VMess
    if (srv.vmessEnabled && (srv.vmessPort || 0) > 0) {
      const vmessName = buildServerTag(user, srv, 'VMess', remarkTemplate);
      const net = srv.vmessNetwork === 'tcp' ? 'tcp' : 'ws';
      proxyNames.push(vmessName);
      const vmLines = [
        `  - name: ${yamlStr(vmessName)}`,
        `    type: vmess`,
        `    server: ${yamlStr(srv.address)}`,
        `    port: ${srv.vmessPort}`,
        `    uuid: ${yamlStr(user.uuid)}`,
        `    alterId: 0`,
        `    cipher: ${yamlStr(srv.vmessSecurity || 'auto')}`,
        `    udp: true`,
        `    tls: ${srv.vmessTls ? 'true' : 'false'}`,
        `    network: ${yamlStr(net)}`,
      ];
      if (srv.vmessTls && (srv.vmessHost || srv.sni)) {
        vmLines.push(`    servername: ${yamlStr(srv.vmessHost || srv.sni)}`);
      }
      if (net === 'ws') {
        vmLines.push(`    ws-opts:`);
        vmLines.push(`      path: ${yamlStr(srv.vmessPath || '/vmess')}`);
        if (srv.vmessHost || srv.sni) {
          vmLines.push(`      headers:`);
          vmLines.push(`        Host: ${yamlStr(srv.vmessHost || srv.sni)}`);
        }
      }
      proxyEntries.push(vmLines.join('\n'));
    }

    // 2. Shadowsocks 2022
    if (srv.ssEnabled && srv.ssPort > 0 && user.ssPassword) {
      const ssName = buildServerTag(user, srv, 'SS-2022', remarkTemplate);
      proxyNames.push(ssName);
      const cipher = srv.ssCipher || '2022-blake3-aes-256-gcm';
      const password =
        cipher.startsWith('2022-') && srv.ssServerKey
          ? `${srv.ssServerKey}:${user.ssPassword}`
          : user.ssPassword;
      proxyEntries.push(
        [
          `  - name: ${yamlStr(ssName)}`,
          `    type: ss`,
          `    server: ${yamlStr(srv.address)}`,
          `    port: ${srv.ssPort}`,
          `    cipher: ${yamlStr(cipher)}`,
          `    password: ${yamlStr(password)}`,
          `    udp: true`,
        ].join('\n')
      );
    }

    // 2b. Trojan
    if (srv.trojanEnabled && (srv.trojanPort || 0) > 0 && user.trojanPassword) {
      const trojanName = buildServerTag(user, srv, 'Trojan', remarkTemplate);
      proxyNames.push(trojanName);
      proxyEntries.push(
        [
          `  - name: ${yamlStr(trojanName)}`,
          `    type: trojan`,
          `    server: ${yamlStr(srv.address)}`,
          `    port: ${srv.trojanPort}`,
          `    password: ${yamlStr(user.trojanPassword)}`,
          `    sni: ${yamlStr(srv.trojanSni || srv.sni)}`,
          `    skip-cert-verify: ${srv.trojanAllowInsecure ? 'true' : 'false'}`,
          `    udp: true`,
        ].join('\n')
      );
    }

    // 3. Hysteria2
    if (srv.hy2Enabled && srv.hy2Port > 0 && user.hy2Password) {
      const hy2Name = buildServerTag(user, srv, 'Hy2', remarkTemplate);
      proxyNames.push(hy2Name);
      const hy2Lines = [
        `  - name: ${yamlStr(hy2Name)}`,
        `    type: hysteria2`,
        `    server: ${yamlStr(srv.address)}`,
        `    port: ${srv.hy2Port}`,
        `    password: ${yamlStr(`${user.name}:${user.hy2Password}`)}`,
        `    sni: ${yamlStr(srv.hy2Sni || srv.sni)}`,
        `    skip-cert-verify: ${srv.hy2Insecure ? 'true' : 'false'}`,
      ];
      if (srv.hy2ObfsPassword) {
        hy2Lines.push(`    obfs: salamander`);
        hy2Lines.push(`    obfs-password: ${yamlStr(srv.hy2ObfsPassword)}`);
      }
      proxyEntries.push(hy2Lines.join('\n'));
    }
  }

  const groupMembers = proxyNames.map((n) => `      - ${yamlStr(n)}`).join('\n');

  return [
    'port: 7890',
    'socks-port: 7891',
    'allow-lan: false',
    'mode: rule',
    'log-level: info',
    '',
    'proxies:',
    proxyEntries.length ? proxyEntries.join('\n') : '  []',
    '',
    'proxy-groups:',
    '  - name: "Auto-Select"',
    '    type: url-test',
    '    url: "https://www.gstatic.com/generate_204"',
    '    interval: 300',
    '    proxies:',
    groupMembers || '      - DIRECT',
    '  - name: "VPN"',
    '    type: select',
    '    proxies:',
    '      - "Auto-Select"',
    groupMembers || '      - DIRECT',
    '      - DIRECT',
    '',
    'rules:',
    '  - GEOIP,LAN,DIRECT,no-resolve',
    '  - MATCH,VPN',
    '',
  ].join('\n');
}

export function buildSingboxJson(
  user: RemarkUser & Pick<VpnUser, 'uuid' | 'ssPassword' | 'hy2Password' | 'trojanPassword'>,
  servers: SubscriptionServerTarget[],
  remarkTemplate?: string
): string {
  const tags: string[] = [];
  const outbounds: Array<Record<string, unknown>> = [];

  for (const srv of servers) {
    if (isExternalServer(srv)) {
      const extTag = remarkTemplate ? buildServerTag(user, srv, externalProtoLabel(srv), remarkTemplate) : srv.name;
      tags.push(extTag);
      outbounds.push(parsedNodeToSingboxOutbound(srv.externalNode!, extTag));
      continue;
    }

    // 1. VLESS-Reality
    const vlessTag = buildServerTag(user, srv, 'VLESS', remarkTemplate);
    tags.push(vlessTag);
    const vlessOut: Record<string, unknown> = {
      type: 'vless',
      tag: vlessTag,
      server: srv.address,
      server_port: srv.port,
      uuid: user.uuid,
      tls: {
        enabled: true,
        server_name: srv.sni,
        utls: {
          enabled: true,
          fingerprint: srv.fingerprint,
        },
        reality: {
          enabled: true,
          public_key: srv.publicKey,
          short_id: srv.shortIds[0] || '',
        },
      },
    };
    if (srv.flow && srv.networkType === 'tcp') {
      vlessOut.flow = srv.flow;
    }
    outbounds.push(vlessOut);

    // 1b. VMess
    if (srv.vmessEnabled && (srv.vmessPort || 0) > 0) {
      const vmessTag = buildServerTag(user, srv, 'VMess', remarkTemplate);
      const net = srv.vmessNetwork === 'tcp' ? 'tcp' : 'ws';
      tags.push(vmessTag);
      const vmOut: Record<string, unknown> = {
        type: 'vmess',
        tag: vmessTag,
        server: srv.address,
        server_port: srv.vmessPort,
        uuid: user.uuid,
        security: srv.vmessSecurity || 'auto',
        alter_id: 0,
      };
      if (srv.vmessTls) {
        vmOut.tls = {
          enabled: true,
          server_name: srv.vmessHost || srv.sni,
        };
      }
      if (net === 'ws') {
        const transport: Record<string, unknown> = {
          type: 'ws',
          path: srv.vmessPath || '/vmess',
        };
        if (srv.vmessHost || srv.sni) {
          transport.headers = { Host: srv.vmessHost || srv.sni };
        }
        vmOut.transport = transport;
      }
      outbounds.push(vmOut);
    }

    // 2. Shadowsocks 2022
    if (srv.ssEnabled && srv.ssPort > 0 && user.ssPassword) {
      const ssTag = buildServerTag(user, srv, 'SS-2022', remarkTemplate);
      tags.push(ssTag);
      const cipher = srv.ssCipher || '2022-blake3-aes-256-gcm';
      outbounds.push({
        type: 'shadowsocks',
        tag: ssTag,
        server: srv.address,
        server_port: srv.ssPort,
        method: cipher,
        password:
          cipher.startsWith('2022-') && srv.ssServerKey
            ? `${srv.ssServerKey}:${user.ssPassword}`
            : user.ssPassword,
      });
    }

    // 2b. Trojan
    if (srv.trojanEnabled && (srv.trojanPort || 0) > 0 && user.trojanPassword) {
      const trojanTag = buildServerTag(user, srv, 'Trojan', remarkTemplate);
      tags.push(trojanTag);
      outbounds.push({
        type: 'trojan',
        tag: trojanTag,
        server: srv.address,
        server_port: srv.trojanPort,
        password: user.trojanPassword,
        tls: {
          enabled: true,
          server_name: srv.trojanSni || srv.sni,
          insecure: Boolean(srv.trojanAllowInsecure),
        },
      });
    }

    // 3. Hysteria2
    if (srv.hy2Enabled && srv.hy2Port > 0 && user.hy2Password) {
      const hy2Tag = buildServerTag(user, srv, 'Hy2', remarkTemplate);
      tags.push(hy2Tag);
      const hy2Out: Record<string, unknown> = {
        type: 'hysteria2',
        tag: hy2Tag,
        server: srv.address,
        server_port: srv.hy2Port,
        password: `${user.name}:${user.hy2Password}`,
        tls: {
          enabled: true,
          server_name: srv.hy2Sni || srv.sni,
          insecure: Boolean(srv.hy2Insecure),
        },
      };
      if (srv.hy2ObfsPassword) {
        hy2Out.obfs = {
          type: 'salamander',
          password: srv.hy2ObfsPassword,
        };
      }
      outbounds.push(hy2Out);
    }
  }

  const config = {
    log: { level: 'warn' },
    outbounds: [
      {
        type: 'selector',
        tag: 'proxy',
        outbounds: tags.length > 0 ? ['auto', ...tags, 'direct'] : ['direct'],
      },
      {
        type: 'urltest',
        tag: 'auto',
        outbounds: tags.length > 0 ? tags : ['direct'],
        url: 'https://www.gstatic.com/generate_204',
        interval: '5m',
      },
      ...outbounds,
      { type: 'direct', tag: 'direct' },
      { type: 'block', tag: 'block' },
    ],
    route: {
      rules: [{ ip_is_private: true, outbound: 'direct' }],
      final: 'proxy',
    },
  };

  return JSON.stringify(config, null, 2);
}
