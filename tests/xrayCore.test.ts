import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildTrojanLink,
  buildVlessLink,
  buildVmessLink,
  buildXrayConfig,
  generateHysteriaPassword,
  generateRealityKeypair,
  generateShadowsocks2022Key,
  generateShortId,
  generateTrojanPassword,
  isUserEligibleForConfig,
  isUserExpired,
  isUserOverLimit,
  shouldResetUserTraffic,
  validateXrayConfig,
} from '../server/xrayCore.ts';
import {
  buildClashYaml,
  buildSingboxJson,
  buildUserTrojanLinks,
  buildUserVmessLinks,
  formatRemarkTemplate,
  type SubscriptionServerTarget,
} from '../server/subscriptions.ts';
import type { PanelSettings, VpnUser } from '../src/types.ts';

const baseSettings: PanelSettings = {
  serverAddress: 'vpn.example.com',
  port: 443,
  sni: 'www.microsoft.com',
  serverNames: ['www.microsoft.com'],
  dest: 'www.microsoft.com:443',
  fingerprint: 'chrome',
  flow: 'xtls-rprx-vision',
  networkType: 'tcp',
  publicKey: generateRealityKeypair().publicKey,
  privateKey: generateRealityKeypair().privateKey,
  shortIds: [generateShortId(8)],
  statsApiPort: 10085,
  statsIntervalSeconds: 180,
  panelPublicUrl: 'https://panel.example.com',
  xrayLogLevel: 'warning',
  subProfileTitle: 'Xray Reality VPN',
  subUpdateIntervalHours: 6,
  subSupportUrl: '',
  subWebPageUrl: '',
  subAnnounceText: '',
  happRoutingPreset: 'balanced-ru',
  happEnableFragment: true,
};

function makeUser(overrides: Partial<VpnUser> = {}): VpnUser {
  return {
    id: 'u1',
    name: 'alice-laptop',
    uuid: '123e4567-e89b-42d3-a456-426614174000',
    subToken: 'subtoken123456789012',
    enabled: true,
    trafficLimitGb: 10,
    uploadBytes: 0,
    downloadBytes: 0,
    expiresAt: '2027-01-01',
    notes: '',
    ownerAdminId: 'adm-owner',
    allowedServerIds: ['srv-primary'],
    protocol: 'vless-reality',
    ssPassword: generateShadowsocks2022Key('2022-blake3-aes-256-gcm'),
    hy2Password: generateHysteriaPassword(18),
    maxDevices: 3,
    onHold: false,
    onHoldDays: null,
    createdAt: '2026-01-01T00:00:00.000Z',
    updatedAt: '2026-01-01T00:00:00.000Z',
    lastSeenAt: null,
    disabledReason: null,
    ...overrides,
  };
}

test('expiry logic identifies past dates and treats null as never expiring', () => {
  const now = new Date('2026-12-19T12:00:00Z');
  assert.equal(isUserExpired({ expiresAt: null }, now), false);
  assert.equal(isUserExpired({ expiresAt: '2026-12-19' }, now), false);
  assert.equal(isUserExpired({ expiresAt: '2026-12-18' }, now), true);
  assert.equal(isUserExpired({ expiresAt: '2027-01-01' }, now), false);
});

test('traffic limit logic enforces combined upload + download bytes', () => {
  const tenGib = 10 * 1024 * 1024 * 1024;
  assert.equal(isUserOverLimit({ trafficLimitGb: null, uploadBytes: tenGib * 5, downloadBytes: 0 }), false);
  assert.equal(isUserOverLimit({ trafficLimitGb: 10, uploadBytes: 1024, downloadBytes: tenGib - 2048 }), false);
  assert.equal(isUserOverLimit({ trafficLimitGb: 10, uploadBytes: 1024, downloadBytes: tenGib - 1024 }), true);
});

test('buildVlessLink generates spec-compliant Reality URI', () => {
  const user = makeUser();
  const uri = buildVlessLink(user, baseSettings);
  assert.ok(uri.startsWith(`vless://${user.uuid}@vpn.example.com:443?`));
  assert.ok(uri.includes('security=reality'));
  assert.ok(uri.includes('flow=xtls-rprx-vision'));
  assert.ok(uri.includes(`pbk=${encodeURIComponent(baseSettings.publicKey)}`) || uri.includes(`pbk=${baseSettings.publicKey}`));
  assert.ok(uri.includes(`sid=${baseSettings.shortIds[0]}`));
  assert.ok(uri.includes('sni=www.microsoft.com'));
  assert.ok(uri.includes('fp=chrome'));
  assert.ok(uri.endsWith('#alice-laptop'));
});

test('buildXrayConfig includes only enabled, non-expired, under-limit users', () => {
  const now = new Date('2026-12-19T12:00:00Z');
  const active = makeUser({ id: '1', name: 'active-user', uuid: '11111111-1111-4111-8111-111111111111' });
  const disabled = makeUser({ id: '2', name: 'disabled-user', uuid: '22222222-2222-4222-8222-222222222222', enabled: false });
  const expired = makeUser({ id: '3', name: 'expired-user', uuid: '33333333-3333-4333-8333-333333333333', expiresAt: '2026-01-01' });
  const overLimit = makeUser({
    id: '4',
    name: 'overlimit-user',
    uuid: '44444444-4444-4444-8444-444444444444',
    trafficLimitGb: 1,
    downloadBytes: 2 * 1024 * 1024 * 1024,
  });

  assert.equal(isUserEligibleForConfig(active, now), true);
  assert.equal(isUserEligibleForConfig(disabled, now), false);
  assert.equal(isUserEligibleForConfig(expired, now), false);
  assert.equal(isUserEligibleForConfig(overLimit, now), false);

  const cfg = buildXrayConfig([active, disabled, expired, overLimit], baseSettings, now);
  const vlessInbound = cfg.inbounds.find((ib) => ib.protocol === 'vless');
  assert.ok(vlessInbound);
  const clients = (vlessInbound.settings as { clients: Array<{ id: string; email: string }> }).clients;
  assert.equal(clients.length, 1);
  assert.equal(clients[0].email, 'active-user');

  const validation = validateXrayConfig(cfg);
  assert.equal(validation.valid, true, `Expected valid config, got errors: ${validation.errors.join(', ')}`);
});

test('generateRealityKeypair returns valid 32-byte base64url keys', () => {
  const kp = generateRealityKeypair();
  assert.equal(Buffer.from(kp.privateKey, 'base64url').length, 32);
  assert.equal(Buffer.from(kp.publicKey, 'base64url').length, 32);
  assert.notEqual(kp.privateKey, kp.publicKey);
});

test('validateXrayConfig rejects invalid client UUID', () => {
  const badUser = makeUser({ uuid: 'not-a-uuid' });
  const cfg = buildXrayConfig([badUser], baseSettings);
  const validation = validateXrayConfig(cfg);
  assert.equal(validation.valid, false);
  assert.ok(validation.errors.some((e) => e.toLowerCase().includes('uuid')));
});

test('buildVmessLink emits valid v2 base64 JSON URI', () => {
  const user = makeUser();
  const uri = buildVmessLink({
    tag: 'DE-VMess',
    serverAddress: 'de.example.com',
    port: 10086,
    uuid: user.uuid,
    security: 'auto',
    network: 'ws',
    path: '/vmess',
    host: 'cdn.example.com',
    tls: true,
    sni: 'cdn.example.com',
  });
  assert.ok(uri.startsWith('vmess://'));
  const decoded = JSON.parse(Buffer.from(uri.slice('vmess://'.length), 'base64').toString('utf8')) as Record<string, string>;
  assert.equal(decoded.v, '2');
  assert.equal(decoded.ps, 'DE-VMess');
  assert.equal(decoded.add, 'de.example.com');
  assert.equal(decoded.port, '10086');
  assert.equal(decoded.id, user.uuid);
  assert.equal(decoded.aid, '0');
  assert.equal(decoded.net, 'ws');
  assert.equal(decoded.path, '/vmess');
  assert.equal(decoded.host, 'cdn.example.com');
  assert.equal(decoded.tls, 'tls');
});

test('buildXrayConfig toggles VMess inbound based on vmessOptions.enabled', () => {
  const user = makeUser();
  const cfgDisabled = buildXrayConfig([user], baseSettings, new Date('2026-12-19T12:00:00Z'), undefined, {
    enabled: false,
    port: 10086,
    network: 'ws',
    security: 'auto',
    path: '/vmess',
    host: '',
    tls: false,
  });
  assert.equal(cfgDisabled.inbounds.some((ib) => ib.protocol === 'vmess'), false);

  const cfgEnabled = buildXrayConfig([user], baseSettings, new Date('2026-12-19T12:00:00Z'), undefined, {
    enabled: true,
    port: 10086,
    network: 'ws',
    security: 'auto',
    path: '/vmess',
    host: 'cdn.example.com',
    tls: false,
  });
  const vmessInbound = cfgEnabled.inbounds.find((ib) => ib.protocol === 'vmess');
  assert.ok(vmessInbound);
  const clients = (vmessInbound.settings as { clients: Array<{ id: string; alterId: number; email: string }> }).clients;
  assert.equal(clients.length, 1);
  assert.equal(clients[0].id, user.uuid);
  assert.equal(clients[0].alterId, 0);
  const stream = vmessInbound.streamSettings as { network: string; wsSettings?: { path: string } };
  assert.equal(stream.network, 'ws');
  assert.equal(stream.wsSettings?.path, '/vmess');
  assert.equal(validateXrayConfig(cfgEnabled).valid, true);
});

test('VMess links are included in Clash YAML and sing-box JSON exports when enabled', () => {
  const user = makeUser();
  const target: SubscriptionServerTarget = {
    id: 'srv-vmess',
    name: 'DE-Node',
    country: 'DE',
    address: 'de.example.com',
    port: 443,
    sni: 'www.microsoft.com',
    fingerprint: 'chrome',
    flow: 'xtls-rprx-vision',
    networkType: 'tcp',
    publicKey: baseSettings.publicKey,
    shortIds: baseSettings.shortIds,
    ssEnabled: false,
    ssPort: 8388,
    ssCipher: '2022-blake3-aes-256-gcm',
    ssServerKey: generateShadowsocks2022Key('2022-blake3-aes-256-gcm'),
    hy2Enabled: false,
    hy2Port: 8443,
    hy2Sni: 'de.example.com',
    hy2Insecure: false,
    hy2ObfsPassword: '',
    vmessEnabled: true,
    vmessPort: 10086,
    vmessNetwork: 'ws',
    vmessSecurity: 'auto',
    vmessPath: '/vmess',
    vmessHost: 'cdn.example.com',
    vmessTls: true,
  };

  const links = buildUserVmessLinks(user, [target]);
  assert.equal(links.length, 1);
  assert.equal(links[0].protocol, 'vmess');
  assert.ok(links[0].link.startsWith('vmess://'));

  const clash = buildClashYaml(user, [target]);
  assert.ok(clash.includes('type: vmess'));
  assert.ok(clash.includes('ws-opts:'));

  const singbox = JSON.parse(buildSingboxJson(user, [target])) as {
    outbounds: Array<{ type: string; uuid?: string }>;
  };
  const vmessOutbound = singbox.outbounds.find((o) => o.type === 'vmess');
  assert.ok(vmessOutbound);
  assert.equal(vmessOutbound.uuid, user.uuid);
});


test('buildTrojanLink emits valid trojan:// TLS URI', () => {
  const password = generateTrojanPassword(20);
  const uri = buildTrojanLink({
    tag: 'NL-Trojan',
    serverAddress: 'nl.example.com',
    port: 8444,
    password,
    sni: 'nl.example.com',
    allowInsecure: true,
  });
  assert.ok(uri.startsWith(`trojan://${encodeURIComponent(password)}@nl.example.com:8444?`));
  assert.ok(uri.includes('security=tls'));
  assert.ok(uri.includes('type=tcp'));
  assert.ok(uri.includes('sni=nl.example.com'));
  assert.ok(uri.includes('allowInsecure=1'));
  assert.ok(uri.endsWith('#NL-Trojan'));
});

test('buildXrayConfig toggles Trojan inbound based on trojanOptions.enabled', () => {
  const user = makeUser({ trojanPassword: generateTrojanPassword(20) });
  const now = new Date('2026-12-19T12:00:00Z');
  const cfgDisabled = buildXrayConfig([user], baseSettings, now, undefined, undefined, {
    enabled: false,
    port: 8444,
    sni: 'nl.example.com',
    allowInsecure: false,
  });
  assert.equal(cfgDisabled.inbounds.some((ib) => ib.protocol === 'trojan'), false);

  const cfgEnabled = buildXrayConfig([user], baseSettings, now, undefined, undefined, {
    enabled: true,
    port: 8444,
    sni: 'nl.example.com',
    allowInsecure: false,
  });
  const trojanInbound = cfgEnabled.inbounds.find((ib) => ib.protocol === 'trojan');
  assert.ok(trojanInbound);
  const clients = (trojanInbound.settings as { clients: Array<{ password: string; email: string }> }).clients;
  assert.equal(clients.length, 1);
  assert.equal(clients[0].password, user.trojanPassword);
  assert.equal(clients[0].email, user.name);
  assert.equal(validateXrayConfig(cfgEnabled).valid, true);
});

test('Trojan links are included in Clash YAML and sing-box JSON exports when enabled', () => {
  const user = makeUser({ trojanPassword: generateTrojanPassword(20) });
  const target: SubscriptionServerTarget = {
    id: 'srv-trojan',
    name: 'NL-Node',
    country: 'NL',
    address: 'nl.example.com',
    port: 443,
    sni: 'www.microsoft.com',
    fingerprint: 'chrome',
    flow: 'xtls-rprx-vision',
    networkType: 'tcp',
    publicKey: baseSettings.publicKey,
    shortIds: baseSettings.shortIds,
    ssEnabled: false,
    ssPort: 8388,
    ssCipher: '2022-blake3-aes-256-gcm',
    ssServerKey: generateShadowsocks2022Key('2022-blake3-aes-256-gcm'),
    hy2Enabled: false,
    hy2Port: 8443,
    hy2Sni: 'nl.example.com',
    hy2Insecure: false,
    hy2ObfsPassword: '',
    vmessEnabled: false,
    vmessPort: 10086,
    vmessNetwork: 'ws',
    vmessSecurity: 'auto',
    vmessPath: '/vmess',
    vmessHost: '',
    vmessTls: false,
    trojanEnabled: true,
    trojanPort: 8444,
    trojanSni: 'nl.example.com',
    trojanAllowInsecure: false,
  };

  const links = buildUserTrojanLinks(user, [target]);
  assert.equal(links.length, 1);
  assert.equal(links[0].protocol, 'trojan');
  assert.ok(links[0].link.startsWith('trojan://'));

  const clash = buildClashYaml(user, [target]);
  assert.ok(clash.includes('type: trojan'));

  const singbox = JSON.parse(buildSingboxJson(user, [target])) as {
    outbounds: Array<{ type: string; password?: string }>;
  };
  const trojanOutbound = singbox.outbounds.find((o) => o.type === 'trojan');
  assert.ok(trojanOutbound);
  assert.equal(trojanOutbound.password, user.trojanPassword);
});

test('buildXrayConfig compiles dynamic routing rules and WARP WireGuard outbound', () => {
  const user = makeUser();
  const now = new Date('2026-12-19T12:00:00Z');
  const warpSettings: PanelSettings = {
    ...baseSettings,
    routing: {
      blockBitTorrent: true,
      blockPrivateIp: true,
      blockAds: true,
      blockQuic: true,
      directRu: true,
      customRules: [
        {
          id: 'r1',
          name: 'OpenAI via WARP',
          enabled: true,
          matchType: 'domain',
          values: ['geosite:openai'],
          outboundTag: 'warp',
        },
      ],
    },
    warp: {
      enabled: true,
      privateKey: 'cHJpdmF0ZS1rZXktdGVzdC0xMjM0NTY3ODkwMTIzNDU2',
      publicKey: 'bm9tYWQtcHVibGljLWtleS10ZXN0LTEyMzQ1Njc4OTA=',
      endpoint: 'engage.cloudflareclient.com:2408',
      addresses: ['172.16.0.2/32'],
      mtu: 1280,
    },
  };

  const cfgWithWarp = buildXrayConfig([user], warpSettings, now);
  const warpOutbound = cfgWithWarp.outbounds.find((ob) => ob.tag === 'warp');
  assert.ok(warpOutbound);
  assert.equal(warpOutbound.protocol, 'wireguard');

  const rules = cfgWithWarp.routing.rules as Array<Record<string, unknown>>;
  assert.ok(rules.some((r) => Array.isArray(r.domain) && r.domain.includes('geosite:category-ads-all') && r.outboundTag === 'block'));
  assert.ok(rules.some((r) => r.network === 'udp' && r.port === '443' && r.outboundTag === 'block'));
  assert.ok(rules.some((r) => Array.isArray(r.domain) && r.domain.includes('geosite:category-ru') && r.outboundTag === 'direct'));
  assert.ok(rules.some((r) => Array.isArray(r.domain) && r.domain.includes('geosite:openai') && r.outboundTag === 'warp'));

  const cfgNoWarp = buildXrayConfig(
    [user],
    { ...warpSettings, warp: { ...warpSettings.warp!, enabled: false } },
    now
  );
  assert.equal(cfgNoWarp.outbounds.some((ob) => ob.tag === 'warp'), false);
  const noWarpRules = cfgNoWarp.routing.rules as Array<Record<string, unknown>>;
  assert.ok(noWarpRules.some((r) => Array.isArray(r.domain) && r.domain.includes('geosite:openai') && r.outboundTag === 'direct'));
});

test('shouldResetUserTraffic respects no_reset, day, week, and month cycles', () => {
  const now = new Date('2026-12-19T12:00:00Z');
  const createdAt = '2026-01-01T00:00:00Z';
  assert.equal(shouldResetUserTraffic({ trafficResetStrategy: 'no_reset', lastTrafficResetAt: '2026-01-01T00:00:00Z', createdAt }, now), false);
  assert.equal(shouldResetUserTraffic({ trafficResetStrategy: 'day', lastTrafficResetAt: '2026-12-19T06:00:00Z', createdAt }, now), false);
  assert.equal(shouldResetUserTraffic({ trafficResetStrategy: 'day', lastTrafficResetAt: '2026-12-18T11:59:59Z', createdAt }, now), true);
  assert.equal(shouldResetUserTraffic({ trafficResetStrategy: 'week', lastTrafficResetAt: '2026-12-15T00:00:00Z', createdAt }, now), false);
  assert.equal(shouldResetUserTraffic({ trafficResetStrategy: 'week', lastTrafficResetAt: '2026-12-10T00:00:00Z', createdAt }, now), true);
  assert.equal(shouldResetUserTraffic({ trafficResetStrategy: 'month', lastTrafficResetAt: '2026-12-01T00:00:00Z', createdAt }, now), false);
  assert.equal(shouldResetUserTraffic({ trafficResetStrategy: 'month', lastTrafficResetAt: '2026-11-18T00:00:00Z', createdAt }, now), true);
});

test('formatRemarkTemplate interpolates dynamic subscription remark variables', () => {
  const user = makeUser({
    name: 'alice',
    trafficLimitGb: 10,
    uploadBytes: 0,
    downloadBytes: 2 * 1024 * 1024 * 1024,
    expiresAt: '2027-01-15',
  });
  const srv: SubscriptionServerTarget = {
    id: 'srv-de',
    name: 'Frankfurt',
    country: 'DE',
    address: 'de.example.com',
    port: 443,
    sni: 'www.microsoft.com',
    fingerprint: 'chrome',
    flow: 'xtls-rprx-vision',
    networkType: 'tcp',
    publicKey: baseSettings.publicKey,
    shortIds: baseSettings.shortIds,
    ssEnabled: false,
    ssPort: 8388,
    ssCipher: '2022-blake3-aes-256-gcm',
    ssServerKey: generateShadowsocks2022Key('2022-blake3-aes-256-gcm'),
    hy2Enabled: false,
    hy2Port: 8443,
    hy2Sni: 'de.example.com',
    hy2Insecure: false,
    hy2ObfsPassword: '',
  };
  const rendered = formatRemarkTemplate(
    '{FLAG} {NAME} [{PROTO}] {USER} · {LEFT} · {LIMIT}',
    { user, srv, proto: 'Trojan' }
  );
  assert.ok(rendered.includes('🇩🇪'));
  assert.ok(rendered.includes('Frankfurt'));
  assert.ok(rendered.includes('[Trojan]'));
  assert.ok(rendered.includes('alice'));
  assert.ok(rendered.includes('8.00 GB'));
  assert.ok(rendered.includes('10 GB'));
});


