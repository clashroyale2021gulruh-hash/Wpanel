import assert from 'node:assert/strict';
import test from 'node:test';
import {
  applySubProfileFilter,
  buildWebhookPayload,
  detectCountryFromName,
  maskWebhookUrl,
  parseBulkUsersInput,
  renderPublicStatusPage,
  signWebhookBody,
  validateWebhookUrl,
} from '../server/v15Mega.ts';
import { getPaths, setPersistHook } from '../server/store.ts';

test('detectCountryFromName recognizes flags, codes, and cities', () => {
  assert.equal(detectCountryFromName('🇩🇪 Frankfurt Fast')?.code, 'DE');
  assert.equal(detectCountryFromName('Amsterdam Relay 01')?.code, 'NL');
  assert.equal(detectCountryFromName('US New York Edge')?.code, 'US');
  assert.equal(detectCountryFromName('Istanbul Core')?.code, 'TR');
  assert.equal(detectCountryFromName('Tokyo Gaming')?.code, 'JP');
  assert.equal(detectCountryFromName('Unknown Node XYZ'), null);
});

test('parseBulkUsersInput parses valid rows and reports invalid lines', () => {
  const res = parseBulkUsersInput(
    [
      '# comment line',
      'ivan, 100, 30, Telegram @ivan',
      'alina, inf, forever, VIP',
      'artem',
      'x, 10, 30',
      'kate, -5, 30',
    ].join('\n'),
    { trafficLimitGb: 50, durationDays: 14 }
  );

  assert.equal(res.rows.length, 3);
  assert.equal(res.rows[0].name, 'ivan');
  assert.equal(res.rows[0].trafficLimitGb, 100);
  assert.equal(res.rows[0].durationDays, 30);
  assert.equal(res.rows[1].trafficLimitGb, null);
  assert.equal(res.rows[1].durationDays, null);
  assert.equal(res.rows[2].name, 'artem');
  assert.equal(res.rows[2].trafficLimitGb, 50);
  assert.equal(res.rows[2].durationDays, 14);
  assert.equal(res.errors.length, 2);
});

test('validateWebhookUrl blocks SSRF local and private destinations', () => {
  assert.equal(validateWebhookUrl('https://api.telegram.org/bot123/sendMessage').ok, true);
  assert.equal(validateWebhookUrl('http://localhost:3000/hook').ok, false);
  assert.equal(validateWebhookUrl('http://127.0.0.1/admin').ok, false);
  assert.equal(validateWebhookUrl('http://169.254.169.254/latest/meta-data').ok, false);
  assert.equal(validateWebhookUrl('http://10.0.0.1/internal').ok, false);
  assert.equal(validateWebhookUrl('http://192.168.1.10/hook').ok, false);
  assert.equal(validateWebhookUrl('file:///etc/passwd').ok, false);
});

test('maskWebhookUrl hides long secret segments and signWebhookBody is deterministic', () => {
  const masked = maskWebhookUrl('https://api.telegram.org/bot1234567890ABCDEFGHIJ/sendMessage');
  assert.equal(masked.includes('••••'), true);
  assert.equal(masked.includes('1234567890ABCDEFGHIJ'), false);

  const sig1 = signWebhookBody('{"ok":true}', 'topsecret');
  const sig2 = signWebhookBody('{"ok":true}', 'topsecret');
  const sig3 = signWebhookBody('{"ok":false}', 'topsecret');
  assert.equal(sig1, sig2);
  assert.notEqual(sig1, sig3);
  assert.equal(sig1.length, 64);
});

test('buildWebhookPayload escapes Telegram HTML and formats Discord/Generic JSON', () => {
  const tg = JSON.parse(
    buildWebhookPayload(
      { kind: 'telegram', telegramChatId: '-100123', name: 'Ops <Bot>' },
      'invite.redeemed',
      'User <script>alert(1)</script> activated',
      {}
    )
  );
  assert.equal(tg.chat_id, '-100123');
  assert.equal(tg.parse_mode, 'HTML');
  assert.equal(tg.text.includes('<script>'), false);
  assert.equal(tg.text.includes('&lt;script&gt;'), true);

  const dc = JSON.parse(
    buildWebhookPayload({ kind: 'discord', name: 'Ops' }, 'server.down', 'DE down')
  );
  assert.equal(Array.isArray(dc.embeds), true);
  assert.equal(dc.embeds[0].description, 'DE down');

  const gen = JSON.parse(
    buildWebhookPayload({ kind: 'generic', name: 'Hook' }, 'panel.test', 'Ping', { a: 1 })
  );
  assert.equal(gen.event, 'panel.test');
  assert.equal(gen.data.a, 1);
});

test('applySubProfileFilter filters by protocol, country, latency, unreachable, and sorts by ping', () => {
  const nodes = [
    { id: '1', country: 'DE', nodeMode: 'external' as const, externalProtocol: 'vless-reality', latencyMs: 120, healthStatus: 'healthy' as const },
    { id: '2', country: 'DE', nodeMode: 'external' as const, externalProtocol: 'vless-reality', latencyMs: 40, healthStatus: 'healthy' as const },
    { id: '3', country: 'US', nodeMode: 'external' as const, externalProtocol: 'vless-reality', latencyMs: 25, healthStatus: 'healthy' as const },
    { id: '4', country: 'DE', nodeMode: 'external' as const, externalProtocol: 'shadowsocks', latencyMs: 30, healthStatus: 'healthy' as const },
    { id: '5', country: 'DE', nodeMode: 'external' as const, externalProtocol: 'vless-reality', latencyMs: 10, healthStatus: 'unreachable' as const },
  ];

  const out = applySubProfileFilter(nodes, {
    protocols: ['vless-reality'],
    countries: ['DE'],
    includeTags: [],
    maxLatencyMs: 150,
    sortByPing: true,
    hideUnreachable: true,
    maxNodes: 2,
  });

  assert.deepEqual(
    out.map((n) => n.id),
    ['2', '1']
  );
});

test('renderPublicStatusPage escapes untrusted HTML and applies branding theme', () => {
  const html = renderPublicStatusPage({
    brandTitle: '<img src=x onerror=alert(1)> VPN',
    logoGlyph: '⚡',
    accentPreset: 'violet',
    footerText: '<b>Footer</b>',
    supportUrl: 'javascript:alert(1)',
    maintenanceMode: true,
    maintenanceMessage: '<script>evil()</script>',
    checkedAt: '2026-12-22T00:00:00.000Z',
    uptimePercent: 75,
    totalNodes: 4,
    healthyNodes: 3,
    regions: [
      { country: 'DE', total: 2, healthy: 2, degraded: 0, unreachable: 0, avgLatencyMs: 42 },
    ],
    announcements: [
      { title: '<svg onload=1>', message: 'Updated', pinned: true, createdAt: '2026-12-22T00:00:00.000Z' },
    ],
  });

  assert.equal(html.includes('#A78BFA'), true);
  assert.equal(html.includes('<img src=x'), false);
  assert.equal(html.includes('<script>evil()'), false);
  assert.equal(html.includes('<svg onload=1>'), false);
  assert.equal(html.includes('javascript:alert(1)'), false);
  assert.equal(html.includes('Ведутся технические работы'), true);
});

test('store exports setPersistHook and getPaths works cleanly', () => {
  assert.equal(typeof setPersistHook, 'function');
  const paths = getPaths();
  assert.equal(typeof paths.dataDir, 'string');
  assert.equal(paths.configPath.endsWith('config.json'), true);
  setPersistHook(null);
});

test('applySubProfileFilter respects includeTags filter', () => {
  const nodes = [
    { id: '1', country: 'DE', nodeMode: 'external' as const, externalProtocol: 'vless-reality', latencyMs: 40, healthStatus: 'healthy' as const, tags: ['gaming', 'eu-fast'] },
    { id: '2', country: 'DE', nodeMode: 'external' as const, externalProtocol: 'vless-reality', latencyMs: 25, healthStatus: 'healthy' as const, tags: ['streaming'] },
    { id: '3', country: 'NL', nodeMode: 'external' as const, externalProtocol: 'vless-reality', latencyMs: 50, healthStatus: 'healthy' as const, tags: [] },
  ];

  const out = applySubProfileFilter(nodes, {
    protocols: [],
    countries: [],
    includeTags: ['gaming'],
    maxLatencyMs: null,
    sortByPing: true,
    hideUnreachable: true,
    maxNodes: null,
  });

  assert.deepEqual(out.map((n) => n.id), ['1']);
});

test('renderRedeemPage applies accent palette, maintenance mode, logo glyph, and escapes XSS', async () => {
  const { renderRedeemPage } = await import('../server/redeemPage.ts');
  const html = renderRedeemPage({
    brandTitle: 'My VPN',
    code: 'VIP-2026',
    accentPreset: 'cyan',
    logoGlyph: '★',
    footerText: '<b>Footer</b>',
    showStatusLink: true,
    maintenanceMode: true,
    maintenanceMessage: '<script>x()</script>',
    planSummary: {
      planName: 'Pro',
      trafficLimitGb: 100,
      durationDays: 30,
      maxDevices: 3,
      onHold: false,
      remainingUses: 5,
      expiresAt: null,
      protocol: 'vless-reality',
    },
  });

  assert.equal(html.includes('#38BDF8'), true);
  assert.equal(html.includes('★'), true);
  assert.equal(html.includes('Ведутся технические работы'), true);
  assert.equal(html.includes('/status'), true);
  assert.equal(html.includes('<script>x()'), false);
  assert.equal(html.includes('<b>Footer</b>'), false);
});

test('renderStatusBadgeSvg renders valid SVG, applies accent/tone colors, and escapes XML', async () => {
  const { renderStatusBadgeSvg } = await import('../server/v15Mega.ts');
  const okSvg = renderStatusBadgeSvg({
    label: 'My<VPN>',
    value: '99% online',
    accentPreset: 'rose',
    tone: 'ok',
  });
  assert.equal(okSvg.startsWith('<svg '), true);
  assert.equal(okSvg.includes('#FB7185'), true);
  assert.equal(okSvg.includes('My&lt;VPN&gt;'), true);
  assert.equal(okSvg.includes('<VPN>'), false);

  const maintSvg = renderStatusBadgeSvg({
    label: 'VPN',
    value: 'maintenance',
    accentPreset: 'mint',
    maintenanceMode: true,
  });
  assert.equal(maintSvg.includes('#F59E0B'), true);
  assert.equal(maintSvg.includes('maintenance'), true);
});

test('buildPanelDigestText formats summary accurately and handles empty nodes/latency', async () => {
  const { buildPanelDigestText } = await import('../server/v15Mega.ts');
  const text = buildPanelDigestText({
    brandTitle: 'Mega VPN',
    usersTotal: 10,
    usersActive: 8,
    usersExpiringSoon: 2,
    usersOverLimit: 1,
    trafficLabel: '125 ГБ',
    serversTotal: 4,
    serversHealthy: 3,
    serversUnreachable: 1,
    avgLatencyMs: 48,
    invitesActive: 6,
  });
  assert.equal(text.includes('Mega VPN'), true);
  assert.equal(text.includes('8 актив. из 10'), true);
  assert.equal(text.includes('3/4 живых (75%)'), true);
  assert.equal(text.includes('48 мс'), true);
  assert.equal(text.includes('Активные промокоды: 6'), true);

  const empty = buildPanelDigestText({
    brandTitle: 'Empty VPN',
    usersTotal: 0,
    usersActive: 0,
    usersExpiringSoon: 0,
    usersOverLimit: 0,
    trafficLabel: '0 Б',
    serversTotal: 0,
    serversHealthy: 0,
    serversUnreachable: 0,
    avgLatencyMs: null,
    invitesActive: 0,
  });
  assert.equal(empty.includes('100%'), true);
  assert.equal(empty.includes('ср. пинг: —'), true);
});

test('renderPublicStatusPage includes auto-refresh, SVG badge, and JSON API link', () => {
  const html = renderPublicStatusPage({
    brandTitle: 'Status Test',
    logoGlyph: 'V',
    accentPreset: 'mint',
    footerText: 'OK',
    supportUrl: '',
    maintenanceMode: false,
    maintenanceMessage: '',
    checkedAt: '2026-12-22T00:00:00.000Z',
    uptimePercent: 100,
    totalNodes: 2,
    healthyNodes: 2,
    regions: [],
    announcements: [],
  });
  assert.equal(html.includes('toggleAutoRefresh()'), true);
  assert.equal(html.includes('/api/public/badge.svg'), true);
  assert.equal(html.includes('/api/public/status'), true);
});

test('renderPublicSubPage renders search input, country filter chips, QR zoom, and TXT download safely', async () => {
  const { renderPublicSubPage } = await import('../server/subPage.ts');
  const html = renderPublicSubPage({
    profileTitle: 'Test VPN',
    userName: 'Alice',
    status: 'active',
    onHold: false,
    onHoldDays: null,
    maxDevices: 3,
    deviceCount: 1,
    uploadBytes: 1000,
    downloadBytes: 2000,
    trafficLimitGb: 50,
    expiresAt: '2027-01-01',
    announceText: '',
    supportUrl: '',
    subscriptionUrl: 'https://vpn.example.com/api/sub/tok123',
    happDeepLink: 'happ://add/tok123',
    happRoutingDeepLink: 'happ://routing/tok123',
    clashUrl: 'https://vpn.example.com/api/sub/tok123?format=clash',
    singboxUrl: 'https://vpn.example.com/api/sub/tok123?format=singbox',
    qrDataUrl: 'data:image/png;base64,AAAA',
    links: [
      { serverId: 's1', serverName: 'DE Node <1>', country: 'DE', protocol: 'vless-reality', link: 'vless://1' },
      { serverId: 's2', serverName: 'NL Node', country: 'NL', protocol: 'shadowsocks', link: 'ss://2' },
    ],
  });
  assert.equal(html.includes('id="node-search"'), true);
  assert.equal(html.includes('id="country-tabs"'), true);
  assert.equal(html.includes('data-country="DE"'), true);
  assert.equal(html.includes('data-country="NL"'), true);
  assert.equal(html.includes('id="qr-modal"'), true);
  assert.equal(html.includes('downloadAllLinks()'), true);
  assert.equal(html.includes('<1>'), false);
  assert.equal(html.includes('&lt;1&gt;'), true);
  assert.equal(html.includes('id="proto-tabs"'), true);
  assert.equal(html.includes('data-proto="vless-reality"'), true);
  assert.equal(html.includes('data-proto="shadowsocks"'), true);
  assert.equal(html.includes('data-proto="hysteria2"'), false);
  assert.equal(html.includes('color-mix(in srgb, var(--accent)'), true);
});

test('renderPublicSubPage hides protocol tabs when only a single protocol is present', async () => {
  const { renderPublicSubPage } = await import('../server/subPage.ts');
  const html = renderPublicSubPage({
    profileTitle: 'Single Proto',
    userName: 'Bob',
    status: 'active',
    onHold: false,
    onHoldDays: null,
    maxDevices: null,
    uploadBytes: 0,
    downloadBytes: 0,
    trafficLimitGb: null,
    expiresAt: null,
    announceText: '',
    supportUrl: '',
    subscriptionUrl: 'https://vpn.example.com/api/sub/tok456',
    happDeepLink: 'happ://add/tok456',
    happRoutingDeepLink: 'happ://routing/tok456',
    clashUrl: 'https://vpn.example.com/api/sub/tok456?format=clash',
    singboxUrl: 'https://vpn.example.com/api/sub/tok456?format=singbox',
    qrDataUrl: 'data:image/png;base64,AAAA',
    links: [
      { serverId: 's1', serverName: 'DE Node', country: 'DE', protocol: 'vless-reality', link: 'vless://1' },
      { serverId: 's2', serverName: 'FI Node', country: 'FI', protocol: 'vless-reality', link: 'vless://2' },
    ],
  });
  assert.equal(html.includes('id="proto-tabs"'), false);
  assert.equal(html.includes('id="country-tabs"'), true);
});

test('isPrivateOrLocalIp blocks IPv4-mapped IPv6, numeric/hex/octal IPs, and metadata hosts', async () => {
  const { isPrivateOrLocalIp } = await import('../server/v15Mega.ts');
  assert.equal(isPrivateOrLocalIp('::ffff:127.0.0.1'), true);
  assert.equal(isPrivateOrLocalIp('::ffff:169.254.169.254'), true);
  assert.equal(isPrivateOrLocalIp('::ffff:7f00:1'), true);
  assert.equal(isPrivateOrLocalIp('::ffff:a9fe:a9fe'), true);
  assert.equal(isPrivateOrLocalIp('2130706433'), true);
  assert.equal(isPrivateOrLocalIp('0x7f000001'), true);
  assert.equal(isPrivateOrLocalIp('0177.0.0.1'), true);
  assert.equal(isPrivateOrLocalIp('metadata.google.internal'), true);
  assert.equal(isPrivateOrLocalIp('1.1.1.1'), false);
  assert.equal(isPrivateOrLocalIp('example.com'), false);
});

test('isBlockedMetadataUrl blocks IPv4-mapped IPv6 and integer IP encodings', async () => {
  const { isBlockedMetadataUrl } = await import('../server/serverProbe.ts');
  assert.equal(isBlockedMetadataUrl('http://[::ffff:169.254.169.254]/latest/meta-data/'), true);
  assert.equal(isBlockedMetadataUrl('http://[::ffff:a9fe:a9fe]/latest/meta-data/'), true);
  assert.equal(isBlockedMetadataUrl('http://2852039166/latest/meta-data/'), true);
  assert.equal(isBlockedMetadataUrl('https://node.example.org/health'), false);
});

test('store persistence adapter supports mode reporting, sync hook, and awaited flush', async () => {
  const {
    flushPersistence,
    getPersistenceMode,
    setPersistenceAdapter,
    syncPersistenceBeforeRequest,
  } = await import('../server/store.ts');
  let synced = 0;
  let flushed = 0;
  setPersistenceAdapter({
    getMode: () => 'blobs',
    syncBeforeRequest: async () => {
      synced += 1;
    },
    flush: async () => {
      flushed += 1;
      return { ok: false, mode: 'blobs', error: 'simulated failure' };
    },
  });
  try {
    assert.equal(getPersistenceMode(), 'blobs');
    await syncPersistenceBeforeRequest();
    assert.equal(synced, 1);
    const res = await flushPersistence({ force: true, httpMethod: 'POST' });
    assert.equal(flushed, 1);
    assert.equal(res.ok, false);
    assert.equal(res.mode, 'blobs');
  } finally {
    setPersistenceAdapter(null);
  }
});

