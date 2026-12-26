import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseBotCommand,
  extractTrafficLimitGb,
  extractDurationDays,
  extractMaxDevices,
  extractProtocol,
} from '../src/lib/panelBotParser.ts';
import type { VpnServer } from '../src/types.ts';

function makeServer(overrides: Partial<VpnServer> & { id: string; name: string; country: string }): VpnServer {
  return {
    host: '1.2.3.4',
    port: 443,
    protocol: 'vless-reality',
    enabled: true,
    sni: 'example.com',
    fingerprint: 'chrome',
    publicKey: 'pk',
    shortId: 'ab',
    spiderX: '/',
    flow: 'xtls-rprx-vision',
    security: 'reality',
    createdAt: new Date().toISOString(),
    ...overrides,
  } as VpnServer;
}

const sampleServers: VpnServer[] = [
  makeServer({ id: 'srv-de', name: 'Frankfurt DE-1', country: 'DE', enabled: true }),
  makeServer({ id: 'srv-nl', name: 'Amsterdam NL-1', country: 'NL', enabled: true }),
  makeServer({ id: 'srv-fi', name: 'Helsinki FI-1', country: 'FI', enabled: false }),
];

test('parses typo create request with missing traffic and duration', () => {
  const res = parseBotCommand('мозадй впн для эмин все сервера', {
    servers: sampleServers,
    userNames: [],
  });
  assert.equal(res.intent, 'create_user');
  assert.equal(res.draft.name, 'Эмин');
  assert.equal(res.draft.serverMode, 'all');
  assert.deepEqual(res.draft.serverIds, ['srv-de', 'srv-nl']);
  assert.equal(res.draft.trafficLimitGb, undefined);
  assert.equal(res.draft.durationDays, undefined);
});

test('parses full create request with country alias, GB and days', () => {
  const res = parseBotCommand('создай впн для Иван DE 100 гб на 30 дней', {
    servers: sampleServers,
    userNames: [],
  });
  assert.equal(res.intent, 'create_user');
  assert.equal(res.draft.name, 'Иван');
  assert.equal(res.draft.serverMode, 'specific');
  assert.deepEqual(res.draft.serverIds, ['srv-de']);
  assert.equal(res.draft.trafficLimitGb, 100);
  assert.equal(res.draft.durationDays, 30);
});

test('parses unlimited forever hysteria2 request with max devices', () => {
  const res = parseBotCommand('сделай vpn мария безлимит бессрочно hysteria2 3 устройства', {
    servers: sampleServers,
    userNames: [],
    allowedProtocols: ['vless-reality', 'hysteria2'],
  });
  assert.equal(res.intent, 'create_user');
  assert.equal(res.draft.name, 'Мария');
  assert.equal(res.draft.trafficLimitGb, null);
  assert.equal(res.draft.durationDays, null);
  assert.equal(res.draft.protocol, 'hysteria2');
  assert.equal(res.draft.maxDevices, 3);
});

test('parses management intents with known Russian client names', () => {
  const ctx = { servers: sampleServers, userNames: ['Эмин', 'Мария'] };

  const extend = parseBotCommand('продли Эмин на 15 дней', ctx);
  assert.equal(extend.intent, 'extend_user');
  assert.equal(extend.targetName, 'Эмин');
  assert.equal(extend.days, 15);

  const disable = parseBotCommand('отключи Эмин', ctx);
  assert.equal(disable.intent, 'disable_user');
  assert.equal(disable.targetName, 'Эмин');

  const enable = parseBotCommand('включи Мария', ctx);
  assert.equal(enable.intent, 'enable_user');
  assert.equal(enable.targetName, 'Мария');

  const resetTraffic = parseBotCommand('сбрось трафик Эмин', ctx);
  assert.equal(resetTraffic.intent, 'reset_traffic');
  assert.equal(resetTraffic.targetName, 'Эмин');

  const resetDevices = parseBotCommand('сбрось устройства Мария', ctx);
  assert.equal(resetDevices.intent, 'reset_devices');
  assert.equal(resetDevices.targetName, 'Мария');
});

test('parses operational commands', () => {
  const ctx = { servers: sampleServers, userNames: [] };

  assert.equal(parseBotCommand('проверь серверы', ctx).intent, 'check_servers');
  assert.equal(parseBotCommand('обнови драйв', ctx).intent, 'sync_drive');
  assert.equal(parseBotCommand('синхронизируй диск', ctx).intent, 'sync_drive');
  assert.equal(parseBotCommand('кто истекает', ctx).intent, 'list_expiring');
  assert.equal(parseBotCommand('статус', ctx).intent, 'status');
  assert.equal(parseBotCommand('тарифы', ctx).intent, 'list_plans');
  assert.equal(parseBotCommand('помощь', ctx).intent, 'help');
});

test('helper extractors handle TB, months, years, and allowedProtocols', () => {
  assert.equal(extractTrafficLimitGb('1.5 тб'), 1536);
  assert.equal(extractTrafficLimitGb('безлимитный'), null);
  assert.equal(extractDurationDays('3 мес'), 90);
  assert.equal(extractDurationDays('год'), 365);
  assert.equal(extractDurationDays('бессрочно'), null);
  assert.equal(extractMaxDevices('5 девайсов'), 5);
  assert.equal(extractProtocol('trojan', ['vless-reality']), undefined);
  assert.equal(extractProtocol('trojan', ['vless-reality', 'trojan']), 'trojan');
});
