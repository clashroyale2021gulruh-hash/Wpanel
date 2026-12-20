import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import {
  getLocalHostMetrics,
  isBlockedMetadataUrl,
  isPlaceholderHost,
  probeRemoteAgent,
  probeTcpPort,
} from '../server/serverProbe.ts';
import {
  getServerShareClient,
  rotateServerShareCredentials,
} from '../server/store.ts';
import { buildClientDeepLinks } from '../src/utils.ts';

test('isPlaceholderHost identifies example domains and empty hosts', () => {
  assert.equal(isPlaceholderHost(''), true);
  assert.equal(isPlaceholderHost('example.com'), true);
  assert.equal(isPlaceholderHost('nl.example.com'), true);
  assert.equal(isPlaceholderHost('node.example.org'), true);
  assert.equal(isPlaceholderHost('demo.invalid'), true);
  assert.equal(isPlaceholderHost('203.0.113.10'), false);
  assert.equal(isPlaceholderHost('vpn.my-real-vps.de'), false);
});

test('isBlockedMetadataUrl blocks cloud metadata and non-http schemes', () => {
  assert.equal(isBlockedMetadataUrl('http://169.254.169.254/latest/meta-data/'), true);
  assert.equal(isBlockedMetadataUrl('http://metadata.google.internal/computeMetadata/v1/'), true);
  assert.equal(isBlockedMetadataUrl('file:///etc/passwd'), true);
  assert.equal(isBlockedMetadataUrl('not-a-url'), true);
  assert.equal(isBlockedMetadataUrl('https://vpn.my-real-vps.de:8443'), false);
  assert.equal(isBlockedMetadataUrl('http://127.0.0.1:8080'), false);
});

test('getLocalHostMetrics returns bounded real OS numbers', () => {
  const m = getLocalHostMetrics(os.tmpdir());
  assert.ok(Number.isFinite(m.cpuPercent) && m.cpuPercent >= 0 && m.cpuPercent <= 100);
  assert.ok(Number.isFinite(m.ramPercent) && m.ramPercent >= 0 && m.ramPercent <= 100);
  assert.ok(m.ramTotalBytes > 0);
  assert.ok(m.ramUsedBytes >= 0 && m.ramUsedBytes <= m.ramTotalBytes);
  assert.ok(m.diskPercent === null || (m.diskPercent >= 0 && m.diskPercent <= 100));
  assert.ok(m.uptimeSeconds >= 0);
});

test('probeTcpPort skips placeholders, rejects invalid ports, and measures real TCP server', async () => {
  const placeholder = await probeTcpPort('nl.example.com', 443, 500);
  assert.equal(placeholder.reachable, false);
  assert.equal(placeholder.latencyMs, null);

  const badPort = await probeTcpPort('127.0.0.1', 0, 500);
  assert.equal(badPort.reachable, false);
  assert.equal(badPort.latencyMs, null);

  const server = net.createServer((sock) => sock.end());
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');

  try {
    const ok = await probeTcpPort('127.0.0.1', addr.port, 1000);
    assert.equal(ok.reachable, true);
    assert.ok(typeof ok.latencyMs === 'number' && ok.latencyMs >= 1);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('probeRemoteAgent blocks metadata/placeholders and filters invalid telemetry to null', async () => {
  const meta = await probeRemoteAgent('http://169.254.169.254/health');
  assert.equal(meta.ok, false);
  assert.equal(meta.cpuPercent, null);

  const ph = await probeRemoteAgent('https://nl.example.com:8443');
  assert.equal(ph.ok, false);
  assert.equal(ph.ramPercent, null);

  const server = http.createServer((req, res) => {
    if (req.url === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          cpuPercent: 24.6,
          ramPercent: 51.2,
          diskPercent: 180, // out of bounds -> must become null
          xrayRunning: true,
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === 'object');

  try {
    const res = await probeRemoteAgent(`http://127.0.0.1:${addr.port}`, 'secret-token', 1500);
    assert.equal(res.ok, true);
    assert.equal(res.cpuPercent, 24.6);
    assert.equal(res.ramPercent, 51.2);
    assert.equal(res.diskPercent, null);
    assert.equal(res.xrayRunning, true);
    assert.ok(typeof res.latencyMs === 'number' && res.latencyMs >= 1);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test('getServerShareClient and rotateServerShareCredentials manage distinct server share credentials', () => {
  const clone = {
    id: 'srv-test',
    name: 'Test Node',
    enabled: true,
    ssCipher: '2022-blake3-aes-256-gcm',
    shareEnabled: true,
    shareToken: 'initial-token-1234',
    shareUuid: '11111111-2222-4333-8444-555555555555',
    shareSsPassword: 'initial-ss-password-value',
    shareHy2Password: 'initial-hy2-password-value',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  } as Parameters<typeof getServerShareClient>[0];

  const clientBefore = getServerShareClient(clone);
  assert.equal(clientBefore.enabled, true);
  assert.ok(clientBefore.uuid.length > 10);
  assert.ok(clientBefore.ssPassword && clientBefore.ssPassword.length > 10);
  assert.ok(clientBefore.hy2Password && clientBefore.hy2Password.length > 10);

  const oldToken = clone.shareToken;
  const oldUuid = clone.shareUuid;
  rotateServerShareCredentials(clone);

  assert.notEqual(clone.shareToken, oldToken);
  assert.notEqual(clone.shareUuid, oldUuid);
  const clientAfter = getServerShareClient(clone);
  assert.equal(clientAfter.uuid, clone.shareUuid);
});

test('buildClientDeepLinks emits canonical URLs with format parameters for Clash and sing-box', () => {
  const subUrl = 'https://panel.test/api/sub/abc123';
  const res = buildClientDeepLinks(subUrl, 'Helsinki');

  assert.equal(res.clashUrl, 'https://panel.test/api/sub/abc123?format=clash');
  assert.equal(res.singboxUrl, 'https://panel.test/api/sub/abc123?format=singbox');

  const v2 = res.clients.find((c) => c.id === 'v2rayng');
  const clash = res.clients.find((c) => c.id === 'clash');
  const sb = res.clients.find((c) => c.id === 'singbox');
  const sr = res.clients.find((c) => c.id === 'shadowrocket');
  const str = res.clients.find((c) => c.id === 'streisand');

  assert.ok(v2?.href.startsWith('v2rayng://install-sub?url='));
  assert.ok(clash?.href.includes(encodeURIComponent(res.clashUrl)));
  assert.ok(sb?.href.includes(encodeURIComponent(res.singboxUrl)));
  assert.ok(sr?.href.startsWith('shadowrocket://add/sub://') && sr.href.includes('remarks=Helsinki'));
  assert.equal(str?.href, `streisand://import/${subUrl}`);
});
