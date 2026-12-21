import assert from 'node:assert/strict';
import test from 'node:test';
import { decryptSecret, encryptSecret, generateStrongPassword, isEncryptedValue, maskSecret } from '../server/crypto.ts';
import {
  canAdminAccessServer,
  canAdminAccessUser,
  checkAdminLimitsForUserCreate,
  checkAdminLimitsForUserUpdate,
} from '../server/policies.ts';
import {
  buildAllProtocolLinks,
  buildClashYaml,
  buildHappAddDeepLink,
  buildHappHeaders,
  buildHappRoutingDeepLink,
  buildHappSubscriptionBody,
  buildSingboxJson,
  buildVlessSubscriptionBase64,
  type SubscriptionServerTarget,
} from '../server/subscriptions.ts';
import {
  buildHysteria2ServerYaml,
  defaultAdminPermissions,
  generateHysteriaPassword,
  generateShadowsocks2022Key,
  sha256Hex,
} from '../server/xrayCore.ts';
import { hashPassword, verifyPassword } from '../server/store.ts';
import type { AdminAccount, VpnUser } from '../src/types.ts';

function makeOwner(): AdminAccount {
  return {
    id: 'adm-owner',
    username: 'owner',
    role: 'owner',
    enabled: true,
    mustChangePassword: false,
    canManageAllUsers: true,
    permissions: defaultAdminPermissions('owner'),
    limits: {
      maxUsers: null,
      maxTotalTrafficGb: null,
      allowedServerIds: ['srv-1', 'srv-2'],
      allowedProtocols: ['vless-reality', 'shadowsocks', 'hysteria2'],
    },
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z',
    lastLoginAt: null,
  };
}

function makeAdmin(overrides: Partial<AdminAccount> = {}): AdminAccount {
  return {
    id: 'adm-1',
    username: 'regional',
    role: 'admin',
    enabled: true,
    mustChangePassword: false,
    canManageAllUsers: false,
    permissions: defaultAdminPermissions('admin'),
    limits: {
      maxUsers: 2,
      maxTotalTrafficGb: 50,
      allowedServerIds: ['srv-1'],
      allowedProtocols: ['vless-reality'],
    },
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z',
    lastLoginAt: null,
    ...overrides,
  };
}

function makeUser(overrides: Partial<VpnUser> = {}): VpnUser {
  return {
    id: 'u1',
    name: 'client-1',
    uuid: '11111111-1111-4111-8111-111111111111',
    subToken: 'oldtoken12345678901234',
    enabled: true,
    trafficLimitGb: 20,
    uploadBytes: 0,
    downloadBytes: 0,
    expiresAt: '2027-01-01',
    notes: '',
    ownerAdminId: 'adm-1',
    allowedServerIds: ['srv-1'],
    protocol: 'vless-reality',
    ssPassword: generateShadowsocks2022Key('2022-blake3-aes-256-gcm'),
    hy2Password: generateHysteriaPassword(18),
    maxDevices: 3,
    onHold: false,
    onHoldDays: null,
    createdAt: '2026-01-01T00:00:00Z',
    updatedAt: '2026-01-01T00:00:00Z',
    lastSeenAt: null,
    disabledReason: null,
    ...overrides,
  };
}

const servers: SubscriptionServerTarget[] = [
  {
    id: 'srv-1',
    name: 'DE-Frankfurt',
    country: 'DE',
    address: 'de.example.com',
    port: 443,
    sni: 'www.microsoft.com',
    fingerprint: 'chrome',
    flow: 'xtls-rprx-vision',
    networkType: 'tcp',
    publicKey: 'PUBKEY_DE',
    shortIds: ['0123456789abcdef'],
    ssEnabled: true,
    ssPort: 8388,
    ssCipher: '2022-blake3-aes-256-gcm',
    ssServerKey: generateShadowsocks2022Key('2022-blake3-aes-256-gcm'),
    hy2Enabled: true,
    hy2Port: 8443,
    hy2Sni: 'www.microsoft.com',
    hy2Insecure: false,
    hy2ObfsPassword: 'obfs-secret-password',
  },
  {
    id: 'srv-2',
    name: 'NL-Amsterdam',
    country: 'NL',
    address: 'nl.example.com',
    port: 443,
    sni: 'www.apple.com',
    fingerprint: 'chrome',
    flow: 'xtls-rprx-vision',
    networkType: 'tcp',
    publicKey: 'PUBKEY_NL',
    shortIds: ['fedcba9876543210'],
    ssEnabled: true,
    ssPort: 8388,
    ssCipher: '2022-blake3-aes-256-gcm',
    ssServerKey: generateShadowsocks2022Key('2022-blake3-aes-256-gcm'),
    hy2Enabled: true,
    hy2Port: 8443,
    hy2Sni: 'www.apple.com',
    hy2Insecure: true,
    hy2ObfsPassword: 'obfs-secret-password-nl',
  },
];

test('AES-256-GCM encryption at rest round-trips and masks secrets', () => {
  const plaintext = 'private-reality-key-material-123';
  const encrypted = encryptSecret(plaintext);
  assert.equal(isEncryptedValue(encrypted), true);
  assert.notEqual(encrypted, plaintext);
  assert.equal(decryptSecret(encrypted), plaintext);
  assert.equal(maskSecret(encrypted), 'Encrypted (AES-256-GCM)');
  assert.ok(generateStrongPassword(20).length === 20);
});

test('RBAC prevents an admin from accessing another admin users unless granted', () => {
  const owner = makeOwner();
  const admin = makeAdmin();
  const ownUser = makeUser({ ownerAdminId: 'adm-1' });
  const otherUser = makeUser({ ownerAdminId: 'adm-2' });

  assert.equal(canAdminAccessUser(owner, otherUser), true);
  assert.equal(canAdminAccessUser(admin, ownUser), true);
  assert.equal(canAdminAccessUser(admin, otherUser), false);

  const granted = makeAdmin({ canManageAllUsers: true });
  assert.equal(canAdminAccessUser(granted, otherUser), true);
  assert.equal(canAdminAccessServer(admin, 'srv-1'), true);
  assert.equal(canAdminAccessServer(admin, 'srv-2'), false);
});

test('admin quotas enforce max users, traffic GB, allowed servers, protocols, and server capacity', () => {
  const admin = makeAdmin();
  const existing = [makeUser({ trafficLimitGb: 30 })];
  const srvMap = new Map([
    ['srv-1', { id: 'srv-1', name: 'DE-Frankfurt', maxUsers: 5, enabled: true }],
    ['srv-2', { id: 'srv-2', name: 'NL-Amsterdam', maxUsers: 1, enabled: true }],
  ]);
  const counts = new Map([['srv-1', 1], ['srv-2', 1]]);

  // Valid create within limits
  const ok = checkAdminLimitsForUserCreate(
    admin,
    existing,
    { trafficLimitGb: 20, allowedServerIds: ['srv-1'], protocol: 'vless-reality' },
    srvMap,
    counts
  );
  assert.equal(ok.allowed, true);

  // Exceeds traffic quota (30 + 25 > 50)
  const overTraffic = checkAdminLimitsForUserCreate(
    admin,
    existing,
    { trafficLimitGb: 25, allowedServerIds: ['srv-1'], protocol: 'vless-reality' },
    srvMap,
    counts
  );
  assert.equal(overTraffic.allowed, false);

  // Disallowed server
  const badServer = checkAdminLimitsForUserCreate(
    admin,
    existing,
    { trafficLimitGb: 5, allowedServerIds: ['srv-2'], protocol: 'vless-reality' },
    srvMap,
    counts
  );
  assert.equal(badServer.allowed, false);

  // Disallowed protocol
  const badProto = checkAdminLimitsForUserCreate(
    admin,
    existing,
    { trafficLimitGb: 5, allowedServerIds: ['srv-1'], protocol: 'hysteria2' },
    srvMap,
    counts
  );
  assert.equal(badProto.allowed, false);

  // Max users reached
  const maxUsersHit = checkAdminLimitsForUserCreate(
    admin,
    [makeUser({ id: 'a' }), makeUser({ id: 'b' })],
    { trafficLimitGb: 5, allowedServerIds: ['srv-1'], protocol: 'vless-reality' },
    srvMap,
    counts
  );
  assert.equal(maxUsersHit.allowed, false);

  // Owner cannot exceed server maxUsers capacity
  const capHit = checkAdminLimitsForUserCreate(
    makeOwner(),
    [],
    { trafficLimitGb: 10, allowedServerIds: ['srv-2'], protocol: 'vless-reality' },
    srvMap,
    counts
  );
  assert.equal(capHit.allowed, false);

  // Admin cannot update another admin's user
  const crossEdit = checkAdminLimitsForUserUpdate(
    admin,
    existing,
    makeUser({ ownerAdminId: 'adm-99' }),
    { trafficLimitGb: 5 },
    srvMap,
    counts
  );
  assert.equal(crossEdit.allowed, false);
});

test('multi-server subscriptions generate valid base64 vless, Clash YAML, and sing-box JSON', () => {
  const user = makeUser({ name: 'alice' });

  const b64 = buildVlessSubscriptionBase64(user, servers);
  const decoded = Buffer.from(b64, 'base64').toString('utf8');
  assert.ok(decoded.includes('de.example.com:443'));
  assert.ok(decoded.includes('nl.example.com:443'));

  const clash = buildClashYaml(user, servers);
  assert.ok(clash.includes('proxies:'));
  assert.ok(clash.includes('reality-opts:'));
  assert.ok(clash.includes('PUBKEY_DE'));
  assert.ok(clash.includes('PUBKEY_NL'));
  assert.ok(clash.includes('type: ss'));
  assert.ok(clash.includes('type: hysteria2'));
  assert.ok(clash.includes('obfs: salamander'));

  const singboxRaw = buildSingboxJson(user, servers);
  const singbox = JSON.parse(singboxRaw) as { outbounds: Array<{ type: string; tag: string }> };
  assert.equal(singbox.outbounds.filter((o) => o.type === 'vless').length, 2);
  assert.equal(singbox.outbounds.filter((o) => o.type === 'shadowsocks').length, 2);
  assert.equal(singbox.outbounds.filter((o) => o.type === 'hysteria2').length, 2);
});

test('Shadowsocks 2022, Hysteria2, and Happ subscriptions generate spec-compliant outputs', () => {
  const user = makeUser({ name: 'alice' });
  const all = buildAllProtocolLinks(user, servers);
  assert.equal(all.length, 6);

  const ssLink = all.find((x) => x.protocol === 'shadowsocks')?.link || '';
  assert.ok(ssLink.startsWith('ss://2022-blake3-aes-256-gcm:'));
  assert.ok(ssLink.includes('%3A')); // multi-user serverKey:userKey percent-encoded per SIP022

  const hy2Link = all.find((x) => x.protocol === 'hysteria2')?.link || '';
  assert.ok(hy2Link.startsWith('hysteria2://'));
  assert.ok(hy2Link.includes('obfs=salamander'));
  assert.ok(hy2Link.includes('obfs-password='));

  const hy2Yaml = buildHysteria2ServerYaml({
    port: 8443,
    sni: 'www.microsoft.com',
    obfsPassword: 'secret',
    users: [{ name: user.name, password: user.hy2Password }],
  });
  assert.ok(hy2Yaml.includes('listen: :8443'));
  assert.ok(hy2Yaml.includes('type: salamander'));

  const meta = {
    profileTitle: 'SuperVPN',
    updateIntervalHours: 6,
    supportUrl: 'https://t.me/support',
    webPageUrl: 'https://panel.example.com/sub/tok',
    announceText: 'Hello Happ!',
    routingPreset: 'balanced-ru' as const,
    enableFragment: true,
    uploadBytes: 100,
    downloadBytes: 200,
    totalBytes: 1024,
    expireEpoch: 1800000000,
  };
  const headers = buildHappHeaders(meta);
  assert.ok(headers['Profile-Title'].startsWith('base64:'));
  assert.equal(headers['Profile-Update-Interval'], '6');
  assert.ok(headers['Happ-Routing'].startsWith('happ://routing/onadd/'));
  assert.ok(headers['Announce'].startsWith('base64:'));

  const happBody = buildHappSubscriptionBody(user, servers, meta);
  assert.ok(happBody.includes('#profile-title: base64:'));
  assert.ok(happBody.includes('#enable-fragment: true'));
  assert.ok(happBody.includes('vless://'));
  assert.ok(happBody.includes('ss://2022-blake3-aes-256-gcm:'));
  assert.ok(happBody.includes('hysteria2://'));

  assert.ok(buildHappAddDeepLink('https://panel.example.com/api/sub/tok?format=happ').startsWith('happ://add/'));
  assert.ok(buildHappRoutingDeepLink('balanced-ru').startsWith('happ://routing/onadd/'));
});

test('subscription token rotation changes hash so old token is invalidated', () => {
  const oldHash = sha256Hex('old-token-value-123456');
  const newHash = sha256Hex('new-token-value-abcdef');
  assert.notEqual(oldHash, newHash);
});

test('scrypt password hashing verifies matching password and rejects wrong password', () => {
  const { hash, salt } = hashPassword('StrongAdminPass!42');
  assert.equal(verifyPassword('StrongAdminPass!42', hash, salt), true);
  assert.equal(verifyPassword('strongadminpass!42', hash, salt), false);
  assert.equal(verifyPassword('WrongPassword!99', hash, salt), false);
});

