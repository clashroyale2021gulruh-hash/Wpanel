import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  extractCountryFromRemark,
  formatExternalNodeUri,
  parseManyNodeUris,
  parseNodeUri,
  parsedNodeToClashProxy,
  parsedNodeToSingboxOutbound,
} from '../server/nodeUriParser.ts';
import {
  buildAllProtocolLinks,
  buildClashYaml,
  buildHappSubscriptionBody,
  buildSingboxJson,
  type SubscriptionServerTarget,
} from '../server/subscriptions.ts';
import { hasAdminPermission } from '../server/policies.ts';
import { ALL_PROTOCOLS, defaultAdminPermissions, generateRealityKeypair } from '../server/xrayCore.ts';

describe('extractCountryFromRemark', () => {
  it('detects flag emoji pairs and country names', () => {
    assert.equal(extractCountryFromRemark('US 🇺🇸 | @Raydikalx | 6EC605'), 'US');
    assert.equal(extractCountryFromRemark('hamedp71::🇺🇸'), 'US');
    assert.equal(extractCountryFromRemark('🇩🇪 Frankfurt'), 'DE');
    assert.equal(extractCountryFromRemark('Нидерланды #1'), 'NL');
    assert.equal(extractCountryFromRemark('unknown node'), 'UN');
  });
});

describe('parseNodeUri — exact user Shadowsocks examples & variants', () => {
  const userLink1 =
    'ss://aes-256-gcm:ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=@67.220.67.58:19999#US%20%F0%9F%87%BA%F0%9F%87%B8%20%7C%20%40Raydikalx%20%7C%206EC605';
  const userLink2 =
    'ss://aes-256-gcm:ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=@38.91.100.149:19999#hamedp71%3A%3A%F0%9F%87%BA%F0%9F%87%B8';

  it('parses first user ss:// link preserving + and = in password', () => {
    const res = parseNodeUri(userLink1);
    assert.ok(!('error' in res), 'should parse without error');
    assert.equal(res.protocol, 'shadowsocks');
    assert.equal(res.cipher, 'aes-256-gcm');
    assert.equal(res.password, 'ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=');
    assert.equal(res.host, '67.220.67.58');
    assert.equal(res.port, 19999);
    assert.equal(res.countryCode, 'US');
    assert.equal(res.name, 'US 🇺🇸 | @Raydikalx | 6EC605');

    // Re-emitted SIP002 URI should decode back to identical credentials
    const reEmitted = formatExternalNodeUri(res);
    assert.ok(reEmitted.startsWith('ss://'));
    const reparsed = parseNodeUri(reEmitted);
    assert.ok(!('error' in reparsed));
    assert.equal(reparsed.cipher, 'aes-256-gcm');
    assert.equal(reparsed.password, 'ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=');
    assert.equal(reparsed.host, '67.220.67.58');
    assert.equal(reparsed.port, 19999);
  });

  it('parses second user ss:// link with :: and flag emoji', () => {
    const res = parseNodeUri(userLink2);
    assert.ok(!('error' in res));
    assert.equal(res.host, '38.91.100.149');
    assert.equal(res.port, 19999);
    assert.equal(res.countryCode, 'US');
    assert.equal(res.name, 'hamedp71::🇺🇸');
    assert.equal(res.password, 'ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=');
  });

  it('parses SIP002 base64 and legacy base64 ss:// URIs', () => {
    const b64User = Buffer.from('chacha20-ietf-poly1305:secretPass123').toString('base64url');
    const sip002 = parseNodeUri(`ss://${b64User}@1.2.3.4:8388#DE%20Fast`);
    assert.ok(!('error' in sip002));
    assert.equal(sip002.cipher, 'chacha20-ietf-poly1305');
    assert.equal(sip002.password, 'secretPass123');
    assert.equal(sip002.host, '1.2.3.4');
    assert.equal(sip002.port, 8388);
    assert.equal(sip002.countryCode, 'DE');

    const legacy = Buffer.from('aes-128-gcm:legacyPass@[2001:db8::1]:9000').toString('base64');
    const legRes = parseNodeUri(`ss://${legacy}#NL`);
    assert.ok(!('error' in legRes));
    assert.equal(legRes.host, '2001:db8::1');
    assert.equal(legRes.port, 9000);
    assert.equal(legRes.countryCode, 'NL');
  });

  it('rejects dangerous or malformed URIs', () => {
    assert.ok('error' in parseNodeUri('javascript:alert(1)'));
    assert.ok('error' in parseNodeUri('data:text/html,hi'));
    assert.ok('error' in parseNodeUri('ftp://example.com'));
    assert.ok('error' in parseNodeUri('ss://aes-256-gcm:pw@example.com:99999'));
  });
});

describe('parseNodeUri — all supported protocols', () => {
  it('parses vless, vmess, trojan, hy2, tuic, wireguard, socks5, http', () => {
    const vless = parseNodeUri(
      'vless://11111111-1111-4111-8111-111111111111@de.example.com:443?security=reality&sni=www.microsoft.com&pbk=abc&sid=0102&fp=chrome&type=tcp#DE%20VLESS'
    );
    assert.ok(!('error' in vless) && vless.protocol === 'vless-reality' && vless.publicKey === 'abc');

    const vmessPayload = Buffer.from(
      JSON.stringify({ v: '2', ps: 'FI VMess', add: 'fi.example.com', port: '443', id: '22222222-2222-4222-8222-222222222222', net: 'ws', path: '/ws', tls: 'tls' })
    ).toString('base64');
    const vmess = parseNodeUri(`vmess://${vmessPayload}`);
    assert.ok(!('error' in vmess) && vmess.protocol === 'vmess' && vmess.host === 'fi.example.com');

    const trojan = parseNodeUri('trojan://myPass@nl.example.com:443?sni=nl.example.com&allowInsecure=1#NL%20Trojan');
    assert.ok(!('error' in trojan) && trojan.protocol === 'trojan' && trojan.allowInsecure === true);

    const hy2 = parseNodeUri('hy2://hyPass@se.example.com:8443?sni=se.example.com&obfs=salamander&obfs-password=obf#SE%20Hy2');
    assert.ok(!('error' in hy2) && hy2.protocol === 'hysteria2' && hy2.obfsPassword === 'obf');

    const tuic = parseNodeUri('tuic://33333333-3333-4333-8333-333333333333:tPass@ch.example.com:443?sni=ch.example.com&alpn=h3#CH%20TUIC');
    assert.ok(!('error' in tuic) && tuic.protocol === 'tuic' && tuic.password === 'tPass');

    const wg = parseNodeUri('wireguard://privKey123@wg.example.com:51820?publickey=pubKey456&address=10.66.66.2/32#DE%20WG');
    assert.ok(!('error' in wg) && wg.protocol === 'wireguard' && wg.publicKey === 'pubKey456');

    const socks = parseNodeUri('socks5://user:pass@1.2.3.4:1080#SOCKS%20Node');
    assert.ok(!('error' in socks) && socks.protocol === 'socks' && socks.username === 'user' && socks.port === 1080);

    const http = parseNodeUri('https://u:p@proxy.example.com:8443#HTTPS%20Proxy');
    assert.ok(!('error' in http) && http.protocol === 'http' && http.tls === true && http.port === 8443);
  });

  it('batch parses multi-line lists skipping blanks and comments', () => {
    const batch = parseManyNodeUris(`
      # comment line
      ss://aes-256-gcm:ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=@67.220.67.58:19999#US1

      // another comment
      bad://invalid
      ss://aes-256-gcm:ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=@38.91.100.149:19999#US2
    `);
    assert.equal(batch.parsed.length, 2);
    assert.equal(batch.errors.length, 1);
    assert.equal(batch.errors[0].line, 6);
  });
});

describe('Subscriptions & Happ with external imported nodes', () => {
  it('emits exact external SS credentials in Happ, Clash YAML, and sing-box JSON without fake Reality links', () => {
    const raw =
      'ss://aes-256-gcm:ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=@67.220.67.58:19999#US%20%F0%9F%87%BA%F0%9F%87%B8%20%7C%20%40Raydikalx%20%7C%206EC605';
    const parsed = parseNodeUri(raw);
    assert.ok(!('error' in parsed));

    const kp = generateRealityKeypair();
    const servers: SubscriptionServerTarget[] = [
      {
        id: 'srv-managed',
        name: 'Berlin-1',
        country: 'DE',
        address: 'de.example.com',
        port: 443,
        sni: 'www.microsoft.com',
        fingerprint: 'chrome',
        flow: 'xtls-rprx-vision',
        networkType: 'tcp',
        publicKey: kp.publicKey,
        shortIds: ['01020304'],
        nodeMode: 'managed',
        ssEnabled: false,
        ssPort: 8388,
        ssCipher: '2022-blake3-aes-256-gcm',
        ssServerKey: '',
        hy2Enabled: false,
        hy2Port: 8443,
        hy2Sni: 'www.microsoft.com',
        hy2Insecure: false,
        hy2ObfsPassword: '',
      },
      {
        id: 'srv-ext-ss',
        name: parsed.name,
        country: parsed.countryCode,
        address: parsed.host,
        port: parsed.port,
        sni: parsed.host,
        fingerprint: 'chrome',
        flow: '',
        networkType: 'tcp',
        publicKey: '',
        shortIds: [''],
        nodeMode: 'external',
        externalNode: parsed,
        ssEnabled: true,
        ssPort: parsed.port,
        ssCipher: 'aes-256-gcm',
        ssServerKey: '',
        hy2Enabled: false,
        hy2Port: 8443,
        hy2Sni: '',
        hy2Insecure: false,
        hy2ObfsPassword: '',
      },
    ];

    const user = {
      name: 'client1',
      uuid: '11111111-1111-4111-8111-111111111111',
      ssPassword: 'dummyUserKey',
      hy2Password: 'dummyHy2',
      trojanPassword: 'dummyTrojan',
    };

    const all = buildAllProtocolLinks(user, servers);
    assert.equal(all.length, 2, 'should emit 1 managed VLESS + 1 external SS link (no fake VLESS for external)');
    assert.equal(all[0].protocol, 'vless-reality');
    assert.equal(all[1].protocol, 'shadowsocks');
    assert.ok(all[1].link.startsWith('ss://'));

    const happ = buildHappSubscriptionBody(user, servers, {
      profileTitle: 'My VPN',
      updateIntervalHours: 6,
      supportUrl: '',
      webPageUrl: '',
      announceText: '',
      routingPreset: 'balanced-ru',
      enableFragment: true,
      uploadBytes: 0,
      downloadBytes: 0,
      totalBytes: 0,
      expireEpoch: 0,
    });
    assert.ok(happ.includes('#profile-title: base64:'));
    assert.ok(happ.includes('#enable-fragment: true'));
    assert.ok(happ.includes('vless://'));
    assert.ok(happ.includes('ss://'));
    assert.ok(happ.includes('67.220.67.58:19999'));

    const clash = buildClashYaml(user, servers);
    assert.ok(clash.includes('cipher: "aes-256-gcm"'));
    assert.ok(clash.includes('password: "ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4="'));
    assert.ok(clash.includes('server: "67.220.67.58"'));

    const sb = JSON.parse(buildSingboxJson(user, servers));
    const ssOut = sb.outbounds.find((o: Record<string, unknown>) => o.type === 'shadowsocks');
    assert.ok(ssOut);
    assert.equal(ssOut.method, 'aes-256-gcm');
    assert.equal(ssOut.password, 'ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=');
    assert.equal(ssOut.server_port, 19999);

    const clashObj = parsedNodeToClashProxy(parsed);
    const sbObj = parsedNodeToSingboxOutbound(parsed);
    assert.equal(clashObj.type, 'ss');
    assert.equal(sbObj.type, 'shadowsocks');
  });
});

describe('Granular AdminPermissions & ALL_PROTOCOLS', () => {
  it('grants all permissions to owner and respects sub-admin flags', () => {
    assert.equal(ALL_PROTOCOLS.length, 9);
    const ownerPerms = defaultAdminPermissions('owner');
    const subPerms = defaultAdminPermissions('admin');
    assert.equal(hasAdminPermission({ role: 'owner', permissions: subPerms }, 'canDeleteUsers'), true);
    assert.equal(hasAdminPermission({ role: 'owner', permissions: ownerPerms }, 'canImportNodes'), true);
    assert.equal(hasAdminPermission({ role: 'admin', permissions: subPerms }, 'canDeleteUsers'), false);
    assert.equal(hasAdminPermission({ role: 'admin', permissions: subPerms }, 'canResetTraffic'), true);
    assert.equal(hasAdminPermission({ role: 'admin', permissions: subPerms }, 'canImportNodes'), false);
    assert.equal(
      hasAdminPermission({ role: 'admin', permissions: { ...subPerms, canImportNodes: true } }, 'canImportNodes'),
      true
    );
  });
});
