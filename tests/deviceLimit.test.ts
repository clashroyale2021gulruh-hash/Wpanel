import test from 'node:test';
import assert from 'node:assert/strict';
import {
  resolveDeviceIdentity,
  registerSubscriptionDevice,
} from '../server/deviceLimit.ts';
import type { SubscriptionDevice } from '../src/types.ts';

test('resolveDeviceIdentity prefers HWID header over IP/UA fingerprint', () => {
  const withHwidA = resolveDeviceIdentity({
    hwidHeader: 'DEVICE-ABC-123',
    deviceOsHeader: 'iOS',
    deviceModelHeader: 'iPhone 15',
    userAgent: 'Happ/1.4 (iPhone; iOS 18.0)',
    ip: '198.51.100.10',
  });
  const withHwidSameNewIp = resolveDeviceIdentity({
    hwidHeader: 'DEVICE-ABC-123',
    deviceOsHeader: 'iOS',
    deviceModelHeader: 'iPhone 15',
    userAgent: 'Happ/1.5 (iPhone; iOS 18.1)',
    ip: '203.0.113.42',
  });
  const fallbackFp = resolveDeviceIdentity({
    userAgent: 'v2rayNG/1.9.10 (Android)',
    ip: '198.51.100.10',
  });
  const fallbackOtherIp = resolveDeviceIdentity({
    userAgent: 'v2rayNG/1.9.10 (Android)',
    ip: '198.51.100.99',
  });

  assert.equal(withHwidA.source, 'hwid');
  assert.ok(withHwidA.id.startsWith('h_'));
  assert.equal(withHwidA.id, withHwidSameNewIp.id);
  assert.equal(withHwidA.label, 'Happ · iPhone 15');
  assert.equal(withHwidA.os, 'iOS');

  assert.equal(fallbackFp.source, 'fingerprint');
  assert.ok(fallbackFp.id.startsWith('f_'));
  assert.equal(fallbackFp.label, 'v2rayNG · Android');
  assert.notEqual(fallbackFp.id, fallbackOtherIp.id);
});

test('resolveDeviceIdentity supports x-device-id and query device fallback', () => {
  const byHeader = resolveDeviceIdentity({ deviceIdHeader: 'hdr-001', userAgent: 'Shadowrocket/2.2' });
  const byQuery = resolveDeviceIdentity({ queryDeviceId: 'hdr-001', userAgent: 'Shadowrocket/2.2' });

  assert.equal(byHeader.source, 'hwid');
  assert.equal(byQuery.source, 'hwid');
  assert.equal(byHeader.id, byQuery.id);
});

test('registerSubscriptionDevice enforces maxDevices and refreshes existing device without consuming slot', () => {
  const devices: SubscriptionDevice[] = [];
  const dev1 = resolveDeviceIdentity({ hwidHeader: 'phone-1', userAgent: 'Happ/1.4', deviceOsHeader: 'iOS', ip: '1.1.1.1' });
  const dev2 = resolveDeviceIdentity({ hwidHeader: 'laptop-2', userAgent: 'Clash/1.0', deviceOsHeader: 'macOS', ip: '2.2.2.2' });
  const dev3 = resolveDeviceIdentity({ hwidHeader: 'tablet-3', userAgent: 'Hiddify/2.0', deviceOsHeader: 'Android', ip: '3.3.3.3' });

  const r1 = registerSubscriptionDevice(devices, dev1, 2, '2026-12-01T10:00:00.000Z');
  assert.equal(r1.allowed, true);
  assert.equal(r1.isNew, true);
  assert.equal(r1.currentCount, 1);
  assert.equal(r1.maxDevices, 2);

  // Re-fetching from dev1 updates metadata and fetchCount without taking a second slot
  const dev1Moved = resolveDeviceIdentity({ hwidHeader: 'phone-1', userAgent: 'Happ/1.5', deviceOsHeader: 'iOS', ip: '1.1.1.9' });
  const r1Again = registerSubscriptionDevice(devices, dev1Moved, 2, '2026-12-01T11:00:00.000Z');
  assert.equal(r1Again.allowed, true);
  assert.equal(r1Again.isNew, false);
  assert.equal(r1Again.currentCount, 1);
  assert.equal(r1Again.device?.fetchCount, 2);
  assert.equal(r1Again.device?.ip, '1.1.1.9');

  const r2 = registerSubscriptionDevice(devices, dev2, 2, '2026-12-01T12:00:00.000Z');
  assert.equal(r2.allowed, true);
  assert.equal(r2.currentCount, 2);

  // 3rd distinct device is rejected
  const r3 = registerSubscriptionDevice(devices, dev3, 2, '2026-12-01T13:00:00.000Z');
  assert.equal(r3.allowed, false);
  assert.equal(r3.reason, 'device_limit_reached');
  assert.equal(r3.currentCount, 2);
  assert.equal(r3.maxDevices, 2);

  // Removing one device frees a slot for dev3
  const idx = devices.findIndex((d) => d.id === dev1.id);
  devices.splice(idx, 1);
  const r3AfterUnlink = registerSubscriptionDevice(devices, dev3, 2, '2026-12-01T14:00:00.000Z');
  assert.equal(r3AfterUnlink.allowed, true);
  assert.equal(r3AfterUnlink.currentCount, 2);
});

test('registerSubscriptionDevice allows unlimited devices and caps history at 50', () => {
  const devices: SubscriptionDevice[] = [];

  for (let i = 0; i < 60; i++) {
    const dev = resolveDeviceIdentity({ hwidHeader: `u-${i}`, userAgent: 'Happ/1.4', ip: `10.0.0.${i}` });
    const ts = new Date(Date.parse('2026-12-01T00:00:00.000Z') + i * 60_000).toISOString();
    const res = registerSubscriptionDevice(devices, dev, null, ts);
    assert.equal(res.allowed, true);
    assert.equal(res.maxDevices, null);
  }

  assert.equal(devices.length, 50);
  // Most recent device must be retained
  const newestId = resolveDeviceIdentity({ hwidHeader: 'u-59', userAgent: 'Happ/1.4', ip: '10.0.0.59' }).id;
  assert.ok(devices.some((d) => d.id === newestId));
  // Oldest device should have been evicted
  const oldestId = resolveDeviceIdentity({ hwidHeader: 'u-0', userAgent: 'Happ/1.4', ip: '10.0.0.0' }).id;
  assert.ok(!devices.some((d) => d.id === oldestId));
});
