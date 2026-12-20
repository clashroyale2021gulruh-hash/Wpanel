import crypto from 'node:crypto';
import type { SubscriptionDevice } from '../src/types.ts';

export interface DeviceRequestInfo {
  hwidHeader?: string | null;
  deviceIdHeader?: string | null;
  queryDeviceId?: string | null;
  deviceOsHeader?: string | null;
  deviceModelHeader?: string | null;
  userAgent?: string | null;
  ip?: string | null;
}

export interface DeviceIdentity {
  id: string;
  label: string;
  os: string;
  userAgent: string;
  ip: string;
  source: 'hwid' | 'fingerprint';
}

export interface DeviceRegistrationResult {
  allowed: boolean;
  reason?: 'device_limit_reached';
  device?: SubscriptionDevice;
  isNew: boolean;
  currentCount: number;
  maxDevices: number | null;
}

function cleanText(raw: string | null | undefined, maxLen: number): string {
  return String(raw || '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, maxLen);
}

function detectClientName(uaRaw: string): string {
  const ua = uaRaw.toLowerCase();
  if (ua.includes('happ')) return 'Happ';
  if (ua.includes('v2rayng')) return 'v2rayNG';
  if (ua.includes('v2rayn')) return 'v2rayN';
  if (ua.includes('shadowrocket')) return 'Shadowrocket';
  if (ua.includes('streisand')) return 'Streisand';
  if (ua.includes('hiddify')) return 'Hiddify';
  if (ua.includes('flclash')) return 'FlClash';
  if (ua.includes('clash') || ua.includes('mihomo') || ua.includes('stash')) return 'Clash';
  if (ua.includes('sing-box') || ua.includes('sfa') || ua.includes('sfi') || ua.includes('sfm')) return 'sing-box';
  if (ua.includes('v2box')) return 'V2Box';
  if (ua.includes('nekobox') || ua.includes('nekoray')) return 'NekoBox';
  if (ua.includes('mozilla')) return 'Браузер';
  return uaRaw.split('/')[0]?.slice(0, 18) || 'Клиент';
}

function detectOs(uaRaw: string, osHeader: string): string {
  const headerClean = cleanText(osHeader, 32);
  if (headerClean) return headerClean;
  const ua = uaRaw.toLowerCase();
  if (ua.includes('iphone') || ua.includes('ipad') || ua.includes('ios')) return 'iOS';
  if (ua.includes('android')) return 'Android';
  if (ua.includes('windows')) return 'Windows';
  if (ua.includes('mac os') || ua.includes('macos') || ua.includes('macintosh')) return 'macOS';
  if (ua.includes('linux')) return 'Linux';
  return 'Неизвестно';
}

/**
 * Resolves a stable, privacy-safe device ID from request headers/query.
 * Prefers native HWID headers (sent by Happ, Hiddify, Shadowrocket, etc.),
 * falling back to a hashed IP + User-Agent fingerprint for generic clients.
 */
export function resolveDeviceIdentity(req: DeviceRequestInfo): DeviceIdentity {
  const rawHwid =
    cleanText(req.hwidHeader, 128) ||
    cleanText(req.deviceIdHeader, 128) ||
    cleanText(req.queryDeviceId, 128);
  const userAgent = cleanText(req.userAgent, 180) || 'Unknown client';
  const ip = cleanText(req.ip, 64) || '0.0.0.0';
  const os = detectOs(userAgent, cleanText(req.deviceOsHeader, 32));
  const model = cleanText(req.deviceModelHeader, 48);
  const clientName = detectClientName(userAgent);

  const label = model
    ? `${clientName} · ${model}`
    : os !== 'Неизвестно'
      ? `${clientName} · ${os}`
      : clientName;

  if (rawHwid) {
    const hash = crypto.createHash('sha256').update(`hwid:${rawHwid}`).digest('hex').slice(0, 16);
    return { id: `h_${hash}`, label, os, userAgent, ip, source: 'hwid' };
  }

  const hash = crypto
    .createHash('sha256')
    .update(`fp:${ip}|${userAgent.toLowerCase()}`)
    .digest('hex')
    .slice(0, 16);
  return { id: `f_${hash}`, label, os, userAgent, ip, source: 'fingerprint' };
}

/**
 * Checks whether a device may access a subscription code and mutates the device list if allowed.
 */
export function registerSubscriptionDevice(
  devices: SubscriptionDevice[],
  identity: DeviceIdentity,
  maxDevices: number | null,
  nowIso = new Date().toISOString()
): DeviceRegistrationResult {
  const normalizedLimit =
    typeof maxDevices === 'number' && Number.isFinite(maxDevices) && maxDevices > 0
      ? Math.floor(maxDevices)
      : null;

  const existing = devices.find((d) => d.id === identity.id);
  if (existing) {
    existing.label = identity.label;
    existing.os = identity.os;
    existing.userAgent = identity.userAgent;
    existing.ip = identity.ip;
    existing.lastSeenAt = nowIso;
    existing.fetchCount = (existing.fetchCount || 0) + 1;
    return {
      allowed: true,
      device: existing,
      isNew: false,
      currentCount: devices.length,
      maxDevices: normalizedLimit,
    };
  }

  if (normalizedLimit !== null && devices.length >= normalizedLimit) {
    return {
      allowed: false,
      reason: 'device_limit_reached',
      isNew: true,
      currentCount: devices.length,
      maxDevices: normalizedLimit,
    };
  }

  const nextDevice: SubscriptionDevice = {
    id: identity.id,
    label: identity.label,
    os: identity.os,
    userAgent: identity.userAgent,
    ip: identity.ip,
    source: identity.source,
    firstSeenAt: nowIso,
    lastSeenAt: nowIso,
    fetchCount: 1,
  };
  devices.push(nextDevice);

  // Cap stored history for unlimited subscriptions to prevent unbounded growth
  if (normalizedLimit === null && devices.length > 50) {
    devices.sort((a, b) => Date.parse(b.lastSeenAt) - Date.parse(a.lastSeenAt));
    devices.length = 50;
  }

  return {
    allowed: true,
    device: nextDevice,
    isNew: true,
    currentCount: devices.length,
    maxDevices: normalizedLimit,
  };
}
