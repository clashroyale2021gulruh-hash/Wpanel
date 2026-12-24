import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';

export type MetricsSource = 'local_host' | 'remote_agent' | 'tcp_only' | 'unavailable';

export interface TcpProbeResult {
  reachable: boolean;
  latencyMs: number | null;
  error?: string;
}

export interface RemoteAgentResult {
  ok: boolean;
  cpuPercent: number | null;
  ramPercent: number | null;
  diskPercent: number | null;
  xrayRunning: boolean | null;
  latencyMs: number | null;
  error?: string;
}

export interface LocalHostMetrics {
  cpuPercent: number;
  ramPercent: number;
  ramUsedBytes: number;
  ramTotalBytes: number;
  diskPercent: number | null;
  loadAvg1m: number;
  loadAvg5m: number;
  uptimeSeconds: number;
}

let prevCpuInfo = os.cpus();

export function sampleHostCpuPercent(): number {
  const current = os.cpus();
  let idleDiff = 0;
  let totalDiff = 0;

  for (let i = 0; i < Math.min(current.length, prevCpuInfo.length); i++) {
    const prev = prevCpuInfo[i].times;
    const curr = current[i].times;
    const prevTotal = prev.user + prev.nice + prev.sys + prev.idle + prev.irq;
    const currTotal = curr.user + curr.nice + curr.sys + curr.idle + curr.irq;
    idleDiff += curr.idle - prev.idle;
    totalDiff += currTotal - prevTotal;
  }
  prevCpuInfo = current;
  if (totalDiff <= 0) {
    const load = os.loadavg()[0] || 0;
    return Math.min(100, Math.max(0, Number(((load / Math.max(1, current.length)) * 100).toFixed(1))));
  }
  const usage = ((totalDiff - idleDiff) / totalDiff) * 100;
  return Math.min(100, Math.max(0, Number(usage.toFixed(1))));
}

export function getLocalHostMetrics(dataDir: string): LocalHostMetrics {
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const usedMem = Math.max(0, totalMem - freeMem);
  const load = os.loadavg();
  let diskPercent: number | null = null;

  if (typeof fs.statfsSync === 'function') {
    try {
      const st = fs.statfsSync(dataDir);
      const total = Number(st.blocks) * Number(st.bsize);
      const avail = Number(st.bavail) * Number(st.bsize);
      if (total > 0) {
        diskPercent = Number(Math.max(0, Math.min(100, ((total - avail) / total) * 100)).toFixed(1));
      }
    } catch {
      diskPercent = null;
    }
  }

  return {
    cpuPercent: sampleHostCpuPercent(),
    ramPercent: Number(((usedMem / Math.max(1, totalMem)) * 100).toFixed(1)),
    ramUsedBytes: usedMem,
    ramTotalBytes: totalMem,
    diskPercent,
    loadAvg1m: Number((load[0] || 0).toFixed(2)),
    loadAvg5m: Number((load[1] || 0).toFixed(2)),
    uptimeSeconds: Math.floor(os.uptime()),
  };
}

export function isPlaceholderHost(address: string): boolean {
  const host = address.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;
  if (
    host === 'example.com' ||
    host.endsWith('.example.com') ||
    host === 'example.org' ||
    host.endsWith('.example.org') ||
    host === 'example.net' ||
    host.endsWith('.example.net') ||
    host.endsWith('.invalid')
  ) {
    return true;
  }
  return false;
}

export function isBlockedMetadataUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return true;
    const h = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (h === '169.254.169.254' || h === 'metadata.google.internal' || h === 'metadata.goog') {
      return true;
    }
    // Block IPv4-mapped IPv6 link-local/metadata and integer/hex IP encodings
    if (h.startsWith('::ffff:169.254.') || h.startsWith('::ffff:a9fe:')) return true;
    if (/^(?:0x[0-9a-f]+|\d+)$/i.test(h)) return true;
    return false;
  } catch {
    return true;
  }
}

export function isLocalAddress(address: string): boolean {
  const host = address.trim().toLowerCase().replace(/^\[|\]$/g, '');
  const selfName = os.hostname().toLowerCase();
  return host === 'localhost' || host === '127.0.0.1' || host === '::1' || (Boolean(selfName) && host === selfName);
}

/**
 * Performs a real TCP connect probe to verify server reachability and measure latency.
 */
export function probeTcpPort(host: string, port: number, timeoutMs = 2500): Promise<TcpProbeResult> {
  const cleanHost = host.trim().replace(/^\[|\]$/g, '');
  if (!cleanHost || !Number.isFinite(port) || port < 1 || port > 65535) {
    return Promise.resolve({ reachable: false, latencyMs: null, error: 'Некорректный адрес или порт' });
  }
  if (isPlaceholderHost(cleanHost)) {
    return Promise.resolve({
      reachable: false,
      latencyMs: null,
      error: 'Указан тестовый домен example.com — замените на IP/домен вашего VPS',
    });
  }

  return new Promise((resolve) => {
    const start = Date.now();
    const socket = new net.Socket();
    let settled = false;

    const finish = (result: TcpProbeResult) => {
      if (settled) return;
      settled = true;
      socket.removeAllListeners();
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(timeoutMs);
    socket.once('connect', () => {
      finish({ reachable: true, latencyMs: Math.max(1, Date.now() - start) });
    });
    socket.once('timeout', () => {
      finish({ reachable: false, latencyMs: null, error: `Таймаут TCP (${timeoutMs} мс)` });
    });
    socket.once('error', (err) => {
      finish({ reachable: false, latencyMs: null, error: err.message || 'TCP недоступен' });
    });

    try {
      socket.connect(Math.floor(port), cleanHost);
    } catch (err) {
      finish({
        reachable: false,
        latencyMs: null,
        error: err instanceof Error ? err.message : 'Ошибка подключения',
      });
    }
  });
}

function finitePercentOrNull(value: unknown): number | null {
  if (typeof value !== 'number' || !Number.isFinite(value)) return null;
  if (value < 0 || value > 100) return null;
  return Number(value.toFixed(1));
}

/**
 * Calls a real remote node agent endpoint (GET /health) if configured.
 * Never fabricates metrics; returns null for any field not reported by the node.
 */
export async function probeRemoteAgent(
  endpointUrl: string,
  bearerToken?: string,
  timeoutMs = 3500
): Promise<RemoteAgentResult> {
  const cleanBase = endpointUrl.trim().replace(/\/+$/, '');
  if (!cleanBase) {
    return {
      ok: false,
      cpuPercent: null,
      ramPercent: null,
      diskPercent: null,
      xrayRunning: null,
      latencyMs: null,
      error: 'Endpoint агента не указан',
    };
  }
  if (isBlockedMetadataUrl(cleanBase)) {
    return {
      ok: false,
      cpuPercent: null,
      ramPercent: null,
      diskPercent: null,
      xrayRunning: null,
      latencyMs: null,
      error: 'Недопустимый URL агента',
    };
  }
  let parsedHost = '';
  try {
    parsedHost = new URL(cleanBase).hostname;
  } catch {
    return {
      ok: false,
      cpuPercent: null,
      ramPercent: null,
      diskPercent: null,
      xrayRunning: null,
      latencyMs: null,
      error: 'Некорректный URL агента',
    };
  }
  if (isPlaceholderHost(parsedHost)) {
    return {
      ok: false,
      cpuPercent: null,
      ramPercent: null,
      diskPercent: null,
      xrayRunning: null,
      latencyMs: null,
      error: 'Тестовый endpoint example.com — укажите реальный URL агента VPS',
    };
  }

  const targetUrl = cleanBase.endsWith('/health') ? cleanBase : `${cleanBase}/health`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const start = Date.now();
  try {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (bearerToken && bearerToken.trim() && !bearerToken.includes('placeholder')) {
      headers.Authorization = `Bearer ${bearerToken.trim()}`;
    }
    const res = await fetch(targetUrl, {
      method: 'GET',
      headers,
      redirect: 'manual',
      signal: controller.signal,
    });
    const latencyMs = Math.max(1, Date.now() - start);
    if (!res.ok) {
      return {
        ok: false,
        cpuPercent: null,
        ramPercent: null,
        diskPercent: null,
        xrayRunning: null,
        latencyMs,
        error: `Агент ответил HTTP ${res.status}`,
      };
    }
    const data = (await res.json()) as Record<string, unknown>;
    const cpuPercent =
      finitePercentOrNull(data.cpuPercent) ??
      finitePercentOrNull(data.cpu_percent) ??
      finitePercentOrNull(data.cpu);
    const ramPercent =
      finitePercentOrNull(data.ramPercent) ??
      finitePercentOrNull(data.ram_percent) ??
      finitePercentOrNull(data.memoryPercent) ??
      finitePercentOrNull(data.ram);
    const diskPercent =
      finitePercentOrNull(data.diskPercent) ??
      finitePercentOrNull(data.disk_percent) ??
      finitePercentOrNull(data.disk);
    const xrayRunning =
      typeof data.xrayRunning === 'boolean'
        ? data.xrayRunning
        : typeof data.xray_running === 'boolean'
          ? data.xray_running
          : null;

    return {
      ok: true,
      cpuPercent,
      ramPercent,
      diskPercent,
      xrayRunning,
      latencyMs,
    };
  } catch (err) {
    const msg =
      err instanceof Error && err.name === 'AbortError'
        ? `Таймаут агента (${timeoutMs} мс)`
        : err instanceof Error
          ? err.message
          : 'Ошибка запроса к агенту';
    return {
      ok: false,
      cpuPercent: null,
      ramPercent: null,
      diskPercent: null,
      xrayRunning: null,
      latencyMs: null,
      error: msg,
    };
  } finally {
    clearTimeout(timer);
  }
}
