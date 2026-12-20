import type { HealthStatus, UserStatus } from './types';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 Б';
  const units = ['Б', 'КБ', 'МБ', 'ГБ', 'ТБ'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, i);
  return `${val >= 100 || i === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
}

export function formatRate(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/с`;
}

export function formatUptime(seconds: number): string {
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days} д ${hours} ч`;
  if (hours > 0) return `${hours} ч ${mins} м`;
  return `${mins} м`;
}

export function formatRelativeTime(iso: string | null): string {
  if (!iso) return 'никогда';
  const ms = Date.now() - Date.parse(iso);
  if (Number.isNaN(ms)) return 'неизвестно';
  const sec = Math.floor(ms / 1000);
  if (sec < 60) return 'только что';
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min} мин назад`;
  const hr = Math.floor(min / 60);
  if (hr < 24) return `${hr} ч назад`;
  const days = Math.floor(hr / 24);
  return `${days} д назад`;
}

export function formatTimestamp(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('ru-RU', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatShortTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const now = new Date();
  const isToday = d.toDateString() === now.toDateString();
  if (isToday) {
    return d.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });
  }
  return d.toLocaleDateString('ru-RU', { day: '2-digit', month: 'short' });
}

export function getInitials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return 'VP';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[1][0]).toUpperCase();
}

export function getStatusLabel(status: UserStatus): string {
  switch (status) {
    case 'active':
      return 'активен';
    case 'disabled':
      return 'отключён';
    case 'expired':
      return 'истёк';
    case 'over_limit':
      return 'лимит';
  }
}

export function getHealthLabel(status: HealthStatus): string {
  switch (status) {
    case 'healthy':
      return 'в сети';
    case 'degraded':
      return 'с перебоями';
    case 'unreachable':
      return 'недоступен';
    default:
      return 'неизвестно';
  }
}

export function getStatusTextClass(status: UserStatus): string {
  return status === 'active' ? 'text-[var(--accent)]' : 'text-[var(--ink-2)]';
}

export function csvCell(value: string | number | boolean | null | undefined): string {
  let text = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  if (/[",\n\r]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

export function downloadTextFile(filename: string, content: string, mime = 'text/plain;charset=utf-8;'): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export function toBase64Utf8(value: string): string {
  try {
    const bytes = new TextEncoder().encode(value);
    let bin = '';
    bytes.forEach((b) => {
      bin += String.fromCharCode(b);
    });
    return btoa(bin);
  } catch {
    return '';
  }
}

export function detectClientApp(userAgent: string | null | undefined): string | null {
  if (!userAgent) return null;
  const ua = userAgent.toLowerCase();
  if (ua.includes('happ')) return 'Happ';
  if (ua.includes('v2rayng')) return 'v2rayNG';
  if (ua.includes('shadowrocket')) return 'Shadowrocket';
  if (ua.includes('streisand')) return 'Streisand';
  if (ua.includes('hiddify')) return 'Hiddify';
  if (ua.includes('clash') || ua.includes('mihomo') || ua.includes('stash')) return 'Clash';
  if (ua.includes('sing-box') || ua.includes('sfa') || ua.includes('sfi') || ua.includes('sfm')) return 'sing-box';
  if (ua.includes('v2box')) return 'V2Box';
  if (ua.includes('nekobox') || ua.includes('nekoray')) return 'NekoBox';
  if (ua.includes('mozilla')) return 'Браузер';
  return userAgent.split('/')[0].slice(0, 18) || null;
}

export function buildClientDeepLinks(subscriptionUrl: string, profileTitle = 'VPN') {
  const clean = subscriptionUrl.trim();
  const sep = clean.includes('?') ? '&' : '?';
  const happUrl = `${clean}${sep}format=happ`;
  const clashUrl = `${clean}${sep}format=clash`;
  const singboxUrl = `${clean}${sep}format=singbox`;
  const encSub = encodeURIComponent(clean);
  const encName = encodeURIComponent(profileTitle);
  const srB64 = toBase64Utf8(clean);

  return {
    happUrl,
    clashUrl,
    singboxUrl,
    clients: [
      { id: 'v2rayng', label: 'v2rayNG', href: `v2rayng://install-sub?url=${encSub}&name=${encName}` },
      { id: 'shadowrocket', label: 'Shadowrocket', href: `shadowrocket://add/sub://${srB64}?remarks=${encName}` },
      { id: 'streisand', label: 'Streisand', href: `streisand://import/${clean}` },
      { id: 'clash', label: 'Clash', href: `clash://install-config?url=${encodeURIComponent(clashUrl)}&name=${encName}` },
      { id: 'singbox', label: 'sing-box', href: `sing-box://import-remote-profile?url=${encodeURIComponent(singboxUrl)}#${encName}` },
    ],
  };
}

export function getMetricsSourceLabel(source?: string | null): string {
  switch (source) {
    case 'local_host':
      return 'Реальные данные хоста';
    case 'remote_agent':
      return 'Агент VPS';
    case 'tcp_only':
      return 'Только TCP-проверка';
    default:
      return 'Нет телеметрии';
  }
}
