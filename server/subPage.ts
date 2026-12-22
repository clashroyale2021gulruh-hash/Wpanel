import type { AccentPreset, ProtocolLinkItem, UserStatus } from '../src/types.ts';
import { formatBytes } from './xrayCore.ts';
import { ACCENT_PALETTES } from './v15Mega.ts';

function escapeHtml(raw: string): string {
  return String(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export interface SubPageData {
  profileTitle: string;
  userName: string;
  status: UserStatus;
  onHold: boolean;
  onHoldDays: number | null;
  maxDevices: number | null;
  deviceCount?: number;
  uploadBytes: number;
  downloadBytes: number;
  trafficLimitGb: number | null;
  expiresAt: string | null;
  announceText: string;
  supportUrl: string;
  subscriptionUrl: string;
  happDeepLink: string;
  happRoutingDeepLink: string;
  clashUrl: string;
  singboxUrl: string;
  qrDataUrl: string;
  links: ProtocolLinkItem[];
  accentPreset?: AccentPreset;
  logoGlyph?: string;
  footerText?: string;
  showStatusLink?: boolean;
  maintenanceMode?: boolean;
  maintenanceMessage?: string;
  announcements?: Array<{ title: string; message: string; linkUrl?: string; pinned?: boolean }>;
}

export function renderPublicSubPage(data: SubPageData): string {
  const usedBytes = data.uploadBytes + data.downloadBytes;
  const limitBytes = data.trafficLimitGb ? data.trafficLimitGb * 1024 ** 3 : 0;
  const pct = limitBytes > 0 ? Math.min(100, Math.round((usedBytes / limitBytes) * 100)) : 0;
  const remainingBytes = Math.max(0, limitBytes - usedBytes);
  const subUrlB64 = Buffer.from(data.subscriptionUrl, 'utf8').toString('base64');
  const v2rayUrl = `v2rayng://install-sub?url=${encodeURIComponent(data.subscriptionUrl)}&name=${encodeURIComponent(data.profileTitle)}`;
  const clashDeep = `clash://install-config?url=${encodeURIComponent(data.clashUrl)}&name=${encodeURIComponent(data.profileTitle)}`;
  const singboxDeep = `sing-box://import-remote-profile?url=${encodeURIComponent(data.singboxUrl)}#${encodeURIComponent(data.profileTitle)}`;
  const shadowrocketDeep = `shadowrocket://add/sub://${subUrlB64}?remarks=${encodeURIComponent(data.profileTitle)}`;
  const streisandDeep = `streisand://import/${data.subscriptionUrl}`;

  const isActive = !data.onHold && data.status === 'active';
  const statusLabel = data.onHold
    ? `ожидает активации${data.onHoldDays ? ` (${data.onHoldDays} дн.)` : ''}`
    : data.status === 'active'
      ? 'активен'
      : data.status === 'over_limit'
        ? 'лимит исчерпан'
        : data.status === 'expired'
          ? 'срок истёк'
          : 'отключён';

  const protoLabel = (p: string) => {
    switch (p) {
      case 'vless-reality':
        return 'VLESS Reality';
      case 'vmess':
        return 'VMess';
      case 'trojan':
        return 'Trojan';
      case 'shadowsocks':
        return 'Shadowsocks';
      case 'hysteria2':
        return 'Hysteria2';
      case 'tuic':
        return 'TUIC v5';
      case 'wireguard':
        return 'WireGuard';
      case 'socks':
        return 'SOCKS5';
      case 'http':
        return 'HTTP/HTTPS';
      default:
        return p.toUpperCase();
    }
  };

  const safeLinkAttr = (href: string) => {
    const allowed = /^(https?:|happ:|v2rayng:|clash:|sing-box:|shadowrocket:|streisand:)/i;
    return allowed.test(href) ? escapeHtml(href) : '#';
  };

  const uniqueCountries = Array.from(
    new Set(data.links.map((item) => (item.country || '').trim()).filter(Boolean))
  ).slice(0, 12);

  const uniqueProtos = Array.from(
    new Set(data.links.map((item) => item.protocol).filter(Boolean))
  );

  const protoChipsHtml =
    uniqueProtos.length > 1
      ? `<div class="chips" id="proto-tabs">
          <button type="button" class="chip on" data-proto="all" onclick="filterProto('all')">Все</button>
          ${uniqueProtos
            .map(
              (p) =>
                `<button type="button" class="chip" data-proto="${escapeHtml(p)}" onclick="filterProto('${escapeHtml(p)}')">${escapeHtml(protoLabel(p))}</button>`
            )
            .join('')}
        </div>`
      : '';

  const countryChipsHtml =
    uniqueCountries.length > 1
      ? `<div class="chips" id="country-tabs">
          <button type="button" class="chip on" data-country="all" onclick="filterCountry('all')">Все страны</button>
          ${uniqueCountries
            .map(
              (c) =>
                `<button type="button" class="chip" data-country="${escapeHtml(c)}" onclick="filterCountry('${escapeHtml(c)}')">${escapeHtml(c)}</button>`
            )
            .join('')}
        </div>`
      : '';

  const linksHtml = data.links
    .map(
      (item, idx) => `
      <div class="item" data-proto="${escapeHtml(item.protocol)}" data-country="${escapeHtml((item.country || '').trim())}" data-search="${escapeHtml(`${item.serverName} ${item.country || ''} ${item.protocol}`.toLowerCase())}">
        <div class="grow">
          <div class="link-meta">
            <span class="name">${escapeHtml(item.country ? `${item.country} · ` : '')}${escapeHtml(item.serverName)}</span>
            <span class="chip">${escapeHtml(protoLabel(item.protocol))}</span>
          </div>
          <div class="link-actions">
            <input type="text" readonly value="${escapeHtml(item.link)}" id="lnk-${idx}" aria-label="${escapeHtml(item.serverName)}" />
            <button type="button" class="chip on" onclick="copyEl('lnk-${idx}', this)">Копировать</button>
          </div>
        </div>
      </div>`
    )
    .join('');

  const allLinksText = data.links.map((item) => item.link).join('\n');
  let daysLeftLabel = '';
  if (!data.onHold && data.expiresAt) {
    const ms = Date.parse(`${data.expiresAt}T23:59:59Z`) - Date.now();
    if (!Number.isNaN(ms)) {
      const d = Math.ceil(ms / 86400000);
      daysLeftLabel = d > 0 ? `осталось ${d} дн.` : 'истёк';
    }
  }

  const palette = ACCENT_PALETTES[data.accentPreset || 'mint'] || ACCENT_PALETTES.mint;

  return `<!doctype html>
<html lang="ru" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <meta name="theme-color" content="#0C0F13" />
  <title>${escapeHtml(data.profileTitle)} — ${escapeHtml(data.userName)}</title>
  <style>
    :root {
      --accent: ${palette.accent};
      --accent-ink: ${palette.ink};
      --ink: #EEF2F6;
      --ink-2: rgba(238, 242, 246, .62);
      --ink-3: rgba(238, 242, 246, .38);
      --bg: #0C0F13;
      --glass: rgba(255, 255, 255, .08);
      --glass-strong: rgba(255, 255, 255, .14);
      --edge: rgba(255, 255, 255, .18);
      --edge-soft: rgba(255, 255, 255, .08);
      --shine: rgba(255, 255, 255, .28);
      --orb: ${palette.orb};
      --shadow: 0 20px 50px rgba(0, 0, 0, .45);
    }
    html[data-theme="light"] {
      --ink: #0E1419;
      --ink-2: rgba(14, 20, 25, .62);
      --ink-3: rgba(14, 20, 25, .42);
      --bg: #E7ECF1;
      --glass: rgba(255, 255, 255, .56);
      --glass-strong: rgba(255, 255, 255, .78);
      --edge: rgba(255, 255, 255, .85);
      --edge-soft: rgba(14, 20, 25, .08);
      --shine: rgba(255, 255, 255, .95);
      --orb: rgba(94, 230, 193, .45);
      --shadow: 0 18px 40px rgba(40, 60, 80, .14);
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif;
      background: var(--bg);
      color: var(--ink);
      min-height: 100dvh;
      padding: 20px 16px 48px;
      overflow-x: hidden;
      -webkit-font-smoothing: antialiased;
    }
    body::before, body::after {
      content: ""; position: fixed; width: 420px; height: 420px; border-radius: 50%;
      filter: blur(70px); z-index: -1; pointer-events: none; background: var(--orb);
    }
    body::before { top: -150px; left: -120px; }
    body::after { bottom: -170px; right: -120px; opacity: .75; }

    .wrap { max-width: 640px; margin: 0 auto; display: grid; gap: 14px; }
    .glass {
      background: var(--glass);
      -webkit-backdrop-filter: blur(28px) saturate(180%);
      backdrop-filter: blur(28px) saturate(180%);
      border: 1px solid var(--edge);
      border-radius: 28px;
      box-shadow: inset 0 1px 0 var(--shine), inset 0 -1px 0 rgba(255,255,255,.06), var(--shadow);
      position: relative; overflow: hidden;
    }
    .glass::before {
      content: ""; position: absolute; inset: 0 0 auto 0; height: 46%;
      background: linear-gradient(180deg, var(--shine), transparent);
      opacity: .14; pointer-events: none;
    }
    .glass > * { position: relative; z-index: 1; }
    .card { padding: 18px; }
    .head { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
    .head-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; justify-content: flex-end; }
    .brand { display: flex; align-items: center; gap: 12px; min-width: 0; }
    .logo {
      width: 44px; height: 44px; border-radius: 15px; display: grid; place-items: center; flex: none;
      background: var(--accent); color: var(--accent-ink); font-weight: 800; font-size: 20px;
      box-shadow: inset 0 1px 0 rgba(255,255,255,.45), 0 8px 20px color-mix(in srgb, var(--accent) 28%, transparent);
    }
    h1 { font-size: 20px; font-weight: 700; letter-spacing: -.02em; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .sub { font-size: 13px; color: var(--ink-2); margin-top: 2px; }
    .status { display: inline-flex; align-items: center; gap: 7px; font-size: 13px; color: var(--ink-2); white-space: nowrap; }
    .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--accent); box-shadow: 0 0 10px var(--accent); flex: none; }
    .dot.off { background: transparent; border: 1.5px solid var(--ink-3); box-shadow: none; }

    .meter { height: 8px; border-radius: 99px; background: rgba(255,255,255,.12); overflow: hidden; margin-top: 12px; }
    html[data-theme="light"] .meter { background: rgba(14,20,25,.1); }
    .meter > i { display: block; height: 100%; border-radius: 99px; background: var(--accent); width: ${Math.max(limitBytes > 0 ? 2 : 0, pct)}%; transform-origin: left center; animation: grow .9s cubic-bezier(.2,.8,.2,1) .1s both; }
    @keyframes grow { from { transform: scaleX(0); } to { transform: scaleX(1); } }

    .stats { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .stat { padding: 14px 16px; border-radius: 20px; }
    .stat-label { font-size: 12px; color: var(--ink-2); }
    .stat-val { font-size: 20px; font-weight: 700; margin-top: 4px; font-variant-numeric: tabular-nums; }
    .stat-hint { font-size: 11px; color: var(--ink-2); margin-top: 2px; }

    .section-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
    .section-title { font-size: 16px; font-weight: 650; }
    .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
    .btn-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; }
    .btn {
      display: inline-flex; align-items: center; justify-content: center; text-decoration: none;
      height: 44px; padding: 0 16px; border-radius: 16px; font-weight: 600; font-size: 14px;
      background: var(--glass-strong); color: var(--ink); border: 1px solid var(--edge);
      box-shadow: inset 0 1px 0 var(--shine); transition: transform .15s ease;
    }
    .btn:active { transform: scale(.97); }
    .btn.primary {
      background: var(--accent); color: var(--accent-ink); border-color: transparent;
      box-shadow: inset 0 1px 0 rgba(255,255,255,.45), 0 8px 22px color-mix(in srgb, var(--accent) 28%, transparent);
    }
    .btn.hidden { display: none; }

    .qr-row { display: flex; flex-wrap: wrap; gap: 16px; align-items: center; }
    .qr-row img { width: 148px; height: 148px; border-radius: 20px; background: #fff; padding: 8px; box-shadow: 0 10px 26px rgba(0,0,0,.22); }
    .url-box { flex: 1; min-width: 220px; display: grid; gap: 8px; }
    .link-actions { display: flex; gap: 8px; align-items: center; }
    input[type="text"] {
      flex: 1; min-width: 0; height: 42px; padding: 0 14px; border-radius: 14px;
      border: 1px solid var(--edge); background: rgba(255,255,255,.06); color: var(--ink);
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px;
    }
    html[data-theme="light"] input[type="text"] { background: rgba(255,255,255,.65); }
    .chip {
      display: inline-flex; align-items: center; justify-content: center; border: 1px solid var(--edge);
      font-size: 12px; padding: 6px 12px; border-radius: 99px; background: var(--glass-strong);
      color: var(--ink-2); cursor: pointer; white-space: nowrap; font-family: inherit; text-decoration: none;
    }
    .chip.on { background: var(--accent); color: var(--accent-ink); border-color: transparent; font-weight: 600; }

    .list { padding: 4px 0; }
    .item { display: flex; gap: 12px; padding: 12px 0; }
    .item.hidden { display: none; }
    .item + .item { border-top: 1px solid var(--edge-soft); }
    .grow { flex: 1; min-width: 0; display: grid; gap: 8px; }
    .link-meta { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
    .name { font-size: 14px; font-weight: 600; }

    .toast {
      position: fixed; top: max(14px, env(safe-area-inset-top)); left: 50%; transform: translate(-50%, -120%);
      padding: 10px 16px; border-radius: 18px; font-size: 13px; font-weight: 600;
      display: flex; align-items: center; gap: 8px; z-index: 50; opacity: 0;
      transition: transform .35s cubic-bezier(.2,.9,.2,1), opacity .25s ease;
    }
    .toast.show { transform: translate(-50%, 0); opacity: 1; }
    .check { width: 18px; height: 18px; border-radius: 50%; background: var(--accent); color: var(--accent-ink); display: grid; place-items: center; font-size: 11px; }
    .qr-zoom-btn { cursor: zoom-in; transition: transform .15s ease; }
    .qr-zoom-btn:active { transform: scale(.97); }
    .qr-modal {
      position: fixed; inset: 0; z-index: 90; background: rgba(4, 7, 11, .82);
      display: none; place-items: center; padding: 24px; backdrop-filter: blur(10px);
    }
    .qr-modal.show { display: grid; }
    .qr-modal-box { background: #fff; padding: 18px; border-radius: 26px; display: grid; gap: 10px; justify-items: center; max-width: 340px; width: 100%; }
    .qr-modal-box img { width: 100%; height: auto; display: block; border-radius: 14px; }
    .foot { text-align: center; font-size: 12px; color: var(--ink-2); padding-top: 4px; }
    .foot a { color: var(--accent); text-decoration: none; font-weight: 600; }
    @media (prefers-reduced-motion: reduce) { *, *::before, *::after { animation: none !important; transition: none !important; } }
  </style>
</head>
<body>
  <div class="glass toast" id="toast"><span class="check">✓</span><span id="toast-text">Скопировано</span></div>
  <div class="qr-modal" id="qr-modal" onclick="toggleQrModal(false)">
    <div class="qr-modal-box" onclick="event.stopPropagation()">
      <img src="${escapeHtml(data.qrDataUrl)}" alt="Увеличенный QR подписки" />
      <button type="button" class="chip on" onclick="toggleQrModal(false)">Закрыть</button>
    </div>
  </div>

  <div class="wrap">
    <div class="glass card">
      <div class="head">
        <div class="brand">
          <div class="logo">${escapeHtml((data.logoGlyph || 'V').slice(0, 2))}</div>
          <div style="min-width:0">
            <h1>${escapeHtml(data.profileTitle)}</h1>
            <div class="sub">${escapeHtml(data.userName)}</div>
          </div>
        </div>
        <div class="head-right">
          <span class="status"><span class="dot ${isActive ? '' : 'off'}"></span>${escapeHtml(statusLabel)}</span>
          <button type="button" class="chip" id="theme-btn" onclick="toggleTheme()" aria-label="Сменить тему">Тема</button>
        </div>
      </div>
      ${limitBytes > 0 ? `<div class="meter"><i></i></div><div class="sub" style="margin-top:8px;font-variant-numeric:tabular-nums">Использовано ${escapeHtml(formatBytes(usedBytes))} из ${escapeHtml(String(data.trafficLimitGb))} ГБ · осталось ${escapeHtml(formatBytes(remainingBytes))}</div>` : ''}
    </div>

    ${data.maintenanceMode ? `<div class="glass card" style="font-size:13px;line-height:1.5;border-color:rgba(251,191,36,.45);background:rgba(251,191,36,.12)"><strong>Технические работы</strong><div style="margin-top:3px">${escapeHtml(data.maintenanceMessage || 'Скоро работа сервисов полностью восстановится.')}</div></div>` : ''}

    ${data.announceText ? `<div class="glass card" style="font-size:13px;line-height:1.5">${escapeHtml(data.announceText)}</div>` : ''}

    ${
      data.announcements && data.announcements.length > 0
        ? data.announcements
            .map(
              (a) =>
                `<div class="glass card" style="font-size:13px;line-height:1.5"><div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:4px"><strong>${escapeHtml(a.title)}</strong>${a.pinned ? '<span class="chip on">Важно</span>' : ''}</div><div class="sub" style="margin-top:0;color:var(--ink)">${escapeHtml(a.message)}</div>${a.linkUrl && /^https?:/i.test(a.linkUrl) ? `<a class="chip" style="margin-top:8px" href="${safeLinkAttr(a.linkUrl)}" target="_blank" rel="noopener noreferrer">Подробнее</a>` : ''}</div>`
            )
            .join('')
        : ''
    }

    <div class="stats">
      <div class="glass stat">
        <div class="stat-label">Трафик</div>
        <div class="stat-val">${escapeHtml(formatBytes(usedBytes))}</div>
      </div>
      <div class="glass stat">
        <div class="stat-label">Лимит</div>
        <div class="stat-val">${data.trafficLimitGb ? `${escapeHtml(String(data.trafficLimitGb))} ГБ` : '∞'}</div>
      </div>
      <div class="glass stat">
        <div class="stat-label">Действует до</div>
        <div class="stat-val" style="font-size:17px">${escapeHtml(data.expiresAt || 'бессрочно')}</div>
        ${daysLeftLabel ? `<div class="stat-hint">${escapeHtml(daysLeftLabel)}</div>` : ''}
      </div>
      <div class="glass stat">
        <div class="stat-label">Устройства</div>
        <div class="stat-val">${data.maxDevices ? `${escapeHtml(String(data.deviceCount ?? 0))} / ${escapeHtml(String(data.maxDevices))}` : `${escapeHtml(String(data.deviceCount ?? 0))} / ∞`}</div>
        ${data.maxDevices ? `<div class="stat-hint">${(data.deviceCount ?? 0) >= data.maxDevices ? 'лимит заполнен' : `свободно ${data.maxDevices - (data.deviceCount ?? 0)}`}</div>` : ''}
      </div>
    </div>

    <div class="glass card">
      <div class="section-head" style="margin-bottom:8px">
        <div class="section-title">Подключить в один тап</div>
        <span class="sub" id="os-detected"></span>
      </div>
      <div class="chips" id="os-tabs">
        <button type="button" class="chip on" data-os="all" onclick="filterOs('all')">Все</button>
        <button type="button" class="chip" data-os="ios" onclick="filterOs('ios')">iOS</button>
        <button type="button" class="chip" data-os="android" onclick="filterOs('android')">Android</button>
        <button type="button" class="chip" data-os="desktop" onclick="filterOs('desktop')">ПК</button>
      </div>
      <div class="btn-grid" id="client-grid">
        <a class="btn primary" data-os="ios android desktop" href="${safeLinkAttr(data.happDeepLink)}">Открыть в Happ</a>
        <a class="btn" data-os="ios android desktop" href="${safeLinkAttr(data.happRoutingDeepLink)}">Роутинг Happ</a>
        <a class="btn" data-os="android desktop" href="${safeLinkAttr(v2rayUrl)}">v2rayNG / v2rayN</a>
        <a class="btn" data-os="desktop android" href="${safeLinkAttr(clashDeep)}">Clash / Mihomo</a>
        <a class="btn" data-os="ios android desktop" href="${safeLinkAttr(singboxDeep)}">sing-box</a>
        <a class="btn" data-os="ios" href="${safeLinkAttr(shadowrocketDeep)}">Shadowrocket</a>
        <a class="btn" data-os="ios" href="${safeLinkAttr(streisandDeep)}">Streisand</a>
      </div>
    </div>

    <div class="glass card">
      <div class="section-head">
        <div class="section-title">QR-код и ссылка подписки</div>
        <div style="display:flex;gap:6px;flex-wrap:wrap">
          <a class="chip" href="${safeLinkAttr(data.clashUrl)}" target="_blank" rel="noopener noreferrer">Clash YAML</a>
          <a class="chip" href="${safeLinkAttr(data.singboxUrl)}" target="_blank" rel="noopener noreferrer">sing-box JSON</a>
        </div>
      </div>
      <div class="qr-row">
        <img src="${escapeHtml(data.qrDataUrl)}" alt="QR подписки" class="qr-zoom-btn" onclick="toggleQrModal(true)" title="Нажмите для увеличения" />
        <div class="url-box">
          <div class="link-actions">
            <input type="text" readonly value="${escapeHtml(data.subscriptionUrl)}" id="sub-url" />
            <button type="button" class="chip on" onclick="copyEl('sub-url', this)">Копировать</button>
          </div>
          <div class="sub" style="line-height:1.5">
            Подписка автоматически обновляет серверы и ключи. Нажмите на QR, чтобы увеличить.
          </div>
        </div>
      </div>
    </div>

    <div class="glass card">
      <div class="section-head">
        <div class="section-title">Прямые ссылки (<span id="links-count">${data.links.length}</span>)</div>
        ${data.links.length > 0 ? `<div style="display:flex;gap:6px;flex-wrap:wrap"><button type="button" class="chip" onclick="downloadAllLinks()">TXT</button><button type="button" class="chip on" onclick="copyAllLinks(this)">Копировать все</button></div>` : ''}
      </div>
      ${data.links.length > 0 ? `
      <div style="margin-bottom:10px">
        <input type="text" id="node-search" placeholder="Поиск сервера по названию, стране или протоколу…" oninput="applyLinkFilters()" style="width:100%" />
      </div>
      ${protoChipsHtml}
      ${countryChipsHtml}` : ''}
      <div class="list" id="links-list">
        ${linksHtml || '<div class="sub">Активные серверы пока не назначены.</div>'}
      </div>
      <textarea id="all-links-buf" style="position:fixed;left:-9999px;top:-9999px" readonly aria-hidden="true">${escapeHtml(allLinksText)}</textarea>
    </div>

    <div class="foot">
      ${data.footerText ? `${escapeHtml(data.footerText)} · ` : ''}
      ${data.showStatusLink !== false ? `<a href="/status" target="_blank" rel="noopener noreferrer">Статус сети</a>${data.supportUrl ? ' · ' : ''}` : ''}
      ${data.supportUrl ? `<a href="${safeLinkAttr(data.supportUrl)}" target="_blank" rel="noopener noreferrer">Поддержка</a>` : (!data.footerText && data.showStatusLink === false ? 'Никому не передавайте эту ссылку подписки.' : '')}
    </div>
  </div>

  <script>
    var timer;
    function applyTheme(t) {
      document.documentElement.setAttribute('data-theme', t);
      var btn = document.getElementById('theme-btn');
      if (btn) btn.textContent = t === 'light' ? 'Тёмная' : 'Светлая';
    }
    (function initTheme() {
      var saved = null;
      try { saved = localStorage.getItem('sub-theme'); } catch (e) {}
      if (!saved) {
        saved = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
      }
      applyTheme(saved);
    })();
    function toggleTheme() {
      var cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      applyTheme(cur);
      try { localStorage.setItem('sub-theme', cur); } catch (e) {}
    }
    function showToast(msg) {
      var el = document.getElementById('toast');
      var txt = document.getElementById('toast-text');
      if (!el || !txt) return;
      txt.textContent = msg;
      el.classList.add('show');
      clearTimeout(timer);
      timer = setTimeout(function() { el.classList.remove('show'); }, 1800);
    }
    function copyRaw(text, btn) {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).catch(function() {});
      } else {
        var ta = document.getElementById('all-links-buf');
        if (ta) { ta.value = text; ta.select(); document.execCommand('copy'); }
      }
      if (btn) {
        var old = btn.textContent;
        btn.textContent = 'Готово';
        setTimeout(function() { btn.textContent = old; }, 1400);
      }
      showToast('Скопировано в буфер');
    }
    function copyEl(id, btn) {
      var el = document.getElementById(id);
      if (!el) return;
      el.select();
      copyRaw(el.value, btn);
    }
    function copyAllLinks(btn) {
      var ta = document.getElementById('all-links-buf');
      if (!ta || !ta.value) return;
      copyRaw(ta.value, btn);
    }
    function filterOs(os) {
      var tabs = document.querySelectorAll('#os-tabs .chip');
      for (var i = 0; i < tabs.length; i++) {
        tabs[i].classList.toggle('on', tabs[i].getAttribute('data-os') === os);
      }
      var btns = document.querySelectorAll('#client-grid .btn');
      for (var j = 0; j < btns.length; j++) {
        var tags = btns[j].getAttribute('data-os') || '';
        btns[j].classList.toggle('hidden', os !== 'all' && tags.indexOf(os) === -1);
      }
    }
    var activeProto = 'all';
    var activeCountry = 'all';
    function toggleQrModal(show) {
      var m = document.getElementById('qr-modal');
      if (m) m.classList.toggle('show', Boolean(show));
    }
    function downloadAllLinks() {
      var ta = document.getElementById('all-links-buf');
      if (!ta || !ta.value) return;
      var blob = new Blob([ta.value], { type: 'text/plain;charset=utf-8' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = 'vpn-links.txt';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast('Файл vpn-links.txt сохранён');
    }
    function applyLinkFilters() {
      var input = document.getElementById('node-search');
      var q = input ? (input.value || '').trim().toLowerCase() : '';
      var items = document.querySelectorAll('#links-list .item');
      var shown = 0;
      for (var j = 0; j < items.length; j++) {
        var el = items[j];
        var p = el.getAttribute('data-proto') || '';
        var c = el.getAttribute('data-country') || '';
        var s = el.getAttribute('data-search') || '';
        var okProto = activeProto === 'all' || p === activeProto;
        var okCountry = activeCountry === 'all' || c === activeCountry;
        var okQuery = !q || s.indexOf(q) !== -1;
        var visible = okProto && okCountry && okQuery;
        el.classList.toggle('hidden', !visible);
        if (visible) shown += 1;
      }
      var cnt = document.getElementById('links-count');
      if (cnt) cnt.textContent = String(shown);
    }
    function filterProto(proto) {
      activeProto = proto;
      var tabs = document.querySelectorAll('#proto-tabs .chip');
      for (var i = 0; i < tabs.length; i++) {
        tabs[i].classList.toggle('on', tabs[i].getAttribute('data-proto') === proto);
      }
      applyLinkFilters();
    }
    function filterCountry(country) {
      activeCountry = country;
      var tabs = document.querySelectorAll('#country-tabs .chip');
      for (var i = 0; i < tabs.length; i++) {
        tabs[i].classList.toggle('on', tabs[i].getAttribute('data-country') === country);
      }
      applyLinkFilters();
    }
    document.addEventListener('keydown', function(e) {
      if (e.key === 'Escape') toggleQrModal(false);
    });
    (function detectOs() {
      var ua = (navigator.userAgent || '').toLowerCase();
      var label = '';
      var os = 'all';
      if (/iphone|ipad|ipod/.test(ua)) { os = 'ios'; label = 'iOS'; }
      else if (/android/.test(ua)) { os = 'android'; label = 'Android'; }
      else if (/macintosh|windows|linux/.test(ua)) { os = 'desktop'; label = 'ПК'; }
      var badge = document.getElementById('os-detected');
      if (badge && label) badge.textContent = 'Устройство: ' + label;
      if (os !== 'all') filterOs(os);
    })();
  </script>
</body>
</html>`;
}

