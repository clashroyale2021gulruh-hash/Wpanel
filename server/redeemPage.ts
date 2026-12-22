import type { AccentPreset } from '../src/types.ts';
import { ACCENT_PALETTES } from './v15Mega.ts';

export function escapeHtml(raw: string): string {
  return String(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export interface RedeemPagePlanSummary {
  planName: string;
  trafficLimitGb: number | null;
  durationDays: number | null;
  maxDevices: number | null;
  onHold: boolean;
  remainingUses: number;
  expiresAt: string | null;
  protocol: string;
}

export interface RedeemPageData {
  brandTitle: string;
  code: string;
  error?: string | null;
  planSummary?: RedeemPagePlanSummary | null;
  supportUrl?: string | null;
  accentPreset?: AccentPreset;
  logoGlyph?: string;
  footerText?: string;
  showStatusLink?: boolean;
  maintenanceMode?: boolean;
  maintenanceMessage?: string;
}

function safeHref(url: string | null | undefined): string {
  if (!url) return '#';
  return /^(https?:|happ:)/i.test(url.trim()) ? escapeHtml(url.trim()) : '#';
}

export function renderRedeemPage(data: RedeemPageData): string {
  const title = data.brandTitle?.trim() || 'Xray Reality VPN';
  const palette = ACCENT_PALETTES[data.accentPreset || 'mint'] || ACCENT_PALETTES.mint;
  const safeCode = escapeHtml(data.code);
  const safeTitle = escapeHtml(title);
  const safeLogo = escapeHtml((data.logoGlyph || 'V').trim().slice(0, 4) || 'V');
  const safeFooter = escapeHtml(
    data.footerText?.trim() || 'Сохраните ссылку подписки — повторно код может не понадобиться.'
  );
  const plan = data.planSummary;

  const limitText = plan
    ? plan.trafficLimitGb
      ? `${plan.trafficLimitGb} ГБ`
      : 'Безлимит'
    : '';
  const durationText = plan
    ? plan.durationDays
      ? `${plan.durationDays} дн.`
      : 'Бессрочно'
    : '';
  const devicesText = plan
    ? plan.maxDevices
      ? `до ${plan.maxDevices} устр.`
      : 'Без лимита'
    : '';

  return `<!doctype html>
<html lang="ru" data-theme="dark">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <meta name="theme-color" content="#0C0F13" />
  <title>${safeTitle} — Активация кода</title>
  <style>
    :root {
      --accent: ${palette.accent};
      --accent-ink: ${palette.ink};
      --ink: #EEF2F6;
      --ink-2: rgba(238, 242, 246, .64);
      --ink-3: rgba(238, 242, 246, .38);
      --bg: #0C0F13;
      --glass: rgba(255, 255, 255, .08);
      --glass-strong: rgba(255, 255, 255, .14);
      --edge: rgba(255, 255, 255, .18);
      --shine: rgba(255, 255, 255, .28);
      --orb: ${palette.orb};
      --shadow: 0 20px 50px rgba(0, 0, 0, .45);
      --danger: #ff7b7b;
    }
    html[data-theme="light"] {
      --ink: #0E1419;
      --ink-2: rgba(14, 20, 25, .64);
      --ink-3: rgba(14, 20, 25, .42);
      --bg: #E7ECF1;
      --glass: rgba(255, 255, 255, .60);
      --glass-strong: rgba(255, 255, 255, .82);
      --edge: rgba(255, 255, 255, .85);
      --shine: rgba(255, 255, 255, .95);
      --orb: rgba(94, 230, 193, .42);
      --shadow: 0 18px 40px rgba(40, 60, 80, .14);
      --danger: #c62828;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif;
      background: var(--bg);
      color: var(--ink);
      min-height: 100dvh;
      padding: 24px 16px 48px;
      display: grid;
      place-items: center;
      overflow-x: hidden;
      -webkit-font-smoothing: antialiased;
    }
    body::before, body::after {
      content: ""; position: fixed; width: 420px; height: 420px; border-radius: 50%;
      filter: blur(72px); z-index: -1; pointer-events: none; background: var(--orb);
    }
    body::before { top: -150px; left: -120px; }
    body::after { bottom: -170px; right: -120px; opacity: .75; }
    .wrap { width: 100%; max-width: 480px; display: grid; gap: 14px; }
    .glass {
      background: var(--glass);
      -webkit-backdrop-filter: blur(28px) saturate(180%);
      backdrop-filter: blur(28px) saturate(180%);
      border: 1px solid var(--edge);
      border-radius: 28px;
      box-shadow: inset 0 1px 0 var(--shine), inset 0 -1px 0 rgba(255,255,255,.06), var(--shadow);
      padding: 22px;
      position: relative;
      overflow: hidden;
    }
    .glass::before {
      content: ""; position: absolute; inset: 0 0 auto 0; height: 46%;
      background: linear-gradient(180deg, var(--shine), transparent);
      opacity: .14; pointer-events: none;
    }
    .glass > * { position: relative; z-index: 1; }
    .head { display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 18px; }
    .brand { display: flex; align-items: center; gap: 12px; min-width: 0; }
    .logo {
      width: 44px; height: 44px; border-radius: 15px; display: grid; place-items: center; flex: none;
      background: var(--accent); color: var(--accent-ink); font-weight: 800; font-size: 20px;
      box-shadow: inset 0 1px 0 rgba(255,255,255,.45), 0 8px 20px rgba(94,230,193,.28);
    }
    h1 { font-size: 20px; font-weight: 700; letter-spacing: -.02em; }
    .sub { font-size: 13px; color: var(--ink-2); margin-top: 2px; line-height: 1.45; }
    .chip {
      display: inline-flex; align-items: center; border: 1px solid var(--edge);
      font-size: 12px; padding: 6px 12px; border-radius: 99px; background: var(--glass-strong);
      color: var(--ink-2); cursor: pointer; font-family: inherit;
    }
    .code-box {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 17px; font-weight: 700; letter-spacing: .06em; text-align: center;
      padding: 13px 16px; border-radius: 16px; border: 1px solid var(--edge);
      background: var(--glass-strong); margin-bottom: 16px; color: var(--accent);
    }
    html[data-theme="light"] .code-box { color: #0b6e55; }
    .specs { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-bottom: 16px; }
    .spec {
      border: 1px solid var(--edge); border-radius: 16px; padding: 11px 10px;
      background: rgba(255,255,255,.05); text-align: center;
    }
    .spec-label { font-size: 11px; color: var(--ink-2); }
    .spec-val { font-size: 14px; font-weight: 700; margin-top: 3px; font-variant-numeric: tabular-nums; }
    label { display: grid; gap: 7px; font-size: 13px; color: var(--ink-2); margin-bottom: 14px; }
    input[type="text"] {
      width: 100%; height: 46px; padding: 0 14px; border-radius: 15px;
      border: 1px solid var(--edge); background: rgba(255,255,255,.06); color: var(--ink);
      font-size: 15px; font-family: inherit; outline: none;
    }
    html[data-theme="light"] input[type="text"] { background: rgba(255,255,255,.72); }
    input[type="text"]:focus { border-color: var(--accent); }
    .btn {
      width: 100%; height: 48px; border-radius: 16px; border: 1px solid transparent;
      background: var(--accent); color: var(--accent-ink); font-size: 15px; font-weight: 700;
      cursor: pointer; display: inline-flex; align-items: center; justify-content: center;
      text-decoration: none; font-family: inherit;
      box-shadow: inset 0 1px 0 rgba(255,255,255,.45), 0 8px 24px rgba(94,230,193,.28);
      transition: transform .15s ease, opacity .15s ease;
    }
    .btn:active { transform: scale(.98); }
    .btn:disabled { opacity: .6; cursor: wait; }
    .btn.ghost {
      background: var(--glass-strong); color: var(--ink); border-color: var(--edge); box-shadow: none;
    }
    .err {
      padding: 13px 15px; border-radius: 16px; font-size: 13px; line-height: 1.45;
      border: 1px solid rgba(255,123,123,.38); background: rgba(255,123,123,.12); color: var(--danger);
      margin-bottom: 12px;
    }
    .hidden { display: none !important; }
    .qr-wrap { display: grid; justify-items: center; gap: 12px; margin: 14px 0 16px; }
    .qr-wrap img { width: 176px; height: 176px; border-radius: 22px; background: #fff; padding: 10px; box-shadow: 0 10px 26px rgba(0,0,0,.22); }
    .copy-row { display: flex; gap: 8px; margin-bottom: 12px; }
    .copy-row input { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; height: 42px; }
    .copy-row button { flex: none; padding: 0 14px; border-radius: 14px; border: 1px solid var(--edge); background: var(--glass-strong); color: var(--ink); font-weight: 600; cursor: pointer; }
    .foot { text-align: center; font-size: 12px; color: var(--ink-2); }
    .foot a { color: var(--accent); text-decoration: none; font-weight: 600; }
    .btn-stack { display: grid; gap: 8px; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="glass">
      <div class="head">
        <div class="brand">
          <div class="logo">${safeLogo}</div>
          <div>
            <h1>${safeTitle}</h1>
            <div class="sub">Активация доступа по коду</div>
          </div>
        </div>
        <button type="button" class="chip" id="theme-btn" onclick="toggleTheme()">Светлая</button>
      </div>

      ${
        data.maintenanceMode
          ? `<div class="err" style="border-color:rgba(251,191,36,.45);background:rgba(251,191,36,.12);color:#fbbf24"><strong>Ведутся технические работы</strong><div style="margin-top:3px;color:var(--ink-2)">${escapeHtml(data.maintenanceMessage || 'Скоро всё вернётся в штатный режим.')}</div></div>`
          : ''
      }

      <div class="code-box">${safeCode}</div>

      ${
        data.error || !plan
          ? `<div class="err">${escapeHtml(data.error || 'Код не найден или больше не действителен.')}</div>
             <div class="sub" style="text-align:center">Проверьте правильность кода или обратитесь к администратору.</div>`
          : `<div id="form-state">
              <div style="font-size:15px;font-weight:700;margin-bottom:4px">${escapeHtml(plan.planName)}</div>
              <div class="sub" style="margin-bottom:14px">
                ${plan.onHold ? 'Срок начнёт отсчитываться при первом подключении.' : 'Подписка активируется сразу после создания.'}
                Осталось активаций: <strong>${escapeHtml(String(plan.remainingUses))}</strong>.
              </div>
              <div class="specs">
                <div class="spec"><div class="spec-label">Трафик</div><div class="spec-val">${escapeHtml(limitText)}</div></div>
                <div class="spec"><div class="spec-label">Срок</div><div class="spec-val">${escapeHtml(durationText)}</div></div>
                <div class="spec"><div class="spec-label">Устройства</div><div class="spec-val">${escapeHtml(devicesText)}</div></div>
              </div>
              <div id="form-err" class="err hidden"></div>
              <form id="redeem-form">
                <label>
                  <span>Ваше имя или ник (необязательно)</span>
                  <input type="text" id="client-name" name="userName" maxlength="40" placeholder="Например, alex-iphone" autocomplete="nickname" />
                </label>
                <button type="submit" class="btn" id="submit-btn">Активировать и получить VPN</button>
              </form>
            </div>

            <div id="success-state" class="hidden">
              <div style="font-size:16px;font-weight:700;text-align:center">Доступ готов</div>
              <div class="sub" id="ok-user" style="text-align:center;margin-top:4px"></div>
              <div class="qr-wrap">
                <img id="ok-qr" alt="QR подписки" />
              </div>
              <div class="copy-row">
                <input type="text" id="ok-url" readonly />
                <button type="button" id="copy-btn" onclick="copySub()">Копировать</button>
              </div>
              <div class="btn-stack">
                <a class="btn" id="ok-happ" href="#">Открыть в Happ</a>
                <a class="btn ghost" id="ok-portal" href="#">Открыть страницу подписки</a>
              </div>
            </div>`
      }
    </div>

    <div class="foot">
      ${safeFooter}${data.supportUrl ? ` · <a href="${safeHref(data.supportUrl)}" target="_blank" rel="noopener noreferrer">Поддержка</a>` : ''}${data.showStatusLink !== false ? ` · <a href="/status" target="_blank" rel="noopener noreferrer">Статус сети</a>` : ''}
    </div>
  </div>

  <script>
    function applyTheme(t) {
      document.documentElement.setAttribute('data-theme', t);
      var btn = document.getElementById('theme-btn');
      if (btn) btn.textContent = t === 'light' ? 'Тёмная' : 'Светлая';
    }
    (function () {
      var saved = null;
      try { saved = localStorage.getItem('sub-theme'); } catch (e) {}
      if (!saved) saved = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
      applyTheme(saved);
    })();
    function toggleTheme() {
      var next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      applyTheme(next);
      try { localStorage.setItem('sub-theme', next); } catch (e) {}
    }
    function copySub() {
      var input = document.getElementById('ok-url');
      var btn = document.getElementById('copy-btn');
      if (!input) return;
      input.select();
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(input.value).catch(function () {});
      } else {
        document.execCommand('copy');
      }
      if (btn) {
        btn.textContent = 'Готово';
        setTimeout(function () { btn.textContent = 'Копировать'; }, 1500);
      }
    }
    var form = document.getElementById('redeem-form');
    if (form) {
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        var btn = document.getElementById('submit-btn');
        var err = document.getElementById('form-err');
        var nameInput = document.getElementById('client-name');
        if (err) { err.classList.add('hidden'); err.textContent = ''; }
        if (btn) { btn.disabled = true; btn.textContent = 'Активируем…'; }
        fetch('/api/redeem/' + encodeURIComponent(${JSON.stringify(data.code)}), {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'XrayPanel' },
          body: JSON.stringify({ userName: nameInput ? nameInput.value : '' })
        }).then(function (r) {
          return r.json().then(function (j) { return { ok: r.ok, data: j }; });
        }).then(function (res) {
          if (!res.ok || !res.data || !res.data.ok) {
            throw new Error((res.data && res.data.error) || 'Не удалось активировать код.');
          }
          var d = res.data;
          document.getElementById('form-state').classList.add('hidden');
          document.getElementById('success-state').classList.remove('hidden');
          document.getElementById('ok-user').textContent = 'Профиль: ' + (d.userName || '');
          document.getElementById('ok-qr').src = d.qrDataUrl || '';
          document.getElementById('ok-url').value = d.subscriptionUrl || '';
          var happ = document.getElementById('ok-happ');
          if (happ && typeof d.happDeepLink === 'string' && /^happ:/i.test(d.happDeepLink)) {
            happ.href = d.happDeepLink;
          }
          var portal = document.getElementById('ok-portal');
          if (portal && typeof d.subPageUrl === 'string' && /^https?:/i.test(d.subPageUrl)) {
            portal.href = d.subPageUrl;
          }
        }).catch(function (ex) {
          if (err) {
            err.textContent = (ex && ex.message) || 'Ошибка активации.';
            err.classList.remove('hidden');
          }
          if (btn) { btn.disabled = false; btn.textContent = 'Активировать и получить VPN'; }
        });
      });
    }
  </script>
</body>
</html>`;
}
