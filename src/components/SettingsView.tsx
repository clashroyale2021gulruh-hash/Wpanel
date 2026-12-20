import { useEffect, useState, type FormEvent } from 'react';
import type { SafeSettings } from '../types';
import { ConfirmModal } from './ConfirmModal';

interface SettingsViewProps {
  settings: SafeSettings | null;
  loading: boolean;
  onSave: (payload: Record<string, unknown>) => Promise<void>;
  onGenerateKeys: () => Promise<void>;
  onBack?: () => void;
}

const REALITY_SNI_PRESETS = [
  'www.microsoft.com',
  'www.apple.com',
  'dl.google.com',
  'www.samsung.com',
  'swdist.apple.com',
  'www.cloudflare.com',
  'www.yahoo.com',
];

export function SettingsView({
  settings,
  loading,
  onSave,
  onGenerateKeys,
  onBack,
}: SettingsViewProps) {
  const [serverAddress, setServerAddress] = useState('');
  const [port, setPort] = useState('443');
  const [sni, setSni] = useState('');
  const [serverNamesText, setServerNamesText] = useState('');
  const [dest, setDest] = useState('');
  const [fingerprint, setFingerprint] = useState<SafeSettings['fingerprint']>('chrome');
  const [flow, setFlow] = useState<SafeSettings['flow']>('xtls-rprx-vision');
  const [networkType, setNetworkType] = useState<SafeSettings['networkType']>('tcp');
  const [shortIdsText, setShortIdsText] = useState('');
  const [statsApiPort, setStatsApiPort] = useState('10085');
  const [statsIntervalSeconds, setStatsIntervalSeconds] = useState('180');
  const [panelPublicUrl, setPanelPublicUrl] = useState('');
  const [xrayLogLevel, setXrayLogLevel] = useState<SafeSettings['xrayLogLevel']>('warning');
  const [subProfileTitle, setSubProfileTitle] = useState('Xray Reality VPN');
  const [subUpdateIntervalHours, setSubUpdateIntervalHours] = useState('6');
  const [subSupportUrl, setSubSupportUrl] = useState('');
  const [subWebPageUrl, setSubWebPageUrl] = useState('');
  const [subAnnounceText, setSubAnnounceText] = useState('');
  const [happRoutingPreset, setHappRoutingPreset] = useState<SafeSettings['happRoutingPreset']>('balanced-ru');
  const [happEnableFragment, setHappEnableFragment] = useState(true);
  const [subRemarkTemplate, setSubRemarkTemplate] = useState('');
  const [saving, setSaving] = useState(false);
  const [rotateConfirm, setRotateConfirm] = useState(false);
  const [rotating, setRotating] = useState(false);

  useEffect(() => {
    if (!settings) return;
    setServerAddress(settings.serverAddress);
    setPort(String(settings.port));
    setSni(settings.sni);
    setServerNamesText(settings.serverNames.join(', '));
    setDest(settings.dest);
    setFingerprint(settings.fingerprint);
    setFlow(settings.flow);
    setNetworkType(settings.networkType);
    setShortIdsText(settings.shortIds.join(', '));
    setStatsApiPort(String(settings.statsApiPort));
    setStatsIntervalSeconds(String(settings.statsIntervalSeconds));
    setPanelPublicUrl(settings.panelPublicUrl);
    setXrayLogLevel(settings.xrayLogLevel);
    setSubProfileTitle(settings.subProfileTitle || 'Xray Reality VPN');
    setSubUpdateIntervalHours(String(settings.subUpdateIntervalHours || 6));
    setSubSupportUrl(settings.subSupportUrl || '');
    setSubWebPageUrl(settings.subWebPageUrl || '');
    setSubAnnounceText(settings.subAnnounceText || '');
    setHappRoutingPreset(settings.happRoutingPreset || 'balanced-ru');
    setHappEnableFragment(settings.happEnableFragment !== false);
    setSubRemarkTemplate(settings.subRemarkTemplate || '');
  }, [settings]);

  if (loading && !settings) {
    return <div className="glass h-80 animate-pulse" />;
  }
  if (!settings) return null;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      const serverNames = serverNamesText
        .split(',')
        .map((v) => v.trim())
        .filter(Boolean);
      const shortIds = shortIdsText
        .split(',')
        .map((v) => v.trim())
        .filter(Boolean);

      await onSave({
        serverAddress: serverAddress.trim(),
        port: Number(port),
        sni: sni.trim(),
        serverNames: serverNames.length > 0 ? serverNames : [sni.trim()],
        dest: dest.trim() || `${sni.trim()}:443`,
        fingerprint,
        flow,
        networkType,
        shortIds: shortIds.length > 0 ? shortIds : [''],
        statsApiPort: Number(statsApiPort),
        statsIntervalSeconds: Number(statsIntervalSeconds),
        panelPublicUrl: panelPublicUrl.trim(),
        xrayLogLevel,
        subProfileTitle: subProfileTitle.trim() || 'Xray Reality VPN',
        subUpdateIntervalHours: Math.max(1, Math.min(168, Number(subUpdateIntervalHours) || 6)),
        subSupportUrl: subSupportUrl.trim(),
        subWebPageUrl: subWebPageUrl.trim(),
        subAnnounceText: subAnnounceText.trim(),
        happRoutingPreset,
        happEnableFragment,
        subRemarkTemplate: subRemarkTemplate.trim(),
      });
    } finally {
      setSaving(false);
    }
  };

  const confirmRotateKeys = async () => {
    setRotating(true);
    try {
      await onGenerateKeys();
      setRotateConfirm(false);
    } finally {
      setRotating(false);
    }
  };

  return (
    <div className="liquid-screen space-y-3.5">
      <div className="liquid-topbar">
        {onBack ? (
          <button type="button" onClick={onBack} className="liquid-btn ghost back">
            Назад
          </button>
        ) : (
          <span />
        )}
      </div>

      <div className="px-1">
        <h1 className="liquid-title">Настройки и Reality</h1>
        <p className="liquid-muted mt-1">
          Ключи X25519, основной сервер и параметры подписок Happ.
        </p>
      </div>

      {/* Reality keypair card */}
      <div className="glass p-[18px] space-y-3.5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="liquid-section-title">Ключи Reality (X25519)</div>
            <p className="liquid-muted mt-0.5 text-[13px]">
              {settings.xrayBinaryAvailable
                ? 'Генерируются через xray x25519 на сервере.'
                : 'Генерируются стандартом RFC 7748 X25519 (формат xray x25519).'}
            </p>
          </div>
          <button type="button" onClick={() => setRotateConfirm(true)} className="liquid-btn ghost sm">
            Сменить ключи
          </button>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="glass small p-3">
            <div className="liquid-dim text-[12px]">Публичный ключ (pbk)</div>
            <div className="mt-1 break-all font-mono text-[12px]">{settings.publicKey || 'Не создан'}</div>
          </div>
          <div className="glass small p-3">
            <div className="liquid-dim text-[12px]">Приватный ключ (только на сервере)</div>
            <div className="mt-1 font-mono text-[12px] text-[var(--ink-2)]">{settings.privateKeyPreview}</div>
          </div>
        </div>

        <div className="glass small divide-y divide-white/5 px-3.5">
          <div className="flex items-center gap-3 py-2.5">
            <span className={`liquid-dot ${settings.publicKey ? '' : 'off'}`} />
            <div className="min-w-0 flex-1">
              <div className="text-[14px] font-medium">Ключевая пара X25519</div>
              <div className="liquid-dim text-[12px]">{settings.publicKey ? 'Активна и сохранена' : 'Требуется генерация'}</div>
            </div>
          </div>
          <div className="flex items-center gap-3 py-2.5">
            <span className="liquid-dot" />
            <div className="min-w-0 flex-1">
              <div className="text-[14px] font-medium">Подписки обновляются автоматически</div>
              <div className="liquid-dim text-[12px]">Клиенты получат новый pbk/sid при следующем обновлении</div>
            </div>
          </div>
          <div className="flex items-center gap-3 py-2.5">
            <span className={`liquid-dot ${settings.hasPrivateKey ? '' : 'off'}`} />
            <div className="min-w-0 flex-1">
              <div className="text-[14px] font-medium">Применение конфига Xray</div>
              <div className="liquid-dim text-[12px]">После смены ключей нажмите «Проверить и применить» в разделе Конфиг</div>
            </div>
          </div>
        </div>
      </div>

      {/* Main settings form */}
      <form onSubmit={handleSubmit} className="space-y-3.5">
        <div className="glass p-[18px] space-y-3.5">
          <div className="liquid-section-title">Сервер и Reality</div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="liquid-field">
              <span>Адрес (домен или IP)</span>
              <input required value={serverAddress} onChange={(e) => setServerAddress(e.target.value)} className="liquid-input font-mono" />
            </label>
            <label className="liquid-field">
              <span>Порт</span>
              <input required type="number" min={1} max={65535} value={port} onChange={(e) => setPort(e.target.value)} className="liquid-input font-mono tabular-nums" />
            </label>
            <div className="sm:col-span-2 space-y-2">
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="liquid-field">
                  <span>Основной SNI</span>
                  <input required value={sni} onChange={(e) => setSni(e.target.value)} className="liquid-input font-mono" />
                </label>
                <label className="liquid-field">
                  <span>Dest (host:port)</span>
                  <input required value={dest} onChange={(e) => setDest(e.target.value)} className="liquid-input font-mono" />
                </label>
              </div>
              <div className="flex gap-1.5 overflow-x-auto pb-0.5">
                {REALITY_SNI_PRESETS.map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => {
                      setSni(preset);
                      setDest(`${preset}:443`);
                      const current = serverNamesText
                        .split(',')
                        .map((v) => v.trim())
                        .filter(Boolean);
                      if (!current.includes(preset)) {
                        setServerNamesText([preset, ...current].slice(0, 4).join(', '));
                      }
                    }}
                    className={`liquid-chip whitespace-nowrap font-mono text-[11px] ${sni === preset ? 'on' : ''}`}
                  >
                    {preset}
                  </button>
                ))}
              </div>
            </div>
            <label className="liquid-field">
              <span>serverNames (через запятую)</span>
              <input value={serverNamesText} onChange={(e) => setServerNamesText(e.target.value)} className="liquid-input font-mono" />
            </label>
            <label className="liquid-field">
              <span>Short IDs (hex, через запятую)</span>
              <input value={shortIdsText} onChange={(e) => setShortIdsText(e.target.value)} className="liquid-input font-mono" />
            </label>
            <label className="liquid-field">
              <span>Fingerprint (fp)</span>
              <select value={fingerprint} onChange={(e) => setFingerprint(e.target.value as SafeSettings['fingerprint'])} className="liquid-input font-mono">
                <option value="chrome">chrome</option>
                <option value="firefox">firefox</option>
                <option value="safari">safari</option>
                <option value="ios">ios</option>
                <option value="android">android</option>
                <option value="edge">edge</option>
                <option value="random">random</option>
              </select>
            </label>
            <label className="liquid-field">
              <span>Flow</span>
              <select value={flow} onChange={(e) => setFlow(e.target.value as SafeSettings['flow'])} className="liquid-input font-mono">
                <option value="xtls-rprx-vision">xtls-rprx-vision</option>
                <option value="">(нет)</option>
              </select>
            </label>
            <label className="liquid-field">
              <span>Транспорт</span>
              <select value={networkType} onChange={(e) => setNetworkType(e.target.value as SafeSettings['networkType'])} className="liquid-input font-mono">
                <option value="tcp">tcp</option>
                <option value="grpc">grpc</option>
                <option value="ws">ws</option>
              </select>
            </label>
            <label className="liquid-field">
              <span>Уровень логов Xray</span>
              <select value={xrayLogLevel} onChange={(e) => setXrayLogLevel(e.target.value as SafeSettings['xrayLogLevel'])} className="liquid-input font-mono">
                <option value="debug">debug</option>
                <option value="info">info</option>
                <option value="warning">warning</option>
                <option value="error">error</option>
                <option value="none">none</option>
              </select>
            </label>
            <label className="liquid-field">
              <span>Порт Stats API (localhost)</span>
              <input type="number" min={1024} max={65535} value={statsApiPort} onChange={(e) => setStatsApiPort(e.target.value)} className="liquid-input font-mono tabular-nums" />
            </label>
            <label className="liquid-field">
              <span>Интервал сбора статистики (сек)</span>
              <input type="number" min={30} max={3600} value={statsIntervalSeconds} onChange={(e) => setStatsIntervalSeconds(e.target.value)} className="liquid-input font-mono tabular-nums" />
            </label>
            <label className="liquid-field sm:col-span-2">
              <span>Публичный URL панели (для ссылок подписки)</span>
              <input type="url" value={panelPublicUrl} onChange={(e) => setPanelPublicUrl(e.target.value)} placeholder="https://panel.example.com" className="liquid-input font-mono" />
            </label>
          </div>
        </div>

        <div className="glass p-[18px] space-y-3.5">
          <div>
            <div className="liquid-section-title">Happ и портал подписки</div>
            <p className="liquid-muted mt-0.5 text-[13px]">
              Заголовки и #директивы автоматически передаются в Happ, v2rayNG, Shadowrocket и Streisand.
            </p>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="liquid-field">
              <span>Название профиля (до 25 симв.)</span>
              <input maxLength={25} value={subProfileTitle} onChange={(e) => setSubProfileTitle(e.target.value)} className="liquid-input" />
            </label>
            <label className="liquid-field">
              <span>Автообновление (часы)</span>
              <input type="number" min={1} max={168} value={subUpdateIntervalHours} onChange={(e) => setSubUpdateIntervalHours(e.target.value)} className="liquid-input font-mono tabular-nums" />
            </label>
            <label className="liquid-field">
              <span>Пресет маршрутизации Happ</span>
              <select value={happRoutingPreset} onChange={(e) => setHappRoutingPreset(e.target.value as SafeSettings['happRoutingPreset'])} className="liquid-input">
                <option value="balanced-ru">Умный RU (RU напрямую, реклама в блок)</option>
                <option value="global-proxy">Весь трафик через VPN</option>
                <option value="privacy-strict">Строгая приватность</option>
              </select>
            </label>
            <label className="liquid-field">
              <span>Ссылка поддержки</span>
              <input type="url" value={subSupportUrl} onChange={(e) => setSubSupportUrl(e.target.value)} placeholder="https://t.me/your_support" className="liquid-input font-mono" />
            </label>
            <label className="liquid-field sm:col-span-2">
              <span>URL страницы профиля (пусто = встроенный /sub/:token)</span>
              <input type="url" value={subWebPageUrl} onChange={(e) => setSubWebPageUrl(e.target.value)} className="liquid-input font-mono" />
            </label>
            <label className="liquid-field sm:col-span-2">
              <span>Баннер объявления (в Happ и портале)</span>
              <input maxLength={240} value={subAnnounceText} onChange={(e) => setSubAnnounceText(e.target.value)} placeholder="Например: добавлен новый сервер Финляндия" className="liquid-input" />
            </label>
          </div>

          <div className="flex items-center justify-between gap-3 pt-1">
            <div>
              <div className="text-[14px] font-medium">TLS фрагментация для Happ</div>
              <div className="liquid-dim text-[12px]">#enable-fragment: true</div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={happEnableFragment}
              onClick={() => setHappEnableFragment((v) => !v)}
              className="liquid-switch"
            />
          </div>

          <div className="space-y-2 border-t border-[var(--edge-soft)] pt-3">
            <label className="liquid-field">
              <span>Шаблон имени узла в подписке (пусто = стандартный)</span>
              <input
                maxLength={120}
                value={subRemarkTemplate}
                onChange={(e) => setSubRemarkTemplate(e.target.value)}
                placeholder="{FLAG} {NAME} · {PROTO} · {LEFT} · {DAYS}д"
                className="liquid-input font-mono text-[13px]"
              />
            </label>
            <div className="flex flex-wrap gap-1.5">
              {['{FLAG}', '{COUNTRY}', '{NAME}', '{PROTO}', '{USER}', '{LEFT}', '{USED}', '{LIMIT}', '{DAYS}', '{EXPIRE}'].map((tok) => (
                <button
                  key={tok}
                  type="button"
                  onClick={() => setSubRemarkTemplate((prev) => (prev ? `${prev} ${tok}` : tok))}
                  className="liquid-chip font-mono text-[11px]"
                >
                  +{tok}
                </button>
              ))}
            </div>
            <div className="glass small px-3 py-2 text-[12px]">
              <span className="liquid-dim">Предпросмотр: </span>
              <span className="font-medium">
                {(subRemarkTemplate.trim() || '[{COUNTRY}] {NAME} [{PROTO}] - {USER}')
                  .replace(/\{FLAG\}/gi, '🇩🇪')
                  .replace(/\{COUNTRY\}/gi, 'DE')
                  .replace(/\{NAME\}/gi, 'Frankfurt-01')
                  .replace(/\{PROTO\}/gi, 'VLESS')
                  .replace(/\{USER\}/gi, 'alex')
                  .replace(/\{LEFT\}/gi, '42 GB')
                  .replace(/\{USED\}/gi, '8 GB')
                  .replace(/\{LIMIT\}/gi, '50 GB')
                  .replace(/\{DAYS\}/gi, '21')
                  .replace(/\{EXPIRE\}/gi, '2027-01-10')}
              </span>
            </div>
          </div>
        </div>

        <button type="submit" disabled={saving} className="liquid-btn block">
          {saving ? 'Сохраняем…' : 'Сохранить настройки'}
        </button>
      </form>

      <div className="glass small p-4 text-[13px] leading-relaxed">
        <div className="font-semibold">Рекомендация по безопасности</div>
        <p className="liquid-muted mt-1">
          Не открывайте панель напрямую по HTTP. Разместите её на <code className="font-mono">127.0.0.1</code> за Caddy или Nginx с HTTPS и храните секреты только в <code className="font-mono">.env</code>.
        </p>
      </div>

      <ConfirmModal
        open={rotateConfirm}
        title="Сменить ключи Reality?"
        description="Старые ссылки перестанут подключаться после применения нового конфига. Клиентам с подпиской достаточно обновить её."
        confirmLabel="Сгенерировать новые"
        cancelLabel="Отмена"
        busy={rotating}
        onConfirm={confirmRotateKeys}
        onCancel={() => setRotateConfirm(false)}
      />
    </div>
  );
}
