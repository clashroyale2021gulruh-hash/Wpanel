import { useEffect, useState } from 'react';
import { Check, Copy, Download, RefreshCw } from 'lucide-react';
import { api } from '../api';
import { downloadTextFile } from '../utils';

interface VpsDeployViewProps {
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  onBack?: () => void;
}

const DONE_ITEMS = [
  'Мультипротоколы: VLESS-Reality, Shadowsocks 2022 (SIP022 ss://) и Hysteria2 (QUIC + Salamander + server config.yaml)',
  'Нативная поддержка Happ: HTTP-заголовки, #директивы, deep-ссылки happ://add/ и happ://routing/onadd/',
  'Брендированный портал клиента (/sub/:token) с прогрессом трафика, QR-кодом и кнопками импорта',
  'Мультиадминство (владелец / админ), лимиты, изоляция пользователей, одноразовые пароли, принудительная смена',
  'Реестр серверов, проверки состояния, месячные квоты, команды UFW и шифрование секретов AES-256-GCM / Fernet',
  'Лимит устройств (maxDevices), On Hold, массовые действия и каскадное удаление со всех серверов',
  'Зашифрованные ежедневные копии (ротация 14 архивов), опциональный S3/SFTP, скачивание и валидируемое восстановление',
  'Автоматическое редактирование секретов в логах и журнале аудита, миграции Alembic 0001–0003, автотесты',
];

const NOT_DONE_ITEMS = [
  'Полные маршруты /api/backups внутри Python vps-deploy/app/main.py (модуль, модель и Alembic 0003 уже включены)',
  'Прямая отправка в S3/SFTP из облачного предпросмотра без заданных кредов в .env',
  'Живой push конфигов по SSH/gRPC к внешним VPS из облачного предпросмотра',
  'Автовыпуск Let’s Encrypt внутри контейнера панели (используйте Caddy/Nginx с HTTPS)',
  'Активное отключение лишних IP/устройств на уровне ядра Xray/Hysteria2 (нужен хук на access.log VPS)',
];

function randomBase64(bytes = 32): string {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  let binary = '';
  for (let i = 0; i < arr.length; i++) binary += String.fromCharCode(arr[i]);
  return btoa(binary);
}

function randomHex(bytes = 32): string {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function VpsDeployView({ onNotify, onBack }: VpsDeployViewProps) {
  const [files, setFiles] = useState<string[]>([]);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [panelDomain, setPanelDomain] = useState('panel.example.com');
  const [adminUser, setAdminUser] = useState('admin');
  const [vlessPort, setVlessPort] = useState('443');
  const [ssPort, setSsPort] = useState('8388');
  const [hy2Port, setHy2Port] = useState('8443');
  const [useS3, setUseS3] = useState(false);
  const [s3Bucket, setS3Bucket] = useState('');
  const [s3Endpoint, setS3Endpoint] = useState('');
  const [envSecrets, setEnvSecrets] = useState(() => ({
    sessionSecret: randomHex(32),
    encryptionKey: randomBase64(32),
    backupKey: randomBase64(32),
  }));

  useEffect(() => {
    api.getVpsFiles().then((res) => setFiles(res.files)).catch(() => {});
  }, []);

  const regenerateSecrets = () => {
    setEnvSecrets({
      sessionSecret: randomHex(32),
      encryptionKey: randomBase64(32),
      backupKey: randomBase64(32),
    });
    onNotify('Новые ключи сгенерированы в браузере.');
  };

  const cleanDomain = panelDomain.trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '') || 'panel.example.com';
  const safeVlessPort = Math.max(1, Math.min(65535, Number(vlessPort) || 443));
  const safeSsPort = Math.max(1, Math.min(65535, Number(ssPort) || 8388));
  const safeHy2Port = Math.max(1, Math.min(65535, Number(hy2Port) || 8443));

  const generatedEnv = `# Сгенерировано локально в браузере — сохраните ENCRYPTION_KEY и BACKUP_ENCRYPTION_KEY офлайн!
ADMIN_USERNAME=${adminUser.trim() || 'admin'}
ADMIN_PASSWORD=CHANGE_ME_STRONG_PASSWORD
SESSION_SECRET=${envSecrets.sessionSecret}
SESSION_COOKIE_SECURE=true

ENCRYPTION_KEY=${envSecrets.encryptionKey}
BACKUP_ENCRYPTION_KEY=${envSecrets.backupKey}
BACKUP_RETENTION_COUNT=14
BACKUP_SCHEDULE_HOURS=24
BACKUP_REMOTE_TYPE=${useS3 ? 's3' : 'none'}${useS3 ? `
BACKUP_S3_BUCKET=${s3Bucket.trim() || 'my-vpn-backups'}
BACKUP_S3_ENDPOINT=${s3Endpoint.trim() || 'https://s3.example.com'}
BACKUP_S3_ACCESS_KEY=CHANGE_ME
BACKUP_S3_SECRET_KEY=CHANGE_ME` : ''}

DATABASE_URL=sqlite:///./data/panel.db
XRAY_BINARY=/usr/local/bin/xray
XRAY_CONFIG_PATH=/etc/xray/config.json
XRAY_BACKUP_DIR=/data/backups
XRAY_LOG_PATH=/var/log/xray/access.log
XRAY_API_ADDR=xray:10085
PANEL_PUBLIC_URL=https://${cleanDomain}
STATS_INTERVAL_SECONDS=180`;

  const deploySnippet = `# 1. На Ubuntu 24.04 VPS — установите Docker и unzip
curl -fsSL https://get.docker.com | sh
sudo apt-get update && sudo apt-get install -y unzip ufw

# 2. Откройте нужные порты
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow ${safeVlessPort}/tcp   # VLESS + Reality
sudo ufw allow ${safeSsPort}/tcp   # Shadowsocks 2022 (опционально)
sudo ufw allow ${safeSsPort}/udp
sudo ufw allow ${safeHy2Port}/udp   # Hysteria2 QUIC (опционально)
sudo ufw --force enable

# 3. Загрузите xray-reality-panel-vps.zip, распакуйте и положите .env
unzip xray-reality-panel-vps.zip -d /opt/xray-panel && cd /opt/xray-panel
chmod 600 .env

# 4. Запустите контейнеры Xray + Panel и примените миграции
docker compose up -d --build
docker compose exec panel alembic upgrade head`;

  const caddySnippet = `${cleanDomain} {
    encode gzip zstd
    reverse_proxy 127.0.0.1:8000
    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
        Referrer-Policy "no-referrer"
    }
}`;

  const handleDownloadEnv = () => {
    downloadTextFile('.env', `${generatedEnv}\n`, 'text/plain;charset=utf-8;');
    onNotify('Файл .env сохранён. Не выкладывайте его в git.');
  };

  const copyText = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      onNotify('Скопировано');
      setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1800);
    } catch {
      onNotify('Не удалось скопировать.', 'error');
    }
  };

  const handleDownload = () => {
    const a = document.createElement('a');
    a.href = '/api/export/python-repo';
    a.download = 'xray-reality-panel-vps.zip';
    document.body.appendChild(a);
    a.click();
    a.remove();
    onNotify('Скачивание архива Python 3.12 + FastAPI + Docker.');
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
        <button type="button" onClick={handleDownload} className="liquid-btn sm">
          <Download className="h-4 w-4" />
          Скачать .zip
        </button>
      </div>

      <div className="px-1">
        <h1 className="liquid-title">Подключение VPS</h1>
        <p className="liquid-muted mt-1">
          Архив Python 3.12 + FastAPI + Alembic + Docker Compose для Ubuntu 24.04.
        </p>
      </div>

      <div className="glass p-[18px] space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="liquid-section-title">1. Генератор .env</div>
            <p className="liquid-muted text-[12px]">Ключи создаются локально через Web Crypto API.</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="button" onClick={regenerateSecrets} className="liquid-chip">
              <RefreshCw className="h-3.5 w-3.5" />
              Новые ключи
            </button>
            <button type="button" onClick={handleDownloadEnv} className="liquid-chip">
              <Download className="h-3.5 w-3.5" />
              Скачать .env
            </button>
            <button type="button" onClick={() => copyText('env', generatedEnv)} className="liquid-chip on">
              {copiedId === 'env' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedId === 'env' ? 'Готово' : 'Копировать'}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <label className="liquid-field">
            <span>Домен панели (HTTPS)</span>
            <input value={panelDomain} onChange={(e) => setPanelDomain(e.target.value)} className="liquid-input font-mono" />
          </label>
          <label className="liquid-field">
            <span>Логин владельца</span>
            <input value={adminUser} onChange={(e) => setAdminUser(e.target.value)} className="liquid-input font-mono" />
          </label>
        </div>

        <div className="grid grid-cols-3 gap-2.5">
          <label className="liquid-field">
            <span>VLESS порт</span>
            <input type="number" min={1} max={65535} value={vlessPort} onChange={(e) => setVlessPort(e.target.value)} className="liquid-input font-mono tabular-nums" />
          </label>
          <label className="liquid-field">
            <span>SS-2022 порт</span>
            <input type="number" min={1} max={65535} value={ssPort} onChange={(e) => setSsPort(e.target.value)} className="liquid-input font-mono tabular-nums" />
          </label>
          <label className="liquid-field">
            <span>Hy2 UDP порт</span>
            <input type="number" min={1} max={65535} value={hy2Port} onChange={(e) => setHy2Port(e.target.value)} className="liquid-input font-mono tabular-nums" />
          </label>
        </div>

        <div className="glass small p-3.5 space-y-2.5">
          <div className="flex items-center justify-between gap-3">
            <div>
              <div className="text-[14px] font-medium">Удалённые копии в S3</div>
              <div className="liquid-dim text-[12px]">Cloudflare R2, MinIO, AWS S3, Backblaze</div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={useS3}
              onClick={() => setUseS3((v) => !v)}
              className="liquid-switch"
            />
          </div>
          {useS3 && (
            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              <input value={s3Bucket} onChange={(e) => setS3Bucket(e.target.value)} placeholder="Имя бакета" className="liquid-input font-mono text-[12px]" />
              <input value={s3Endpoint} onChange={(e) => setS3Endpoint(e.target.value)} placeholder="https://s3.example.com" className="liquid-input font-mono text-[12px]" />
            </div>
          )}
        </div>

        <pre className="liquid-code overflow-x-auto p-3.5 text-[11px]">{generatedEnv}</pre>
      </div>

      <div className="glass p-[18px] space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="liquid-section-title">2. Команды для Ubuntu 24.04</div>
          <button type="button" onClick={() => copyText('deploy', deploySnippet)} className="liquid-chip">
            {copiedId === 'deploy' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            {copiedId === 'deploy' ? 'Готово' : 'Копировать'}
          </button>
        </div>
        <pre className="liquid-code overflow-x-auto p-3.5 text-[11px]">{deploySnippet}</pre>
      </div>

      <div className="glass p-[18px] space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="liquid-section-title">3. HTTPS через Caddy (/etc/caddy/Caddyfile)</div>
          <button type="button" onClick={() => copyText('caddy', caddySnippet)} className="liquid-chip">
            {copiedId === 'caddy' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            {copiedId === 'caddy' ? 'Готово' : 'Копировать'}
          </button>
        </div>
        <pre className="liquid-code overflow-x-auto p-3.5 text-[11px]">{caddySnippet}</pre>
      </div>

      <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
        <div className="glass p-[18px]">
          <div className="liquid-section-title mb-3">Что готово</div>
          <ul className="space-y-2 text-[13px] leading-snug">
            {DONE_ITEMS.map((item) => (
              <li key={item} className="flex items-start gap-2.5">
                <span className="liquid-dot mt-1.5" />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>
        <div className="glass p-[18px]">
          <div className="liquid-section-title mb-3">Что вне архива</div>
          <ul className="space-y-2 text-[13px] leading-snug text-[var(--ink-2)]">
            {NOT_DONE_ITEMS.map((item) => (
              <li key={item} className="flex items-start gap-2.5">
                <span className="liquid-dot off mt-1.5" />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </div>
      </div>

      {files.length > 0 && (
        <div className="glass p-[18px]">
          <div className="liquid-section-title mb-2.5">Файлы в архиве ({files.length})</div>
          <div className="grid grid-cols-1 gap-1 font-mono text-[11px] text-[var(--ink-2)] sm:grid-cols-2">
            {files.map((f) => (
              <div key={f} className="truncate py-0.5">
                {f}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
