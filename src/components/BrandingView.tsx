import { useEffect, useState, type FormEvent } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  Copy,
  ExternalLink,
  MessageSquareText,
  Palette,
  Save,
} from 'lucide-react';
import type { AccentPreset, SafeSettings } from '../types';

interface BrandingViewProps {
  settings: SafeSettings | null;
  onSaveSettings: (payload: Record<string, unknown>) => Promise<void>;
  onPreviewAccent?: (preset: AccentPreset | null) => void;
  onNotify: (msg: string, type?: 'success' | 'error') => void;
  onBack: () => void;
}

const ACCENTS: Array<{ id: AccentPreset; label: string; color: string }> = [
  { id: 'mint', label: 'Мята', color: '#5ee6c1' },
  { id: 'cyan', label: 'Неон', color: '#38bdf8' },
  { id: 'violet', label: 'Аметист', color: '#a78bfa' },
  { id: 'amber', label: 'Янтарь', color: '#fbbf24' },
  { id: 'rose', label: 'Коралл', color: '#fb7185' },
];

const TEMPLATE_VARS = ['{name}', '{limit}', '{expires}', '{sub_url}', '{happ_url}'];

const DEFAULT_WELCOME =
  'Привет, {name}!\n\nТвой VPN-доступ готов:\n• Лимит трафика: {limit}\n• Срок: {expires}\n\nСсылка подписки:\n{sub_url}\n\nОткрыть в Happ:\n{happ_url}';

export function BrandingView({
  settings,
  onSaveSettings,
  onPreviewAccent,
  onNotify,
  onBack,
}: BrandingViewProps) {
  const [accentPreset, setAccentPreset] = useState<AccentPreset>('mint');
  const [logoGlyph, setLogoGlyph] = useState('V');
  const [footerText, setFooterText] = useState('');
  const [showStatusLink, setShowStatusLink] = useState(true);
  const [maintenanceMode, setMaintenanceMode] = useState(false);
  const [maintenanceMessage, setMaintenanceMessage] = useState('');
  const [welcomeTemplate, setWelcomeTemplate] = useState(DEFAULT_WELCOME);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    setAccentPreset(settings?.branding?.accentPreset || 'mint');
    setLogoGlyph(settings?.branding?.logoGlyph || 'V');
    setFooterText(settings?.branding?.footerText || '');
    setShowStatusLink(settings?.branding?.showStatusLink ?? true);
    setMaintenanceMode(Boolean(settings?.maintenanceMode));
    setMaintenanceMessage(settings?.maintenanceMessage || '');
    setWelcomeTemplate(settings?.welcomeMessageTemplate || DEFAULT_WELCOME);
  }, [settings]);

  useEffect(() => {
    return () => {
      onPreviewAccent?.(null);
    };
  }, [onPreviewAccent]);

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      await onSaveSettings({
        branding: {
          accentPreset,
          logoGlyph: logoGlyph.trim().slice(0, 4) || 'V',
          footerText: footerText.trim().slice(0, 180),
          showStatusLink,
        },
        maintenanceMode,
        maintenanceMessage: maintenanceMessage.trim().slice(0, 320),
        welcomeMessageTemplate: welcomeTemplate.trim(),
      });
    } finally {
      setSaving(false);
    }
  };

  const insertVar = (token: string) => {
    setWelcomeTemplate((prev) => `${prev}${prev.endsWith(' ') || prev.endsWith('\n') ? '' : ' '}${token}`);
    onNotify(`Вставлено ${token}`);
  };

  const selectedSwatch = ACCENTS.find((a) => a.id === accentPreset)?.color || '#5ee6c1';

  return (
    <form onSubmit={handleSave} className="liquid-screen space-y-4">
      <div className="liquid-topbar flex-wrap">
        <div className="flex items-center gap-3">
          <button type="button" onClick={onBack} className="liquid-btn ghost sm" aria-label="Назад">
            <ArrowLeft className="h-4 w-4" />
          </button>
          <div>
            <div className="liquid-muted">Система · v1.5 Max</div>
            <h1 className="liquid-title">Брендинг и статус</h1>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <a
            href="/status"
            target="_blank"
            rel="noopener noreferrer"
            className="liquid-btn ghost sm"
          >
            <ExternalLink className="h-4 w-4" />
            Открыть /status
          </a>
          <button type="submit" disabled={saving} className="liquid-btn sm">
            <Save className="h-4 w-4" />
            {saving ? 'Сохраняем…' : 'Сохранить'}
          </button>
        </div>
      </div>

      {/* Live preview card */}
      <div className="glass p-[18px]">
        <div className="liquid-muted mb-2 text-[12px]">Предпросмотр портала подписки и /status</div>
        <div className="glass small flex items-center justify-between gap-3 px-4 py-3.5">
          <div className="flex items-center gap-3 min-w-0">
            <div
              className="flex h-11 w-11 shrink-0 items-center justify-center rounded-[14px] text-[18px] font-bold text-[#0c0f13]"
              style={{ backgroundColor: selectedSwatch }}
            >
              {logoGlyph.trim().slice(0, 4) || 'V'}
            </div>
            <div className="min-w-0">
              <div className="truncate text-[16px] font-semibold">
                {settings?.subProfileTitle || 'VPN Панель'}
              </div>
              <div className="liquid-muted truncate text-[12px]">
                {footerText.trim() || 'Стабильные узлы · Поддержка 24/7'}
              </div>
            </div>
          </div>
          <span
            className="rounded-full px-3 py-1 text-[11px] font-semibold text-[#0c0f13]"
            style={{ backgroundColor: selectedSwatch }}
          >
            {maintenanceMode ? 'Техработы' : 'Онлайн'}
          </span>
        </div>
      </div>

      {/* Theme & branding */}
      <div className="glass p-[18px] space-y-3.5">
        <h2 className="liquid-section-title flex items-center gap-2">
          <Palette className="h-4 w-4 text-[var(--accent)]" />
          Оформление клиентских страниц
        </h2>

        <div>
          <div className="liquid-label mb-2">Акцентный цвет портала</div>
          <div className="flex flex-wrap gap-2">
            {ACCENTS.map((a) => (
              <button
                key={a.id}
                type="button"
                onClick={() => {
                  setAccentPreset(a.id);
                  onPreviewAccent?.(a.id);
                }}
                className={`liquid-chip cursor-pointer flex items-center gap-2 ${accentPreset === a.id ? 'on' : ''}`}
              >
                <span
                  className="inline-block h-3 w-3 rounded-full"
                  style={{ backgroundColor: a.color }}
                />
                {a.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <label className="liquid-field">
            <span>Символ / эмодзи логотипа (до 4 знаков)</span>
            <input
              type="text"
              maxLength={4}
              value={logoGlyph}
              onChange={(e) => setLogoGlyph(e.target.value)}
              placeholder="V"
              className="liquid-input"
            />
          </label>
          <label className="liquid-field">
            <span>Подпись в футере</span>
            <input
              type="text"
              maxLength={180}
              value={footerText}
              onChange={(e) => setFooterText(e.target.value)}
              placeholder="Например: Поддержка @your_support"
              className="liquid-input"
            />
          </label>
        </div>

        <div className="glass small flex items-center justify-between gap-3 px-3.5 py-2.5">
          <div className="min-w-0">
            <div className="text-[13px] font-semibold">Ссылка на /status в футере подписки</div>
            <div className="liquid-muted text-[11px]">
              Клиенты видят статус серверов без IP-адресов и чужих данных
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={showStatusLink}
            aria-label="Показывать ссылку на /status"
            onClick={() => setShowStatusLink((v) => !v)}
            className="liquid-switch shrink-0"
          />
        </div>
      </div>

      {/* Maintenance mode */}
      <div className="glass p-[18px] space-y-3">
        <div className="flex items-center justify-between gap-3">
          <div>
            <h2 className="liquid-section-title flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-amber-400" />
              Режим техработ
            </h2>
            <p className="liquid-muted text-[12px]">
              Показывает заметный баннер на страницах подписок и на публичной странице /status.
            </p>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={maintenanceMode}
            aria-label="Включить режим техработ"
            onClick={() => setMaintenanceMode((v) => !v)}
            className="liquid-switch shrink-0"
          />
        </div>
        <label className="liquid-field">
          <span>Сообщение о техработах</span>
          <input
            type="text"
            maxLength={320}
            value={maintenanceMessage}
            onChange={(e) => setMaintenanceMessage(e.target.value)}
            placeholder="Идёт плановое обновление серверов. Возвращаемся через 15 минут."
            className="liquid-input"
          />
        </label>
      </div>

      {/* Welcome message template */}
      <div className="glass p-[18px] space-y-3">
        <div>
          <h2 className="liquid-section-title flex items-center gap-2">
            <MessageSquareText className="h-4 w-4 text-[var(--accent)]" />
            Шаблон сообщения клиенту
          </h2>
          <p className="liquid-muted text-[12px]">
            Используется в карточке пользователя для копирования готового приветствия в один клик.
          </p>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {TEMPLATE_VARS.map((v) => (
            <button
              key={v}
              type="button"
              onClick={() => insertVar(v)}
              className="liquid-chip cursor-pointer font-mono text-[11px]"
            >
              + {v}
            </button>
          ))}
        </div>
        <textarea
          rows={6}
          value={welcomeTemplate}
          onChange={(e) => setWelcomeTemplate(e.target.value)}
          className="liquid-input font-mono text-[12px] leading-relaxed"
        />
      </div>

      {/* Live SVG status badge & public JSON API */}
      <div className="glass p-[18px] space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="liquid-section-title flex items-center gap-2">
              <Activity className="h-4 w-4 text-[var(--accent)]" />
              Живой бейдж статуса (SVG) и JSON API
            </h2>
            <p className="liquid-muted text-[12px]">
              Встраивается в сайт, GitHub README или описание канала — обновляется автоматически.
            </p>
          </div>
          <a
            href="/api/public/status"
            target="_blank"
            rel="noopener noreferrer"
            className="liquid-chip"
          >
            <ExternalLink className="mr-1 inline h-3.5 w-3.5" />
            JSON API
          </a>
        </div>
        <div className="glass small flex flex-wrap items-center justify-between gap-3 px-4 py-3">
          <img src="/api/public/badge.svg" alt="VPN Status Badge" className="h-6" />
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => {
                const origin = typeof window !== 'undefined' ? window.location.origin : '';
                const md = `![VPN Status](${origin}/api/public/badge.svg)`;
                navigator.clipboard?.writeText(md).catch(() => {});
                onNotify('Markdown-код бейджа скопирован.');
              }}
              className="liquid-chip cursor-pointer"
            >
              <Copy className="mr-1 inline h-3.5 w-3.5" />
              Markdown
            </button>
            <button
              type="button"
              onClick={() => {
                const origin = typeof window !== 'undefined' ? window.location.origin : '';
                const html = `<img src="${origin}/api/public/badge.svg" alt="VPN Status" />`;
                navigator.clipboard?.writeText(html).catch(() => {});
                onNotify('HTML-код бейджа скопирован.');
              }}
              className="liquid-chip cursor-pointer"
            >
              <Copy className="mr-1 inline h-3.5 w-3.5" />
              HTML
            </button>
            <button
              type="button"
              onClick={() => {
                const origin = typeof window !== 'undefined' ? window.location.origin : '';
                const url = `${origin}/status`;
                navigator.clipboard?.writeText(url).catch(() => {});
                onNotify('Ссылка /status скопирована.');
              }}
              className="liquid-chip cursor-pointer"
            >
              <Copy className="mr-1 inline h-3.5 w-3.5" />
              /status
            </button>
          </div>
        </div>
      </div>
    </form>
  );
}
