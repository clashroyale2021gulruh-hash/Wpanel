import {
  Activity,
  BarChart3,
  Bell,
  Filter,
  Flag,
  Gift,
  Layers,
  Megaphone,
  Palette,
  Sparkles,
  Zap,
} from 'lucide-react';
import { Sheet } from './ui';

interface ChangelogV15SheetProps {
  open: boolean;
  onClose: () => void;
  onOpenPlans?: () => void;
  onOpenAnalytics?: () => void;
  onOpenNotifications?: () => void;
  onOpenAutomation?: () => void;
  onOpenBranding?: () => void;
}

const HIGHLIGHTS = [
  {
    icon: Layers,
    title: '1. Тарифные планы и выдача в 1 клик',
    desc: 'Шаблоны тарифов (трафик, срок, устройства, On Hold, протокол, серверы) и кнопка «Выдать клиенту» прямо на карточке с готовым приветствием и QR.',
  },
  {
    icon: Gift,
    title: '2. Промокоды, портал /redeem и экспорт',
    desc: 'Генерация до 50 кодов активации сразу, копирование «Для TG», экспорт в CSV и брендированный портал /redeem/КОД с «Открыть в Happ».',
  },
  {
    icon: BarChart3,
    title: '3. Аналитика, индекс здоровья и TG-сводка',
    desc: 'Индекс здоровья панели (0–100%), Live-обновление каждые 30 с, графики под ваш акцентный цвет, продление «+30д» прямо из Обзора и CSV.',
  },
  {
    icon: Bell,
    title: '4. Вебхуки, дайджест и «Тест всех»',
    desc: 'Telegram / Discord / HTTPS, редактирование, проверка всех каналов в 1 клик, очистка лога, сводка panel.digest, HMAC-SHA256 и SSRF-защита.',
  },
  {
    icon: Megaphone,
    title: '5. Объявления и аудит-KPI',
    desc: 'Таргетированные баннеры на /sub/… с редактированием, плюс живые KPI журнала действий (успех/ошибки/24 ч) и безопасная очистка старых записей.',
  },
  {
    icon: Activity,
    title: '6. Статус-страница /status и SVG-бейдж',
    desc: 'Автообновление каждые 60 с, живой бейдж /api/public/badge.svg (Markdown/HTML) и JSON API /api/public/status без утечки IP, логинов и ключей.',
  },
  {
    icon: Filter,
    title: '7. Портал /sub/:token и профили ?profile=',
    desc: 'Поиск узлов, динамические чипы протоколов и стран, полноэкранный QR, TXT в один тап, цвет под тему бренда и живой переключатель профилей.',
  },
  {
    icon: Zap,
    title: '8. Автоматизация, редактирование и шаблоны',
    desc: 'Пороги истечения и трафика, редактирование профилей, 4 готовых шаблона («Игровой», «Европа», «VLESS + Hy2», «Топ-5»), TCP-проба и JSON-перенос.',
  },
  {
    icon: Flag,
    title: '9. Авто-флаги стран и командная палитра Ctrl+K',
    desc: 'Распознавание 35+ стран, массовое переименование, фильтр #тегов и поиск по всем модулям v1.5 прямо с клавиатуры (1–5, G, U, S, A, ?).',
  },
  {
    icon: Palette,
    title: '10. Живой акцент-брендинг и Netlify Blobs',
    desc: '5 цветовых тем (панель, графики и клиентские порталы), режим техработ, CSV-импорт, дублирование клиентов, шаблоны сообщений и облачная БД.',
  },
];

export function ChangelogV15Sheet({
  open,
  onClose,
  onOpenPlans,
  onOpenAnalytics,
  onOpenNotifications,
  onOpenAutomation,
  onOpenBranding,
}: ChangelogV15SheetProps) {
  return (
    <Sheet
      open={open}
      onClose={onClose}
      wide
      title="Обновление VPN Панель 2.0"
      description="Автообновление Google Drive без смены ссылок, умное отключение и автовозврат узлов, антиспам-оповещения, расширенная аналитика и ускоренный интерфейс."
    >
      <div className="space-y-3">
        <div className="glass small flex items-center gap-3 px-3.5 py-3">
          <div className="liquid-avatar sm">
            <Sparkles className="h-4 w-4" />
          </div>
          <div className="min-w-0 text-[13px]">
            <div className="font-semibold">Релиз VPN Панель 2.0</div>
            <div className="liquid-muted text-[12px]">
              Работает без Firebase с любого домена. Все изменения клиентов, серверов и настроек автоматически обновляют файлы на Google Drive.
            </div>
          </div>
        </div>

        <div className="glass small divide-y divide-[var(--hairline)] overflow-hidden max-h-[52vh] overflow-y-auto">
          {HIGHLIGHTS.map((item) => {
            const Icon = item.icon;
            return (
              <div key={item.title} className="flex gap-3 px-3.5 py-3">
                <div className="liquid-avatar sm shrink-0">
                  <Icon className="h-4 w-4" />
                </div>
                <div className="min-w-0">
                  <div className="text-[14px] font-semibold">{item.title}</div>
                  <div className="liquid-muted mt-0.5 text-[12px] leading-relaxed">{item.desc}</div>
                </div>
              </div>
            );
          })}
        </div>

        <div className="grid grid-cols-2 gap-2 pt-1 sm:grid-cols-3">
          {onOpenPlans && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onOpenPlans();
              }}
              className="liquid-btn sm block"
            >
              Тарифы
            </button>
          )}
          {onOpenAnalytics && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onOpenAnalytics();
              }}
              className="liquid-btn ghost sm block"
            >
              Аналитика
            </button>
          )}
          {onOpenNotifications && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onOpenNotifications();
              }}
              className="liquid-btn ghost sm block"
            >
              Вебхуки
            </button>
          )}
          {onOpenAutomation && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onOpenAutomation();
              }}
              className="liquid-btn ghost sm block"
            >
              Автоматизация
            </button>
          )}
          {onOpenBranding && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onOpenBranding();
              }}
              className="liquid-btn ghost sm block"
            >
              <Palette className="h-3.5 w-3.5" />
              Брендинг
            </button>
          )}
          <a
            href="/status"
            target="_blank"
            rel="noopener noreferrer"
            className="liquid-btn ghost sm block text-center"
          >
            /status ↗
          </a>
        </div>
      </div>
    </Sheet>
  );
}
