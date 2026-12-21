import { BarChart3, Gift, Layers, PenLine, ShieldCheck, Sparkles, Zap } from 'lucide-react';
import { Sheet } from './ui';

interface ChangelogV15SheetProps {
  open: boolean;
  onClose: () => void;
  onOpenPlans?: () => void;
  onOpenAnalytics?: () => void;
}

const HIGHLIGHTS = [
  {
    icon: Layers,
    title: 'Тарифные планы',
    desc: 'Создавайте собственные шаблоны тарифов (трафик, срок, устройства, On Hold, протокол, серверы) и применяйте их в один тап.',
  },
  {
    icon: Gift,
    title: 'Промокоды и портал /redeem',
    desc: 'Генерируйте до 50 кодов активации сразу. Клиент открывает /redeem/КОД, вводит ник и мгновенно получает QR-код, ссылку и кнопку «Открыть в Happ».',
  },
  {
    icon: BarChart3,
    title: 'Полная аналитика с графиками',
    desc: 'Статусы клиентов, распределение серверов по протоколам и странам, рейтинг пинга, топ трафика и экспорт отчёта в CSV.',
  },
  {
    icon: PenLine,
    title: 'Массовое переименование узлов',
    desc: 'Добавляйте брендовый префикс, суффикс или заменяйте текст сразу у всех внешних узлов с живым предпросмотром.',
  },
  {
    icon: Zap,
    title: 'Агрегатор подписок и авто-фильтр',
    desc: 'Импорт по URL подписки, дедупликация, массовый пинг-чек, удаление мёртвых узлов и скрытие недоступных серверов из выдачи.',
  },
  {
    icon: ShieldCheck,
    title: 'Сессии и готовность к Netlify',
    desc: 'Просмотр и отзыв активных сессий, быстрый деплой на Netlify Functions, Docker, Render и Railway с полной защитой секретов.',
  },
];

export function ChangelogV15Sheet({
  open,
  onClose,
  onOpenPlans,
  onOpenAnalytics,
}: ChangelogV15SheetProps) {
  return (
    <Sheet
      open={open}
      onClose={onClose}
      title="Обновление v1.5"
      description="Крупнейший релиз панели: тарифы, коды активации, аналитика и массовые инструменты."
    >
      <div className="space-y-3">
        <div className="glass small flex items-center gap-3 px-3.5 py-3">
          <div className="liquid-avatar sm">
            <Sparkles className="h-4 w-4" />
          </div>
          <div className="min-w-0 text-[13px]">
            <div className="font-semibold">Что нового в версии 1.5</div>
            <div className="liquid-muted text-[12px]">
              Все функции работают с реальными данными и совместимы с Netlify.
            </div>
          </div>
        </div>

        <div className="glass small divide-y divide-[var(--hairline)] overflow-hidden">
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

        <div className="flex flex-wrap gap-2 pt-1">
          {onOpenPlans && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onOpenPlans();
              }}
              className="liquid-btn block flex-1"
            >
              Открыть тарифы
            </button>
          )}
          {onOpenAnalytics && (
            <button
              type="button"
              onClick={() => {
                onClose();
                onOpenAnalytics();
              }}
              className="liquid-btn ghost block flex-1"
            >
              Открыть аналитику
            </button>
          )}
        </div>
      </div>
    </Sheet>
  );
}
