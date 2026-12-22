import { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Activity,
  BarChart3,
  Bell,
  ExternalLink,
  FileCode2,
  Gift,
  HardDriveDownload,
  Moon,
  Palette,
  ScrollText,
  Search,
  Server,
  Settings,
  ShieldCheck,
  Sun,
  Terminal,
  UserCheck,
  Users,
  X,
  Zap,
} from 'lucide-react';
import type { UserWithMeta } from '../api';
import type { AdminAccount, AdminRole, NavSection, VpnServer } from '../types';
import { getHealthLabel, getStatusLabel } from '../utils';
import { Badge } from './ui';

interface QuickSearchViewProps {
  users: UserWithMeta[];
  servers: VpnServer[];
  admins: AdminAccount[];
  role: AdminRole;
  darkMode?: boolean;
  onToggleTheme?: () => void;
  onNavigate?: (section: NavSection) => void;
  onBack: () => void;
  onPickUser: (userId: string) => void;
  onPickServer: (serverId: string) => void;
  onPickAdmin: (adminId: string) => void;
}

type SearchCategory = 'all' | 'actions' | 'users' | 'servers' | 'admins';

interface CommandEntry {
  key: string;
  group: 'actions' | 'users' | 'servers' | 'admins';
  title: string;
  subtitle: string;
  badge?: string;
  badgeAccent?: boolean;
  selectable: boolean;
  icon: 'user' | 'server' | 'admin' | 'nav' | 'theme';
  navTarget?: NavSection;
  id?: string;
  onRun: () => void;
}

const GROUP_LABELS: Record<CommandEntry['group'], string> = {
  actions: 'Быстрые действия и разделы',
  users: 'Пользователи',
  servers: 'Серверы',
  admins: 'Администраторы',
};

export function QuickSearchView({
  users,
  servers,
  admins,
  role,
  darkMode = true,
  onToggleTheme,
  onNavigate,
  onBack,
  onPickUser,
  onPickServer,
  onPickAdmin,
}: QuickSearchViewProps) {
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState<SearchCategory>('all');
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const q = query.trim().toLowerCase();

  const items = useMemo<CommandEntry[]>(() => {
    const out: CommandEntry[] = [];

    if (category === 'all' || category === 'actions') {
      const actions: Array<{
        key: string;
        title: string;
        subtitle: string;
        keywords: string;
        icon: CommandEntry['icon'];
        navTarget?: NavSection;
        badge?: string;
        onRun: () => void;
      }> = [];

      if (onNavigate) {
        actions.push(
          { key: 'nav-dash', title: 'Обзор панели', subtitle: 'Статистика, трафик и диагностика ссылок', keywords: 'обзор главная dashboard home трафик ссылки', icon: 'nav', navTarget: 'dashboard', badge: 'раздел', onRun: () => onNavigate('dashboard') },
          { key: 'nav-users', title: 'Пользователи', subtitle: 'Управление клиентами, импорт CSV и лимиты', keywords: 'пользователи клиенты юзеры users подписки csv импорт', icon: 'nav', navTarget: 'users', badge: 'раздел', onRun: () => onNavigate('users') },
          { key: 'nav-servers', title: 'Серверы', subtitle: 'VLESS Reality, VMess, SS-2022, Hysteria2, #теги', keywords: 'серверы ноды vps servers vless vmess ss hy2 теги', icon: 'nav', navTarget: 'servers', badge: 'раздел', onRun: () => onNavigate('servers') },
          { key: 'nav-subs', title: 'Подписки', subtitle: 'Ссылки, устройства (HWID), форматы и QR', keywords: 'подписки qr happ clash singbox subscriptions hwid', icon: 'nav', navTarget: 'subscriptions', badge: 'раздел', onRun: () => onNavigate('subscriptions') },
          { key: 'nav-plans', title: 'Тарифы и промокоды', subtitle: 'Шаблоны тарифов, генератор /redeem и экспорт', keywords: 'тарифы промокоды инвайты plans invites redeem', icon: 'nav', navTarget: 'plans', badge: 'v1.5', onRun: () => onNavigate('plans') },
          { key: 'nav-analytics', title: 'Аналитика и графики', subtitle: 'Диаграммы клиентов, пинг, трафик и CSV', keywords: 'аналитика графики отчет статистика analytics csv', icon: 'nav', navTarget: 'analytics', badge: 'v1.5', onRun: () => onNavigate('analytics') },
          { key: 'nav-notif', title: 'Вебхуки и объявления', subtitle: 'Telegram, Discord, HTTPS алерты и баннеры /sub', keywords: 'вебхуки уведомления объявления telegram discord webhooks', icon: 'nav', navTarget: 'notifications', badge: 'v1.5', onRun: () => onNavigate('notifications') },
          { key: 'nav-auto', title: 'Автоматизация и профили', subtitle: 'Пороги, фильтры ?profile=, TCP-проба и JSON', keywords: 'автоматизация профили пинг tcp json automation profiles', icon: 'nav', navTarget: 'automation', badge: 'v1.5', onRun: () => onNavigate('automation') },
          { key: 'nav-config', title: 'Конфиг Xray', subtitle: 'JSON предпросмотр, валидация и откат', keywords: 'конфиг xray json config apply', icon: 'nav', navTarget: 'config', badge: 'система', onRun: () => onNavigate('config') },
          { key: 'nav-logs', title: 'Логи Xray', subtitle: 'Журнал событий ядра', keywords: 'логи logs journal', icon: 'nav', navTarget: 'logs', badge: 'система', onRun: () => onNavigate('logs') },
          { key: 'nav-audit', title: 'Журнал аудита', subtitle: 'История действий администраторов', keywords: 'аудит история audit', icon: 'nav', navTarget: 'audit', badge: 'система', onRun: () => onNavigate('audit') },
        );
        if (role === 'owner') {
          actions.push(
            { key: 'nav-branding', title: 'Брендинг и /status', subtitle: '5 цветовых тем, режим техработ, SVG-бейдж', keywords: 'брендинг тема цвет статус бейдж branding status svg', icon: 'nav', navTarget: 'branding', badge: 'v1.5', onRun: () => onNavigate('branding') },
            { key: 'nav-admins', title: 'Админы', subtitle: 'Квоты, права и доступ к серверам', keywords: 'админы доступ квоты admins', icon: 'nav', navTarget: 'admins', badge: 'система', onRun: () => onNavigate('admins') },
            { key: 'nav-backups', title: 'Резервные копии', subtitle: 'Шифрованные архивы базы и конфигов', keywords: 'бэкап резервные копии backups restore', icon: 'nav', navTarget: 'backups', badge: 'система', onRun: () => onNavigate('backups') },
            { key: 'nav-vps', title: 'Подключение VPS', subtitle: 'Установка на свой домен и сервер', keywords: 'vps домен установка deploy docker', icon: 'nav', navTarget: 'vps', badge: 'система', onRun: () => onNavigate('vps') },
            { key: 'nav-settings', title: 'Настройки панели', subtitle: 'Параметры Xray, Reality и Happ', keywords: 'настройки параметры settings happ', icon: 'nav', navTarget: 'settings', badge: 'система', onRun: () => onNavigate('settings') },
          );
        }
      }

      if (onToggleTheme) {
        actions.push({
          key: 'act-theme',
          title: darkMode ? 'Включить светлую тему' : 'Включить тёмную тему',
          subtitle: 'Переключить оформление панели',
          keywords: 'тема светлая тёмная темная theme dark light',
          icon: 'theme',
          badge: 'действие',
          onRun: () => {
            onToggleTheme();
            onBack();
          },
        });
      }

      const matched = actions.filter(
        (a) =>
          !q ||
          a.title.toLowerCase().includes(q) ||
          a.subtitle.toLowerCase().includes(q) ||
          a.keywords.includes(q)
      );
      matched.slice(0, q ? 8 : 5).forEach((a) => {
        out.push({
          key: a.key,
          group: 'actions',
          title: a.title,
          subtitle: a.subtitle,
          badge: a.badge,
          selectable: true,
          icon: a.icon,
          navTarget: a.navTarget,
          onRun: a.onRun,
        });
      });
    }

    if (category === 'all' || category === 'users') {
      users
        .filter(
          (u) =>
            !q ||
            u.name.toLowerCase().includes(q) ||
            u.uuid.toLowerCase().includes(q) ||
            u.notes.toLowerCase().includes(q) ||
            (u.ownerUsername || '').toLowerCase().includes(q)
        )
        .slice(0, q ? 10 : 4)
        .forEach((u) => {
          out.push({
            key: `u-${u.id}`,
            group: 'users',
            id: u.id,
            title: u.name,
            subtitle: `${getStatusLabel(u.status)} · ${u.protocol}`,
            badge: u.status === 'active' ? 'активен' : getStatusLabel(u.status),
            badgeAccent: u.status === 'active',
            selectable: true,
            icon: 'user',
            onRun: () => onPickUser(u.id),
          });
        });
    }

    if (category === 'all' || category === 'servers') {
      const tagNeedle = q.startsWith('#') ? q.slice(1) : q;
      servers
        .filter(
          (s) =>
            !q ||
            s.name.toLowerCase().includes(q) ||
            s.country.toLowerCase().includes(q) ||
            s.address.toLowerCase().includes(q) ||
            (s.tags || []).some((t) => t.toLowerCase().includes(tagNeedle))
        )
        .slice(0, q ? 8 : 3)
        .forEach((s) => {
          out.push({
            key: `s-${s.id}`,
            group: 'servers',
            id: s.id,
            title: s.name,
            subtitle: `${s.country} · ${s.address}:${s.port} · ${getHealthLabel(s.healthStatus)}`,
            badge: s.country,
            badgeAccent: s.healthStatus === 'healthy',
            selectable: true,
            icon: 'server',
            onRun: () => onPickServer(s.id),
          });
        });
    }

    if (role === 'owner' && (category === 'all' || category === 'admins')) {
      admins
        .filter((a) => !q || a.username.toLowerCase().includes(q))
        .slice(0, q ? 6 : 2)
        .forEach((a) => {
          out.push({
            key: `a-${a.id}`,
            group: 'admins',
            id: a.id,
            title: a.username,
            subtitle: a.role === 'owner' ? 'Владелец панели' : 'Администратор',
            badge: a.role === 'owner' ? 'владелец' : 'админ',
            badgeAccent: a.role === 'owner',
            selectable: a.role !== 'owner',
            icon: 'admin',
            onRun: () => {
              if (a.role !== 'owner') onPickAdmin(a.id);
            },
          });
        });
    }

    return out;
  }, [users, servers, admins, role, q, category, darkMode, onToggleTheme, onNavigate, onBack, onPickUser, onPickServer, onPickAdmin]);

  useEffect(() => {
    setActiveIdx(0);
  }, [q, category]);

  useEffect(() => {
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    inputRef.current?.focus();

    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onBack();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setActiveIdx((i) => (items.length === 0 ? 0 : (i + 1) % items.length));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActiveIdx((i) => (items.length === 0 ? 0 : (i - 1 + items.length) % items.length));
      } else if (e.key === 'Enter' && items[activeIdx]?.selectable) {
        e.preventDefault();
        items[activeIdx].onRun();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKey);
    };
  }, [onBack, items, activeIdx]);

  const categories: Array<{ id: SearchCategory; label: string }> = [
    { id: 'all', label: 'Все' },
    { id: 'actions', label: 'Команды' },
    { id: 'users', label: 'Люди' },
    { id: 'servers', label: 'Серверы' },
    ...(role === 'owner' ? [{ id: 'admins' as const, label: 'Админы' }] : []),
  ];

  const renderIcon = (item: CommandEntry) => {
    if (item.icon === 'theme') return darkMode ? <Sun className="h-4 w-4 text-[var(--accent)]" /> : <Moon className="h-4 w-4 text-[var(--accent)]" />;
    if (item.icon === 'user') return <Users className="h-4 w-4 text-[var(--accent)]" />;
    if (item.icon === 'server') return <Server className="h-4 w-4 text-[var(--accent)]" />;
    if (item.icon === 'admin') return <UserCheck className="h-4 w-4 text-[var(--accent)]" />;
    switch (item.navTarget) {
      case 'dashboard': return <Activity className="h-4 w-4 text-[var(--ink-2)]" />;
      case 'plans': return <Gift className="h-4 w-4 text-[var(--accent)]" />;
      case 'analytics': return <BarChart3 className="h-4 w-4 text-[var(--accent)]" />;
      case 'notifications': return <Bell className="h-4 w-4 text-[var(--accent)]" />;
      case 'automation': return <Zap className="h-4 w-4 text-[var(--accent)]" />;
      case 'branding': return <Palette className="h-4 w-4 text-[var(--accent)]" />;
      case 'config': return <FileCode2 className="h-4 w-4 text-[var(--ink-2)]" />;
      case 'backups': return <HardDriveDownload className="h-4 w-4 text-[var(--ink-2)]" />;
      case 'logs': return <ScrollText className="h-4 w-4 text-[var(--ink-2)]" />;
      case 'audit': return <ShieldCheck className="h-4 w-4 text-[var(--ink-2)]" />;
      case 'vps': return <Terminal className="h-4 w-4 text-[var(--ink-2)]" />;
      case 'settings': return <Settings className="h-4 w-4 text-[var(--ink-2)]" />;
      default: return <ExternalLink className="h-4 w-4 text-[var(--ink-2)]" />;
    }
  };

  if (typeof document === 'undefined') return null;

  // Group items while preserving flat index for keyboard navigation
  const grouped: Array<{ group: CommandEntry['group']; entries: Array<{ item: CommandEntry; flatIdx: number }> }> = [];
  items.forEach((item, flatIdx) => {
    const existing = grouped.find((g) => g.group === item.group);
    if (existing) existing.entries.push({ item, flatIdx });
    else grouped.push({ group: item.group, entries: [{ item, flatIdx }] });
  });

  return createPortal(
    <div
      className="liquid-sheet-wrap center"
      role="dialog"
      aria-modal="true"
      aria-label="Командная палитра"
      onClick={(e) => {
        if (e.target === e.currentTarget) onBack();
      }}
    >
      <div className="liquid-sheet dialog w-full max-w-[600px] p-0 overflow-hidden">
        <div className="flex items-center gap-2.5 border-b border-[var(--edge-soft)] px-4 py-3">
          <Search className="h-4 w-4 shrink-0 text-[var(--accent)]" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Поиск клиентов, серверов или команд…"
            className="w-full bg-transparent text-[15px] text-[var(--ink)] placeholder:text-[var(--ink-3)] focus:outline-none"
          />
          {query && (
            <button
              type="button"
              onClick={() => {
                setQuery('');
                inputRef.current?.focus();
              }}
              className="liquid-icon-btn h-7 w-7"
              aria-label="Очистить"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
          <button type="button" onClick={onBack} className="ui-kbd cursor-pointer" aria-label="Закрыть">
            Esc
          </button>
        </div>

        <div className="flex gap-1.5 overflow-x-auto border-b border-[var(--edge-soft)] px-3.5 py-2">
          {categories.map((c) => (
            <button
              key={c.id}
              type="button"
              onClick={() => setCategory(c.id)}
              className={`liquid-chip py-1 text-[12px] ${category === c.id ? 'on' : ''}`}
            >
              {c.label}
            </button>
          ))}
        </div>

        <div className="max-h-[58dvh] overflow-y-auto p-2">
          {grouped.length === 0 ? (
            <div className="py-10 text-center text-[13px] liquid-muted">
              Ничего не найдено{q ? ` по запросу «${query}»` : ''}.
            </div>
          ) : (
            grouped.map((g) => (
              <div key={g.group} className="mb-1.5 last:mb-0">
                <div className="ui-command-group-label">{GROUP_LABELS[g.group]}</div>
                {g.entries.map(({ item, flatIdx }) => (
                  <button
                    key={item.key}
                    type="button"
                    disabled={!item.selectable}
                    onMouseEnter={() => setActiveIdx(flatIdx)}
                    onClick={() => item.selectable && item.onRun()}
                    className={`ui-command-item ${flatIdx === activeIdx ? 'active' : ''}`}
                  >
                    <div className="grid h-8 w-8 shrink-0 place-items-center rounded-[10px] border border-[var(--edge-soft)] bg-[var(--field-bg)]">
                      {renderIcon(item)}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="truncate text-[14px] font-semibold text-[var(--ink)]">{item.title}</div>
                      <div className="truncate text-[12px] text-[var(--ink-2)]">{item.subtitle}</div>
                    </div>
                    {item.badge && (
                      <Badge variant={item.badgeAccent ? 'accent' : 'default'}>{item.badge}</Badge>
                    )}
                  </button>
                ))}
              </div>
            ))
          )}
        </div>

        <div className="flex items-center justify-between border-t border-[var(--edge-soft)] px-4 py-2 text-[11px] text-[var(--ink-3)]">
          <div className="flex items-center gap-2">
            <span className="ui-kbd">↑↓</span>
            <span>выбор</span>
            <span className="ui-kbd">↵</span>
            <span>открыть</span>
          </div>
          <span className="tabular-nums">{items.length} поз.</span>
        </div>
      </div>
    </div>,
    document.body
  );
}
