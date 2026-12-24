import { Home, Server, Settings, Shield, Users } from 'lucide-react';
import type { NavSection } from '../types';

interface SidebarProps {
  active: NavSection;
  onSelect: (section: NavSection) => void;
}

const TABS: Array<{
  id: NavSection;
  label: string;
  icon: typeof Home;
  matches: NavSection[];
}> = [
  { id: 'dashboard', label: 'Обзор', icon: Home, matches: ['dashboard'] },
  { id: 'users', label: 'Люди', icon: Users, matches: ['users'] },
  { id: 'servers', label: 'Серверы', icon: Server, matches: ['servers'] },
  { id: 'admins', label: 'Доступ', icon: Shield, matches: ['admins', 'subscriptions'] },
  {
    id: 'settings',
    label: 'Система',
    icon: Settings,
    matches: ['settings', 'drive', 'backups', 'config', 'logs', 'audit', 'vps', 'plans', 'analytics', 'notifications', 'automation', 'branding'],
  },
];

export function Sidebar({ active, onSelect }: SidebarProps) {
  return (
    <nav className="glass liquid-tabbar" role="tablist" aria-label="Основная навигация">
      {TABS.map((tab) => {
        const Icon = tab.icon;
        const selected = tab.matches.includes(active);
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={selected}
            className="liquid-tab"
            onClick={() => onSelect(tab.id)}
          >
            <Icon className="h-[21px] w-[21px]" strokeWidth={1.85} />
            <span>{tab.label}</span>
          </button>
        );
      })}
    </nav>
  );
}
