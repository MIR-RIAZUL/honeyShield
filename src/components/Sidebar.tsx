import {
  Activity,
  BarChart3,
  FileCheck2,
  GitBranch,
  HelpCircle,
  LayoutDashboard,
  Server,
  Settings,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import type { KeyboardEvent } from 'react';
import { getDictionary } from '../i18n';

export type ScreenId =
  | 'dashboard'
  | 'servers'
  | 'statistics'
  | 'protection'
  | 'settings'
  | 'diagnostics'
  | 'help'
  | 'split'
  | 'trust';

export const SCREEN_ORDER: ScreenId[] = [
  'dashboard',
  'servers',
  'statistics',
  'protection',
  'settings',
  'diagnostics',
  'help',
  'split',
  'trust',
];

interface SidebarProps {
  activeScreen: ScreenId;
  onSelectScreen: (id: ScreenId) => void;
}

export function Sidebar({ activeScreen, onSelectScreen }: SidebarProps) {
  const t = getDictionary();

  const items: { id: ScreenId; label: string; icon: typeof LayoutDashboard; shortcut: string }[] = [
    { id: 'dashboard', label: t.nav.dashboard, icon: LayoutDashboard, shortcut: '1' },
    { id: 'servers', label: t.nav.servers, icon: Server, shortcut: '2' },
    { id: 'statistics', label: t.nav.statistics, icon: BarChart3, shortcut: '3' },
    { id: 'protection', label: t.nav.protection, icon: Shield, shortcut: '4' },
    { id: 'settings', label: t.nav.settings, icon: Settings, shortcut: '5' },
    { id: 'diagnostics', label: t.nav.diagnostics, icon: Activity, shortcut: '6' },
    { id: 'help', label: t.nav.help, icon: HelpCircle, shortcut: '7' },
    { id: 'split', label: t.nav.split, icon: GitBranch, shortcut: '8' },
    { id: 'trust', label: t.nav.trust, icon: FileCheck2, shortcut: '9' },
  ];

  const handleNavKeyDown = (e: KeyboardEvent<HTMLUListElement>) => {
    const currentIndex = SCREEN_ORDER.indexOf(activeScreen);
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      const next = SCREEN_ORDER[(currentIndex + 1) % SCREEN_ORDER.length];
      onSelectScreen(next);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      const prev = SCREEN_ORDER[(currentIndex - 1 + SCREEN_ORDER.length) % SCREEN_ORDER.length];
      onSelectScreen(prev);
    }
  };

  return (
    <aside className="sidebar" aria-label={t.nav.ariaLabel}>
      <div>
        <div className="brand-block">
          <div className="brand-mark" aria-hidden="true">
            <ShieldCheck size={18} strokeWidth={2} />
          </div>
          <div>
            <p className="brand-title">{t.app.name}</p>
            <p className="brand-sub">{t.app.tagline}</p>
          </div>
        </div>

        <nav aria-label={t.nav.ariaLabel}>
          <ul className="nav-list" onKeyDown={handleNavKeyDown}>
            {items.map((item) => {
              const Icon = item.icon;
              const isCurrent = activeScreen === item.id;
              return (
                <li key={item.id}>
                  <button
                    type="button"
                    className="nav-btn"
                    aria-current={isCurrent ? 'page' : undefined}
                    onClick={() => onSelectScreen(item.id)}
                  >
                    <span className="nav-btn-inner">
                      <Icon className="nav-icon" size={16} strokeWidth={1.85} aria-hidden="true" />
                      <span>{item.label}</span>
                    </span>
                    <span className="nav-shortcut" aria-hidden="true">
                      {item.shortcut}
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        </nav>
      </div>

      <div className="sidebar-footer">
        <span className="badge-subtle">{t.app.milestoneBadge}</span>
        <span className="badge-subtle">{t.app.localOnlyBadge}</span>
      </div>
    </aside>
  );
}
