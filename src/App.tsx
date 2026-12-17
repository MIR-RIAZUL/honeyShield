import { useCallback, useEffect, useState } from 'react';
import { getDictionary, type Locale } from './i18n';
import { probeService } from './lib/tauriBridge';
import type { UiServiceProbe } from './types/ipc';
import { SCREEN_ORDER, Sidebar, type ScreenId } from './components/Sidebar';
import { StatusPill } from './components/StatusPill';
import { DashboardScreen } from './screens/DashboardScreen';
import { ServersScreen } from './screens/ServersScreen';
import { StatisticsScreen } from './screens/StatisticsScreen';
import { ProtectionScreen } from './screens/ProtectionScreen';
import {
  SettingsScreen,
  type MotionPreference,
  type ThemePreference,
} from './screens/SettingsScreen';
import { DiagnosticsScreen } from './screens/DiagnosticsScreen';
import { HelpScreen } from './screens/HelpScreen';

function readInitialQueryParam(key: string): string | null {
  if (typeof window === 'undefined') return null;
  return new URLSearchParams(window.location.search).get(key);
}

function resolveTheme(pref: ThemePreference): 'light' | 'dark' {
  if (pref === 'light' || pref === 'dark') return pref;
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }
  return 'light';
}

export function App() {
  const [screen, setScreen] = useState<ScreenId>(() => {
    const q = readInitialQueryParam('screen') as ScreenId | null;
    return q && SCREEN_ORDER.includes(q) ? q : 'dashboard';
  });

  const [locale, setLocale] = useState<Locale>(() => {
    const q = readInitialQueryParam('lang');
    if (q === 'bn' || q === 'en') return q;
    const saved = typeof window !== 'undefined' ? localStorage.getItem('hs_locale') : null;
    return saved === 'bn' ? 'bn' : 'en';
  });

  const [theme, setTheme] = useState<ThemePreference>(() => {
    const q = readInitialQueryParam('theme');
    if (q === 'light' || q === 'dark' || q === 'auto') return q;
    const saved = typeof window !== 'undefined' ? localStorage.getItem('hs_theme') : null;
    if (saved === 'light' || saved === 'dark' || saved === 'auto') return saved;
    return 'auto';
  });

  const [motion, setMotion] = useState<MotionPreference>(() => {
    const saved = typeof window !== 'undefined' ? localStorage.getItem('hs_motion') : null;
    return saved === 'reduce' ? 'reduce' : 'system';
  });

  const [probe, setProbe] = useState<UiServiceProbe | null>(null);
  const [probing, setProbing] = useState(false);

  const t = getDictionary(locale);

  const refreshProbe = useCallback(async () => {
    setProbing(true);
    try {
      const res = await probeService();
      setProbe(res);
    } finally {
      setProbing(false);
    }
  }, []);

  useEffect(() => {
    void refreshProbe();
  }, [refreshProbe]);

  useEffect(() => {
    localStorage.setItem('hs_locale', locale);
    document.documentElement.lang = locale;
  }, [locale]);

  useEffect(() => {
    localStorage.setItem('hs_theme', theme);
    const apply = () => {
      document.documentElement.setAttribute('data-theme', resolveTheme(theme));
    };
    apply();
    if (theme === 'auto' && typeof window.matchMedia === 'function') {
      const mq = window.matchMedia('(prefers-color-scheme: dark)');
      mq.addEventListener('change', apply);
      return () => mq.removeEventListener('change', apply);
    }
  }, [theme]);

  useEffect(() => {
    localStorage.setItem('hs_motion', motion);
    if (motion === 'reduce') {
      document.documentElement.setAttribute('data-reduced-motion', 'true');
    } else {
      document.documentElement.removeAttribute('data-reduced-motion');
    }
  }, [motion]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.ctrlKey && !e.shiftKey && !e.altKey) {
        const idx = Number(e.key) - 1;
        if (idx >= 0 && idx < SCREEN_ORDER.length) {
          e.preventDefault();
          setScreen(SCREEN_ORDER[idx]);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const resolvedTheme = resolveTheme(theme);

  return (
    <>
      <a href="#main-content" className="skip-link">
        {t.app.skipToMain}
      </a>

      <div className="app-shell">
        <Sidebar activeScreen={screen} onSelectScreen={setScreen} locale={locale} />

        <div className="main-column">
          <header className="topbar">
            <div aria-live="polite">
              <StatusPill
                tone={probe?.serviceReachable ? 'safe' : 'neutral'}
                label={probe?.serviceReachable ? t.header.serviceConnected : t.header.serviceOffline}
              />
            </div>

            <div className="topbar-controls">
              <div className="segmented" role="group" aria-label={t.header.languageQuickToggle}>
                <button
                  type="button"
                  className="segmented-btn"
                  aria-pressed={locale === 'en'}
                  onClick={() => setLocale('en')}
                >
                  EN
                </button>
                <button
                  type="button"
                  className="segmented-btn"
                  aria-pressed={locale === 'bn'}
                  onClick={() => setLocale('bn')}
                >
                  বাংলা
                </button>
              </div>

              <div className="segmented" role="group" aria-label={t.header.themeQuickToggle}>
                <button
                  type="button"
                  className="segmented-btn"
                  aria-pressed={theme === 'light' || (theme === 'auto' && resolvedTheme === 'light')}
                  onClick={() => setTheme('light')}
                >
                  {t.settings.themeLight.split(' ')[0]}
                </button>
                <button
                  type="button"
                  className="segmented-btn"
                  aria-pressed={theme === 'dark' || (theme === 'auto' && resolvedTheme === 'dark')}
                  onClick={() => setTheme('dark')}
                >
                  {t.settings.themeDark.split(' ')[0]}
                </button>
              </div>
            </div>
          </header>

          <main id="main-content" className="main-content" tabIndex={-1}>
            {screen === 'dashboard' && (
              <DashboardScreen
                locale={locale}
                probe={probe}
                probing={probing}
                onRefresh={() => void refreshProbe()}
              />
            )}
            {screen === 'servers' && <ServersScreen locale={locale} />}
            {screen === 'statistics' && <StatisticsScreen locale={locale} probe={probe} />}
            {screen === 'protection' && <ProtectionScreen locale={locale} />}
            {screen === 'settings' && (
              <SettingsScreen
                locale={locale}
                onChangeLocale={setLocale}
                theme={theme}
                onChangeTheme={setTheme}
                motion={motion}
                onChangeMotion={setMotion}
              />
            )}
            {screen === 'diagnostics' && (
              <DiagnosticsScreen
                locale={locale}
                probe={probe}
                probing={probing}
                onRefresh={() => void refreshProbe()}
              />
            )}
            {screen === 'help' && <HelpScreen locale={locale} />}
          </main>
        </div>
      </div>
    </>
  );
}

export default App;
