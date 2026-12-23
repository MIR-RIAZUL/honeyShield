import { Accessibility, Bell, Cpu, Globe, Palette, Power } from 'lucide-react';
import { getDictionary, type Locale } from '../i18n';
import { isTauriRuntime } from '../lib/tauriBridge';
import type { RuntimePerformanceMetrics } from '../types/ipc';

export type ThemePreference = 'auto' | 'light' | 'dark';
export type MotionPreference = 'system' | 'reduce';

interface SettingsScreenProps {
  locale: Locale;
  onChangeLocale: (loc: Locale) => void;
  theme: ThemePreference;
  onChangeTheme: (theme: ThemePreference) => void;
  motion: MotionPreference;
  onChangeMotion: (motion: MotionPreference) => void;
  launchAtLogin: boolean;
  onToggleLaunchAtLogin: (next: boolean) => Promise<void>;
  minimizeToTray: boolean;
  onToggleMinimizeToTray: (next: boolean) => void;
  desktopNotifications: boolean;
  onToggleNotifications: (next: boolean) => void;
  runtimeMetrics: RuntimePerformanceMetrics | null;
}

export function SettingsScreen({
  locale,
  onChangeLocale,
  theme,
  onChangeTheme,
  motion,
  onChangeMotion,
  launchAtLogin,
  onToggleLaunchAtLogin,
  minimizeToTray,
  onToggleMinimizeToTray,
  desktopNotifications,
  onToggleNotifications,
  runtimeMetrics,
}: SettingsScreenProps) {
  const t = getDictionary(locale);
  const tauri = isTauriRuntime();

  return (
    <section aria-labelledby="settings-heading" className="stack-md">
      <header className="page-header">
        <h1 id="settings-heading" className="page-title">
          {t.settings.title}
        </h1>
        <p className="page-subtitle">{t.settings.subtitle}</p>
      </header>

      <article className="card">
        <div className="setting-row">
          <div>
            <h2 className="card-title">
              <Palette size={16} aria-hidden="true" />
              <span>{t.settings.themeLabel}</span>
            </h2>
            <p className="muted-text">{t.settings.appearanceSection}</p>
          </div>
          <div className="segmented" role="group" aria-label={t.settings.themeLabel}>
            {(['auto', 'light', 'dark'] as const).map((opt) => (
              <button
                key={opt}
                type="button"
                className="segmented-btn"
                aria-pressed={theme === opt}
                onClick={() => onChangeTheme(opt)}
              >
                {opt === 'auto'
                  ? t.settings.themeAuto
                  : opt === 'light'
                    ? t.settings.themeLight
                    : t.settings.themeDark}
              </button>
            ))}
          </div>
        </div>

        <div className="setting-row">
          <div>
            <h2 className="card-title">
              <Globe size={16} aria-hidden="true" />
              <span>{t.settings.languageLabel}</span>
            </h2>
            <p className="muted-text">{t.settings.languageSection}</p>
          </div>
          <div className="segmented" role="group" aria-label={t.settings.languageLabel}>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={locale === 'en'}
              onClick={() => onChangeLocale('en')}
            >
              {t.settings.langEn}
            </button>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={locale === 'bn'}
              onClick={() => onChangeLocale('bn')}
            >
              {t.settings.langBn}
            </button>
          </div>
        </div>

        <div className="setting-row">
          <div>
            <h2 className="card-title">
              <Accessibility size={16} aria-hidden="true" />
              <span>{t.settings.reducedMotionLabel}</span>
            </h2>
            <p className="muted-text">{t.settings.reducedMotionDesc}</p>
          </div>
          <div className="segmented" role="group" aria-label={t.settings.reducedMotionLabel}>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={motion === 'system'}
              onClick={() => onChangeMotion('system')}
            >
              {t.settings.motionSystem}
            </button>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={motion === 'reduce'}
              onClick={() => onChangeMotion('reduce')}
            >
              {t.settings.motionReduced}
            </button>
          </div>
        </div>
      </article>

      <article className="card">
        <h2 className="card-title">
          <Power size={16} aria-hidden="true" />
          <span>{t.settings.startupSection}</span>
        </h2>

        <div className="setting-row">
          <span>{t.settings.launchAtLoginLabel}</span>
          <div className="segmented" role="group" aria-label={t.settings.launchAtLoginLabel}>
            <button
              type="button"
              className="segmented-btn"
              disabled={!tauri}
              aria-pressed={!launchAtLogin}
              onClick={() => void onToggleLaunchAtLogin(false)}
            >
              {t.common.no}
            </button>
            <button
              type="button"
              className="segmented-btn"
              disabled={!tauri}
              aria-pressed={launchAtLogin}
              onClick={() => void onToggleLaunchAtLogin(true)}
            >
              {t.common.yes}
            </button>
          </div>
        </div>

        <div className="setting-row">
          <span>{t.settings.autoConnectLabel}</span>
          <div className="segmented" role="group" aria-label={t.settings.autoConnectLabel}>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={!minimizeToTray}
              onClick={() => onToggleMinimizeToTray(false)}
            >
              {t.common.no}
            </button>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={minimizeToTray}
              onClick={() => onToggleMinimizeToTray(true)}
            >
              {t.common.yes}
            </button>
          </div>
        </div>

        <div className="setting-row">
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '8px' }}>
            <Bell size={14} aria-hidden="true" />
            {t.settings.notificationsLabel}
          </span>
          <div className="segmented" role="group" aria-label={t.settings.notificationsLabel}>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={!desktopNotifications}
              onClick={() => onToggleNotifications(false)}
            >
              {t.common.no}
            </button>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={desktopNotifications}
              onClick={() => onToggleNotifications(true)}
            >
              {t.common.yes}
            </button>
          </div>
        </div>
      </article>

      <article className="card">
        <h2 className="card-title">
          <Cpu size={16} aria-hidden="true" />
          <span>{t.settings.perfTitle}</span>
        </h2>
        <dl className="kv-list">
          <dt>{t.settings.perfStartupLabel}</dt>
          <dd className="mono">
            {runtimeMetrics?.startupMs != null ? `${runtimeMetrics.startupMs} ms` : t.common.unknown}
          </dd>
          <dt>{t.settings.perfUiRamLabel}</dt>
          <dd className="mono">
            {runtimeMetrics?.uiWorkingSetKb != null
              ? `${(runtimeMetrics.uiWorkingSetKb / 1024).toFixed(1)} MiB`
              : t.common.unknown}
          </dd>
          <dt>{t.settings.perfSvcRamLabel}</dt>
          <dd className="mono">
            {runtimeMetrics?.serviceWorkingSetKb != null
              ? `${(runtimeMetrics.serviceWorkingSetKb / 1024).toFixed(1)} MiB`
              : t.common.unknown}
          </dd>
          <dt>{t.settings.perfTrayLabel}</dt>
          <dd>{runtimeMetrics?.trayReady ? t.common.yes : t.common.no}</dd>
        </dl>
      </article>
    </section>
  );
}
