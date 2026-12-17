import { Accessibility, Globe, Palette, Power } from 'lucide-react';
import { getDictionary, type Locale } from '../i18n';
import { DisabledActionNote } from '../components/DisabledActionNote';

export type ThemePreference = 'auto' | 'light' | 'dark';
export type MotionPreference = 'system' | 'reduce';

interface SettingsScreenProps {
  locale: Locale;
  onChangeLocale: (loc: Locale) => void;
  theme: ThemePreference;
  onChangeTheme: (theme: ThemePreference) => void;
  motion: MotionPreference;
  onChangeMotion: (motion: MotionPreference) => void;
}

export function SettingsScreen({
  locale,
  onChangeLocale,
  theme,
  onChangeTheme,
  motion,
  onChangeMotion,
}: SettingsScreenProps) {
  const t = getDictionary(locale);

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
          <button
            type="button"
            className="btn"
            disabled
            aria-describedby="settings-startup-reason"
          >
            {t.protection.modeOff}
          </button>
        </div>

        <div className="setting-row">
          <span>{t.settings.autoConnectLabel}</span>
          <button
            type="button"
            className="btn"
            disabled
            aria-describedby="settings-startup-reason"
          >
            {t.protection.modeOff}
          </button>
        </div>

        <DisabledActionNote
          id="settings-startup-reason"
          prefix={t.common.disabledPrefix}
          reason={t.common.prompt6Reason}
        />
      </article>
    </section>
  );
}
