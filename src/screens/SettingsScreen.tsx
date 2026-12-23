import { useState } from 'react';
import {
  Accessibility,
  Bell,
  Cpu,
  Palette,
  Power,
  RefreshCw,
  Shield,
  Sliders,
  Trash2,
} from 'lucide-react';
import { getDictionary } from '../i18n';
import { isTauriRuntime } from '../lib/tauriBridge';
import type { ProtectionPolicy, RuntimePerformanceMetrics, WifiPolicy } from '../types/ipc';

export type ThemePreference = 'auto' | 'light' | 'dark';
export type MotionPreference = 'system' | 'reduce';
export type TextScalePreference = '100' | '115' | '130';

interface SettingsScreenProps {
  theme: ThemePreference;
  onChangeTheme: (theme: ThemePreference) => void;
  textScale: TextScalePreference;
  onChangeTextScale: (scale: TextScalePreference) => void;
  motion: MotionPreference;
  onChangeMotion: (motion: MotionPreference) => void;
  launchAtLogin: boolean;
  onToggleLaunchAtLogin: (next: boolean) => Promise<void>;
  autoConnectLaunch: boolean;
  onToggleAutoConnectLaunch: (next: boolean) => void;
  minimizeToTray: boolean;
  onToggleMinimizeToTray: (next: boolean) => void;
  desktopNotifications: boolean;
  onToggleNotifications: (next: boolean) => void;
  protectionPolicy: ProtectionPolicy;
  wifiPolicy: WifiPolicy;
  onNavigateProtection: () => void;
  onNavigateServers: () => void;
  onClearStats: () => Promise<void>;
  onClearLogs: () => Promise<void>;
  onDeleteAllConfigs: () => Promise<void>;
  runtimeMetrics: RuntimePerformanceMetrics | null;
}

export function SettingsScreen({
  theme,
  onChangeTheme,
  textScale,
  onChangeTextScale,
  motion,
  onChangeMotion,
  launchAtLogin,
  onToggleLaunchAtLogin,
  autoConnectLaunch,
  onToggleAutoConnectLaunch,
  minimizeToTray,
  onToggleMinimizeToTray,
  desktopNotifications,
  onToggleNotifications,
  protectionPolicy,
  wifiPolicy,
  onNavigateProtection,
  onNavigateServers,
  onClearStats,
  onClearLogs,
  onDeleteAllConfigs,
  runtimeMetrics,
}: SettingsScreenProps) {
  const t = getDictionary();
  const tauri = isTauriRuntime();
  const [confirmDeleteAll, setConfirmDeleteAll] = useState(false);
  const [dataMsg, setDataMsg] = useState<string | null>(null);
  const [dataErr, setDataErr] = useState<string | null>(null);
  const [busyClear, setBusyClear] = useState(false);

  const runClear = async (action: () => Promise<void>, successNote: string) => {
    setDataMsg(null);
    setDataErr(null);
    setBusyClear(true);
    try {
      await action();
      setDataMsg(successNote);
      setConfirmDeleteAll(false);
    } catch (err) {
      setDataErr(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyClear(false);
    }
  };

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
              <Accessibility size={16} aria-hidden="true" />
              <span>{t.settings.textScaleLabel}</span>
            </h2>
            <p className="muted-text">{t.settings.textScaleDesc}</p>
          </div>
          <div className="segmented" role="group" aria-label={t.settings.textScaleLabel}>
            {(['100', '115', '130'] as const).map((s) => (
              <button
                key={s}
                type="button"
                className="segmented-btn mono"
                aria-pressed={textScale === s}
                onClick={() => onChangeTextScale(s)}
              >
                {s}%
              </button>
            ))}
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
          <span>{t.settings.autoConnectLaunchLabel}</span>
          <div className="segmented" role="group" aria-label={t.settings.autoConnectLaunchLabel}>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={!autoConnectLaunch}
              onClick={() => onToggleAutoConnectLaunch(false)}
            >
              {t.common.no}
            </button>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={autoConnectLaunch}
              onClick={() => onToggleAutoConnectLaunch(true)}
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

      <article className="card stack-md">
        <h2 className="card-title" style={{ margin: 0 }}>
          <Sliders size={16} aria-hidden="true" />
          <span>{t.settings.tunnelDefaultsTitle}</span>
        </h2>

        <dl className="kv-list">
          <dt>{t.settings.autoConnectUnknownSummary}</dt>
          <dd>{wifiPolicy.autoConnectUnknown ? t.common.yes : t.common.no}</dd>
          <dt>{t.settings.autoConnectUnsecuredSummary}</dt>
          <dd>{wifiPolicy.autoConnectUnsecured ? t.common.yes : t.common.no}</dd>
          <dt>{t.settings.dnsModeSummaryLabel}</dt>
          <dd className="mono">
            {protectionPolicy.dnsMode}
            {protectionPolicy.customDns.length > 0
              ? ` (${protectionPolicy.customDns.join(', ')})`
              : ''}
          </dd>
        </dl>

        <p className="muted-text">{t.settings.mtuKeepaliveNote}</p>

        <div className="btn-row">
          <button type="button" className="btn" onClick={onNavigateProtection}>
            <Shield size={14} aria-hidden="true" />
            <span>{t.settings.openProtectionBtn}</span>
          </button>
          <button type="button" className="btn" onClick={onNavigateServers}>
            <Sliders size={14} aria-hidden="true" />
            <span>{t.settings.openServersBtn}</span>
          </button>
        </div>
      </article>

      <article className="card">
        <h2 className="card-title">
          <RefreshCw size={16} aria-hidden="true" />
          <span>{t.settings.updatesTitle}</span>
        </h2>
        <p className="muted-text">{t.settings.updatesBody}</p>
      </article>

      <article className="card stack-md">
        <div>
          <h2 className="card-title" style={{ marginBottom: '2px' }}>
            <Trash2 size={16} aria-hidden="true" />
            <span>{t.settings.dataClearTitle}</span>
          </h2>
          <p className="muted-text">{t.settings.dataClearDesc}</p>
        </div>

        <div className="btn-row">
          <button
            type="button"
            className="btn"
            disabled={!tauri || busyClear}
            onClick={() => void runClear(onClearStats, 'Usage and latency statistics cleared.')}
          >
            <span>{t.settings.clearStatsBtn}</span>
          </button>

          <button
            type="button"
            className="btn"
            disabled={!tauri || busyClear}
            onClick={() => void runClear(onClearLogs, 'Local service and DNS logs cleared.')}
          >
            <span>{t.settings.clearLogsBtn}</span>
          </button>

          <button
            type="button"
            className="btn btn-danger"
            disabled={!tauri || busyClear}
            onClick={() => {
              setDataMsg(null);
              setDataErr(null);
              setConfirmDeleteAll(true);
            }}
          >
            <Trash2 size={14} aria-hidden="true" />
            <span>{t.settings.deleteAllConfigsBtn}</span>
          </button>
        </div>

        {confirmDeleteAll && (
          <div className="warning-box stack-md" role="alertdialog" aria-label={t.settings.deleteAllConfigsBtn}>
            <p className="muted-text" style={{ color: 'var(--ink-primary)' }}>
              {t.settings.deleteAllConfirmPrompt}
            </p>
            <div className="btn-row">
              <button
                type="button"
                className="btn btn-danger"
                disabled={busyClear}
                onClick={() =>
                  void runClear(onDeleteAllConfigs, 'Deleted all stored WireGuard profiles.')
                }
              >
                <span>{t.settings.confirmDeleteAllBtn}</span>
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => setConfirmDeleteAll(false)}
              >
                <span>{t.common.cancel}</span>
              </button>
            </div>
          </div>
        )}

        {dataMsg && <div className="alert-ok">{dataMsg}</div>}
        {dataErr && (
          <div className="alert-error" role="alert">
            {dataErr}
          </div>
        )}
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
