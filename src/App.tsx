import { useCallback, useEffect, useState } from 'react';
import { getDictionary, type Locale } from './i18n';
import {
  checkPublicIp,
  connectProfile,
  disconnectTunnel,
  emergencyRestore,
  ensureServiceRunning,
  getProtectionPolicy,
  listProfiles,
  probeService,
  setProtectionPolicy,
  smartConnect,
} from './lib/tauriBridge';
import type {
  EmergencyRestoreReport,
  ProfileMetadata,
  ProtectionPolicy,
  PublicIpResult,
  SmartConnectScore,
  ThroughputSample,
  UiServiceProbe,
} from './types/ipc';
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
  const [startingService, setStartingService] = useState(false);

  const [profiles, setProfiles] = useState<ProfileMetadata[]>([]);
  const [selectedProfileId, setSelectedProfileId] = useState<string>('');
  const [smartScores, setSmartScores] = useState<SmartConnectScore[]>([]);

  const [actionBusy, setActionBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const [samples, setSamples] = useState<ThroughputSample[]>([]);
  const [nowUnix, setNowUnix] = useState(() => Math.floor(Date.now() / 1000));

  const [ipBefore, setIpBefore] = useState<PublicIpResult | null>(null);
  const [ipCurrent, setIpCurrent] = useState<PublicIpResult | null>(null);
  const [checkingIp, setCheckingIp] = useState(false);
  const [ipError, setIpError] = useState<string | null>(null);

  const [policy, setPolicy] = useState<ProtectionPolicy>({
    killSwitch: 'off',
    allowLan: false,
    dnsMode: 'from_config',
    customDns: [],
    dohTemplate: null,
    dotHostname: null,
    ipv6Mode: 'tunnel_or_block',
  });
  const [policyBusy, setPolicyBusy] = useState(false);
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [policySuccess, setPolicySuccess] = useState<string | null>(null);
  const [restoreReport, setRestoreReport] = useState<EmergencyRestoreReport | null>(null);

  const t = getDictionary(locale);

  const refreshProfiles = useCallback(async () => {
    try {
      const list = await listProfiles();
      setProfiles(list);
      setSelectedProfileId((prev) => {
        if (prev && list.some((p) => p.id === prev)) return prev;
        return list[0]?.id ?? '';
      });
    } catch {
      // Ignored in browser preview mode.
    }
  }, []);

  const refreshProbe = useCallback(async () => {
    setProbing(true);
    try {
      const res = await probeService();
      setProbe(res);
      setNowUnix(Math.floor(Date.now() / 1000));
      if (res.status?.state === 'connected') {
        setSamples((prev) => {
          const next = [
            ...prev,
            { rxBps: res.status?.rxBps ?? 0, txBps: res.status?.txBps ?? 0 },
          ];
          return next.slice(-60);
        });
      } else if (res.status?.state === 'disconnected') {
        setSamples([]);
      }
    } finally {
      setProbing(false);
    }
  }, []);

  useEffect(() => {
    void refreshProbe();
    void refreshProfiles();
    void getProtectionPolicy()
      .then(setPolicy)
      .catch(() => {});
  }, [refreshProbe, refreshProfiles]);

  const handleApplyPolicy = async (next: ProtectionPolicy) => {
    setPolicyError(null);
    setPolicySuccess(null);
    setRestoreReport(null);
    setPolicyBusy(true);
    try {
      const saved = await setProtectionPolicy(next);
      setPolicy(saved);
      setPolicySuccess(t.protection.policySavedMsg);
      await refreshProbe();
    } catch (err) {
      setPolicyError(err instanceof Error ? err.message : String(err));
    } finally {
      setPolicyBusy(false);
    }
  };

  const handleEmergencyRestore = async (): Promise<EmergencyRestoreReport | null> => {
    setPolicyError(null);
    setPolicySuccess(null);
    setActionError(null);
    setPolicyBusy(true);
    try {
      const rep = await emergencyRestore();
      setRestoreReport(rep);
      setPolicy((prev) => ({ ...prev, killSwitch: 'off' }));
      await refreshProbe();
      return rep;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setPolicyError(msg);
      setActionError(msg);
      return null;
    } finally {
      setPolicyBusy(false);
    }
  };

  // Adaptive polling: 1s while tunnel active/connecting, 3s when idle
  useEffect(() => {
    const st = probe?.status?.state;
    const ms = st === 'connected' || st === 'connecting' || st === 'reconnecting' ? 1000 : 3000;
    const timer = window.setInterval(() => {
      void refreshProbe();
    }, ms);
    return () => window.clearInterval(timer);
  }, [probe?.status?.state, refreshProbe]);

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

  const handleStartService = async () => {
    setActionError(null);
    setStartingService(true);
    try {
      await ensureServiceRunning();
      await refreshProbe();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setStartingService(false);
    }
  };

  const handleConnect = async (id: string) => {
    setActionError(null);
    setActionBusy(true);
    try {
      setSelectedProfileId(id);
      await connectProfile(id);
      await refreshProbe();
      setScreen('dashboard');
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setActionBusy(false);
    }
  };

  const handleSmartConnect = async () => {
    setActionError(null);
    setActionBusy(true);
    try {
      const res = await smartConnect();
      setSmartScores(res.ranked);
      setProfiles(res.profiles);
      setSelectedProfileId(res.chosen.id);
      await refreshProbe();
      setScreen('dashboard');
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setActionBusy(false);
    }
  };

  const handleDisconnect = async () => {
    setActionError(null);
    setActionBusy(true);
    try {
      await disconnectTunnel();
      await refreshProbe();
      await refreshProfiles();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setActionBusy(false);
    }
  };

  const handleCheckPublicIp = async () => {
    setIpError(null);
    setCheckingIp(true);
    try {
      const res = await checkPublicIp();
      if (probe?.status?.state === 'connected') {
        setIpCurrent(res);
      } else {
        setIpBefore(res);
        setIpCurrent(res);
      }
    } catch (err) {
      setIpError(err instanceof Error ? err.message : String(err));
    } finally {
      setCheckingIp(false);
    }
  };

  const resolvedTheme = resolveTheme(theme);
  const st = probe?.status;
  const isConnectedOrBusy =
    st?.state === 'connected' || st?.state === 'connecting' || st?.state === 'reconnecting';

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
                tone={
                  st?.state === 'connected'
                    ? 'safe'
                    : probe?.serviceReachable
                      ? 'neutral'
                      : 'warn'
                }
                label={
                  st?.state === 'connected'
                    ? t.common.connected
                    : probe?.serviceReachable
                      ? t.header.serviceConnected
                      : t.header.serviceOffline
                }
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
                  aria-pressed={
                    theme === 'light' || (theme === 'auto' && resolvedTheme === 'light')
                  }
                  onClick={() => setTheme('light')}
                >
                  {t.settings.themeLight.split(' ')[0]}
                </button>
                <button
                  type="button"
                  className="segmented-btn"
                  aria-pressed={
                    theme === 'dark' || (theme === 'auto' && resolvedTheme === 'dark')
                  }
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
                profiles={profiles}
                selectedProfileId={selectedProfileId}
                onSelectProfileId={setSelectedProfileId}
                onRefresh={() => void refreshProbe()}
                onStartService={() => void handleStartService()}
                startingService={startingService}
                onConnect={(id) => void handleConnect(id)}
                onSmartConnect={() => void handleSmartConnect()}
                onDisconnect={() => void handleDisconnect()}
                actionBusy={actionBusy}
                actionError={actionError}
                samples={samples}
                nowUnix={nowUnix}
                ipBefore={ipBefore}
                ipCurrent={ipCurrent}
                checkingIp={checkingIp}
                ipError={ipError}
                onCheckPublicIp={() => void handleCheckPublicIp()}
                onGoToServers={() => setScreen('servers')}
                onEmergencyRestore={() => void handleEmergencyRestore()}
              />
            )}
            {screen === 'servers' && (
              <ServersScreen
                locale={locale}
                profiles={profiles}
                selectedProfileId={selectedProfileId}
                serviceReachable={probe?.serviceReachable ?? false}
                isConnected={isConnectedOrBusy}
                onProfilesChanged={refreshProfiles}
                onConnectProfile={(id) => void handleConnect(id)}
                onSmartConnect={() => void handleSmartConnect()}
                smartScores={smartScores}
              />
            )}
            {screen === 'statistics' && (
              <StatisticsScreen
                locale={locale}
                probe={probe}
                samples={samples}
                nowUnix={nowUnix}
              />
            )}
            {screen === 'protection' && (
              <ProtectionScreen
                locale={locale}
                probe={probe}
                policy={policy}
                onApplyPolicy={handleApplyPolicy}
                onEmergencyRestore={handleEmergencyRestore}
                policyBusy={policyBusy}
                policyError={policyError}
                policySuccess={policySuccess}
                restoreReport={restoreReport}
              />
            )}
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
                onStartService={() => void handleStartService()}
                startingService={startingService}
                onEmergencyRestore={handleEmergencyRestore}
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
