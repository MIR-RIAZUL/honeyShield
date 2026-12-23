import { useCallback, useEffect, useRef, useState } from 'react';
import { listen } from '@tauri-apps/api/event';
import { getDictionary, type Locale } from './i18n';
import {
  EMPTY_DNS_FILTER_STATE,
  EMPTY_SPLIT_POLICY,
  EMPTY_USAGE_STATS,
  applySecurityPreset,
  checkPublicIp,
  clearDnsFilterLog,
  clearUsageStats,
  connectProfile,
  disconnectTunnel,
  emergencyRestore,
  ensureServiceRunning,
  getDnsFilterState,
  getProtectionPolicy,
  getRuntimeMetrics,
  getSplitTunnelPolicy,
  getStartupEnabled,
  getWifiPolicy,
  getWifiStatus,
  importCustomBlocklistSource,
  isTauriRuntime,
  listProfiles,
  markUiReady,
  probeService,
  refreshBuiltinDnsFeeds,
  removeTrustedSsid,
  resetDnsFailOpen,
  resetDnsFilterStats,
  sendOptInDesktopNotification,
  setDnsFilterPolicy,
  setMinimizeToTray,
  setProtectionPolicy,
  setSelectedProfileForTray,
  setSplitTunnelPolicy,
  setStartupEnabled,
  setWifiPolicy,
  smartConnect,
  trustWifiSsid,
} from './lib/tauriBridge';
import type {
  DnsFilterCategory,
  DnsFilterPolicy,
  DnsFilterSnapshot,
  EmergencyRestoreReport,
  ProfileMetadata,
  ProtectionPolicy,
  PublicIpResult,
  RuntimePerformanceMetrics,
  SecurityPresetId,
  SmartConnectScore,
  SplitTunnelPolicy,
  ThroughputSample,
  UiServiceProbe,
  UsageStatsSnapshot,
  WifiNetworkSnapshot,
  WifiPolicy,
} from './types/ipc';
import { SCREEN_ORDER, Sidebar, type ScreenId } from './components/Sidebar';
import { StatusPill } from './components/StatusPill';
import { DashboardScreen } from './screens/DashboardScreen';
import { ServersScreen } from './screens/ServersScreen';
import { StatisticsScreen } from './screens/StatisticsScreen';
import { ProtectionScreen } from './screens/ProtectionScreen';
import { SplitTunnelScreen } from './screens/SplitTunnelScreen';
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

  const [usageStats, setUsageStats] = useState<UsageStatsSnapshot>(EMPTY_USAGE_STATS);
  const [wifiStatus, setWifiStatus] = useState<WifiNetworkSnapshot | null>(null);
  const [wifiPolicy, setWifiPolicyState] = useState<WifiPolicy>({
    trustedSsids: [],
    autoConnectUnknown: false,
    autoConnectUnsecured: false,
    warnUnsecured: true,
    notifyNetworkChanges: false,
  });
  const [launchAtLogin, setLaunchAtLogin] = useState(false);
  const [minimizeToTray, setMinimizeToTrayState] = useState<boolean>(() => {
    const saved =
      typeof window !== 'undefined' ? localStorage.getItem('hs_minimize_tray') : null;
    return saved !== 'false';
  });
  const [desktopNotifications, setDesktopNotificationsState] = useState<boolean>(() => {
    const saved =
      typeof window !== 'undefined' ? localStorage.getItem('hs_desktop_notify') : null;
    return saved === 'true';
  });
  const [runtimeMetrics, setRuntimeMetrics] = useState<RuntimePerformanceMetrics | null>(null);
  const [splitPolicy, setSplitPolicyState] = useState<SplitTunnelPolicy>(EMPTY_SPLIT_POLICY);
  const [splitBusy, setSplitBusy] = useState(false);
  const [splitError, setSplitError] = useState<string | null>(null);
  const [splitSuccess, setSplitSuccess] = useState<string | null>(null);
  const [dnsFilterState, setDnsFilterState] = useState<DnsFilterSnapshot>(EMPTY_DNS_FILTER_STATE);

  const screenRef = useRef<ScreenId>(screen);
  screenRef.current = screen;
  const lastStateRef = useRef<string | undefined>(undefined);
  const lastWifiKeyRef = useRef<string | null>(null);
  const autoConnectedSsidRef = useRef<string | null>(null);
  const desktopNotificationsRef = useRef<boolean>(desktopNotifications);
  desktopNotificationsRef.current = desktopNotifications;
  const notifyNetworkChangesRef = useRef<boolean>(wifiPolicy.notifyNetworkChanges);
  notifyNetworkChangesRef.current = wifiPolicy.notifyNetworkChanges;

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

  const refreshWifi = useCallback(async () => {
    try {
      const snap = await getWifiStatus();
      setWifiStatus(snap);
      const key = `${snap.classification}:${snap.ssid ?? ''}`;
      if (
        lastWifiKeyRef.current !== null &&
        lastWifiKeyRef.current !== key &&
        notifyNetworkChangesRef.current
      ) {
        if (snap.classification === 'unsecured' || snap.classification === 'unknown') {
          void sendOptInDesktopNotification(
            'HoneyShield VPN — Wi-Fi Alert',
            `${snap.ssid ?? 'Wi-Fi'} (${snap.securityLabel})`,
          );
        }
      }
      lastWifiKeyRef.current = key;
      if (!snap.connected) {
        autoConnectedSsidRef.current = null;
      }
    } catch {
      // Ignored outside Windows Tauri runtime.
    }
  }, []);

  const refreshProbe = useCallback(async () => {
    setProbing(true);
    try {
      const curScreen = screenRef.current;
      const includeDiagnostics = curScreen === 'diagnostics' || curScreen === 'settings';
      const includeLogs = curScreen === 'statistics' || curScreen === 'diagnostics';
      const res = await probeService(includeDiagnostics, includeLogs);
      setProbe(res);
      setUsageStats(res.usageStats);
      setNowUnix(Math.floor(Date.now() / 1000));

      const prevState = lastStateRef.current;
      const nextState = res.status?.state;
      if (prevState !== nextState && desktopNotificationsRef.current) {
        if (nextState === 'connected') {
          void sendOptInDesktopNotification(
            'HoneyShield VPN',
            `${res.status?.activeProfileName ?? 'Tunnel'} connected.`,
          );
        } else if (nextState === 'error' || (prevState === 'connected' && nextState === 'reconnecting')) {
          void sendOptInDesktopNotification(
            'HoneyShield VPN',
            res.status?.note || 'Tunnel interrupted; reconnecting.',
          );
        }
      }
      lastStateRef.current = nextState;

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
    void markUiReady().catch(() => 0);
    void refreshProbe();
    void refreshProfiles();
    void refreshWifi();
    void getProtectionPolicy().then(setPolicy).catch(() => {});
    void getSplitTunnelPolicy().then(setSplitPolicyState).catch(() => {});
    void getDnsFilterState().then(setDnsFilterState).catch(() => {});
    void getWifiPolicy().then(setWifiPolicyState).catch(() => {});
    void getStartupEnabled().then(setLaunchAtLogin).catch(() => {});
    void setMinimizeToTray(minimizeToTray).catch(() => {});
  }, [refreshProbe, refreshProfiles, refreshWifi, minimizeToTray]);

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

  const handleApplyPreset = async (preset: SecurityPresetId) => {
    setPolicyError(null);
    setPolicySuccess(null);
    setRestoreReport(null);
    setPolicyBusy(true);
    try {
      const bundle = await applySecurityPreset(preset);
      setPolicy(bundle.policy);
      const wp = await getWifiPolicy();
      setWifiPolicyState(wp);
      setPolicySuccess(t.protection.presetAppliedMsg);
      await refreshProbe();
      await refreshWifi();
    } catch (err) {
      setPolicyError(err instanceof Error ? err.message : String(err));
    } finally {
      setPolicyBusy(false);
    }
  };

  const handleUpdateWifiPolicy = async (next: WifiPolicy) => {
    const saved = await setWifiPolicy(next);
    setWifiPolicyState(saved);
    await refreshWifi();
  };

  const handleTrustWifiSsid = async (ssid: string) => {
    const saved = await trustWifiSsid(ssid);
    setWifiPolicyState(saved);
    await refreshWifi();
  };

  const handleRemoveTrustedSsid = async (ssid: string) => {
    const saved = await removeTrustedSsid(ssid);
    setWifiPolicyState(saved);
    await refreshWifi();
  };

  const handleResetStats = async () => {
    const cleared = await clearUsageStats();
    setUsageStats(cleared);
  };

  const handleApplySplitPolicy = async (next: SplitTunnelPolicy) => {
    setSplitError(null);
    setSplitSuccess(null);
    setSplitBusy(true);
    try {
      const saved = await setSplitTunnelPolicy(next);
      setSplitPolicyState(saved);
      setSplitSuccess(t.split.appliedMsg);
      await refreshProbe();
    } catch (err) {
      setSplitError(err instanceof Error ? err.message : String(err));
    } finally {
      setSplitBusy(false);
    }
  };

  const handleUpdateDnsFilterPolicy = async (next: DnsFilterPolicy) => {
    const snap = await setDnsFilterPolicy(next);
    setDnsFilterState(snap);
    await refreshProbe();
  };

  const handleRefreshDnsFeeds = async () => {
    const snap = await refreshBuiltinDnsFeeds();
    setDnsFilterState(snap);
    await refreshProbe();
  };

  const handleImportBlocklistSource = async (
    name: string,
    source: string,
    category: DnsFilterCategory,
  ) => {
    const snap = await importCustomBlocklistSource(name, source, category);
    setDnsFilterState(snap);
    await refreshProbe();
  };

  const handleClearDnsFilterLog = async () => {
    setDnsFilterState(await clearDnsFilterLog());
  };

  const handleResetDnsFilterStats = async () => {
    setDnsFilterState(await resetDnsFilterStats());
  };

  const handleResetDnsFailOpen = async () => {
    setDnsFilterState(await resetDnsFailOpen());
    await refreshProbe();
  };

  const handleToggleLaunchAtLogin = async (next: boolean) => {
    const saved = await setStartupEnabled(next);
    setLaunchAtLogin(saved);
  };

  const handleToggleMinimizeToTray = (next: boolean) => {
    localStorage.setItem('hs_minimize_tray', String(next));
    setMinimizeToTrayState(next);
    void setMinimizeToTray(next).catch(() => {});
  };

  const handleToggleNotifications = (next: boolean) => {
    localStorage.setItem('hs_desktop_notify', String(next));
    setDesktopNotificationsState(next);
    if (next && typeof window !== 'undefined' && 'Notification' in window) {
      void window.Notification.requestPermission().catch(() => {});
    }
  };

  // Sync selected profile ID for the system tray "Connect Selected" menu item.
  useEffect(() => {
    if (selectedProfileId) {
      void setSelectedProfileForTray(selectedProfileId).catch(() => {});
    }
  }, [selectedProfileId]);

  // Refresh diagnostics/stats/logs promptly on tab change and update Settings metrics.
  useEffect(() => {
    void refreshProbe();
    if (screen === 'protection') {
      void getDnsFilterState().then(setDnsFilterState).catch(() => {});
    }
    if (screen === 'settings') {
      void getRuntimeMetrics(probe?.diagnostics?.servicePid ?? null)
        .then(setRuntimeMetrics)
        .catch(() => {});
    }
  }, [screen, probe?.diagnostics?.servicePid, refreshProbe]);

  // Listen to Tauri tray actions + browser visibility changes for instant updates with zero busy polling.
  useEffect(() => {
    const onVisible = () => {
      if (!document.hidden) {
        void refreshProbe();
        void refreshWifi();
      }
    };
    document.addEventListener('visibilitychange', onVisible);

    let unlistenPromise: Promise<() => void> | null = null;
    if (isTauriRuntime()) {
      unlistenPromise = listen('tray-refresh-needed', () => {
        void refreshProbe();
        void getProtectionPolicy().then(setPolicy).catch(() => {});
        void getWifiPolicy().then(setWifiPolicyState).catch(() => {});
      });
    }
    return () => {
      document.removeEventListener('visibilitychange', onVisible);
      if (unlistenPromise) {
        void unlistenPromise.then((u) => u()).catch(() => {});
      }
    };
  }, [refreshProbe, refreshWifi]);

  // Adaptive polling: 1s while tunnel active/connecting, 4s visible idle, paused when hidden & disconnected.
  useEffect(() => {
    const st = probe?.status?.state;
    const isActive = st === 'connected' || st === 'connecting' || st === 'reconnecting';
    const ms = isActive ? 1000 : 4000;
    const timer = window.setInterval(() => {
      if (!document.hidden || isActive) {
        void refreshProbe();
      }
    }, ms);
    return () => window.clearInterval(timer);
  }, [probe?.status?.state, refreshProbe]);

  // Periodic Wi-Fi state guard check (every 10s, zero busy polling).
  useEffect(() => {
    const timer = window.setInterval(() => {
      void refreshWifi();
    }, 10000);
    return () => window.clearInterval(timer);
  }, [refreshWifi]);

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

  const handleConnect = useCallback(
    async (id: string) => {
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
    },
    [refreshProbe],
  );

  const handleSmartConnect = useCallback(async () => {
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
  }, [refreshProbe]);

  const handleDisconnect = useCallback(async () => {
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
  }, [refreshProbe, refreshProfiles]);

  // Opt-in Wi-Fi auto-connect when entering an unknown/unsecured Wi-Fi network.
  useEffect(() => {
    const curState = probe?.status?.state;
    if (
      wifiStatus?.shouldAutoConnect &&
      wifiStatus.ssid &&
      curState === 'disconnected' &&
      probe?.serviceReachable &&
      profiles.length > 0 &&
      !actionBusy &&
      autoConnectedSsidRef.current !== wifiStatus.ssid
    ) {
      autoConnectedSsidRef.current = wifiStatus.ssid;
      void handleSmartConnect();
    }
  }, [wifiStatus, probe?.status?.state, probe?.serviceReachable, profiles.length, actionBusy, handleSmartConnect]);

  // Keyboard shortcuts: Ctrl+1..7, Ctrl+Q, Ctrl+K, Ctrl+R, Ctrl+Shift+E.
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.ctrlKey && e.shiftKey && !e.altKey && e.key.toLowerCase() === 'e') {
        e.preventDefault();
        void handleEmergencyRestore();
        return;
      }
      if (e.ctrlKey && !e.shiftKey && !e.altKey) {
        const idx = Number(e.key) - 1;
        if (idx >= 0 && idx < SCREEN_ORDER.length) {
          e.preventDefault();
          setScreen(SCREEN_ORDER[idx]);
          return;
        }
        const k = e.key.toLowerCase();
        if (k === 'q' && profiles.length > 0 && probe?.serviceReachable && !actionBusy) {
          e.preventDefault();
          void handleSmartConnect();
        } else if (k === 'k' && probe?.serviceReachable && !actionBusy) {
          e.preventDefault();
          const cur = probe?.status?.state;
          if (cur === 'connected' || cur === 'connecting' || cur === 'reconnecting') {
            void handleDisconnect();
          } else if (selectedProfileId) {
            void handleConnect(selectedProfileId);
          }
        } else if (k === 'r') {
          e.preventDefault();
          void refreshProbe();
          void refreshProfiles();
          void refreshWifi();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [
    profiles.length,
    probe?.serviceReachable,
    probe?.status?.state,
    actionBusy,
    selectedProfileId,
    handleSmartConnect,
    handleDisconnect,
    handleConnect,
    refreshProbe,
    refreshProfiles,
    refreshWifi,
  ]);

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
            {wifiPolicy.warnUnsecured &&
              wifiStatus?.connected &&
              (wifiStatus.classification === 'unsecured' ||
                wifiStatus.classification === 'unknown') &&
              !isConnectedOrBusy && (
                <div className="warning-box" role="alert" style={{ marginBottom: '16px' }}>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      gap: '12px',
                      flexWrap: 'wrap',
                    }}
                  >
                    <span>
                      {t.protection.wifiWarningBanner} ({wifiStatus.ssid ?? ''} ·{' '}
                      {wifiStatus.securityLabel})
                    </span>
                    {profiles.length > 0 && probe?.serviceReachable && (
                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={actionBusy}
                        onClick={() => void handleSmartConnect()}
                      >
                        {t.dashboard.smartConnectBtn}
                      </button>
                    )}
                  </div>
                </div>
              )}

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
                usageStats={usageStats}
                nowUnix={nowUnix}
                onResetStats={handleResetStats}
              />
            )}
            {screen === 'protection' && (
              <ProtectionScreen
                locale={locale}
                probe={probe}
                policy={policy}
                onApplyPolicy={handleApplyPolicy}
                onApplyPreset={handleApplyPreset}
                onEmergencyRestore={handleEmergencyRestore}
                policyBusy={policyBusy}
                policyError={policyError}
                policySuccess={policySuccess}
                restoreReport={restoreReport}
                wifiStatus={wifiStatus}
                wifiPolicy={wifiPolicy}
                onUpdateWifiPolicy={handleUpdateWifiPolicy}
                onTrustWifiSsid={handleTrustWifiSsid}
                onRemoveTrustedSsid={handleRemoveTrustedSsid}
                dnsFilterState={dnsFilterState}
                onUpdateDnsFilterPolicy={handleUpdateDnsFilterPolicy}
                onRefreshDnsFeeds={handleRefreshDnsFeeds}
                onImportBlocklistSource={handleImportBlocklistSource}
                onClearDnsFilterLog={handleClearDnsFilterLog}
                onResetDnsFilterStats={handleResetDnsFilterStats}
                onResetDnsFailOpen={handleResetDnsFailOpen}
              />
            )}
            {screen === 'split' && (
              <SplitTunnelScreen
                locale={locale}
                probe={probe}
                protectionPolicy={policy}
                splitPolicy={splitPolicy}
                onApplySplitPolicy={handleApplySplitPolicy}
                onSplitPolicyStateSync={setSplitPolicyState}
                splitBusy={splitBusy}
                splitError={splitError}
                splitSuccess={splitSuccess}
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
                launchAtLogin={launchAtLogin}
                onToggleLaunchAtLogin={handleToggleLaunchAtLogin}
                minimizeToTray={minimizeToTray}
                onToggleMinimizeToTray={handleToggleMinimizeToTray}
                desktopNotifications={desktopNotifications}
                onToggleNotifications={handleToggleNotifications}
                runtimeMetrics={runtimeMetrics}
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
