import { invoke } from '@tauri-apps/api/core';
import type {
  BuiltInBlocklistFeed,
  ConfigSummary,
  ConfigValidationError,
  DnsFilterCategory,
  DnsFilterPolicy,
  DnsFilterSnapshot,
  DnsFilterTestResult,
  EmergencyRestoreReport,
  GamePresetOutcome,
  GeneratedKeypair,
  InstalledAppInfo,
  LeakDiagnosticsReport,
  ManualConfigInput,
  MtuProbeResult,
  ProfileIntegrityReport,
  ProfileMetadata,
  ProfileMetadataPatch,
  ProtectionPolicy,
  PublicIpResult,
  RuntimePerformanceMetrics,
  SecurityPresetId,
  SecurityProfileBundle,
  SmartConnectOutcome,
  SplitConflictWarning,
  SplitTunnelPolicy,
  UiServiceProbe,
  UsageStatsSnapshot,
  WifiNetworkSnapshot,
  WifiPolicy,
} from '../types/ipc';

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export const EMPTY_USAGE_STATS: UsageStatsSnapshot = {
  version: 1,
  todayDate: new Date().toISOString().slice(0, 10),
  todayRxBytes: 0,
  todayTxBytes: 0,
  totalRxBytes: 0,
  totalTxBytes: 0,
  totalSessions: 0,
  totalConnectedSecs: 0,
  lastSessionTickUnix: null,
  stabilityEvents: [],
  latencyHistory: [],
};

export async function probeService(
  includeDiagnostics = false,
  includeLogs = false,
): Promise<UiServiceProbe> {
  if (isTauriRuntime()) {
    return invoke<UiServiceProbe>('probe_service', {
      includeDiagnostics,
      includeLogs,
    });
  }
  return {
    serviceReachable: false,
    status: null,
    diagnostics: null,
    logs: [],
    usageStats: EMPTY_USAGE_STATS,
    error: 'Browser preview mode (Tauri desktop IPC requires running under Windows Tauri host).',
    os: 'windows',
    arch: 'x86_64',
    appVersion: '1.0.1',
  };
}

export async function ensureServiceRunning(): Promise<void> {
  if (!isTauriRuntime()) {
    throw new Error('Service elevation requires Tauri desktop runtime.');
  }
  return invoke<void>('ensure_service_running');
}

export async function validateConfigPreview(rawConfig: string): Promise<ConfigSummary> {
  if (isTauriRuntime()) {
    return invoke<ConfigSummary>('validate_config_preview', { rawConfig });
  }
  return fallbackBrowserValidate(rawConfig);
}

export async function generateWireGuardKeypair(): Promise<GeneratedKeypair> {
  if (isTauriRuntime()) {
    return invoke<GeneratedKeypair>('generate_wireguard_keypair');
  }
  throw new Error('Keypair generation requires Tauri desktop runtime.');
}

export async function listProfiles(): Promise<ProfileMetadata[]> {
  if (isTauriRuntime()) {
    return invoke<ProfileMetadata[]>('list_profiles');
  }
  return [];
}

export async function importProfile(name: string, rawConfig: string): Promise<ProfileMetadata> {
  if (!isTauriRuntime()) {
    throw new Error('DPAPI encrypted profile storage requires Tauri Windows runtime.');
  }
  return invoke<ProfileMetadata>('import_profile', { name, rawConfig });
}

export async function importManualProfile(
  name: string,
  input: ManualConfigInput,
): Promise<ProfileMetadata> {
  if (!isTauriRuntime()) {
    throw new Error('DPAPI encrypted profile storage requires Tauri Windows runtime.');
  }
  return invoke<ProfileMetadata>('import_manual_profile', { name, input });
}

export async function renameProfile(id: string, newName: string): Promise<ProfileMetadata> {
  return invoke<ProfileMetadata>('rename_profile', { id, newName });
}

export async function updateProfileMetadata(
  id: string,
  patch: ProfileMetadataPatch,
): Promise<ProfileMetadata> {
  return invoke<ProfileMetadata>('update_profile_metadata', { id, patch });
}

export async function autoProbeMtu(profileId: string | null = null): Promise<MtuProbeResult> {
  if (isTauriRuntime()) {
    return invoke<MtuProbeResult>('auto_probe_mtu', { profileId });
  }
  return {
    reachable: false,
    pathMtu: null,
    maxPayloadBytes: null,
    wireguard1420Ok: false,
    note: 'Path MTU auto-probe requires Tauri Windows runtime.',
  };
}

export async function applySecurityPreset(
  preset: SecurityPresetId,
): Promise<SecurityProfileBundle> {
  if (!isTauriRuntime()) {
    throw new Error('Security profile presets require Windows Tauri runtime.');
  }
  return invoke<SecurityProfileBundle>('apply_security_preset', { preset });
}

export async function getUsageStats(): Promise<UsageStatsSnapshot> {
  if (isTauriRuntime()) {
    return invoke<UsageStatsSnapshot>('get_usage_stats');
  }
  return EMPTY_USAGE_STATS;
}

export async function clearUsageStats(): Promise<UsageStatsSnapshot> {
  if (isTauriRuntime()) {
    return invoke<UsageStatsSnapshot>('clear_usage_stats');
  }
  return EMPTY_USAGE_STATS;
}

export async function exportUsageCsvFile(sessionRx: number, sessionTx: number): Promise<string> {
  if (!isTauriRuntime()) {
    throw new Error('CSV file export dialog requires Windows Tauri runtime.');
  }
  return invoke<string>('export_usage_csv_file', { sessionRx, sessionTx });
}

export async function getWifiStatus(): Promise<WifiNetworkSnapshot> {
  if (isTauriRuntime()) {
    return invoke<WifiNetworkSnapshot>('get_wifi_status');
  }
  return {
    hasWifiAdapter: false,
    connected: false,
    interfaceName: null,
    ssid: null,
    securityLabel: 'Browser preview mode',
    isUnsecured: false,
    isTrusted: false,
    classification: 'no_wifi_adapter',
    shouldAutoConnect: false,
    signalQuality: null,
  };
}

export async function getWifiPolicy(): Promise<WifiPolicy> {
  if (isTauriRuntime()) {
    return invoke<WifiPolicy>('get_wifi_policy');
  }
  return {
    trustedSsids: [],
    autoConnectUnknown: false,
    autoConnectUnsecured: false,
    warnUnsecured: true,
    notifyNetworkChanges: false,
  };
}

export async function setWifiPolicy(policy: WifiPolicy): Promise<WifiPolicy> {
  if (!isTauriRuntime()) {
    return policy;
  }
  return invoke<WifiPolicy>('set_wifi_policy', { policy });
}

export async function trustWifiSsid(ssid: string): Promise<WifiPolicy> {
  return invoke<WifiPolicy>('trust_wifi_ssid', { ssid });
}

export async function removeTrustedSsid(ssid: string): Promise<WifiPolicy> {
  return invoke<WifiPolicy>('remove_trusted_ssid', { ssid });
}

export async function getStartupEnabled(): Promise<boolean> {
  if (isTauriRuntime()) {
    return invoke<boolean>('get_startup_enabled');
  }
  return false;
}

export async function setStartupEnabled(enabled: boolean): Promise<boolean> {
  if (!isTauriRuntime()) {
    throw new Error('Windows auto-start registry requires Tauri Windows runtime.');
  }
  return invoke<boolean>('set_startup_enabled', { enabled });
}

export async function setMinimizeToTray(enabled: boolean): Promise<void> {
  if (isTauriRuntime()) {
    return invoke<void>('set_minimize_to_tray', { enabled });
  }
}

export async function setSelectedProfileForTray(id: string): Promise<void> {
  if (isTauriRuntime()) {
    return invoke<void>('set_selected_profile_for_tray', { id });
  }
}

export async function markUiReady(): Promise<number> {
  if (isTauriRuntime()) {
    return invoke<number>('mark_ui_ready');
  }
  return 0;
}

export async function getRuntimeMetrics(
  servicePid: number | null,
): Promise<RuntimePerformanceMetrics> {
  if (isTauriRuntime()) {
    return invoke<RuntimePerformanceMetrics>('get_runtime_metrics', { servicePid });
  }
  return {
    startupMs: null,
    uiWorkingSetKb: null,
    serviceWorkingSetKb: null,
    launchAtLogin: false,
    trayReady: false,
  };
}

export async function sendOptInDesktopNotification(title: string, body: string): Promise<void> {
  if (typeof window === 'undefined' || !('Notification' in window)) return;
  try {
    if (window.Notification.permission === 'granted') {
      new window.Notification(title, { body });
    } else if (window.Notification.permission === 'default') {
      const perm = await window.Notification.requestPermission();
      if (perm === 'granted') {
        new window.Notification(title, { body });
      }
    }
  } catch {
    // Notification permission suppressed or unsupported.
  }
}

export async function setProfileFavorite(id: string, favorite: boolean): Promise<ProfileMetadata> {
  return invoke<ProfileMetadata>('set_profile_favorite', { id, favorite });
}

export async function deleteProfile(id: string): Promise<void> {
  return invoke<void>('delete_profile', { id });
}

export async function exportProfileConfirmed(id: string, confirmed: boolean): Promise<string> {
  return invoke<string>('export_profile_confirmed', { id, confirmed });
}

export async function probeProfile(id: string): Promise<ProfileMetadata> {
  return invoke<ProfileMetadata>('probe_profile', { id });
}

export async function connectProfile(id: string): Promise<string> {
  return invoke<string>('connect_profile', { id });
}

export async function disconnectTunnel(): Promise<string> {
  return invoke<string>('disconnect_tunnel');
}

export async function smartConnect(): Promise<SmartConnectOutcome> {
  return invoke<SmartConnectOutcome>('smart_connect');
}

export async function checkPublicIp(): Promise<PublicIpResult> {
  if (isTauriRuntime()) {
    return invoke<PublicIpResult>('check_public_ip');
  }
  throw new Error('Public IP check runs in Tauri desktop runtime.');
}

export async function getProtectionPolicy(): Promise<ProtectionPolicy> {
  if (isTauriRuntime()) {
    return invoke<ProtectionPolicy>('get_protection_policy');
  }
  return {
    killSwitch: 'off',
    allowLan: false,
    dnsMode: 'from_config',
    customDns: [],
    dohTemplate: null,
    dotHostname: null,
    ipv6Mode: 'tunnel_or_block',
  };
}

export async function setProtectionPolicy(policy: ProtectionPolicy): Promise<ProtectionPolicy> {
  if (!isTauriRuntime()) {
    throw new Error('Applying kernel WFP policies requires Windows Tauri runtime.');
  }
  return invoke<ProtectionPolicy>('set_protection_policy', { policy });
}

export async function emergencyRestore(): Promise<EmergencyRestoreReport> {
  if (!isTauriRuntime()) {
    throw new Error('Emergency restore requires Windows Tauri runtime.');
  }
  return invoke<EmergencyRestoreReport>('emergency_restore');
}

export async function runLeakDiagnostics(): Promise<LeakDiagnosticsReport> {
  if (isTauriRuntime()) {
    return invoke<LeakDiagnosticsReport>('run_leak_diagnostics');
  }
  return {
    generatedUnix: Math.floor(Date.now() / 1000),
    serviceReachable: false,
    publicIpV4: null,
    publicIpV6: null,
    dnsResolversSeen: [],
    physicalDnsBlocked: null,
    handshakeAgeSecs: null,
    killSwitch: 'off',
    firewallArmed: false,
    activeFilters: 0,
    mtuProbe: {
      reachable: false,
      pathMtu: null,
      maxPayloadBytes: null,
      wireguard1420Ok: false,
      note: 'Run in Windows desktop app to probe DF Path MTU.',
    },
    checks: [],
    redactedJson: JSON.stringify(
      { note: 'Browser preview mode; run on Windows desktop for live checks.' },
      null,
      2,
    ),
  };
}

export async function exportRedactedDiagnostics(redactedJson: string): Promise<string> {
  return invoke<string>('export_redacted_diagnostics', { redactedJson });
}

function makeConfigError(
  code: ConfigValidationError['code'],
  line: number | null,
  message: string,
): ConfigValidationError {
  return { code, line, message };
}

export function fallbackBrowserValidate(raw: string): ConfigSummary {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw makeConfigError('empty_config', null, 'Configuration is empty.');
  }
  let section: 'none' | 'interface' | 'peer' = 'none';
  let hasPrivateKey = false;
  const addresses: string[] = [];
  let dnsCount = 0;
  let mtu: number | null = null;
  let listenPort: number | null = null;
  const peers: ConfigSummary['peers'] = [];
  let currentPeer: (ConfigSummary['peers'][number] & { line: number }) | null = null;

  const flush = () => {
    if (currentPeer) {
      if (!currentPeer.hasPublicKey) {
        throw makeConfigError(
          'peer_missing_public_key',
          currentPeer.line,
          `[Peer] at line ${currentPeer.line} is missing PublicKey.`,
        );
      }
      if (!currentPeer.endpointRedacted) {
        throw makeConfigError(
          'peer_missing_endpoint',
          currentPeer.line,
          `[Peer] at line ${currentPeer.line} is missing Endpoint.`,
        );
      }
      if (currentPeer.allowedIps.length === 0) {
        throw makeConfigError(
          'peer_missing_allowed_ips',
          currentPeer.line,
          `[Peer] at line ${currentPeer.line} must specify AllowedIPs.`,
        );
      }
      peers.push({
        hasPublicKey: currentPeer.hasPublicKey,
        hasPresharedKey: currentPeer.hasPresharedKey,
        endpointRedacted: currentPeer.endpointRedacted,
        allowedIps: currentPeer.allowedIps,
        persistentKeepalive: currentPeer.persistentKeepalive,
      });
      currentPeer = null;
    }
  };

  const lines = trimmed.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    const line = lines[i].split('#')[0].trim();
    if (!line) continue;
    if (/^\[Interface\]$/i.test(line)) {
      flush();
      section = 'interface';
      continue;
    }
    if (/^\[Peer\]$/i.test(line)) {
      flush();
      section = 'peer';
      currentPeer = {
        line: lineNo,
        hasPublicKey: false,
        hasPresharedKey: false,
        endpointRedacted: null,
        allowedIps: [],
        persistentKeepalive: null,
      };
      continue;
    }
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim().toLowerCase();
    const val = line.slice(eq + 1).trim();

    if (section === 'none') {
      throw makeConfigError(
        'key_outside_section',
        lineNo,
        `Line ${lineNo}: setting appears before [Interface] or [Peer].`,
      );
    }

    if (section === 'interface') {
      if (key === 'privatekey') {
        if (!/^[A-Za-z0-9+/]{43}=$/.test(val)) {
          throw makeConfigError('invalid_key', lineNo, `Line ${lineNo}: invalid PrivateKey.`);
        }
        if (/^A{43}=$/.test(val)) {
          throw makeConfigError('all_zero_key', lineNo, `Line ${lineNo}: all-zero key invalid.`);
        }
        hasPrivateKey = true;
      } else if (key === 'address') {
        for (const p of val.split(',')) {
          if (p.trim()) addresses.push(p.trim());
        }
      } else if (key === 'dns') {
        dnsCount += val.split(',').filter((x) => x.trim()).length;
      } else if (key === 'mtu') {
        const m = Number(val);
        if (!Number.isInteger(m) || m < 576 || m > 65535) {
          throw makeConfigError('invalid_mtu', lineNo, `Line ${lineNo}: invalid MTU.`);
        }
        mtu = m;
      } else if (key === 'listenport') {
        listenPort = Number(val);
      }
    } else if (section === 'peer' && currentPeer) {
      if (key === 'publickey') {
        if (!/^[A-Za-z0-9+/]{43}=$/.test(val)) {
          throw makeConfigError('invalid_key', lineNo, `Line ${lineNo}: invalid PublicKey.`);
        }
        if (/^A{43}=$/.test(val)) {
          throw makeConfigError('all_zero_key', lineNo, `Line ${lineNo}: all-zero key invalid.`);
        }
        currentPeer.hasPublicKey = true;
      } else if (key === 'presharedkey') {
        currentPeer.hasPresharedKey = true;
      } else if (key === 'endpoint') {
        const portMatch = val.match(/:(\d+)$/);
        if (!portMatch) {
          throw makeConfigError('invalid_endpoint', lineNo, `Line ${lineNo}: missing port.`);
        }
        currentPeer.endpointRedacted = `[redacted]:${portMatch[1]}`;
      } else if (key === 'allowedips') {
        for (const p of val.split(',')) {
          if (p.trim()) currentPeer.allowedIps.push(p.trim());
        }
      } else if (key === 'persistentkeepalive') {
        currentPeer.persistentKeepalive = Number(val);
      }
    }
  }
  flush();

  if (!hasPrivateKey) {
    throw makeConfigError('missing_private_key', null, '[Interface] missing PrivateKey.');
  }
  if (addresses.length === 0) {
    throw makeConfigError('missing_address', null, '[Interface] missing Address.');
  }
  if (peers.length === 0) {
    throw makeConfigError('missing_peer', null, 'Missing [Peer] section.');
  }

  return {
    hasPrivateKey,
    addressCount: addresses.length,
    addresses,
    dnsCount,
    mtu,
    listenPort,
    peers,
  };
}

export const EMPTY_SPLIT_POLICY: SplitTunnelPolicy = {
  enabled: false,
  appMode: 'disabled',
  allowBypassUnderKillSwitch: false,
  proxyEnabled: true,
  bypassPort: 10808,
  tunnelProxyPort: 10809,
  appRules: [],
  routeRules: [],
};

export const EMPTY_DNS_FILTER_STATE: DnsFilterSnapshot = {
  policy: {
    enabled: false,
    paused: false,
    logBlockedDomains: true,
    categories: {
      ads: true,
      trackers: true,
      malware: true,
      phishing: true,
      botnet: true,
      adult: false,
      social: false,
    },
    allowlist: [],
    customBlockDomains: [],
    customSources: [],
  },
  stats: {
    ads: 0,
    trackers: 0,
    malware: 0,
    phishing: 0,
    botnet: 0,
    adult: 0,
    social: 0,
    custom: 0,
    totalBlocked: 0,
    totalQueries: 0,
  },
  failOpenActive: false,
  failOpenReason: null,
  bindError: null,
  listenerAddr: null,
  loadedRuleCount: 0,
  recentBlocked: [],
};

export async function getSplitTunnelPolicy(): Promise<SplitTunnelPolicy> {
  if (isTauriRuntime()) {
    return invoke<SplitTunnelPolicy>('get_split_tunnel_policy');
  }
  return EMPTY_SPLIT_POLICY;
}

export async function setSplitTunnelPolicy(policy: SplitTunnelPolicy): Promise<SplitTunnelPolicy> {
  if (!isTauriRuntime()) {
    return policy;
  }
  return invoke<SplitTunnelPolicy>('set_split_tunnel_policy', { policy });
}

export async function applyGameSplitPreset(): Promise<GamePresetOutcome> {
  if (!isTauriRuntime()) {
    return { policy: EMPTY_SPLIT_POLICY, addedNotes: [] };
  }
  return invoke<GamePresetOutcome>('apply_game_split_preset_cmd');
}

export async function listInstalledApps(): Promise<InstalledAppInfo[]> {
  if (isTauriRuntime()) {
    return invoke<InstalledAppInfo[]>('list_installed_apps');
  }
  return [];
}

export async function checkSplitConflicts(
  split: SplitTunnelPolicy,
  protection: ProtectionPolicy,
): Promise<SplitConflictWarning[]> {
  if (isTauriRuntime()) {
    return invoke<SplitConflictWarning[]>('check_split_conflicts', { split, protection });
  }
  return [];
}

export async function pickSplitExeFile(): Promise<string | null> {
  if (isTauriRuntime()) {
    return invoke<string | null>('pick_split_exe_file');
  }
  return null;
}

export async function pickBlocklistFile(): Promise<string | null> {
  if (isTauriRuntime()) {
    return invoke<string | null>('pick_blocklist_file');
  }
  return null;
}

export async function getBuiltinDnsFeeds(): Promise<BuiltInBlocklistFeed[]> {
  if (isTauriRuntime()) {
    return invoke<BuiltInBlocklistFeed[]>('get_builtin_dns_feeds');
  }
  return [];
}

export async function getDnsFilterState(): Promise<DnsFilterSnapshot> {
  if (isTauriRuntime()) {
    return invoke<DnsFilterSnapshot>('get_dns_filter_state');
  }
  return EMPTY_DNS_FILTER_STATE;
}

export async function setDnsFilterPolicy(policy: DnsFilterPolicy): Promise<DnsFilterSnapshot> {
  if (!isTauriRuntime()) {
    return { ...EMPTY_DNS_FILTER_STATE, policy };
  }
  return invoke<DnsFilterSnapshot>('set_dns_filter_policy', { policy });
}

export async function refreshBuiltinDnsFeeds(): Promise<DnsFilterSnapshot> {
  if (!isTauriRuntime()) {
    throw new Error('Downloading open blocklist feeds requires Windows Tauri runtime.');
  }
  return invoke<DnsFilterSnapshot>('refresh_builtin_dns_feeds');
}

export async function importCustomBlocklistSource(
  name: string,
  source: string,
  category: DnsFilterCategory,
): Promise<DnsFilterSnapshot> {
  if (!isTauriRuntime()) {
    throw new Error('Importing custom blocklist sources requires Windows Tauri runtime.');
  }
  return invoke<DnsFilterSnapshot>('import_custom_blocklist_source', { name, source, category });
}

export async function clearDnsFilterLog(): Promise<DnsFilterSnapshot> {
  if (!isTauriRuntime()) return EMPTY_DNS_FILTER_STATE;
  return invoke<DnsFilterSnapshot>('clear_dns_filter_log');
}

export async function resetDnsFilterStats(): Promise<DnsFilterSnapshot> {
  if (!isTauriRuntime()) return EMPTY_DNS_FILTER_STATE;
  return invoke<DnsFilterSnapshot>('reset_dns_filter_stats');
}

export async function resetDnsFailOpen(): Promise<DnsFilterSnapshot> {
  if (!isTauriRuntime()) return EMPTY_DNS_FILTER_STATE;
  return invoke<DnsFilterSnapshot>('reset_dns_fail_open');
}

export async function testDnsFilter(domain: string): Promise<DnsFilterTestResult> {
  if (isTauriRuntime()) {
    return invoke<DnsFilterTestResult>('test_dns_filter', { domain });
  }
  return {
    domain,
    decision: 'disabled',
    category: null,
    matchedRule: null,
    detail: 'DNS filtering rules run live inside HoneyShieldService on Windows.',
  };
}

export async function verifyAllProfilesIntegrity(): Promise<ProfileIntegrityReport[]> {
  if (isTauriRuntime()) {
    return invoke<ProfileIntegrityReport[]>('verify_all_profiles_integrity');
  }
  return [];
}

export async function deleteAllProfiles(confirmed: boolean): Promise<void> {
  if (!isTauriRuntime()) {
    throw new Error('Deleting local DPAPI profiles requires Windows Tauri runtime.');
  }
  return invoke<void>('delete_all_profiles', { confirmed });
}

export async function clearServiceLogs(): Promise<void> {
  if (isTauriRuntime()) {
    return invoke<void>('clear_service_logs');
  }
}
