export type ConnectionState =
  | 'disconnected'
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'error';

export type KillSwitchMode = 'off' | 'dynamic' | 'strict_boot';
export type DnsLeakMode = 'from_config' | 'custom_plain' | 'do_h' | 'do_t';
export type Ipv6Mode = 'tunnel_or_block' | 'block_all';

export interface ProtectionPolicy {
  killSwitch: KillSwitchMode;
  allowLan: boolean;
  dnsMode: DnsLeakMode;
  customDns: string[];
  dohTemplate: string | null;
  dotHostname: string | null;
  ipv6Mode: Ipv6Mode;
}

export interface EmergencyRestoreReport {
  filtersRemoved: number;
  sublayerRemoved: boolean;
  providerRemoved: boolean;
  tunnelDisconnected: boolean;
  killSwitchCleared: boolean;
  bootStartReverted: boolean;
  dnsFlushed: boolean;
  note: string;
}

export type CheckOutcome = 'pass' | 'warn' | 'fail' | 'info';

export interface LeakCheckItem {
  id: string;
  status: CheckOutcome;
  summary: string;
  detail: string;
}

export interface MtuProbeResult {
  reachable: boolean;
  pathMtu: number | null;
  maxPayloadBytes: number | null;
  wireguard1420Ok: boolean;
  note: string;
}

export interface LeakDiagnosticsReport {
  generatedUnix: number;
  serviceReachable: boolean;
  publicIpV4: string | null;
  publicIpV6: string | null;
  dnsResolversSeen: string[];
  physicalDnsBlocked: boolean | null;
  handshakeAgeSecs: number | null;
  killSwitch: KillSwitchMode;
  firewallArmed: boolean;
  activeFilters: number;
  mtuProbe: MtuProbeResult;
  checks: LeakCheckItem[];
  redactedJson: string;
}

export interface WebRtcCheckResult {
  supported: boolean;
  status: CheckOutcome;
  localCandidatesCount: number;
  mdnsHidden: boolean;
  rawIpExposed: boolean;
  summary: string;
  detail: string;
}

export type EngineErrorCode =
  | 'none'
  | 'invalid_config'
  | 'endpoint_dns_failed'
  | 'adapter_create_failed'
  | 'handshake_timeout'
  | 'network_config_failed'
  | 'wire_guard_dll_missing'
  | 'access_denied'
  | 'internal_error';

export type ConfigErrorCode =
  | 'empty_config'
  | 'key_outside_section'
  | 'invalid_key'
  | 'all_zero_key'
  | 'invalid_cidr'
  | 'invalid_ip'
  | 'invalid_endpoint'
  | 'invalid_mtu'
  | 'invalid_port'
  | 'missing_private_key'
  | 'missing_address'
  | 'missing_peer'
  | 'peer_missing_public_key'
  | 'peer_missing_endpoint'
  | 'peer_missing_allowed_ips';

export interface ConfigValidationError {
  code: ConfigErrorCode;
  line: number | null;
  message: string;
}

export interface ServiceStatusSnapshot {
  state: ConnectionState;
  phaseNote: string;
  errorCode: EngineErrorCode;
  killSwitch: KillSwitchMode;
  allowLan: boolean;
  dnsMode: DnsLeakMode;
  ipv6Mode: Ipv6Mode;
  firewallArmed: boolean;
  dnsLeakGuardActive: boolean;
  ipv6Blocked: boolean;
  activeTunnelDns: string[];
  dohStatusNote: string | null;
  activeProfileId: string | null;
  activeProfileName: string | null;
  endpointRedacted: string | null;
  tunnelIp: string | null;
  adapterLuid: string | null;
  connectedSinceUnix: number | null;
  txBytes: number;
  rxBytes: number;
  txBps: number;
  rxBps: number;
  lastHandshakeUnix: number | null;
  reconnectAttempt: number;
  tunnelPingMs: number | null;
  tunnelJitterMs: number | null;
  tunnelLossPct: number | null;
  splitTunnelActive?: boolean;
  splitDirectRoutesCount?: number;
  splitAppLocksCount?: number;
  bypassProxyListening?: string | null;
  tunnelProxyListening?: string | null;
  dnsFilterActive?: boolean;
  dnsFilterPaused?: boolean;
  dnsFilterFailOpen?: boolean;
  dnsFilterStatusNote?: string | null;
  dnsBlockedTotal?: number;
  engineWired: boolean;
  note: string;
}

export interface DiagnosticsSnapshot {
  serviceVersion: string;
  protocolVersion: number;
  servicePid: number;
  runningAsSystem: boolean;
  pipeAclEnforced: boolean;
  clientPid: number | null;
  clientSessionId: number | null;
  clientAuthenticated: boolean;
  wfpReachable: boolean;
  wireguardDllPresent: boolean;
  wireguardDriverVersion: string | null;
  activeHoneyshieldFilters: number;
}

export interface ServiceLogEntry {
  timestampUnix: number;
  level: string;
  message: string;
}

export interface StabilityEvent {
  timestampUnix: number;
  kind: 'connected' | 'disconnected' | 'reconnecting' | 'reconnected' | 'dropped' | 'error';
  profileName: string;
  reason: string;
  durationSecs: number | null;
}

export interface LatencySample {
  timestampUnix: number;
  pingMs: number | null;
  jitterMs: number | null;
  lossPct: number;
}

export interface UsageStatsSnapshot {
  version: number;
  todayDate: string;
  todayRxBytes: number;
  todayTxBytes: number;
  totalRxBytes: number;
  totalTxBytes: number;
  totalSessions: number;
  totalConnectedSecs: number;
  lastSessionTickUnix?: number | null;
  stabilityEvents: StabilityEvent[];
  latencyHistory: LatencySample[];
}

export interface UiServiceProbe {
  serviceReachable: boolean;
  status: ServiceStatusSnapshot | null;
  diagnostics: DiagnosticsSnapshot | null;
  logs: ServiceLogEntry[];
  usageStats: UsageStatsSnapshot;
  error: string | null;
  os: string;
  arch: string;
  appVersion: string;
}

export interface PeerSummary {
  hasPublicKey: boolean;
  hasPresharedKey: boolean;
  endpointRedacted: string | null;
  allowedIps: string[];
  persistentKeepalive: number | null;
}

export interface ConfigSummary {
  hasPrivateKey: boolean;
  addressCount: number;
  addresses: string[];
  dnsCount: number;
  mtu: number | null;
  listenPort: number | null;
  peers: PeerSummary[];
}

export interface ProfileMetadata {
  id: string;
  name: string;
  favorite: boolean;
  createdUnix: number;
  lastConnectedUnix: number | null;
  lastSuccessUnix: number | null;
  lastPingMs: number | null;
  lastJitterMs: number | null;
  lastLossPct: number | null;
  lastProbedUnix: number | null;
  country: string | null;
  city: string | null;
  protocol: string;
  loadPct: number | null;
  mtuOverride: number | null;
  keepaliveOverride: number | null;
  configSha256?: string | null;
  summary: ConfigSummary;
}

export type ProfileIntegrityStatus =
  | 'verified'
  | 'unhashed_legacy'
  | 'tampered'
  | 'missing_payload';

export interface ProfileIntegrityReport {
  profileId: string;
  profileName: string;
  status: ProfileIntegrityStatus;
  detail: string;
}

export interface ProfileMetadataPatch {
  name: string | null;
  country: string | null;
  city: string | null;
  mtuOverride: number | null;
  keepaliveOverride: number | null;
}

export type SecurityPresetId = 'everyday' | 'travel' | 'lockdown';

export interface SecurityProfileBundle {
  id: SecurityPresetId;
  policy: ProtectionPolicy;
  autoConnectUnknownWifi: boolean;
  autoConnectUnsecuredWifi: boolean;
}

export type WifiTrustClassification =
  | 'no_wifi_adapter'
  | 'wifi_disconnected'
  | 'trusted'
  | 'unknown'
  | 'unsecured';

export interface WifiPolicy {
  trustedSsids: string[];
  autoConnectUnknown: boolean;
  autoConnectUnsecured: boolean;
  warnUnsecured: boolean;
  notifyNetworkChanges: boolean;
}

export interface WifiNetworkSnapshot {
  hasWifiAdapter: boolean;
  connected: boolean;
  interfaceName: string | null;
  ssid: string | null;
  securityLabel: string;
  isUnsecured: boolean;
  isTrusted: boolean;
  classification: WifiTrustClassification;
  shouldAutoConnect: boolean;
  signalQuality: number | null;
}

export interface RuntimePerformanceMetrics {
  startupMs: number | null;
  uiWorkingSetKb: number | null;
  serviceWorkingSetKb: number | null;
  launchAtLogin: boolean;
  trayReady: boolean;
}

export interface ManualConfigInput {
  privateKey: string;
  addresses: string;
  dns: string;
  mtu: number | null;
  publicKey: string;
  presharedKey: string | null;
  endpoint: string;
  allowedIps: string;
  persistentKeepalive: number | null;
}

export interface GeneratedKeypair {
  privateKey: string;
  publicKey: string;
}

export interface SmartConnectScore {
  id: string;
  name: string;
  score: number;
  reachable: boolean;
  reasons: string[];
}

export interface SmartConnectOutcome {
  chosen: SmartConnectScore;
  ranked: SmartConnectScore[];
  profiles: ProfileMetadata[];
}

export interface PublicIpResult {
  ip: string;
  checkedUnix: number;
}

export interface ThroughputSample {
  rxBps: number;
  txBps: number;
}

export type SplitAppMode = 'disabled' | 'exclude_apps' | 'include_apps';
export type SplitRouteAction = 'direct' | 'tunnel';

export interface AppSplitRule {
  exePath: string;
  displayName: string;
  enabled: boolean;
}

export interface RouteSplitRule {
  id: string;
  target: string;
  action: SplitRouteAction;
  enabled: boolean;
  note: string | null;
}

export interface SplitTunnelPolicy {
  enabled: boolean;
  appMode: SplitAppMode;
  allowBypassUnderKillSwitch: boolean;
  proxyEnabled: boolean;
  bypassPort: number;
  tunnelProxyPort: number;
  appRules: AppSplitRule[];
  routeRules: RouteSplitRule[];
}

export interface InstalledAppInfo {
  displayName: string;
  exePath: string;
  source: string;
}

export interface SplitConflictWarning {
  severity: string;
  message: string;
}

export interface GamePresetOutcome {
  policy: SplitTunnelPolicy;
  addedNotes: string[];
}

export type DnsFilterCategory =
  | 'malware'
  | 'phishing'
  | 'botnet'
  | 'tracker'
  | 'ad'
  | 'adult'
  | 'social'
  | 'custom';

export interface DnsFilterCategories {
  ads: boolean;
  trackers: boolean;
  malware: boolean;
  phishing: boolean;
  botnet: boolean;
  adult: boolean;
  social: boolean;
}

export interface CustomBlocklistSource {
  id: string;
  name: string;
  source: string;
  category: DnsFilterCategory;
  enabled: boolean;
  domainCount: number;
  lastUpdatedUnix: number | null;
  lastError: string | null;
}

export interface DnsFilterPolicy {
  enabled: boolean;
  paused: boolean;
  logBlockedDomains: boolean;
  categories: DnsFilterCategories;
  allowlist: string[];
  customBlockDomains: string[];
  customSources: CustomBlocklistSource[];
}

export interface DnsCategoryCounts {
  ads: number;
  trackers: number;
  malware: number;
  phishing: number;
  botnet: number;
  adult: number;
  social: number;
  custom: number;
  totalBlocked: number;
  totalQueries: number;
}

export interface BlockedDnsEvent {
  timestampUnix: number;
  domain: string;
  category: DnsFilterCategory;
  sourceLabel: string;
}

export interface DnsFilterSnapshot {
  policy: DnsFilterPolicy;
  stats: DnsCategoryCounts;
  failOpenActive: boolean;
  failOpenReason: string | null;
  bindError?: string | null;
  listenerAddr: string | null;
  loadedRuleCount: number;
  recentBlocked: BlockedDnsEvent[];
}

export interface DnsFilterTestResult {
  domain: string;
  decision: string;
  category: DnsFilterCategory | null;
  matchedRule: string | null;
  detail: string;
}

export interface BuiltInBlocklistFeed {
  id: string;
  name: string;
  category: DnsFilterCategory;
  url: string;
  license: string;
}
