export type ConnectionState =
  | 'disconnected'
  | 'connecting'
  | 'connected'
  | 'disconnecting'
  | 'error';

export type KillSwitchMode = 'off' | 'dynamic' | 'strict_boot';

export interface ServiceStatusSnapshot {
  state: ConnectionState;
  killSwitch: KillSwitchMode;
  activeProfile: string | null;
  txBytes: number;
  rxBytes: number;
  lastHandshakeUnix: number | null;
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
  activeHoneyshieldFilters: number;
}

export interface UiServiceProbe {
  serviceReachable: boolean;
  status: ServiceStatusSnapshot | null;
  diagnostics: DiagnosticsSnapshot | null;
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
