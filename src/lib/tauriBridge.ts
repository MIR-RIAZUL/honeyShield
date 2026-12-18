import { invoke } from '@tauri-apps/api/core';
import type {
  ConfigSummary,
  ConfigValidationError,
  EmergencyRestoreReport,
  GeneratedKeypair,
  LeakDiagnosticsReport,
  ManualConfigInput,
  ProfileMetadata,
  ProtectionPolicy,
  PublicIpResult,
  SmartConnectOutcome,
  UiServiceProbe,
} from '../types/ipc';

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export async function probeService(): Promise<UiServiceProbe> {
  if (isTauriRuntime()) {
    return invoke<UiServiceProbe>('probe_service');
  }
  return {
    serviceReachable: false,
    status: null,
    diagnostics: null,
    logs: [],
    error: 'Browser preview mode (Tauri desktop IPC requires running under Windows Tauri host).',
    os: 'windows',
    arch: 'x86_64',
    appVersion: '0.1.0',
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
