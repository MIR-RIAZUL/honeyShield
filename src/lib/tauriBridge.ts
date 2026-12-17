import { invoke } from '@tauri-apps/api/core';
import type { ConfigSummary, UiServiceProbe } from '../types/ipc';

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
    error: 'Browser preview mode (Tauri desktop IPC requires running under Windows Tauri host).',
    os: 'windows',
    arch: 'x86_64',
    appVersion: '0.1.0',
  };
}

export async function validateConfigPreview(rawConfig: string): Promise<ConfigSummary> {
  if (isTauriRuntime()) {
    return invoke<ConfigSummary>('validate_config_preview', { rawConfig });
  }
  return fallbackBrowserValidate(rawConfig);
}

function fallbackBrowserValidate(raw: string): ConfigSummary {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Configuration is empty.');
  }
  let section: 'none' | 'interface' | 'peer' = 'none';
  let hasPrivateKey = false;
  const addresses: string[] = [];
  let dnsCount = 0;
  let mtu: number | null = null;
  let listenPort: number | null = null;
  const peers: ConfigSummary['peers'] = [];
  let currentPeer: ConfigSummary['peers'][number] | null = null;

  const flush = () => {
    if (currentPeer) {
      if (!currentPeer.hasPublicKey) {
        throw new Error('Peer is missing PublicKey.');
      }
      peers.push(currentPeer);
      currentPeer = null;
    }
  };

  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.split('#')[0].trim();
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

    if (section === 'interface') {
      if (key === 'privatekey') {
        if (!/^[A-Za-z0-9+/]{43}=$/.test(val)) {
          throw new Error('Invalid base64 32-byte PrivateKey.');
        }
        hasPrivateKey = true;
      } else if (key === 'address') {
        for (const p of val.split(',')) {
          if (p.trim()) addresses.push(p.trim());
        }
      } else if (key === 'dns') {
        dnsCount += val.split(',').filter((x) => x.trim()).length;
      } else if (key === 'mtu') {
        mtu = Number(val);
      } else if (key === 'listenport') {
        listenPort = Number(val);
      }
    } else if (section === 'peer' && currentPeer) {
      if (key === 'publickey') {
        if (!/^[A-Za-z0-9+/]{43}=$/.test(val)) {
          throw new Error('Invalid base64 32-byte PublicKey.');
        }
        currentPeer.hasPublicKey = true;
      } else if (key === 'presharedkey') {
        currentPeer.hasPresharedKey = true;
      } else if (key === 'endpoint') {
        const portMatch = val.match(/:(\d+)$/);
        currentPeer.endpointRedacted = portMatch ? `[redacted]:${portMatch[1]}` : '[redacted]';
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

  if (!hasPrivateKey) throw new Error('[Interface] missing PrivateKey.');
  if (peers.length === 0) throw new Error('Configuration must define at least one [Peer].');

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
