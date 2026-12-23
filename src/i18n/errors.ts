import type { ConfigValidationError, EngineErrorCode } from '../types/ipc';

export function formatConfigError(err: unknown): string {
  if (typeof err === 'object' && err !== null && 'code' in err) {
    const cve = err as ConfigValidationError;
    const ln = cve.line ? `Line ${cve.line}: ` : '';
    const mapEn: Record<ConfigValidationError['code'], string> = {
      empty_config: 'Configuration is empty. Paste a WireGuard .conf file or choose a local file.',
      key_outside_section: 'Setting appears outside [Interface] or [Peer] section.',
      invalid_key: "Key must be a valid 44-character base64 WireGuard key ending with '='.",
      all_zero_key: 'All-zero keys are not valid cryptographic WireGuard keys.',
      invalid_cidr: 'Invalid IP/CIDR range (expected format like 10.2.0.2/32 or 0.0.0.0/0).',
      invalid_ip: 'Invalid DNS IP address.',
      invalid_endpoint: 'Endpoint must include both host and port (e.g., host:51820).',
      invalid_mtu: 'MTU must be a number between 576 and 65535.',
      invalid_port: 'Port / keepalive number is out of valid range.',
      missing_private_key: '[Interface] section is missing PrivateKey.',
      missing_address: '[Interface] section must include at least one tunnel Address.',
      missing_peer: 'Configuration must contain at least one [Peer] section.',
      peer_missing_public_key: '[Peer] section is missing PublicKey.',
      peer_missing_endpoint: '[Peer] section is missing Endpoint (host:port).',
      peer_missing_allowed_ips: '[Peer] section must define AllowedIPs.',
    };
    return `${ln}${mapEn[cve.code]}`;
  }
  return err instanceof Error ? err.message : String(err);
}

export function formatEngineError(code: EngineErrorCode, fallbackDetail: string): string {
  if (code === 'none') return fallbackDetail;
  const enMap: Record<Exclude<EngineErrorCode, 'none'>, string> = {
    invalid_config: 'The selected configuration is invalid or failed integrity verification.',
    endpoint_dns_failed:
      'Could not reach or resolve the VPN server (DNS blocked, hostname invalid, or no active internet connection).',
    adapter_create_failed: 'Failed creating or configuring the WireGuardNT adapter.',
    handshake_timeout:
      'Server did not complete the WireGuard handshake within 15 seconds (server offline, wrong key, or UDP port blocked).',
    network_config_failed: 'Failed applying tunnel IP address, route, DNS, or WFP firewall rules.',
    wire_guard_dll_missing: 'Official wireguard.dll was not found beside HoneyShieldService.',
    access_denied: 'Administrator / LocalSystem permission was denied.',
    internal_error: 'Internal service error occurred.',
  };
  const base = enMap[code];
  return fallbackDetail ? `${base} (${fallbackDetail})` : base;
}
