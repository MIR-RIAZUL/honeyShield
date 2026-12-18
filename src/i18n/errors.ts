import type { ConfigValidationError, EngineErrorCode } from '../types/ipc';
import type { Locale } from './index';

export function formatConfigError(err: unknown, locale: Locale): string {
  if (typeof err === 'object' && err !== null && 'code' in err) {
    const cve = err as ConfigValidationError;
    const ln = cve.line ? (locale === 'bn' ? `লাইন ${cve.line}: ` : `Line ${cve.line}: `) : '';
    const mapEn: Record<ConfigValidationError['code'], string> = {
      empty_config: 'Configuration is empty. Paste a WireGuard .conf file or load a file.',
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
    const mapBn: Record<ConfigValidationError['code'], string> = {
      empty_config: 'কনফিগারেশন খালি। একটি .conf ফাইল নির্বাচন করুন বা লেখা পেস্ট করুন।',
      key_outside_section: 'সেটিংটি [Interface] বা [Peer] সেকশনের বাইরে লেখা হয়েছে।',
      invalid_key: "কী অবশ্যই '=' দিয়ে শেষ হওয়া ৪৪-অক্ষরের বৈধ base64 ওয়্যারগার্ড কী হতে হবে।",
      all_zero_key: 'সব-শূন্য (all-zero) কী বৈধ ওয়্যারগার্ড কী নয়।',
      invalid_cidr: 'অবৈধ IP/CIDR বিন্যাস (উদাহরণ: 10.2.0.2/32 বা 0.0.0.0/0)।',
      invalid_ip: 'অবৈধ DNS IP ঠিকানা।',
      invalid_endpoint: 'এন্ডপয়েন্টে অবশ্যই হোস্ট এবং পোর্ট থাকতে হবে (যেমন host:51820)।',
      invalid_mtu: 'MTU অবশ্যই ৫৭৬ থেকে ৬৫৫৩৫-এর মধ্যে একটি সংখ্যা হতে হবে।',
      invalid_port: 'পোর্ট বা কিপঅ্যালাইভ সংখ্যাটি বৈধ সীমার বাইরে।',
      missing_private_key: '[Interface] অংশে PrivateKey নেই।',
      missing_address: '[Interface] অংশে অন্তত একটি টানেল Address থাকতে হবে।',
      missing_peer: 'কনফিগারেশনে অন্তত একটি [Peer] অংশ থাকতে হবে।',
      peer_missing_public_key: '[Peer] অংশে PublicKey নেই।',
      peer_missing_endpoint: '[Peer] অংশে Endpoint (host:port) নেই।',
      peer_missing_allowed_ips: '[Peer] অংশে AllowedIPs থাকতে হবে।',
    };
    return `${ln}${locale === 'bn' ? mapBn[cve.code] : mapEn[cve.code]}`;
  }
  return err instanceof Error ? err.message : String(err);
}

export function formatEngineError(
  code: EngineErrorCode,
  fallbackDetail: string,
  locale: Locale,
): string {
  if (code === 'none') return fallbackDetail;
  const enMap: Record<Exclude<EngineErrorCode, 'none'>, string> = {
    invalid_config: 'The selected configuration is invalid.',
    endpoint_dns_failed: 'Could not resolve the VPN server hostname.',
    adapter_create_failed: 'Failed creating or configuring the WireGuardNT adapter.',
    handshake_timeout:
      'Server did not complete the WireGuard handshake within 15 seconds (server unreachable or UDP port blocked).',
    network_config_failed: 'Failed applying tunnel IP address, route, DNS, or WFP rules.',
    wire_guard_dll_missing: 'Official wireguard.dll was not found beside HoneyShieldService.',
    access_denied: 'Administrator / LocalSystem permission was denied.',
    internal_error: 'Internal service error occurred.',
  };
  const bnMap: Record<Exclude<EngineErrorCode, 'none'>, string> = {
    invalid_config: 'নির্বাচিত কনফিগারেশনটি অবৈধ।',
    endpoint_dns_failed: 'VPN সার্ভারের ডোমেইন নাম সমাধান করা যায়নি।',
    adapter_create_failed: 'WireGuardNT অ্যাডাপ্টার তৈরি বা কনফিগার করা যায়নি।',
    handshake_timeout:
      '১৫ সেকেন্ডের মধ্যে সার্ভার ওয়্যারগার্ড হ্যান্ডশেক সম্পন্ন করেনি (সার্ভার বন্ধ বা UDP পোর্ট ব্লক)।',
    network_config_failed: 'টানেল IP, রাউট, DNS বা WFP নিয়ম প্রয়োগ করা যায়নি।',
    wire_guard_dll_missing: 'HoneyShieldService-এর পাশে wireguard.dll পাওয়া যায়নি।',
    access_denied: 'অ্যাডমিনিস্ট্রেটর / LocalSystem অনুমতি প্রত্যাখ্যাত হয়েছে।',
    internal_error: 'সার্ভিসে অভ্যন্তরীণ ত্রুটি ঘটেছে।',
  };
  const base = locale === 'bn' ? bnMap[code] : enMap[code];
  return fallbackDetail ? `${base} (${fallbackDetail})` : base;
}
