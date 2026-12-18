import type { WebRtcCheckResult } from '../types/ipc';

const PRIVATE_OR_LOCAL_IP =
  /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3}|fe80:)/i;

/**
 * Probes local RTCPeerConnection host ICE candidates inside the browser/WebView without
 * contacting external STUN servers unless explicitly configured, explaining browser exposure truthfully.
 */
export async function runLocalWebRtcExposureCheck(): Promise<WebRtcCheckResult> {
  if (typeof RTCPeerConnection !== 'function') {
    return {
      supported: false,
      status: 'info',
      localCandidatesCount: 0,
      mdnsHidden: true,
      rawIpExposed: false,
      summary: 'RTCPeerConnection unavailable in this runtime',
      detail:
        'Browser/WebView WebRTC API is not exposed here. External browsers on Windows can still enumerate ICE candidates unless hardened separately.',
    };
  }

  return new Promise<WebRtcCheckResult>((resolve) => {
    let settled = false;
    let count = 0;
    let mdns = false;
    let rawIp = false;
    const pc = new RTCPeerConnection({ iceServers: [] });

    const finish = () => {
      if (settled) return;
      settled = true;
      try {
        pc.close();
      } catch {
        // ignore close errors
      }
      if (rawIp) {
        resolve({
          supported: true,
          status: 'warn',
          localCandidatesCount: count,
          mdnsHidden: mdns,
          rawIpExposed: true,
          summary: `${count} ICE host candidate(s) exposed a local interface address`,
          detail:
            'Browser WebRTC exposed a local/private interface IP candidate. System WFP prevents ISP STUN/UDP leaks, but desktop VPNs alone cannot mask local ICE candidates inside Chrome/Firefox.',
        });
      } else if (mdns) {
        resolve({
          supported: true,
          status: 'pass',
          localCandidatesCount: count,
          mdnsHidden: true,
          rawIpExposed: false,
          summary: `Local LAN IPs masked behind mDNS (.local) (${count} candidate)`,
          detail:
            'Browser masked host IPs with mDNS .local aliases. External STUN UDP traffic routes inside the tunnel while Kill Switch / full-tunnel WFP is active.',
        });
      } else {
        resolve({
          supported: true,
          status: 'info',
          localCandidatesCount: count,
          mdnsHidden: true,
          rawIpExposed: false,
          summary: 'No raw local ICE IP candidates surfaced',
          detail:
            'No local interface IP was exposed in this check. Check browser WebRTC settings in Chrome/Edge/Firefox for full WebRTC control.',
        });
      }
    };

    try {
      pc.createDataChannel('hs-diag');
      pc.onicecandidate = (ev) => {
        if (!ev.candidate) {
          finish();
          return;
        }
        count += 1;
        const cand = ev.candidate.candidate || '';
        if (cand.includes('.local')) {
          mdns = true;
        }
        if (PRIVATE_OR_LOCAL_IP.test(cand)) {
          rawIp = true;
        }
      };
      void pc
        .createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch(() => finish());
      setTimeout(finish, 1200);
    } catch {
      finish();
    }
  });
}
