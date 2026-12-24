import { describe, expect, it, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import App from '../App';
import { ProtectionScreen } from '../screens/ProtectionScreen';
import { ServersScreen } from '../screens/ServersScreen';
import { StatisticsScreen } from '../screens/StatisticsScreen';
import { en } from '../i18n/en';
import { formatConfigError } from '../i18n/errors';
import { formatElapsedSeconds } from '../lib/formatters';
import { EMPTY_DNS_FILTER_STATE, EMPTY_USAGE_STATS } from '../lib/tauriBridge';
import type { ProfileMetadata } from '../types/ipc';

function collectStrings(obj: Record<string, unknown>, prefix = ''): [string, string][] {
  return Object.entries(obj).flatMap(([k, v]) => {
    const path = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object') {
      return collectStrings(v as Record<string, unknown>, path);
    }
    expect(typeof v).toBe('string');
    expect((v as string).trim().length).toBeGreaterThan(0);
    return [[path, v as string]];
  });
}

describe('International English dictionary & formatters', () => {
  it('ships English-only non-empty strings with zero Bangla Unicode characters', () => {
    const entries = collectStrings(en);
    expect(entries.length).toBeGreaterThan(100);
    for (const [k, val] of entries) {
      expect(val, `Unexpected Bangla character in ${k}`).not.toMatch(/[\u0980-\u09FF]/);
    }
  });

  it('maps ConfigValidationError codes cleanly to English messages', () => {
    const err = { code: 'all_zero_key' as const, line: 2, message: 'raw' };
    expect(formatConfigError(err)).toContain('Line 2:');
  });

  it('formats cumulative elapsed seconds accurately across sessions', () => {
    expect(formatElapsedSeconds(0)).toBe('00:00:00');
    expect(formatElapsedSeconds(65)).toBe('00:01:05');
    expect(formatElapsedSeconds(3665)).toBe('01:01:05');
  });
});

describe('HoneyShield App Prompt 7 UI', () => {
  beforeEach(() => {
    localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    document.documentElement.removeAttribute('data-reduced-motion');
    document.documentElement.removeAttribute('data-text-scale');
  });

  it('navigates across all 9 screens and supports 2-step onboarding without language switcher', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    // Language switcher removed; English only
    expect(screen.queryByRole('group', { name: /language/i })).not.toBeInTheDocument();
    expect(document.documentElement.lang).toBe('en');

    // Onboarding 2-step flow
    expect(screen.getByText(en.onboarding.step1Title)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: en.onboarding.step2NextBtn }));
    expect(screen.getByText(en.onboarding.step2Title)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: en.onboarding.step2FinishBtn }));
    expect(screen.queryByText(en.onboarding.step2Title)).not.toBeInTheDocument();

    const connectBtn = screen.getByRole('button', { name: en.dashboard.connectBtn });
    expect(connectBtn).toBeDisabled();

    fireEvent.click(
      within(screen.getByRole('navigation')).getByRole('button', { name: new RegExp(en.nav.servers) }),
    );
    expect(await screen.findByRole('heading', { name: en.servers.title })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: new RegExp(en.nav.statistics) }));
    expect(await screen.findByRole('heading', { name: en.statistics.title })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: new RegExp(en.nav.protection) }));
    expect(await screen.findByRole('heading', { name: en.protection.title })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: new RegExp(en.nav.settings) }));
    expect(await screen.findByRole('heading', { name: en.settings.title })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: new RegExp(en.nav.diagnostics) }));
    expect(await screen.findByRole('heading', { name: en.diagnostics.title })).toBeInTheDocument();

    fireEvent.keyDown(window, { key: '7', ctrlKey: true });
    expect(await screen.findByRole('heading', { name: en.help.title })).toBeInTheDocument();

    fireEvent.keyDown(window, { key: '9', ctrlKey: true });
    expect(await screen.findByRole('heading', { name: en.trust.title })).toBeInTheDocument();
  });

  it('switches theme, text scale (100/115/130%), and reduced motion', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    fireEvent.click(
      within(screen.getByRole('navigation')).getByRole('button', {
        name: new RegExp(en.nav.settings),
      }),
    );
    expect(await screen.findByRole('heading', { name: en.settings.title })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: en.settings.themeDark }));
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');

    fireEvent.click(screen.getByRole('button', { name: '115%' }));
    expect(document.documentElement.getAttribute('data-text-scale')).toBe('115');

    fireEvent.click(screen.getByRole('button', { name: en.settings.motionReduced }));
    expect(document.documentElement.getAttribute('data-reduced-motion')).toBe('true');

    expect(screen.getByText(en.settings.updatesBody)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: en.settings.deleteAllConfigsBtn })).toBeInTheDocument();
  });

  it('renders Privacy, Security + Tamper Detection, and About tabs on TrustScreen', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    fireEvent.keyDown(window, { key: '9', ctrlKey: true });
    expect(await screen.findByText(en.trust.privacyZeroItems)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: en.trust.tabSecurity }));
    expect(screen.getByText(en.trust.securityLimitsItems)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: en.trust.tamperCheckBtn })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: en.trust.tabAbout }));
    expect(screen.getByText(en.trust.aboutTrademarkBody)).toBeInTheDocument();
    expect(screen.getByText('Personal Offline Installer (Zero Auto-Updaters)')).toBeInTheDocument();
  });

  it('validates synthetic config and displays plain-language error on bad key in Paste tab', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    fireEvent.click(
      within(screen.getByRole('navigation')).getByRole('button', { name: new RegExp(en.nav.servers) }),
    );
    fireEvent.click(await screen.findByRole('tab', { name: en.servers.tabPaste }));
    fireEvent.click(screen.getByRole('button', { name: en.servers.sampleValidBtn }));
    await waitFor(() => {
      expect(screen.getByText('[redacted]:51820')).toBeInTheDocument();
    });

    const textarea = screen.getByLabelText(en.servers.textareaLabel);
    fireEvent.change(textarea, { target: { value: '[Interface]\nPrivateKey = badkey' } });
    fireEvent.click(screen.getByRole('button', { name: en.servers.validateOnlyBtn }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Line 2:');
    });
  });

  it('renders Protection controls, Security Presets, Wi-Fi Guard, and Diagnostics leak check suite', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    fireEvent.click(
      within(screen.getByRole('navigation')).getByRole('button', {
        name: new RegExp(en.nav.protection),
      }),
    );
    expect(await screen.findByRole('button', { name: en.protection.modeStrict })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: en.protection.emergencyBtn })).toBeInTheDocument();
    expect(screen.getByText(en.protection.presetEverydayTitle)).toBeInTheDocument();

    const wifiGroup = screen.getByRole('group', { name: en.protection.wifiAutoUnknown });
    expect(within(wifiGroup).getByRole('button', { name: en.common.no })).toHaveAttribute(
      'aria-pressed',
      'true',
    );

    fireEvent.click(
      within(screen.getByRole('navigation')).getByRole('button', {
        name: new RegExp(en.nav.diagnostics),
      }),
    );
    fireEvent.click(await screen.findByRole('button', { name: en.diagnostics.runLeakBtn }));
    await waitFor(() => {
      expect(screen.getByText(en.diagnostics.checkWebRtc)).toBeInTheDocument();
    });
  });

  it('shows real location/protocol/API-load and SHA-256 verification badges without fabricating load', () => {
    const mockProfiles: ProfileMetadata[] = [
      {
        id: 'p1',
        name: 'NoLoadNode',
        favorite: false,
        createdUnix: 1700000000,
        lastConnectedUnix: null,
        lastSuccessUnix: null,
        lastPingMs: 48,
        lastJitterMs: 4,
        lastLossPct: 0,
        lastProbedUnix: 1700000010,
        country: null,
        city: null,
        protocol: 'WireGuardNT',
        loadPct: null,
        mtuOverride: null,
        keepaliveOverride: null,
        configSha256: 'abc123',
        summary: {
          hasPrivateKey: true,
          addressCount: 1,
          addresses: ['10.2.0.2/32'],
          dnsCount: 1,
          mtu: 1420,
          listenPort: null,
          peers: [
            {
              hasPublicKey: true,
              hasPresharedKey: false,
              endpointRedacted: '[redacted]:51820',
              allowedIps: ['0.0.0.0/0'],
              persistentKeepalive: 25,
            },
          ],
        },
      },
      {
        id: 'p2',
        name: 'ApiLoadNode',
        favorite: true,
        createdUnix: 1700000000,
        lastConnectedUnix: 1700000050,
        lastSuccessUnix: 1700000050,
        lastPingMs: 18,
        lastJitterMs: 2,
        lastLossPct: 0,
        lastProbedUnix: 1700000050,
        country: 'United States',
        city: 'Dallas',
        protocol: 'WireGuardNT',
        loadPct: 37,
        mtuOverride: 1380,
        keepaliveOverride: 15,
        summary: {
          hasPrivateKey: true,
          addressCount: 1,
          addresses: ['10.2.0.3/32'],
          dnsCount: 1,
          mtu: 1420,
          listenPort: null,
          peers: [
            {
              hasPublicKey: true,
              hasPresharedKey: false,
              endpointRedacted: '[redacted]:51820',
              allowedIps: ['0.0.0.0/0'],
              persistentKeepalive: 25,
            },
          ],
        },
      },
    ];

    render(
      <ServersScreen
        profiles={mockProfiles}
        selectedProfileId="p1"
        serviceReachable={false}
        isConnected={false}
        onProfilesChanged={async () => {}}
        onConnectProfile={() => {}}
        onSmartConnect={() => {}}
        smartScores={[]}
      />,
    );

    expect(screen.getByText('Dallas, United States')).toBeInTheDocument();
    expect(screen.getByText('SHA-256 Verified')).toBeInTheDocument();
    expect(screen.getByText(en.servers.locationUnspecified)).toBeInTheDocument();
    expect(screen.getByText(`${en.servers.loadApiLabel}: 37%`)).toBeInTheDocument();
    expect(screen.getAllByText(new RegExp(`^${en.servers.loadApiLabel}:`)).length).toBe(1);
  });

  it('renders accumulated cumulative connected duration and stability events in StatisticsScreen', () => {
    const { container } = render(
      <StatisticsScreen
        probe={null}
        samples={[{ rxBps: 1000, txBps: 500 }, { rxBps: 2500, txBps: 900 }]}
        usageStats={{
          ...EMPTY_USAGE_STATS,
          todayRxBytes: 4096,
          todayTxBytes: 2048,
          totalRxBytes: 8192,
          totalTxBytes: 4096,
          totalSessions: 3,
          totalConnectedSecs: 3665,
          lastSessionTickUnix: 1700000018,
          latencyHistory: [
            { timestampUnix: 1700000000, pingMs: 24, jitterMs: 3, lossPct: 0 },
            { timestampUnix: 1700000010, pingMs: 29, jitterMs: 4, lossPct: 0 },
          ],
          stabilityEvents: [
            {
              timestampUnix: 1700000010,
              kind: 'reconnected',
              profileName: 'ApiLoadNode',
              reason: 'Handshake restored after NIC reset',
              durationSecs: 45,
            },
          ],
        }}
        nowUnix={1700000020}
        onResetStats={async () => {}}
      />,
    );

    expect(screen.getByText('ApiLoadNode')).toBeInTheDocument();
    expect(screen.getByText(/01:01:05/)).toBeInTheDocument();
    expect(screen.getByRole('img', { name: en.statistics.latencyChartTitle })).toBeInTheDocument();
    expect(container.querySelectorAll('polyline').length).toBeGreaterThanOrEqual(2);
  });

  it('renders Split Tunneling (Ctrl+8), DNS Filtering, and Knowledge Base guides in Help (Ctrl+7)', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    fireEvent.keyDown(window, { key: '8', ctrlKey: true });
    expect(await screen.findByRole('heading', { name: en.split.title })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: en.split.gamePresetBtn })).toBeInTheDocument();

    fireEvent.keyDown(window, { key: '7', ctrlKey: true });
    expect(await screen.findByRole('heading', { name: en.help.selfHostTitle })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: en.help.leakGuideTitle })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: en.help.webrtcGuideTitle })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: en.help.bankingTitle })).toBeInTheDocument();
  });

  it('surfaces explicit DNS filter bind failure alert separately from normal fail-open', () => {
    render(
      <ProtectionScreen
        probe={null}
        policy={{
          killSwitch: 'off',
          allowLan: false,
          dnsMode: 'from_config',
          customDns: [],
          dohTemplate: null,
          dotHostname: null,
          ipv6Mode: 'tunnel_or_block',
        }}
        onApplyPolicy={async () => {}}
        onApplyPreset={async () => {}}
        onEmergencyRestore={async () => null}
        policyBusy={false}
        policyError={null}
        policySuccess={null}
        restoreReport={null}
        wifiStatus={null}
        wifiPolicy={{
          trustedSsids: [],
          autoConnectUnknown: false,
          autoConnectUnsecured: false,
          warnUnsecured: true,
          notifyNetworkChanges: false,
        }}
        onUpdateWifiPolicy={async () => {}}
        onTrustWifiSsid={async () => {}}
        onRemoveTrustedSsid={async () => {}}
        dnsFilterState={{
          ...EMPTY_DNS_FILTER_STATE,
          failOpenActive: true,
          failOpenReason: 'DNS filter could not bind 127.0.0.53:53: Address already in use.',
          bindError: 'DNS filter could not bind 127.0.0.53:53: Address already in use.',
        }}
        onUpdateDnsFilterPolicy={async () => {}}
        onRefreshDnsFeeds={async () => {}}
        onImportBlocklistSource={async () => {}}
        onClearDnsFilterLog={async () => {}}
        onResetDnsFilterStats={async () => {}}
        onResetDnsFailOpen={async () => {}}
      />,
    );

    expect(screen.getByText(en.dnsFilter.statusBindFailed)).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('Address already in use');
    expect(screen.getByRole('button', { name: en.dnsFilter.rebindBtn })).toBeInTheDocument();
  });
});
