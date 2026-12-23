import { describe, expect, it, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import App from '../App';
import { ServersScreen } from '../screens/ServersScreen';
import { StatisticsScreen } from '../screens/StatisticsScreen';
import { en } from '../i18n/en';
import { bn } from '../i18n/bn';
import { formatConfigError } from '../i18n/errors';
import { EMPTY_USAGE_STATS } from '../lib/tauriBridge';
import type { ProfileMetadata } from '../types/ipc';

function collectKeys(obj: Record<string, unknown>, prefix = ''): string[] {
  return Object.entries(obj).flatMap(([k, v]) => {
    const path = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object') {
      return collectKeys(v as Record<string, unknown>, path);
    }
    expect(typeof v).toBe('string');
    expect((v as string).trim().length).toBeGreaterThan(0);
    return [path];
  });
}

describe('i18n parity & localized error mapping', () => {
  it('has identical non-empty keys in English and Bangla dictionaries', () => {
    const enKeys = collectKeys(en).sort();
    const bnKeys = collectKeys(bn).sort();
    expect(bnKeys).toEqual(enKeys);
  });

  it('maps ConfigValidationError codes to plain English and Bangla messages', () => {
    const err = { code: 'all_zero_key' as const, line: 2, message: 'raw' };
    expect(formatConfigError(err, 'en')).toContain('Line 2:');
    expect(formatConfigError(err, 'bn')).toContain('লাইন 2:');
  });
});

describe('HoneyShield App Prompt 3 UI', () => {
  beforeEach(() => {
    localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    document.documentElement.removeAttribute('data-reduced-motion');
  });

  it('navigates across all 7 screens and keeps Connect disabled when service offline', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    const connectBtn = screen.getByRole('button', { name: en.dashboard.connectBtn });
    expect(connectBtn).toBeDisabled();

    fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: new RegExp(en.nav.servers) }));
    expect(screen.getByRole('heading', { name: en.servers.title })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: new RegExp(en.nav.statistics) }));
    expect(screen.getByRole('heading', { name: en.statistics.title })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: new RegExp(en.nav.protection) }));
    expect(screen.getByRole('heading', { name: en.protection.title })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: new RegExp(en.nav.settings) }));
    expect(screen.getByRole('heading', { name: en.settings.title })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: new RegExp(en.nav.diagnostics) }));
    expect(screen.getByRole('heading', { name: en.diagnostics.title })).toBeInTheDocument();

    fireEvent.keyDown(window, { key: '7', ctrlKey: true });
    expect(screen.getByRole('heading', { name: en.help.title })).toBeInTheDocument();
  });

  it('switches theme, language (EN/BN), and reduced motion', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'বাংলা' }));
    expect(screen.getByRole('heading', { name: bn.dashboard.title })).toBeInTheDocument();
    expect(document.documentElement.lang).toBe('bn');

    fireEvent.click(screen.getByRole('button', { name: new RegExp(bn.nav.settings) }));
    fireEvent.click(screen.getByRole('button', { name: bn.settings.themeDark }));
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');

    fireEvent.click(screen.getByRole('button', { name: bn.settings.motionReduced }));
    expect(document.documentElement.getAttribute('data-reduced-motion')).toBe('true');
  });

  it('validates synthetic config and displays plain-language error on bad key in Paste tab', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: new RegExp(en.nav.servers) }));
    fireEvent.click(screen.getByRole('tab', { name: en.servers.tabPaste }));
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

  it('renders Prompt 4 Protection controls, Emergency Restore, and Diagnostics leak check suite', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: new RegExp(en.nav.protection) }));
    expect(screen.getByRole('button', { name: en.protection.modeStrict })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: en.protection.emergencyBtn })).toBeInTheDocument();
    expect(screen.getByText(en.protection.webrtcBody)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: en.protection.dnsModeDoH }));
    expect(screen.getByLabelText(en.protection.dnsModeDoH)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: en.protection.modeStrict }));
    expect(screen.getByRole('button', { name: en.protection.modeStrict })).toHaveAttribute('aria-pressed', 'true');

    fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: new RegExp(en.nav.diagnostics) }));
    const leakBtn = screen.getByRole('button', { name: en.diagnostics.runLeakBtn });
    fireEvent.click(leakBtn);
    await waitFor(() => {
      expect(screen.getByText(en.diagnostics.checkWebRtc)).toBeInTheDocument();
    });
  });

  it('renders Prompt 5 Security Presets, Wi-Fi Guard, Statistics, and Settings Footprint', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: new RegExp(en.nav.protection) }));
    expect(screen.getByText(en.protection.presetEverydayTitle)).toBeInTheDocument();
    expect(screen.getByText(en.protection.presetTravelTitle)).toBeInTheDocument();
    expect(screen.getByText(en.protection.presetLockdownTitle)).toBeInTheDocument();
    expect(screen.getByText(en.protection.wifiTitle)).toBeInTheDocument();

    // Wi-Fi auto-connect must be opt-in (default No)
    const wifiGroup = screen.getByRole('group', { name: en.protection.wifiAutoUnknown });
    expect(within(wifiGroup).getByRole('button', { name: en.common.no })).toHaveAttribute(
      'aria-pressed',
      'true',
    );

    fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: new RegExp(en.nav.statistics) }));
    expect(screen.getByText(en.statistics.sessionScopeLabel)).toBeInTheDocument();
    expect(screen.getByText(new RegExp(en.statistics.todayScopeLabel))).toBeInTheDocument();
    expect(screen.getByText(en.statistics.totalScopeLabel)).toBeInTheDocument();
    expect(screen.getByText(en.statistics.latencyChartTitle)).toBeInTheDocument();
    expect(screen.getByText(en.statistics.lossChartTitle)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: en.statistics.stabilityTitle })).toBeInTheDocument();

    fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: new RegExp(en.nav.settings) }));
    expect(screen.getByRole('heading', { name: en.settings.startupSection })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: en.settings.perfTitle })).toBeInTheDocument();
    expect(screen.getByText(en.settings.perfStartupLabel)).toBeInTheDocument();
  });

  it('shows real location/protocol/API-load rules in ServersScreen without fabricating load', () => {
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
        locale="en"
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
    expect(screen.getByText(en.servers.locationUnspecified)).toBeInTheDocument();
    expect(screen.getByText(`${en.servers.loadApiLabel}: 37%`)).toBeInTheDocument();
    // Only ApiLoadNode has real loadPct; NoLoadNode must not fabricate one
    expect(screen.getAllByText(new RegExp(`^${en.servers.loadApiLabel}:`)).length).toBe(1);

    fireEvent.click(screen.getByRole('button', { name: en.servers.filterLowestPing }));
    const editButtons = screen.getAllByRole('button', { name: en.servers.editBtn });
    fireEvent.click(editButtons[0]);
    expect(screen.getByText(en.servers.keepaliveGuide)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: en.servers.autoProbeMtuBtn })).toBeInTheDocument();
  });

  it('renders stability events and measured latency/loss series in StatisticsScreen', () => {
    const { container } = render(
      <StatisticsScreen
        locale="en"
        probe={null}
        samples={[{ rxBps: 1000, txBps: 500 }, { rxBps: 2500, txBps: 900 }]}
        usageStats={{
          ...EMPTY_USAGE_STATS,
          todayRxBytes: 4096,
          todayTxBytes: 2048,
          totalRxBytes: 8192,
          totalTxBytes: 4096,
          totalSessions: 3,
          totalConnectedSecs: 120,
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
    expect(screen.getByText('Handshake restored after NIC reset')).toBeInTheDocument();
    expect(screen.getByRole('img', { name: en.statistics.latencyChartTitle })).toBeInTheDocument();
    expect(container.querySelectorAll('polyline').length).toBeGreaterThanOrEqual(2);
  });

  it('renders Prompt 6 Split Tunneling (Ctrl+8), DNS Filtering (off by default), and Help banking guidance', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    // Navigate via Ctrl+8 to Split Tunneling
    fireEvent.keyDown(window, { key: '8', ctrlKey: true });
    expect(screen.getByRole('heading', { name: en.split.title })).toBeInTheDocument();
    expect(screen.getByText(en.split.limitTitle)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: en.split.gamePresetBtn })).toBeInTheDocument();

    // Add manual .exe rule + custom route rule
    fireEvent.change(screen.getByLabelText(en.split.exePlaceholder), {
      target: { value: 'C:\\Windows\\System32\\curl.exe' },
    });
    const addButtons = screen.getAllByRole('button', { name: en.split.addAppBtn });
    fireEvent.click(addButtons[addButtons.length - 1]);
    expect(screen.getByText('C:\\Windows\\System32\\curl.exe')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(en.split.routeTargetPlaceholder), {
      target: { value: 'mybank.example.com' },
    });
    fireEvent.click(screen.getByRole('button', { name: en.split.addRouteBtn }));
    expect(screen.getByText('mybank.example.com')).toBeInTheDocument();

    // Verify DNS Filtering on Protection is optional & OFF by default
    fireEvent.click(
      within(screen.getByRole('navigation')).getByRole('button', {
        name: new RegExp(en.nav.protection),
      }),
    );
    expect(screen.getByText(en.dnsFilter.title)).toBeInTheDocument();
    const dnsGroup = screen.getByRole('group', { name: en.dnsFilter.enabledLabel });
    expect(within(dnsGroup).getByRole('button', { name: en.common.no })).toHaveAttribute(
      'aria-pressed',
      'true',
    );
    expect(screen.getByText(en.dnsFilter.statusOff)).toBeInTheDocument();

    // Verify banking/work SSO breakage guidance in Help
    fireEvent.keyDown(window, { key: '7', ctrlKey: true });
    expect(screen.getByRole('heading', { name: en.help.bankingTitle })).toBeInTheDocument();
  });
});
