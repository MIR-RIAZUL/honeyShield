import {
  Activity,
  Globe,
  LifeBuoy,
  Power,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Zap,
} from 'lucide-react';
import { getDictionary, type Locale } from '../i18n';
import { formatEngineError } from '../i18n/errors';
import {
  formatBytes,
  formatDuration,
  formatSpeed,
  formatTimeAgo,
} from '../lib/formatters';
import { isTauriRuntime } from '../lib/tauriBridge';
import type {
  ProfileMetadata,
  PublicIpResult,
  ThroughputSample,
  UiServiceProbe,
} from '../types/ipc';
import { SpeedChart } from '../components/SpeedChart';
import { StatusPill } from '../components/StatusPill';

interface DashboardScreenProps {
  locale: Locale;
  probe: UiServiceProbe | null;
  probing: boolean;
  profiles: ProfileMetadata[];
  selectedProfileId: string;
  onSelectProfileId: (id: string) => void;
  onRefresh: () => void;
  onStartService: () => void;
  startingService: boolean;
  onConnect: (id: string) => void;
  onSmartConnect: () => void;
  onDisconnect: () => void;
  actionBusy: boolean;
  actionError: string | null;
  samples: ThroughputSample[];
  nowUnix: number;
  ipBefore: PublicIpResult | null;
  ipCurrent: PublicIpResult | null;
  checkingIp: boolean;
  ipError: string | null;
  onCheckPublicIp: () => void;
  onGoToServers: () => void;
  onEmergencyRestore: () => void;
}

export function DashboardScreen({
  locale,
  probe,
  probing,
  profiles,
  selectedProfileId,
  onSelectProfileId,
  onRefresh,
  onStartService,
  startingService,
  onConnect,
  onSmartConnect,
  onDisconnect,
  actionBusy,
  actionError,
  samples,
  nowUnix,
  ipBefore,
  ipCurrent,
  checkingIp,
  ipError,
  onCheckPublicIp,
  onGoToServers,
  onEmergencyRestore,
}: DashboardScreenProps) {
  const t = getDictionary(locale);
  const reachable = probe?.serviceReachable ?? false;
  const st = probe?.status ?? null;
  const state = st?.state ?? 'disconnected';

  const pill = (() => {
    switch (state) {
      case 'connected':
        return { tone: 'safe' as const, label: t.common.connected };
      case 'connecting':
        return { tone: 'warn' as const, label: t.common.connecting };
      case 'reconnecting':
        return { tone: 'warn' as const, label: t.common.reconnecting };
      case 'error':
        return { tone: 'danger' as const, label: t.common.errorState };
      default:
        return { tone: 'neutral' as const, label: t.common.notConnected };
    }
  })();

  const isActive = state === 'connected' || state === 'connecting' || state === 'reconnecting';
  const activeId = st?.activeProfileId ?? selectedProfileId;
  const activeProf = profiles.find((p) => p.id === activeId) ?? profiles[0] ?? null;
  const handshakeAgo = formatTimeAgo(st?.lastHandshakeUnix ?? null, nowUnix);

  return (
    <section aria-labelledby="dashboard-heading" className="stack-md">
      <header className="page-header">
        <h1 id="dashboard-heading" className="page-title">
          {t.dashboard.title}
        </h1>
        <p className="page-subtitle">{t.dashboard.subtitle}</p>
      </header>

      {!reachable && (
        <article className="warning-box stack-md">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
            <p style={{ margin: 0, fontSize: '13px' }}>{t.dashboard.serviceNeededNotice}</p>
            <button
              type="button"
              className="btn btn-primary"
              onClick={onStartService}
              disabled={startingService}
            >
              <ShieldAlert size={15} aria-hidden="true" />
              <span>{startingService ? t.common.checking : t.dashboard.startServiceBtn}</span>
            </button>
          </div>
        </article>
      )}

      <article className="card stack-md">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: '12px',
            flexWrap: 'wrap',
          }}
        >
          <h2 className="card-title" style={{ margin: 0 }}>
            <Power size={16} aria-hidden="true" />
            <span>{t.dashboard.statusCardTitle}</span>
          </h2>
          <StatusPill tone={pill.tone} label={pill.label} />
        </div>

        <p className="muted-text">
          {state === 'error' && st
            ? formatEngineError(st.errorCode, st.phaseNote || st.note, locale)
            : st?.phaseNote || st?.note || t.dashboard.noProfilesNotice}
        </p>

        {profiles.length > 0 ? (
          <div style={{ maxWidth: '420px' }}>
            <label htmlFor="dash-profile-select" className="field-label">
              {t.dashboard.selectedProfileLabel}
            </label>
            <select
              id="dash-profile-select"
              className="field-input"
              value={activeProf?.id ?? ''}
              disabled={isActive}
              onChange={(e) => onSelectProfileId(e.target.value)}
            >
              {profiles.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.favorite ? '★ ' : ''}
                  {p.name} ({p.summary.peers[0]?.endpointRedacted ?? 'peer'})
                </option>
              ))}
            </select>
          </div>
        ) : (
          <div>
            <button type="button" className="btn" onClick={onGoToServers}>
              {t.nav.servers}
            </button>
          </div>
        )}

        <div className="btn-row">
          <button
            type="button"
            className="btn btn-primary"
            disabled={!reachable || !activeProf || isActive || actionBusy}
            onClick={() => activeProf && onConnect(activeProf.id)}
          >
            <Power size={15} aria-hidden="true" />
            <span>{t.dashboard.connectBtn}</span>
          </button>

          <button
            type="button"
            className="btn"
            disabled={!reachable || profiles.length === 0 || isActive || actionBusy}
            onClick={onSmartConnect}
          >
            <Sparkles size={15} aria-hidden="true" />
            <span>{t.dashboard.smartConnectBtn}</span>
          </button>

          <button
            type="button"
            className="btn"
            disabled={!reachable || !isActive || actionBusy}
            onClick={onDisconnect}
          >
            <span>{t.dashboard.disconnectBtn}</span>
          </button>

          <button type="button" className="btn" onClick={onRefresh} disabled={probing}>
            <RefreshCw size={15} aria-hidden="true" />
            <span>{probing ? t.common.checking : t.common.refresh}</span>
          </button>

          {isTauriRuntime() && (st?.firewallArmed || st?.killSwitch !== 'off' || state === 'error') && (
            <button type="button" className="btn btn-danger" onClick={onEmergencyRestore}>
              <LifeBuoy size={15} aria-hidden="true" />
              <span>{t.dashboard.emergencyBtn}</span>
            </button>
          )}
        </div>

        <div className="btn-row" aria-label="Active leak guards">
          <StatusPill
            tone={st?.killSwitch && st.killSwitch !== 'off' ? 'safe' : 'neutral'}
            label={`${t.dashboard.protectionStripKillSwitch}: ${st?.killSwitch ?? 'off'}`}
          />
          <StatusPill
            tone={st?.firewallArmed ? 'safe' : 'neutral'}
            label={`${t.dashboard.protectionStripFirewall}: ${st?.firewallArmed ? t.common.yes : t.common.no}`}
          />
          <StatusPill
            tone={st?.dnsLeakGuardActive ? 'safe' : 'neutral'}
            label={`${t.dashboard.protectionStripDns}: ${st?.dnsLeakGuardActive ? t.common.yes : t.common.no}`}
          />
          <StatusPill
            tone={st?.ipv6Blocked ? 'safe' : 'neutral'}
            label={`${t.dashboard.protectionStripIpv6}: ${st?.ipv6Blocked ? 'Blocked' : st?.ipv6Mode ?? 'tunnel_or_block'}`}
          />
        </div>

        {actionError && (
          <div className="alert-error" role="alert">
            {actionError}
          </div>
        )}
      </article>

      <div className="card-grid">
        <article className="card">
          <h2 className="card-title">
            <Activity size={16} aria-hidden="true" />
            <span>{t.dashboard.throughputTitle}</span>
          </h2>
          <SpeedChart samples={samples} ariaLabel={t.dashboard.throughputTitle} />
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              gap: '12px',
              marginTop: '10px',
              flexWrap: 'wrap',
            }}
          >
            <div>
              <span className="muted-text">{t.dashboard.downloadSpeedLabel}</span>
              <div className="mono" style={{ fontWeight: 600 }}>
                {formatSpeed(st?.rxBps ?? 0)} ({formatBytes(st?.rxBytes ?? 0)})
              </div>
            </div>
            <div>
              <span className="muted-text">{t.dashboard.uploadSpeedLabel}</span>
              <div className="mono" style={{ fontWeight: 600 }}>
                {formatSpeed(st?.txBps ?? 0)} ({formatBytes(st?.txBytes ?? 0)})
              </div>
            </div>
          </div>
        </article>

        <article className="card">
          <h2 className="card-title">
            <Zap size={16} aria-hidden="true" />
            <span>{t.dashboard.healthTitle}</span>
          </h2>
          <dl className="kv-list">
            <dt>{t.dashboard.durationLabel}</dt>
            <dd className="mono">
              {state === 'connected' ? formatDuration(st?.connectedSinceUnix ?? null, nowUnix) : '00:00:00'}
            </dd>
            <dt>{t.dashboard.tunnelIpLabel}</dt>
            <dd className="mono">{st?.tunnelIp ?? t.common.none}</dd>
            <dt>{t.dashboard.endpointLabel}</dt>
            <dd className="mono">{st?.endpointRedacted ?? t.common.none}</dd>
            <dt>{t.dashboard.adapterLuidLabel}</dt>
            <dd className="mono">{st?.adapterLuid ?? t.common.none}</dd>
            <dt>{t.dashboard.handshakeLabel}</dt>
            <dd className="mono">{handshakeAgo ?? t.statistics.noHandshake}</dd>
            <dt>
              {t.dashboard.pingLabel} / {t.dashboard.jitterLabel} / {t.dashboard.lossLabel}
            </dt>
            <dd className="mono">
              {st?.tunnelPingMs != null ? `${st.tunnelPingMs} ms` : '—'} /{' '}
              {st?.tunnelJitterMs != null ? `${st.tunnelJitterMs} ms` : '—'} /{' '}
              {st?.tunnelLossPct != null ? `${st.tunnelLossPct}%` : '—'}
            </dd>
          </dl>
        </article>
      </div>

      <article className="card">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: '12px',
            flexWrap: 'wrap',
            marginBottom: '10px',
          }}
        >
          <div>
            <h2 className="card-title" style={{ marginBottom: '2px' }}>
              <Globe size={16} aria-hidden="true" />
              <span>{t.dashboard.publicIpTitle}</span>
            </h2>
            <p className="muted-text">{t.dashboard.publicIpHint}</p>
          </div>
          <button
            type="button"
            className="btn"
            onClick={onCheckPublicIp}
            disabled={checkingIp}
          >
            <Globe size={15} aria-hidden="true" />
            <span>{checkingIp ? t.common.checking : t.dashboard.checkIpBtn}</span>
          </button>
        </div>

        <dl className="kv-list">
          <dt>{t.dashboard.ipBeforeLabel}</dt>
          <dd className="mono">{ipBefore?.ip ?? t.common.unknown}</dd>
          <dt>{t.dashboard.ipCurrentLabel}</dt>
          <dd className="mono" style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
            <span>{ipCurrent?.ip ?? t.common.unknown}</span>
            {ipBefore && ipCurrent && (
              <StatusPill
                tone={ipBefore.ip !== ipCurrent.ip ? 'safe' : 'neutral'}
                label={ipBefore.ip !== ipCurrent.ip ? t.dashboard.ipChangedBadge : t.dashboard.ipUnchangedBadge}
              />
            )}
          </dd>
        </dl>

        {ipError && (
          <div className="alert-error" role="alert" style={{ marginTop: '10px' }}>
            {ipError}
          </div>
        )}
      </article>
    </section>
  );
}
