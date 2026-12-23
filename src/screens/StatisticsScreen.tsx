import { useState } from 'react';
import {
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  Clock,
  Download,
  RotateCcw,
  Terminal,
} from 'lucide-react';
import { getDictionary, type Locale } from '../i18n';
import { formatBytes, formatDuration, formatSpeed, formatTimeAgo } from '../lib/formatters';
import { exportUsageCsvFile, isTauriRuntime } from '../lib/tauriBridge';
import type { ThroughputSample, UiServiceProbe, UsageStatsSnapshot } from '../types/ipc';
import { LatencyChart, LossChart, SpeedChart } from '../components/SpeedChart';

interface StatisticsScreenProps {
  locale: Locale;
  probe: UiServiceProbe | null;
  samples: ThroughputSample[];
  usageStats: UsageStatsSnapshot;
  nowUnix: number;
  onResetStats: () => Promise<void>;
}

export function StatisticsScreen({
  locale,
  probe,
  samples,
  usageStats,
  nowUnix,
  onResetStats,
}: StatisticsScreenProps) {
  const t = getDictionary(locale);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [statusErr, setStatusErr] = useState<string | null>(null);

  const st = probe?.status;
  const rx = st?.rxBytes ?? 0;
  const tx = st?.txBytes ?? 0;
  const handshakeAgo = formatTimeAgo(st?.lastHandshakeUnix ?? null, nowUnix);
  const logs = probe?.logs ?? [];
  const events = [...usageStats.stabilityEvents].reverse();

  const handleExportCsv = async () => {
    setStatusMsg(null);
    setStatusErr(null);
    try {
      const dest = await exportUsageCsvFile(rx, tx);
      setStatusMsg(`${t.statistics.exportSuccessMsg} ${dest}`);
    } catch (err) {
      setStatusErr(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <section aria-labelledby="stats-heading" className="stack-md">
      <header className="page-header">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: '12px',
            flexWrap: 'wrap',
          }}
        >
          <div>
            <h1 id="stats-heading" className="page-title">
              {t.statistics.title}
            </h1>
            <p className="page-subtitle">{t.statistics.subtitle}</p>
          </div>
          <div className="btn-row">
            <button
              type="button"
              className="btn"
              disabled={!isTauriRuntime()}
              onClick={() => void handleExportCsv()}
            >
              <Download size={14} aria-hidden="true" />
              <span>{t.statistics.exportBtn}</span>
            </button>
            <button
              type="button"
              className="btn"
              onClick={() => {
                setStatusMsg(null);
                setStatusErr(null);
                void onResetStats();
              }}
            >
              <RotateCcw size={14} aria-hidden="true" />
              <span>{t.statistics.resetBtn}</span>
            </button>
          </div>
        </div>
      </header>

      {statusMsg && <div className="alert-ok">{statusMsg}</div>}
      {statusErr && (
        <div className="alert-error" role="alert">
          {statusErr}
        </div>
      )}

      {/* 3-Tier Traffic Summary */}
      <div className="card-grid">
        <article className="card">
          <h2 className="card-title">
            <ArrowDownLeft size={16} aria-hidden="true" />
            <span>{t.statistics.sessionScopeLabel}</span>
          </h2>
          <p className="metric-value">
            ↓ {formatBytes(rx)} · ↑ {formatBytes(tx)}
          </p>
          <p className="muted-text mono">
            ↓ {formatSpeed(st?.rxBps ?? 0)} · ↑ {formatSpeed(st?.txBps ?? 0)}
          </p>
        </article>

        <article className="card">
          <h2 className="card-title">
            <ArrowUpRight size={16} aria-hidden="true" />
            <span>
              {t.statistics.todayScopeLabel} ({usageStats.todayDate})
            </span>
          </h2>
          <p className="metric-value">
            ↓ {formatBytes(usageStats.todayRxBytes)} · ↑ {formatBytes(usageStats.todayTxBytes)}
          </p>
          <p className="muted-text mono">
            {t.statistics.handshakeLabel}: {handshakeAgo ?? t.statistics.noHandshake}
          </p>
        </article>

        <article className="card">
          <h2 className="card-title">
            <Clock size={16} aria-hidden="true" />
            <span>{t.statistics.totalScopeLabel}</span>
          </h2>
          <p className="metric-value">
            ↓ {formatBytes(usageStats.totalRxBytes)} · ↑ {formatBytes(usageStats.totalTxBytes)}
          </p>
          <p className="muted-text mono">
            {t.statistics.sessionsCountLabel}: {usageStats.totalSessions} ·{' '}
            {t.statistics.connectedTimeLabel}:{' '}
            {formatDuration(
              0,
              usageStats.totalConnectedSecs +
                (st?.state === 'connected' && st.connectedSinceUnix
                  ? Math.max(0, nowUnix - st.connectedSinceUnix)
                  : 0),
            )}
          </p>
        </article>
      </div>

      {/* Throughput & Latency/Loss Charts */}
      <article className="card">
        <h2 className="card-title">{t.dashboard.throughputTitle}</h2>
        <SpeedChart samples={samples} ariaLabel={t.dashboard.throughputTitle} />
      </article>

      <div className="card-grid">
        <article className="card">
          <h2 className="card-title">
            <Activity size={15} aria-hidden="true" />
            <span>{t.statistics.latencyChartTitle}</span>
          </h2>
          <LatencyChart
            samples={usageStats.latencyHistory}
            ariaLabel={t.statistics.latencyChartTitle}
          />
          <p className="muted-text mono" style={{ marginTop: '6px' }}>
            {t.dashboard.pingLabel}:{' '}
            {st?.tunnelPingMs != null ? `${st.tunnelPingMs} ms` : t.common.none} ·{' '}
            {t.dashboard.jitterLabel}:{' '}
            {st?.tunnelJitterMs != null ? `${st.tunnelJitterMs} ms` : t.common.none}
          </p>
        </article>

        <article className="card">
          <h2 className="card-title">
            <Activity size={15} aria-hidden="true" />
            <span>{t.statistics.lossChartTitle}</span>
          </h2>
          <LossChart
            samples={usageStats.latencyHistory}
            ariaLabel={t.statistics.lossChartTitle}
          />
          <p className="muted-text mono" style={{ marginTop: '6px' }}>
            {t.dashboard.lossLabel}:{' '}
            {st?.tunnelLossPct != null ? `${st.tunnelLossPct}%` : '0%'} ·{' '}
            {t.statistics.adapterLuidLabel}: {st?.adapterLuid ?? t.common.none}
          </p>
        </article>
      </div>

      {/* Connection Stability Event Log */}
      <article className="card stack-md">
        <h2 className="card-title" style={{ marginBottom: 0 }}>
          <Activity size={16} aria-hidden="true" />
          <span>{t.statistics.stabilityTitle}</span>
        </h2>

        {events.length === 0 ? (
          <p className="muted-text">{t.statistics.stabilityEmpty}</p>
        ) : (
          <div className="table-wrap">
            <table className="stability-table">
              <thead>
                <tr>
                  <th>{t.statistics.stabilityColTime}</th>
                  <th>{t.statistics.stabilityColEvent}</th>
                  <th>{t.statistics.stabilityColProfile}</th>
                  <th>{t.statistics.stabilityColReason}</th>
                  <th>{t.statistics.stabilityColDuration}</th>
                </tr>
              </thead>
              <tbody>
                {events.slice(0, 40).map((ev, i) => (
                  <tr key={i}>
                    <td className="mono">
                      {new Date(ev.timestampUnix * 1000).toLocaleTimeString()}
                    </td>
                    <td>
                      <span className="chip">{ev.kind}</span>
                    </td>
                    <td>{ev.profileName}</td>
                    <td>{ev.reason}</td>
                    <td className="mono">
                      {ev.durationSecs != null ? `${ev.durationSecs}s` : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </article>

      <article className="card">
        <h2 className="card-title">
          <Terminal size={16} aria-hidden="true" />
          <span>{t.statistics.logsTitle}</span>
        </h2>
        {logs.length === 0 ? (
          <p className="muted-text">{t.statistics.logsEmpty}</p>
        ) : (
          <div className="log-box">
            {logs.map((l, idx) => (
              <div key={idx}>
                [{l.level}] {l.message}
              </div>
            ))}
          </div>
        )}
      </article>
    </section>
  );
}
