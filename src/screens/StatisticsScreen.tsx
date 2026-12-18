import { ArrowDownLeft, ArrowUpRight, Clock, Terminal } from 'lucide-react';
import { getDictionary, type Locale } from '../i18n';
import { formatBytes, formatSpeed, formatTimeAgo } from '../lib/formatters';
import type { ThroughputSample, UiServiceProbe } from '../types/ipc';
import { SpeedChart } from '../components/SpeedChart';

interface StatisticsScreenProps {
  locale: Locale;
  probe: UiServiceProbe | null;
  samples: ThroughputSample[];
  nowUnix: number;
}

export function StatisticsScreen({ locale, probe, samples, nowUnix }: StatisticsScreenProps) {
  const t = getDictionary(locale);
  const st = probe?.status;
  const rx = st?.rxBytes ?? 0;
  const tx = st?.txBytes ?? 0;
  const handshakeAgo = formatTimeAgo(st?.lastHandshakeUnix ?? null, nowUnix);
  const logs = probe?.logs ?? [];

  return (
    <section aria-labelledby="stats-heading" className="stack-md">
      <header className="page-header">
        <h1 id="stats-heading" className="page-title">
          {t.statistics.title}
        </h1>
        <p className="page-subtitle">{t.statistics.subtitle}</p>
      </header>

      <div className="card-grid">
        <article className="card">
          <h2 className="card-title">
            <ArrowDownLeft size={16} aria-hidden="true" />
            <span>{t.statistics.rxLabel}</span>
          </h2>
          <p className="metric-value">{formatBytes(rx)}</p>
          <p className="muted-text mono">{formatSpeed(st?.rxBps ?? 0)}</p>
        </article>

        <article className="card">
          <h2 className="card-title">
            <ArrowUpRight size={16} aria-hidden="true" />
            <span>{t.statistics.txLabel}</span>
          </h2>
          <p className="metric-value">{formatBytes(tx)}</p>
          <p className="muted-text mono">{formatSpeed(st?.txBps ?? 0)}</p>
        </article>

        <article className="card">
          <h2 className="card-title">
            <Clock size={16} aria-hidden="true" />
            <span>{t.statistics.handshakeLabel}</span>
          </h2>
          <p className="metric-value" style={{ fontSize: '18px' }}>
            {handshakeAgo ?? t.statistics.noHandshake}
          </p>
          <p className="muted-text mono">
            {t.statistics.adapterLuidLabel}: {st?.adapterLuid ?? t.common.none}
          </p>
        </article>
      </div>

      <article className="card">
        <h2 className="card-title">{t.dashboard.throughputTitle}</h2>
        <SpeedChart samples={samples} ariaLabel={t.dashboard.throughputTitle} />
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
