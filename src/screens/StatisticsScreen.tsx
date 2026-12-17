import { ArrowDownLeft, ArrowUpRight, Clock, Download, RotateCcw } from 'lucide-react';
import { getDictionary, type Locale } from '../i18n';
import type { UiServiceProbe } from '../types/ipc';
import { DisabledActionNote } from '../components/DisabledActionNote';

interface StatisticsScreenProps {
  locale: Locale;
  probe: UiServiceProbe | null;
}

export function StatisticsScreen({ locale, probe }: StatisticsScreenProps) {
  const t = getDictionary(locale);
  const rx = probe?.status?.rxBytes ?? 0;
  const tx = probe?.status?.txBytes ?? 0;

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
          <p className="metric-value">{rx} B</p>
        </article>

        <article className="card">
          <h2 className="card-title">
            <ArrowUpRight size={16} aria-hidden="true" />
            <span>{t.statistics.txLabel}</span>
          </h2>
          <p className="metric-value">{tx} B</p>
        </article>

        <article className="card">
          <h2 className="card-title">
            <Clock size={16} aria-hidden="true" />
            <span>{t.statistics.handshakeLabel}</span>
          </h2>
          <p className="metric-value" style={{ fontSize: '16px' }}>
            {t.statistics.noHandshake}
          </p>
        </article>
      </div>

      <article className="card">
        <p className="muted-text" style={{ marginBottom: '12px' }}>
          {t.statistics.emptyNotice}
        </p>
        <div className="btn-row">
          <button type="button" className="btn" disabled aria-describedby="stats-disabled-reason">
            <RotateCcw size={15} aria-hidden="true" />
            <span>{t.statistics.resetBtn}</span>
          </button>
          <button type="button" className="btn" disabled aria-describedby="stats-disabled-reason">
            <Download size={15} aria-hidden="true" />
            <span>{t.statistics.exportBtn}</span>
          </button>
        </div>
        <DisabledActionNote
          id="stats-disabled-reason"
          prefix={t.common.disabledPrefix}
          reason={t.common.prompt3Reason}
        />
      </article>
    </section>
  );
}
