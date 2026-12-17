import { Lock, Power, RefreshCw, ShieldAlert } from 'lucide-react';
import { getDictionary, type Locale } from '../i18n';
import type { UiServiceProbe } from '../types/ipc';
import { DisabledActionNote } from '../components/DisabledActionNote';
import { StatusPill } from '../components/StatusPill';

interface DashboardScreenProps {
  locale: Locale;
  probe: UiServiceProbe | null;
  probing: boolean;
  onRefresh: () => void;
}

export function DashboardScreen({ locale, probe, probing, onRefresh }: DashboardScreenProps) {
  const t = getDictionary(locale);
  const reachable = probe?.serviceReachable ?? false;

  return (
    <section aria-labelledby="dashboard-heading" className="stack-md">
      <header className="page-header">
        <h1 id="dashboard-heading" className="page-title">
          {t.dashboard.title}
        </h1>
        <p className="page-subtitle">{t.dashboard.subtitle}</p>
      </header>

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
          <h2 className="card-title" style={{ margin: 0 }}>
            <Power size={16} aria-hidden="true" />
            <span>{t.dashboard.statusCardTitle}</span>
          </h2>
          <StatusPill tone="neutral" label={t.common.notConnected} />
        </div>

        <p className="muted-text" style={{ marginBottom: '14px' }}>
          {t.dashboard.statusNotePrompt2}
        </p>

        <div className="btn-row">
          <button
            type="button"
            className="btn btn-primary"
            disabled
            aria-describedby="dashboard-connect-reason"
          >
            <Power size={15} aria-hidden="true" />
            <span>{t.dashboard.connectBtn}</span>
          </button>

          <button
            type="button"
            className="btn"
            disabled
            aria-describedby="dashboard-connect-reason"
          >
            <span>{t.dashboard.disconnectBtn}</span>
          </button>

          <button
            type="button"
            className="btn"
            onClick={onRefresh}
            disabled={probing}
          >
            <RefreshCw size={15} aria-hidden="true" />
            <span>{probing ? t.common.checking : t.common.refresh}</span>
          </button>
        </div>

        <DisabledActionNote
          id="dashboard-connect-reason"
          prefix={t.common.disabledPrefix}
          reason={t.common.prompt3Reason}
        />
      </article>

      <div className="card-grid">
        <article className="card">
          <h2 className="card-title">
            <ShieldAlert size={16} aria-hidden="true" />
            <span>{t.dashboard.ipcStateLabel}</span>
          </h2>
          <dl className="kv-list">
            <dt>{t.dashboard.ipcStateLabel}</dt>
            <dd>
              <StatusPill
                tone={reachable ? 'safe' : 'warn'}
                label={reachable ? t.header.serviceConnected : t.header.serviceOffline}
              />
            </dd>
            <dt>Pipe</dt>
            <dd className="mono">{t.dashboard.ipcPipePath}</dd>
            <dt>{t.dashboard.activeProfileLabel}</dt>
            <dd>{probe?.status?.activeProfile ?? t.common.none}</dd>
            <dt>{t.dashboard.killSwitchLabel}</dt>
            <dd>{probe?.status?.killSwitch ?? t.protection.modeOff}</dd>
          </dl>
        </article>

        <article className="card">
          <h2 className="card-title">
            <Lock size={16} aria-hidden="true" />
            <span>{t.dashboard.architectureBoundaryTitle}</span>
          </h2>
          <p className="muted-text">{t.dashboard.architectureBoundaryBody}</p>
        </article>
      </div>
    </section>
  );
}
