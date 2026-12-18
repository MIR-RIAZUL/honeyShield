import { useState } from 'react';
import { Activity, Check, Copy, Cpu, ShieldAlert } from 'lucide-react';
import { getDictionary, type Locale } from '../i18n';
import { isTauriRuntime } from '../lib/tauriBridge';
import type { UiServiceProbe } from '../types/ipc';

interface DiagnosticsScreenProps {
  locale: Locale;
  probe: UiServiceProbe | null;
  probing: boolean;
  onRefresh: () => void;
  onStartService: () => void;
  startingService: boolean;
}

export function DiagnosticsScreen({
  locale,
  probe,
  probing,
  onRefresh,
  onStartService,
  startingService,
}: DiagnosticsScreenProps) {
  const t = getDictionary(locale);
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    const payload = JSON.stringify(
      probe ?? { serviceReachable: false, note: 'Not yet probed' },
      null,
      2,
    );
    try {
      await navigator.clipboard.writeText(payload);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard API unavailable in headless contexts.
    }
  };

  const diag = probe?.diagnostics ?? null;

  return (
    <section aria-labelledby="diag-heading" className="stack-md">
      <header className="page-header">
        <h1 id="diag-heading" className="page-title">
          {t.diagnostics.title}
        </h1>
        <p className="page-subtitle">{t.diagnostics.subtitle}</p>
      </header>

      <div className="btn-row">
        <button
          type="button"
          className="btn btn-primary"
          onClick={onRefresh}
          disabled={probing}
        >
          <Activity size={15} aria-hidden="true" />
          <span>{probing ? t.common.checking : t.diagnostics.probeBtn}</span>
        </button>

        {!probe?.serviceReachable && isTauriRuntime() && (
          <button
            type="button"
            className="btn"
            onClick={onStartService}
            disabled={startingService}
          >
            <ShieldAlert size={15} aria-hidden="true" />
            <span>{startingService ? t.common.checking : t.dashboard.startServiceBtn}</span>
          </button>
        )}

        <button type="button" className="btn" onClick={() => void handleCopy()}>
          {copied ? <Check size={15} aria-hidden="true" /> : <Copy size={15} aria-hidden="true" />}
          <span>{copied ? t.diagnostics.copiedBtn : t.diagnostics.copyBtn}</span>
        </button>
      </div>

      {!isTauriRuntime() && <p className="muted-text">{t.diagnostics.browserOnlyNote}</p>}

      <div className="card-grid">
        <article className="card">
          <h2 className="card-title">
            <Cpu size={16} aria-hidden="true" />
            <span>{t.diagnostics.envTitle}</span>
          </h2>
          <dl className="kv-list">
            <dt>{t.diagnostics.osLabel}</dt>
            <dd className="mono">{probe?.os ?? 'windows'}</dd>
            <dt>{t.diagnostics.archLabel}</dt>
            <dd className="mono">{probe?.arch ?? 'x86_64'}</dd>
            <dt>{t.diagnostics.appVersionLabel}</dt>
            <dd className="mono">{probe?.appVersion ?? '0.1.0'}</dd>
          </dl>
        </article>

        <article className="card">
          <h2 className="card-title">
            <Activity size={16} aria-hidden="true" />
            <span>{t.diagnostics.serviceTitle}</span>
          </h2>

          {!probe ? (
            <p className="muted-text">{t.diagnostics.probeIdle}</p>
          ) : (
            <dl className="kv-list">
              <dt>{t.diagnostics.reachableLabel}</dt>
              <dd>{probe.serviceReachable ? t.common.yes : t.common.no}</dd>
              <dt>{t.diagnostics.systemLabel}</dt>
              <dd>{diag ? (diag.runningAsSystem ? t.common.yes : t.common.no) : t.common.unknown}</dd>
              <dt>{t.diagnostics.aclLabel}</dt>
              <dd>{diag ? (diag.pipeAclEnforced ? t.common.yes : t.common.no) : t.common.unknown}</dd>
              <dt>{t.diagnostics.clientAuthLabel}</dt>
              <dd>{diag ? (diag.clientAuthenticated ? t.common.yes : t.common.no) : t.common.unknown}</dd>
              <dt>{t.diagnostics.wfpLabel}</dt>
              <dd>{diag ? (diag.wfpReachable ? t.common.yes : t.common.no) : t.common.unknown}</dd>
              <dt>{t.diagnostics.dllLabel}</dt>
              <dd>{diag ? (diag.wireguardDllPresent ? t.common.yes : t.common.no) : t.common.unknown}</dd>
              <dt>{t.diagnostics.driverVerLabel}</dt>
              <dd className="mono">{diag?.wireguardDriverVersion ?? t.common.unknown}</dd>
              <dt>{t.diagnostics.filtersLabel}</dt>
              <dd className="mono">{diag ? diag.activeHoneyshieldFilters : 0}</dd>
            </dl>
          )}

          {probe?.error && (
            <p className="muted-text" style={{ marginTop: '10px' }}>
              {probe.error}
            </p>
          )}
        </article>
      </div>
    </section>
  );
}
