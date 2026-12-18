import { useState } from 'react';
import {
  Activity,
  Check,
  Copy,
  Cpu,
  Download,
  Globe,
  LifeBuoy,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { getDictionary, type Locale } from '../i18n';
import {
  exportRedactedDiagnostics,
  isTauriRuntime,
  runLeakDiagnostics,
} from '../lib/tauriBridge';
import { runLocalWebRtcExposureCheck } from '../lib/webrtcCheck';
import type {
  CheckOutcome,
  EmergencyRestoreReport,
  LeakDiagnosticsReport,
  UiServiceProbe,
  WebRtcCheckResult,
} from '../types/ipc';
import { StatusPill } from '../components/StatusPill';

interface DiagnosticsScreenProps {
  locale: Locale;
  probe: UiServiceProbe | null;
  probing: boolean;
  onRefresh: () => void;
  onStartService: () => void;
  startingService: boolean;
  onEmergencyRestore: () => Promise<EmergencyRestoreReport | null>;
}

function outcomeTone(outcome: CheckOutcome): 'safe' | 'warn' | 'danger' | 'neutral' {
  switch (outcome) {
    case 'pass':
      return 'safe';
    case 'warn':
      return 'warn';
    case 'fail':
      return 'danger';
    default:
      return 'neutral';
  }
}

export function DiagnosticsScreen({
  locale,
  probe,
  probing,
  onRefresh,
  onStartService,
  startingService,
  onEmergencyRestore,
}: DiagnosticsScreenProps) {
  const t = getDictionary(locale);
  const [copied, setCopied] = useState(false);
  const [runningLeak, setRunningLeak] = useState(false);
  const [leakReport, setLeakReport] = useState<LeakDiagnosticsReport | null>(null);
  const [webrtcRes, setWebrtcRes] = useState<WebRtcCheckResult | null>(null);
  const [exportNote, setExportNote] = useState<string | null>(null);

  const checkLabel = (id: string) => {
    switch (id) {
      case 'public_ip':
        return t.diagnostics.checkPublicIp;
      case 'dns_resolver':
        return t.diagnostics.checkDns;
      case 'ipv6_leak':
        return t.diagnostics.checkIpv6;
      case 'handshake_age':
        return t.diagnostics.checkHandshake;
      case 'kill_switch':
        return t.diagnostics.checkKillSwitch;
      case 'mtu_probe':
        return t.diagnostics.checkMtu;
      default:
        return id;
    }
  };

  const buildRedactedPayload = () => {
    if (leakReport) {
      return JSON.stringify(
        {
          leakChecks: JSON.parse(leakReport.redactedJson),
          webrtc: webrtcRes,
          diagnostics: probe?.diagnostics ?? null,
        },
        null,
        2,
      );
    }
    return JSON.stringify(
      {
        serviceReachable: probe?.serviceReachable ?? false,
        diagnostics: probe?.diagnostics ?? null,
        webrtc: webrtcRes,
      },
      null,
      2,
    );
  };

  const handleRunFullSuite = async () => {
    setRunningLeak(true);
    setExportNote(null);
    try {
      const [sysRep, rtcRep] = await Promise.all([
        runLeakDiagnostics(),
        runLocalWebRtcExposureCheck(),
      ]);
      setLeakReport(sysRep);
      setWebrtcRes(rtcRep);
      onRefresh();
    } finally {
      setRunningLeak(false);
    }
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(buildRedactedPayload());
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard API unavailable in headless contexts.
    }
  };

  const handleSaveExport = async () => {
    setExportNote(null);
    try {
      const path = await exportRedactedDiagnostics(buildRedactedPayload());
      setExportNote(path);
    } catch (err) {
      setExportNote(err instanceof Error ? err.message : String(err));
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
          onClick={() => void handleRunFullSuite()}
          disabled={runningLeak}
        >
          <ShieldCheck size={15} aria-hidden="true" />
          <span>{runningLeak ? t.common.checking : t.diagnostics.runLeakBtn}</span>
        </button>

        <button type="button" className="btn" onClick={onRefresh} disabled={probing}>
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

        {isTauriRuntime() && (
          <button type="button" className="btn" onClick={() => void handleSaveExport()}>
            <Download size={15} aria-hidden="true" />
            <span>{t.diagnostics.exportReportBtn}</span>
          </button>
        )}

        {isTauriRuntime() && (
          <button
            type="button"
            className="btn btn-danger"
            onClick={() => void onEmergencyRestore()}
          >
            <LifeBuoy size={15} aria-hidden="true" />
            <span>{t.dashboard.emergencyBtn}</span>
          </button>
        )}
      </div>

      {exportNote && <p className="alert-ok">{exportNote}</p>}
      {!isTauriRuntime() && <p className="muted-text">{t.diagnostics.browserOnlyNote}</p>}

      <article className="card stack-md">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: '10px',
            flexWrap: 'wrap',
          }}
        >
          <h2 className="card-title" style={{ margin: 0 }}>
            <Globe size={16} aria-hidden="true" />
            <span>{t.diagnostics.leakSuiteTitle}</span>
          </h2>
          <button
            type="button"
            className="btn"
            onClick={() => void runLocalWebRtcExposureCheck().then(setWebrtcRes)}
          >
            <span>{t.diagnostics.runWebRtcBtn}</span>
          </button>
        </div>

        {!leakReport && !webrtcRes ? (
          <p className="muted-text">{t.diagnostics.leakIdleHint}</p>
        ) : (
          <div className="stack-md">
            {leakReport?.checks.map((chk) => (
              <div
                key={chk.id}
                style={{
                  padding: '10px 12px',
                  border: '1px solid var(--border-hairline)',
                  borderRadius: 'var(--radius-sm)',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'flex-start',
                  gap: '12px',
                  flexWrap: 'wrap',
                }}
              >
                <div style={{ flex: '1 1 320px' }}>
                  <div style={{ fontWeight: 600, fontSize: '13.5px' }}>{checkLabel(chk.id)}</div>
                  <div className="mono" style={{ fontSize: '12.5px', marginTop: '2px' }}>
                    {chk.summary}
                  </div>
                  <p className="muted-text" style={{ marginTop: '4px' }}>
                    {chk.detail}
                  </p>
                </div>
                <StatusPill tone={outcomeTone(chk.status)} label={chk.status.toUpperCase()} />
              </div>
            ))}

            {webrtcRes && (
              <div
                style={{
                  padding: '10px 12px',
                  border: '1px solid var(--border-hairline)',
                  borderRadius: 'var(--radius-sm)',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'flex-start',
                  gap: '12px',
                  flexWrap: 'wrap',
                }}
              >
                <div style={{ flex: '1 1 320px' }}>
                  <div style={{ fontWeight: 600, fontSize: '13.5px' }}>
                    {t.diagnostics.checkWebRtc}
                  </div>
                  <div className="mono" style={{ fontSize: '12.5px', marginTop: '2px' }}>
                    {webrtcRes.summary}
                  </div>
                  <p className="muted-text" style={{ marginTop: '4px' }}>
                    {webrtcRes.detail}
                  </p>
                </div>
                <StatusPill
                  tone={outcomeTone(webrtcRes.status)}
                  label={webrtcRes.status.toUpperCase()}
                />
              </div>
            )}
          </div>
        )}
      </article>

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
              <dd>
                {diag ? (diag.clientAuthenticated ? t.common.yes : t.common.no) : t.common.unknown}
              </dd>
              <dt>{t.diagnostics.wfpLabel}</dt>
              <dd>{diag ? (diag.wfpReachable ? t.common.yes : t.common.no) : t.common.unknown}</dd>
              <dt>{t.diagnostics.dllLabel}</dt>
              <dd>
                {diag ? (diag.wireguardDllPresent ? t.common.yes : t.common.no) : t.common.unknown}
              </dd>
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
