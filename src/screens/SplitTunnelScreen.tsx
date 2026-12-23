import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  FolderOpen,
  Gamepad2,
  GitBranch,
  Plus,
  Route,
  Trash2,
} from 'lucide-react';
import { getDictionary, type Locale } from '../i18n';
import {
  applyGameSplitPreset,
  checkSplitConflicts,
  isTauriRuntime,
  listInstalledApps,
  pickSplitExeFile,
} from '../lib/tauriBridge';
import type {
  InstalledAppInfo,
  ProtectionPolicy,
  SplitAppMode,
  SplitConflictWarning,
  SplitRouteAction,
  SplitTunnelPolicy,
  UiServiceProbe,
} from '../types/ipc';
import { StatusPill } from '../components/StatusPill';

interface SplitTunnelScreenProps {
  locale: Locale;
  probe: UiServiceProbe | null;
  protectionPolicy: ProtectionPolicy;
  splitPolicy: SplitTunnelPolicy;
  onApplySplitPolicy: (next: SplitTunnelPolicy) => Promise<void>;
  onSplitPolicyStateSync: (next: SplitTunnelPolicy) => void;
  splitBusy: boolean;
  splitError: string | null;
  splitSuccess: string | null;
}

export function SplitTunnelScreen({
  locale,
  probe,
  protectionPolicy,
  splitPolicy,
  onApplySplitPolicy,
  onSplitPolicyStateSync,
  splitBusy,
  splitError,
  splitSuccess,
}: SplitTunnelScreenProps) {
  const t = getDictionary(locale);
  const tauri = isTauriRuntime();
  const [draft, setDraft] = useState<SplitTunnelPolicy>(splitPolicy);
  const [installedApps, setInstalledApps] = useState<InstalledAppInfo[]>([]);
  const [selectedInstalledExe, setSelectedInstalledExe] = useState('');
  const [manualExePath, setManualExePath] = useState('');
  const [routeTarget, setRouteTarget] = useState('');
  const [routeAction, setRouteAction] = useState<SplitRouteAction>('direct');
  const [routeNote, setRouteNote] = useState('');
  const [conflicts, setConflicts] = useState<SplitConflictWarning[]>([]);
  const [copiedAddr, setCopiedAddr] = useState<string | null>(null);
  const [presetMsg, setPresetMsg] = useState<string | null>(null);
  const [localErr, setLocalErr] = useState<string | null>(null);

  useEffect(() => {
    setDraft(splitPolicy);
  }, [splitPolicy]);

  useEffect(() => {
    if (!tauri) return;
    void listInstalledApps()
      .then((list) => {
        setInstalledApps(list);
        if (list.length > 0 && !selectedInstalledExe) {
          setSelectedInstalledExe(list[0].exePath);
        }
      })
      .catch(() => {});
  }, [tauri, selectedInstalledExe]);

  useEffect(() => {
    if (!tauri) return;
    void checkSplitConflicts(draft, protectionPolicy)
      .then(setConflicts)
      .catch(() => {});
  }, [draft, protectionPolicy, tauri]);

  const st = probe?.status;

  const addAppByPath = (rawExe: string, displayLabel?: string) => {
    setLocalErr(null);
    const trimmed = rawExe.trim().replace(/^"|"$/g, '');
    if (!trimmed.toLowerCase().endsWith('.exe')) {
      setLocalErr('Application path must end with .exe.');
      return;
    }
    const baseName =
      displayLabel?.trim() ||
      trimmed.split(/[\\/]/).pop()?.replace(/\.exe$/i, '') ||
      trimmed;
    setDraft((prev) => {
      if (prev.appRules.some((a) => a.exePath.toLowerCase() === trimmed.toLowerCase())) {
        return prev;
      }
      const nextMode: SplitAppMode =
        prev.appMode === 'disabled' ? 'exclude_apps' : prev.appMode;
      return {
        ...prev,
        enabled: true,
        appMode: nextMode,
        appRules: [
          ...prev.appRules,
          { exePath: trimmed, displayName: baseName, enabled: true },
        ],
      };
    });
  };

  const handleAddRoute = () => {
    setLocalErr(null);
    const trimmed = routeTarget.trim();
    if (!trimmed || /\s/.test(trimmed)) {
      setLocalErr('Enter a valid domain, IP, or CIDR range (no spaces).');
      return;
    }
    const id = `route-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
    setDraft((prev) => ({
      ...prev,
      enabled: true,
      routeRules: [
        ...prev.routeRules,
        {
          id,
          target: trimmed,
          action: routeAction,
          enabled: true,
          note: routeNote.trim() || null,
        },
      ],
    }));
    setRouteTarget('');
    setRouteNote('');
  };

  const handleCopy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedAddr(text);
      window.setTimeout(() => setCopiedAddr(null), 1800);
    } catch {
      // Clipboard blocked in restricted headless host.
    }
  };

  const bypassListen =
    st?.bypassProxyListening ?? `127.0.0.1:${draft.bypassPort}`;
  const tunnelListen =
    st?.tunnelProxyListening ?? `127.0.0.1:${draft.tunnelProxyPort}`;

  return (
    <section aria-labelledby="split-heading" className="stack-md">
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
            <h1 id="split-heading" className="page-title">
              {t.split.title}
            </h1>
            <p className="page-subtitle">{t.split.subtitle}</p>
          </div>
          <button
            type="button"
            className="btn"
            disabled={!tauri || splitBusy}
            onClick={async () => {
              setPresetMsg(null);
              const res = await applyGameSplitPreset();
              setDraft(res.policy);
              onSplitPolicyStateSync(res.policy);
              setPresetMsg(
                `${t.split.gamePresetApplied} ${res.addedNotes.join(', ') || 'Direct game latency rules'}`,
              );
            }}
          >
            <Gamepad2 size={15} aria-hidden="true" />
            <span>{t.split.gamePresetBtn}</span>
          </button>
        </div>
      </header>

      <article className="card stack-md">
        <h2 className="card-title" style={{ marginBottom: 0 }}>
          <GitBranch size={16} aria-hidden="true" />
          <span>{t.split.limitTitle}</span>
        </h2>
        <p className="muted-text">{t.split.limitBody}</p>
      </article>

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
            <span>{t.split.statusTitle}</span>
          </h2>
          <StatusPill
            tone={st?.splitTunnelActive ? 'safe' : 'neutral'}
            label={
              st?.splitTunnelActive
                ? `Active · Routes: ${st?.splitDirectRoutesCount ?? 0} · WFP Locks: ${st?.splitAppLocksCount ?? 0}`
                : 'Off'
            }
          />
        </div>

        <div className="setting-row">
          <span>{t.split.enabledLabel}</span>
          <div className="segmented" role="group" aria-label={t.split.enabledLabel}>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={!draft.enabled}
              onClick={() => setDraft((p) => ({ ...p, enabled: false }))}
            >
              {t.common.no}
            </button>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={draft.enabled}
              onClick={() => setDraft((p) => ({ ...p, enabled: true }))}
            >
              {t.common.yes}
            </button>
          </div>
        </div>

        <div className="setting-row">
          <span>{t.split.killSwitchBypassLabel}</span>
          <div className="segmented" role="group" aria-label={t.split.killSwitchBypassLabel}>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={!draft.allowBypassUnderKillSwitch}
              onClick={() =>
                setDraft((p) => ({ ...p, allowBypassUnderKillSwitch: false }))
              }
            >
              {t.common.no}
            </button>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={draft.allowBypassUnderKillSwitch}
              onClick={() =>
                setDraft((p) => ({ ...p, allowBypassUnderKillSwitch: true }))
              }
            >
              {t.common.yes}
            </button>
          </div>
        </div>

        <p className="muted-text">{t.split.proxyDesc}</p>

        <div className="card-grid">
          <div className="stat-box">
            <div className="muted-text" style={{ fontSize: '12px' }}>
              {t.split.bypassProxyLabel}
            </div>
            <div className="btn-row" style={{ marginTop: '6px' }}>
              <code className="mono">{bypassListen}</code>
              <button
                type="button"
                className="btn"
                onClick={() => void handleCopy(bypassListen)}
              >
                {copiedAddr === bypassListen ? (
                  <Check size={13} aria-hidden="true" />
                ) : (
                  <Copy size={13} aria-hidden="true" />
                )}
                <span>{copiedAddr === bypassListen ? t.split.copiedMsg : t.split.copyBtn}</span>
              </button>
            </div>
          </div>

          <div className="stat-box">
            <div className="muted-text" style={{ fontSize: '12px' }}>
              {t.split.tunnelProxyLabel}
            </div>
            <div className="btn-row" style={{ marginTop: '6px' }}>
              <code className="mono">{tunnelListen}</code>
              <button
                type="button"
                className="btn"
                onClick={() => void handleCopy(tunnelListen)}
              >
                {copiedAddr === tunnelListen ? (
                  <Check size={13} aria-hidden="true" />
                ) : (
                  <Copy size={13} aria-hidden="true" />
                )}
                <span>{copiedAddr === tunnelListen ? t.split.copiedMsg : t.split.copyBtn}</span>
              </button>
            </div>
          </div>
        </div>
      </article>

      {conflicts.length > 0 && (
        <article className="warning-box stack-md" role="status">
          <h2 className="card-title" style={{ marginBottom: 0 }}>
            <AlertTriangle size={16} aria-hidden="true" />
            <span>{t.split.conflictsTitle}</span>
          </h2>
          <ul style={{ margin: 0, paddingLeft: '18px' }}>
            {conflicts.map((w, idx) => (
              <li key={idx}>{w.message}</li>
            ))}
          </ul>
        </article>
      )}

      <div className="card-grid">
        <article className="card stack-md">
          <h2 className="card-title">{t.split.appsTitle}</h2>

          <div className="segmented" role="group" aria-label={t.split.modeLabel} style={{ flexWrap: 'wrap' }}>
            {(['disabled', 'exclude_apps', 'include_apps'] as SplitAppMode[]).map((m) => (
              <button
                key={m}
                type="button"
                className="segmented-btn"
                aria-pressed={draft.appMode === m}
                onClick={() => setDraft((p) => ({ ...p, appMode: m }))}
              >
                {m === 'disabled'
                  ? t.split.modeDisabled
                  : m === 'exclude_apps'
                    ? t.split.modeExclude
                    : t.split.modeInclude}
              </button>
            ))}
          </div>

          {installedApps.length > 0 && (
            <div className="btn-row">
              <select
                className="field-input"
                style={{ flex: '1 1 220px' }}
                aria-label={t.split.installedPickerLabel}
                value={selectedInstalledExe}
                onChange={(e) => setSelectedInstalledExe(e.target.value)}
              >
                {installedApps.map((app) => (
                  <option key={app.exePath} value={app.exePath}>
                    {app.displayName} ({app.exePath})
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn"
                onClick={() => {
                  const found = installedApps.find((a) => a.exePath === selectedInstalledExe);
                  addAppByPath(selectedInstalledExe, found?.displayName);
                }}
              >
                <Plus size={14} aria-hidden="true" />
                <span>{t.split.addAppBtn}</span>
              </button>
            </div>
          )}

          <div className="btn-row">
            <input
              type="text"
              className="field-input mono"
              style={{ flex: '1 1 220px' }}
              placeholder={t.split.exePlaceholder}
              aria-label={t.split.exePlaceholder}
              value={manualExePath}
              onChange={(e) => setManualExePath(e.target.value)}
            />
            {tauri && (
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  const picked = await pickSplitExeFile();
                  if (picked) setManualExePath(picked);
                }}
              >
                <FolderOpen size={14} aria-hidden="true" />
                <span>{t.split.browseExeBtn}</span>
              </button>
            )}
            <button
              type="button"
              className="btn"
              onClick={() => {
                if (!manualExePath.trim()) return;
                addAppByPath(manualExePath);
                setManualExePath('');
              }}
            >
              <Plus size={14} aria-hidden="true" />
              <span>{t.split.addAppBtn}</span>
            </button>
          </div>

          {draft.appRules.length === 0 ? (
            <p className="muted-text">{t.split.emptyApps}</p>
          ) : (
            <div className="server-list">
              {draft.appRules.map((app) => (
                <div key={app.exePath} className="server-row">
                  <div style={{ flex: '1 1 200px' }}>
                    <strong>{app.displayName}</strong>
                    <div className="muted-text mono" style={{ fontSize: '11.5px' }}>
                      {app.exePath}
                    </div>
                  </div>
                  <div className="btn-row">
                    <button
                      type="button"
                      className="btn"
                      onClick={() =>
                        setDraft((p) => ({
                          ...p,
                          appRules: p.appRules.map((r) =>
                            r.exePath === app.exePath ? { ...r, enabled: !r.enabled } : r,
                          ),
                        }))
                      }
                    >
                      {app.enabled ? t.common.yes : t.common.no}
                    </button>
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={`${t.servers.deleteBtn} ${app.displayName}`}
                      onClick={() =>
                        setDraft((p) => ({
                          ...p,
                          appRules: p.appRules.filter((r) => r.exePath !== app.exePath),
                        }))
                      }
                    >
                      <Trash2 size={14} aria-hidden="true" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </article>

        <article className="card stack-md">
          <h2 className="card-title">
            <Route size={16} aria-hidden="true" />
            <span>{t.split.routesTitle}</span>
          </h2>

          <div className="stack-md">
            <input
              type="text"
              className="field-input mono"
              placeholder={t.split.routeTargetPlaceholder}
              aria-label={t.split.routeTargetPlaceholder}
              value={routeTarget}
              onChange={(e) => setRouteTarget(e.target.value)}
            />
            <div className="btn-row">
              <div className="segmented" role="group" aria-label={t.split.routesTitle}>
                <button
                  type="button"
                  className="segmented-btn"
                  aria-pressed={routeAction === 'direct'}
                  onClick={() => setRouteAction('direct')}
                >
                  {t.split.routeDirect}
                </button>
                <button
                  type="button"
                  className="segmented-btn"
                  aria-pressed={routeAction === 'tunnel'}
                  onClick={() => setRouteAction('tunnel')}
                >
                  {t.split.routeTunnel}
                </button>
              </div>
              <input
                type="text"
                className="field-input"
                style={{ flex: '1 1 160px' }}
                placeholder={t.split.routeNotePlaceholder}
                aria-label={t.split.routeNotePlaceholder}
                value={routeNote}
                onChange={(e) => setRouteNote(e.target.value)}
              />
              <button type="button" className="btn" onClick={handleAddRoute}>
                <Plus size={14} aria-hidden="true" />
                <span>{t.split.addRouteBtn}</span>
              </button>
            </div>
          </div>

          {draft.routeRules.length === 0 ? (
            <p className="muted-text">{t.split.emptyRoutes}</p>
          ) : (
            <div className="server-list">
              {draft.routeRules.map((rule) => (
                <div key={rule.id} className="server-row">
                  <div style={{ flex: '1 1 200px' }}>
                    <span className="mono" style={{ fontWeight: 650 }}>
                      {rule.target}
                    </span>{' '}
                    <span className="chip">
                      {rule.action === 'direct' ? t.split.routeDirect : t.split.routeTunnel}
                    </span>
                    {rule.note && (
                      <div className="muted-text" style={{ fontSize: '12px' }}>
                        {rule.note}
                      </div>
                    )}
                  </div>
                  <div className="btn-row">
                    <button
                      type="button"
                      className="btn"
                      onClick={() =>
                        setDraft((p) => ({
                          ...p,
                          routeRules: p.routeRules.map((r) =>
                            r.id === rule.id ? { ...r, enabled: !r.enabled } : r,
                          ),
                        }))
                      }
                    >
                      {rule.enabled ? t.common.yes : t.common.no}
                    </button>
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={`${t.servers.deleteBtn} ${rule.target}`}
                      onClick={() =>
                        setDraft((p) => ({
                          ...p,
                          routeRules: p.routeRules.filter((r) => r.id !== rule.id),
                        }))
                      }
                    >
                      <Trash2 size={14} aria-hidden="true" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </article>
      </div>

      <div className="btn-row">
        <button
          type="button"
          className="btn btn-primary"
          disabled={splitBusy}
          onClick={() => {
            setLocalErr(null);
            void onApplySplitPolicy(draft);
          }}
        >
          <span>{splitBusy ? t.split.applyingBtn : t.split.applyBtn}</span>
        </button>
      </div>

      {(localErr || splitError) && (
        <div className="alert-error" role="alert">
          {localErr ?? splitError}
        </div>
      )}
      {(presetMsg || splitSuccess) && (
        <div className="alert-ok">{presetMsg ?? splitSuccess}</div>
      )}
    </section>
  );
}
