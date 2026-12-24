import { useEffect, useState } from 'react';
import {
  Filter,
  FolderOpen,
  GlobeLock,
  LifeBuoy,
  Network,
  PauseCircle,
  PlayCircle,
  Plus,
  RefreshCw,
  RotateCcw,
  Shield,
  ShieldAlert,
  Wifi,
  X,
} from 'lucide-react';
import { getDictionary } from '../i18n';
import { formatClockTime } from '../lib/formatters';
import { isTauriRuntime, pickBlocklistFile, testDnsFilter } from '../lib/tauriBridge';
import type {
  DnsFilterCategory,
  DnsFilterPolicy,
  DnsFilterSnapshot,
  DnsFilterTestResult,
  DnsLeakMode,
  EmergencyRestoreReport,
  Ipv6Mode,
  KillSwitchMode,
  ProtectionPolicy,
  SecurityPresetId,
  UiServiceProbe,
  WifiNetworkSnapshot,
  WifiPolicy,
} from '../types/ipc';
import { StatusPill } from '../components/StatusPill';

interface ProtectionScreenProps {
  probe: UiServiceProbe | null;
  policy: ProtectionPolicy;
  onApplyPolicy: (policy: ProtectionPolicy) => Promise<void>;
  onApplyPreset: (preset: SecurityPresetId) => Promise<void>;
  onEmergencyRestore: () => Promise<EmergencyRestoreReport | null>;
  policyBusy: boolean;
  policyError: string | null;
  policySuccess: string | null;
  restoreReport: EmergencyRestoreReport | null;
  wifiStatus: WifiNetworkSnapshot | null;
  wifiPolicy: WifiPolicy;
  onUpdateWifiPolicy: (next: WifiPolicy) => Promise<void>;
  onTrustWifiSsid: (ssid: string) => Promise<void>;
  onRemoveTrustedSsid: (ssid: string) => Promise<void>;
  dnsFilterState: DnsFilterSnapshot;
  onUpdateDnsFilterPolicy: (next: DnsFilterPolicy) => Promise<void>;
  onRefreshDnsFeeds: () => Promise<void>;
  onImportBlocklistSource: (
    name: string,
    source: string,
    category: DnsFilterCategory,
  ) => Promise<void>;
  onClearDnsFilterLog: () => Promise<void>;
  onResetDnsFilterStats: () => Promise<void>;
  onResetDnsFailOpen: () => Promise<void>;
}

export function ProtectionScreen({
  probe,
  policy,
  onApplyPolicy,
  onApplyPreset,
  onEmergencyRestore,
  policyBusy,
  policyError,
  policySuccess,
  restoreReport,
  wifiStatus,
  wifiPolicy,
  onUpdateWifiPolicy,
  onTrustWifiSsid,
  onRemoveTrustedSsid,
  dnsFilterState,
  onUpdateDnsFilterPolicy,
  onRefreshDnsFeeds,
  onImportBlocklistSource,
  onClearDnsFilterLog,
  onResetDnsFilterStats,
  onResetDnsFailOpen,
}: ProtectionScreenProps) {
  const t = getDictionary();
  const [draft, setDraft] = useState<ProtectionPolicy>(policy);
  const [customDnsText, setCustomDnsText] = useState(policy.customDns.join(', '));
  const [dohUrl, setDohUrl] = useState(policy.dohTemplate ?? 'https://dns.quad9.net/dns-query');
  const [dotHost, setDotHost] = useState(policy.dotHostname ?? 'dns.quad9.net');
  const [ssidInput, setSsidInput] = useState('');
  const [allowInput, setAllowInput] = useState('');
  const [blockInput, setBlockInput] = useState('');
  const [sourceNameInput, setSourceNameInput] = useState('');
  const [sourcePathInput, setSourcePathInput] = useState('');
  const [sourceCat, setSourceCat] = useState<DnsFilterCategory>('custom');
  const [testDomainInput, setTestDomainInput] = useState('');
  const [testResult, setTestResult] = useState<DnsFilterTestResult | null>(null);
  const [dnsBusy, setDnsBusy] = useState(false);
  const [dnsMsg, setDnsMsg] = useState<string | null>(null);
  const [dnsErr, setDnsErr] = useState<string | null>(null);

  const df = dnsFilterState.policy;
  const tauri = isTauriRuntime();

  useEffect(() => {
    setDraft(policy);
    setCustomDnsText(policy.customDns.join(', '));
    if (policy.dohTemplate) setDohUrl(policy.dohTemplate);
    if (policy.dotHostname) setDotHost(policy.dotHostname);
  }, [policy]);

  const reachable = probe?.serviceReachable ?? false;
  const st = probe?.status ?? null;
  const canApply = isTauriRuntime() && reachable && !policyBusy;

  const activePreset: SecurityPresetId | null =
    policy.killSwitch === 'strict_boot' && !policy.allowLan && policy.ipv6Mode === 'block_all'
      ? 'lockdown'
      : policy.killSwitch === 'dynamic' &&
          !policy.allowLan &&
          policy.dnsMode === 'do_h' &&
          policy.ipv6Mode === 'block_all' &&
          wifiPolicy.autoConnectUnknown
        ? 'travel'
        : policy.killSwitch === 'off' && policy.allowLan && !wifiPolicy.autoConnectUnknown
          ? 'everyday'
          : null;

  const wifiTone =
    wifiStatus?.classification === 'trusted'
      ? 'safe'
      : wifiStatus?.classification === 'unsecured' || wifiStatus?.classification === 'unknown'
        ? 'warn'
        : 'neutral';

  const wifiLabel = !wifiStatus?.hasWifiAdapter
    ? t.protection.wifiAdapterNone
    : !wifiStatus.connected
      ? t.protection.wifiDisconnected
      : wifiStatus.classification === 'trusted'
        ? t.protection.wifiTrustedBadge
        : wifiStatus.classification === 'unsecured'
          ? t.protection.wifiUnsecuredBadge
          : t.protection.wifiUnknownBadge;

  const handleSave = async () => {
    const parsedDns = customDnsText
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    await onApplyPolicy({
      ...draft,
      customDns: parsedDns,
      dohTemplate: draft.dnsMode === 'do_h' && dohUrl.trim() ? dohUrl.trim() : null,
      dotHostname: draft.dnsMode === 'do_t' && dotHost.trim() ? dotHost.trim() : null,
    });
  };

  return (
    <section aria-labelledby="protection-heading" className="stack-md">
      <header className="page-header">
        <h1 id="protection-heading" className="page-title">
          {t.protection.title}
        </h1>
        <p className="page-subtitle">{t.protection.subtitle}</p>
      </header>

      <article className="card stack-md">
        <div>
          <h2 className="card-title">{t.protection.presetsTitle}</h2>
          <p className="muted-text">{t.protection.presetsSubtitle}</p>
        </div>

        <div className="preset-grid" role="group" aria-label={t.protection.presetsTitle}>
          {(
            [
              ['everyday', t.protection.presetEverydayTitle, t.protection.presetEverydayDesc],
              ['travel', t.protection.presetTravelTitle, t.protection.presetTravelDesc],
              ['lockdown', t.protection.presetLockdownTitle, t.protection.presetLockdownDesc],
            ] as const
          ).map(([id, label, desc]) => (
            <button
              key={id}
              type="button"
              className={`preset-card ${activePreset === id ? 'preset-card--active' : ''}`}
              aria-pressed={activePreset === id}
              disabled={!canApply}
              onClick={() => void onApplyPreset(id)}
            >
              <strong>{label}</strong>
              <span className="muted-text" style={{ fontSize: '12px' }}>
                {desc}
              </span>
            </button>
          ))}
        </div>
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
            <Wifi size={16} aria-hidden="true" />
            <span>{t.protection.wifiTitle}</span>
          </h2>
          <StatusPill tone={wifiTone} label={wifiLabel} />
        </div>

        {wifiStatus?.hasWifiAdapter && wifiStatus.connected && (
          <div className="btn-row">
            <span className="mono" style={{ fontSize: '12.5px' }}>
              {wifiStatus.ssid ?? t.common.unknown} · {wifiStatus.securityLabel}
              {wifiStatus.signalQuality != null ? ` (${wifiStatus.signalQuality}%)` : ''}
            </span>
            {wifiStatus.ssid && !wifiStatus.isTrusted && (
              <button
                type="button"
                className="btn"
                disabled={!isTauriRuntime()}
                onClick={() => {
                  if (wifiStatus.ssid) void onTrustWifiSsid(wifiStatus.ssid);
                }}
              >
                {t.protection.wifiTrustBtn}
              </button>
            )}
          </div>
        )}

        <div className="stack-md">
          <div>
            <span className="field-label">{t.protection.wifiTrustedListLabel}</span>
            <div className="btn-row" style={{ marginTop: '6px' }}>
              <input
                type="text"
                className="field-input"
                style={{ maxWidth: '260px' }}
                placeholder={t.protection.wifiAddPlaceholder}
                aria-label={t.protection.wifiAddPlaceholder}
                value={ssidInput}
                onChange={(e) => setSsidInput(e.target.value)}
              />
              <button
                type="button"
                className="btn"
                disabled={!isTauriRuntime() || !ssidInput.trim()}
                onClick={async () => {
                  const s = ssidInput.trim();
                  if (!s) return;
                  await onTrustWifiSsid(s);
                  setSsidInput('');
                }}
              >
                <Plus size={14} aria-hidden="true" />
                <span>{t.protection.wifiAddBtn}</span>
              </button>
            </div>
            {wifiPolicy.trustedSsids.length > 0 && (
              <div className="btn-row" style={{ marginTop: '8px' }}>
                {wifiPolicy.trustedSsids.map((ssid) => (
                  <span key={ssid} className="chip">
                    <span className="mono">{ssid}</span>
                    <button
                      type="button"
                      className="icon-btn"
                      style={{ width: '20px', height: '20px', border: 'none' }}
                      aria-label={`${t.servers.deleteBtn} ${ssid}`}
                      disabled={!isTauriRuntime()}
                      onClick={() => void onRemoveTrustedSsid(ssid)}
                    >
                      <X size={12} aria-hidden="true" />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>

          {(
            [
              ['autoConnectUnknown', t.protection.wifiAutoUnknown],
              ['autoConnectUnsecured', t.protection.wifiAutoUnsecured],
              ['warnUnsecured', t.protection.wifiWarnUnsecured],
              ['notifyNetworkChanges', t.protection.wifiNotifyChanges],
            ] as const
          ).map(([field, label]) => (
            <div key={field} className="setting-row">
              <span>{label}</span>
              <div className="segmented" role="group" aria-label={label}>
                <button
                  type="button"
                  className="segmented-btn"
                  aria-pressed={!wifiPolicy[field]}
                  onClick={() => void onUpdateWifiPolicy({ ...wifiPolicy, [field]: false })}
                >
                  {t.common.no}
                </button>
                <button
                  type="button"
                  className="segmented-btn"
                  aria-pressed={wifiPolicy[field]}
                  onClick={() => void onUpdateWifiPolicy({ ...wifiPolicy, [field]: true })}
                >
                  {t.common.yes}
                </button>
              </div>
            </div>
          ))}
        </div>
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
            <Shield size={16} aria-hidden="true" />
            <span>{t.protection.killSwitchTitle}</span>
          </h2>
          <StatusPill
            tone={st?.firewallArmed ? 'safe' : 'neutral'}
            label={
              st?.firewallArmed
                ? `${t.dashboard.protectionStripFirewall}: ON (${draft.killSwitch})`
                : `${t.dashboard.protectionStripKillSwitch}: ${policy.killSwitch}`
            }
          />
        </div>

        <p className="muted-text">{t.protection.killSwitchExplain}</p>

        <div className="segmented" role="group" aria-label={t.protection.killSwitchTitle}>
          {(['off', 'dynamic', 'strict_boot'] as KillSwitchMode[]).map((mode) => (
            <button
              key={mode}
              type="button"
              className="segmented-btn"
              aria-pressed={draft.killSwitch === mode}
              onClick={() => setDraft((prev) => ({ ...prev, killSwitch: mode }))}
            >
              {mode === 'off'
                ? t.protection.modeOff
                : mode === 'dynamic'
                  ? t.protection.modeDynamic
                  : t.protection.modeStrict}
            </button>
          ))}
        </div>

        <dl className="kv-list">
          <dt>{t.protection.modeOff}</dt>
          <dd>{t.protection.modeOffDesc}</dd>
          <dt>{t.protection.modeDynamic}</dt>
          <dd>{t.protection.modeDynamicDesc}</dd>
          <dt>{t.protection.modeStrict}</dt>
          <dd>{t.protection.modeStrictDesc}</dd>
        </dl>

        <div className="setting-row" style={{ paddingTop: '12px', borderTop: '1px solid var(--border-hairline)' }}>
          <div>
            <h3 className="card-title" style={{ marginBottom: '2px' }}>
              <Wifi size={15} aria-hidden="true" />
              <span>{t.protection.allowLanTitle}</span>
            </h3>
            <p className="muted-text">{t.protection.allowLanDesc}</p>
          </div>
          <div className="segmented" role="group" aria-label={t.protection.allowLanTitle}>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={!draft.allowLan}
              onClick={() => setDraft((prev) => ({ ...prev, allowLan: false }))}
            >
              {t.common.no}
            </button>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={draft.allowLan}
              onClick={() => setDraft((prev) => ({ ...prev, allowLan: true }))}
            >
              {t.common.yes}
            </button>
          </div>
        </div>
      </article>

      <div className="card-grid">
        <article className="card stack-md">
          <h2 className="card-title">
            <GlobeLock size={16} aria-hidden="true" />
            <span>{t.protection.dnsLeakTitle}</span>
          </h2>
          <p className="muted-text">{t.protection.dnsLeakDesc}</p>

          <div className="segmented" role="group" aria-label={t.protection.dnsLeakTitle} style={{ flexWrap: 'wrap' }}>
            {(['from_config', 'custom_plain', 'do_h', 'do_t'] as DnsLeakMode[]).map((dm) => (
              <button
                key={dm}
                type="button"
                className="segmented-btn"
                aria-pressed={draft.dnsMode === dm}
                onClick={() => setDraft((prev) => ({ ...prev, dnsMode: dm }))}
              >
                {dm === 'from_config'
                  ? t.protection.dnsModeFromConfig
                  : dm === 'custom_plain'
                    ? t.protection.dnsModeCustom
                    : dm === 'do_h'
                      ? t.protection.dnsModeDoH
                      : t.protection.dnsModeDoT}
              </button>
            ))}
          </div>

          {draft.dnsMode !== 'from_config' && (
            <div className="stack-md">
              <div>
                <label htmlFor="prot-custom-dns" className="field-label">
                  {t.protection.dnsModeCustom}
                </label>
                <input
                  id="prot-custom-dns"
                  type="text"
                  className="field-input mono"
                  value={customDnsText}
                  onChange={(e) => setCustomDnsText(e.target.value)}
                  placeholder={t.protection.dnsCustomPlaceholder}
                />
              </div>

              {draft.dnsMode === 'do_h' && (
                <div>
                  <label htmlFor="prot-doh-url" className="field-label">
                    {t.protection.dnsModeDoH}
                  </label>
                  <input
                    id="prot-doh-url"
                    type="text"
                    className="field-input mono"
                    value={dohUrl}
                    onChange={(e) => setDohUrl(e.target.value)}
                    placeholder={t.protection.dnsDohPlaceholder}
                  />
                </div>
              )}

              {draft.dnsMode === 'do_t' && (
                <div>
                  <label htmlFor="prot-dot-host" className="field-label">
                    {t.protection.dnsModeDoT}
                  </label>
                  <input
                    id="prot-dot-host"
                    type="text"
                    className="field-input mono"
                    value={dotHost}
                    onChange={(e) => setDotHost(e.target.value)}
                    placeholder={t.protection.dnsDotPlaceholder}
                  />
                </div>
              )}
            </div>
          )}

          <p className="muted-text">{t.protection.dnsHonestNote}</p>
          {st?.dohStatusNote && <p className="alert-ok">{st.dohStatusNote}</p>}
        </article>

        <article className="card stack-md">
          <h2 className="card-title">
            <ShieldAlert size={16} aria-hidden="true" />
            <span>{t.protection.ipv6Title}</span>
          </h2>
          <p className="muted-text">{t.protection.ipv6Desc}</p>

          <div className="stack-md" role="group" aria-label={t.protection.ipv6Title}>
            {(['tunnel_or_block', 'block_all'] as Ipv6Mode[]).map((v6) => (
              <button
                key={v6}
                type="button"
                className="btn"
                style={{
                  justifyContent: 'flex-start',
                  borderColor: draft.ipv6Mode === v6 ? 'var(--accent)' : undefined,
                  fontWeight: draft.ipv6Mode === v6 ? 700 : 500,
                }}
                aria-pressed={draft.ipv6Mode === v6}
                onClick={() => setDraft((prev) => ({ ...prev, ipv6Mode: v6 }))}
              >
                {v6 === 'tunnel_or_block'
                  ? t.protection.ipv6TunnelOrBlock
                  : t.protection.ipv6BlockAll}
              </button>
            ))}
          </div>

          <div style={{ paddingTop: '8px', borderTop: '1px solid var(--border-hairline)' }}>
            <h3 className="card-title" style={{ marginBottom: '4px' }}>
              <Network size={15} aria-hidden="true" />
              <span>{t.protection.splitTunnelTitle}</span>
            </h3>
            <p className="muted-text">{t.protection.splitTunnelDesc}</p>
          </div>
        </article>
      </div>

      <div className="btn-row">
        <button
          type="button"
          className="btn btn-primary"
          disabled={!canApply}
          onClick={() => void handleSave()}
        >
          <Shield size={15} aria-hidden="true" />
          <span>{policyBusy ? t.protection.applyingBtn : t.protection.applyPolicyBtn}</span>
        </button>
      </div>

      {policyError && (
        <div className="alert-error" role="alert">
          {policyError}
        </div>
      )}
      {policySuccess && <div className="alert-ok">{policySuccess}</div>}

      {/* DNS Filtering (Optional — Off by Default) */}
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
            <Filter size={16} aria-hidden="true" />
            <span>{t.dnsFilter.title}</span>
          </h2>
          <StatusPill
            tone={
              dnsFilterState.bindError
                ? 'danger'
                : dnsFilterState.failOpenActive
                  ? 'warn'
                  : df.enabled && !df.paused
                    ? 'safe'
                    : 'neutral'
            }
            label={
              dnsFilterState.bindError
                ? t.dnsFilter.statusBindFailed
                : dnsFilterState.failOpenActive
                  ? t.dnsFilter.statusFailOpen
                  : !df.enabled
                    ? t.dnsFilter.statusOff
                    : df.paused
                      ? t.dnsFilter.statusPaused
                      : `${t.dnsFilter.statusActive} (${dnsFilterState.loadedRuleCount} rules)`
            }
          />
        </div>

        <p className="muted-text">{t.dnsFilter.subtitle}</p>

        {dnsFilterState.bindError && (
          <div className="alert-error stack-md" role="alert">
            <span>{dnsFilterState.bindError}</span>
            <div>
              <button
                type="button"
                className="btn"
                disabled={!tauri || dnsBusy}
                onClick={async () => {
                  setDnsBusy(true);
                  try {
                    await onResetDnsFailOpen();
                  } finally {
                    setDnsBusy(false);
                  }
                }}
              >
                {t.dnsFilter.rebindBtn}
              </button>
            </div>
          </div>
        )}

        {!dnsFilterState.bindError && dnsFilterState.failOpenActive && dnsFilterState.failOpenReason && (
          <div className="warning-box stack-md" role="alert">
            <span>{dnsFilterState.failOpenReason}</span>
            <div>
              <button
                type="button"
                className="btn"
                disabled={!tauri || dnsBusy}
                onClick={async () => {
                  setDnsBusy(true);
                  try {
                    await onResetDnsFailOpen();
                  } finally {
                    setDnsBusy(false);
                  }
                }}
              >
                {t.dnsFilter.rearmBtn}
              </button>
            </div>
          </div>
        )}

        <div className="btn-row">
          <div className="segmented" role="group" aria-label={t.dnsFilter.enabledLabel}>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={!df.enabled}
              onClick={() => void onUpdateDnsFilterPolicy({ ...df, enabled: false })}
            >
              {t.common.no}
            </button>
            <button
              type="button"
              className="segmented-btn"
              aria-pressed={df.enabled}
              onClick={() => void onUpdateDnsFilterPolicy({ ...df, enabled: true })}
            >
              {t.common.yes}
            </button>
          </div>

          <button
            type="button"
            className="btn"
            disabled={!df.enabled}
            onClick={() => void onUpdateDnsFilterPolicy({ ...df, paused: !df.paused })}
          >
            {df.paused ? (
              <PlayCircle size={15} aria-hidden="true" />
            ) : (
              <PauseCircle size={15} aria-hidden="true" />
            )}
            <span>{df.paused ? t.dnsFilter.resumeBtn : t.dnsFilter.pauseBtn}</span>
          </button>

          <button
            type="button"
            className="btn"
            disabled={!tauri || dnsBusy}
            onClick={async () => {
              setDnsErr(null);
              setDnsMsg(null);
              setDnsBusy(true);
              try {
                await onRefreshDnsFeeds();
                setDnsMsg(t.dnsFilter.feedsUpdatedMsg);
              } catch (err) {
                setDnsErr(err instanceof Error ? err.message : String(err));
              } finally {
                setDnsBusy(false);
              }
            }}
          >
            <RefreshCw size={14} aria-hidden="true" />
            <span>{t.dnsFilter.updateFeedsBtn}</span>
          </button>
        </div>

        <div>
          <span className="field-label">{t.dnsFilter.categoriesTitle}</span>
          <div className="btn-row" style={{ marginTop: '6px' }}>
            {(
              [
                ['ads', t.dnsFilter.catAds],
                ['trackers', t.dnsFilter.catTrackers],
                ['malware', t.dnsFilter.catMalware],
                ['phishing', t.dnsFilter.catPhishing],
                ['botnet', t.dnsFilter.catBotnet],
                ['adult', t.dnsFilter.catAdult],
                ['social', t.dnsFilter.catSocial],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                className="btn"
                aria-pressed={df.categories[key]}
                style={{
                  borderColor: df.categories[key] ? 'var(--accent)' : undefined,
                  fontWeight: df.categories[key] ? 700 : 500,
                }}
                onClick={() =>
                  void onUpdateDnsFilterPolicy({
                    ...df,
                    categories: {
                      ...df.categories,
                      [key]: !df.categories[key],
                    },
                  })
                }
              >
                {label}
              </button>
            ))}
          </div>
          <p className="muted-text" style={{ marginTop: '6px', fontSize: '12px' }}>
            {t.dnsFilter.noticesNote}
          </p>
        </div>

        <div className="card-grid">
          <div className="stack-md">
            <span className="field-label">{t.dnsFilter.allowlistTitle}</span>
            <div className="btn-row">
              <input
                type="text"
                className="field-input mono"
                style={{ flex: '1 1 180px' }}
                placeholder={t.dnsFilter.allowlistPlaceholder}
                aria-label={t.dnsFilter.allowlistPlaceholder}
                value={allowInput}
                onChange={(e) => setAllowInput(e.target.value)}
              />
              <button
                type="button"
                className="btn"
                onClick={() => {
                  const d = allowInput.trim().toLowerCase();
                  if (!d || df.allowlist.includes(d)) return;
                  setAllowInput('');
                  void onUpdateDnsFilterPolicy({ ...df, allowlist: [...df.allowlist, d] });
                }}
              >
                <Plus size={14} aria-hidden="true" />
                <span>{t.dnsFilter.addAllowBtn}</span>
              </button>
            </div>
            {df.allowlist.length > 0 && (
              <div className="btn-row">
                {df.allowlist.map((dom) => (
                  <span key={dom} className="chip">
                    <span className="mono">{dom}</span>
                    <button
                      type="button"
                      className="icon-btn"
                      style={{ width: '20px', height: '20px', border: 'none' }}
                      aria-label={`${t.servers.deleteBtn} ${dom}`}
                      onClick={() =>
                        void onUpdateDnsFilterPolicy({
                          ...df,
                          allowlist: df.allowlist.filter((x) => x !== dom),
                        })
                      }
                    >
                      <X size={12} aria-hidden="true" />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>

          <div className="stack-md">
            <span className="field-label">{t.dnsFilter.customBlockTitle}</span>
            <div className="btn-row">
              <input
                type="text"
                className="field-input mono"
                style={{ flex: '1 1 180px' }}
                placeholder={t.dnsFilter.customBlockPlaceholder}
                aria-label={t.dnsFilter.customBlockPlaceholder}
                value={blockInput}
                onChange={(e) => setBlockInput(e.target.value)}
              />
              <button
                type="button"
                className="btn"
                onClick={() => {
                  const d = blockInput.trim().toLowerCase();
                  if (!d || df.customBlockDomains.includes(d)) return;
                  setBlockInput('');
                  void onUpdateDnsFilterPolicy({
                    ...df,
                    customBlockDomains: [...df.customBlockDomains, d],
                  });
                }}
              >
                <Plus size={14} aria-hidden="true" />
                <span>{t.dnsFilter.addBlockBtn}</span>
              </button>
            </div>
            {df.customBlockDomains.length > 0 && (
              <div className="btn-row">
                {df.customBlockDomains.map((dom) => (
                  <span key={dom} className="chip">
                    <span className="mono">{dom}</span>
                    <button
                      type="button"
                      className="icon-btn"
                      style={{ width: '20px', height: '20px', border: 'none' }}
                      aria-label={`${t.servers.deleteBtn} ${dom}`}
                      onClick={() =>
                        void onUpdateDnsFilterPolicy({
                          ...df,
                          customBlockDomains: df.customBlockDomains.filter((x) => x !== dom),
                        })
                      }
                    >
                      <X size={12} aria-hidden="true" />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>

        <div className="stack-md">
          <span className="field-label">{t.dnsFilter.importSourceTitle}</span>
          <div className="btn-row">
            <input
              type="text"
              className="field-input"
              style={{ maxWidth: '180px' }}
              placeholder={t.dnsFilter.importNamePlaceholder}
              value={sourceNameInput}
              onChange={(e) => setSourceNameInput(e.target.value)}
            />
            <input
              type="text"
              className="field-input mono"
              style={{ flex: '1 1 220px' }}
              placeholder={t.dnsFilter.importUrlPlaceholder}
              value={sourcePathInput}
              onChange={(e) => setSourcePathInput(e.target.value)}
            />
            <select
              className="field-input"
              style={{ maxWidth: '130px' }}
              aria-label="Category"
              value={sourceCat}
              onChange={(e) => setSourceCat(e.target.value as DnsFilterCategory)}
            >
              <option value="custom">Custom</option>
              <option value="ad">{t.dnsFilter.catAds}</option>
              <option value="tracker">{t.dnsFilter.catTrackers}</option>
              <option value="malware">{t.dnsFilter.catMalware}</option>
              <option value="phishing">{t.dnsFilter.catPhishing}</option>
              <option value="botnet">{t.dnsFilter.catBotnet}</option>
            </select>
            {tauri && (
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  const f = await pickBlocklistFile();
                  if (f) setSourcePathInput(f);
                }}
              >
                <FolderOpen size={14} aria-hidden="true" />
                <span>{t.dnsFilter.browseListBtn}</span>
              </button>
            )}
            <button
              type="button"
              className="btn"
              disabled={!tauri || dnsBusy || !sourcePathInput.trim()}
              onClick={async () => {
                setDnsErr(null);
                setDnsMsg(null);
                setDnsBusy(true);
                try {
                  await onImportBlocklistSource(sourceNameInput, sourcePathInput, sourceCat);
                  setSourceNameInput('');
                  setSourcePathInput('');
                  setDnsMsg(t.dnsFilter.feedsUpdatedMsg);
                } catch (err) {
                  setDnsErr(err instanceof Error ? err.message : String(err));
                } finally {
                  setDnsBusy(false);
                }
              }}
            >
              <span>{t.dnsFilter.importBtn}</span>
            </button>
          </div>
        </div>

        <div className="stack-md">
          <span className="field-label">{t.dnsFilter.statsTitle}</span>
          <div className="btn-row">
            <span className="chip mono">
              {t.dnsFilter.statQueries}: {dnsFilterState.stats.totalQueries}
            </span>
            <span className="chip mono">
              {t.dnsFilter.statBlocked}: {dnsFilterState.stats.totalBlocked}
            </span>
            <span className="chip mono">
              {t.dnsFilter.catAds}: {dnsFilterState.stats.ads}
            </span>
            <span className="chip mono">
              {t.dnsFilter.catTrackers}: {dnsFilterState.stats.trackers}
            </span>
            <span className="chip mono">
              {t.dnsFilter.catMalware}: {dnsFilterState.stats.malware}
            </span>
            <span className="chip mono">
              {t.dnsFilter.catPhishing}: {dnsFilterState.stats.phishing}
            </span>
            <span className="chip mono">
              {t.dnsFilter.catBotnet}: {dnsFilterState.stats.botnet}
            </span>
          </div>
        </div>

        <div className="stack-md">
          <span className="field-label">{t.dnsFilter.testTitle}</span>
          <div className="btn-row">
            <input
              type="text"
              className="field-input mono"
              style={{ maxWidth: '280px' }}
              placeholder={t.dnsFilter.testPlaceholder}
              aria-label={t.dnsFilter.testPlaceholder}
              value={testDomainInput}
              onChange={(e) => setTestDomainInput(e.target.value)}
            />
            <button
              type="button"
              className="btn"
              disabled={!testDomainInput.trim()}
              onClick={async () => {
                const res = await testDnsFilter(testDomainInput.trim());
                setTestResult(res);
              }}
            >
              <span>{t.dnsFilter.testBtn}</span>
            </button>
          </div>
          {testResult && (
            <div className="alert-ok" role="status">
              <strong className="mono">{testResult.domain}</strong> — {testResult.detail}
            </div>
          )}
        </div>

        <div className="stack-md">
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: '12px',
              flexWrap: 'wrap',
            }}
          >
            <span className="field-label">{t.dnsFilter.logTitle}</span>
            <div className="btn-row">
              <button
                type="button"
                className="btn"
                onClick={() =>
                  void onUpdateDnsFilterPolicy({
                    ...df,
                    logBlockedDomains: !df.logBlockedDomains,
                  })
                }
              >
                {t.dnsFilter.logToggleLabel}: {df.logBlockedDomains ? t.common.yes : t.common.no}
              </button>
              <button type="button" className="btn" onClick={() => void onClearDnsFilterLog()}>
                <RotateCcw size={13} aria-hidden="true" />
                <span>{t.dnsFilter.clearLogBtn}</span>
              </button>
              <button type="button" className="btn" onClick={() => void onResetDnsFilterStats()}>
                <span>{t.dnsFilter.resetStatsBtn}</span>
              </button>
            </div>
          </div>

          {dnsFilterState.recentBlocked.length === 0 ? (
            <p className="muted-text">{t.dnsFilter.emptyLog}</p>
          ) : (
            <div className="table-wrap">
              <table className="stability-table">
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Domain</th>
                    <th>Category</th>
                    <th>Rule</th>
                  </tr>
                </thead>
                <tbody>
                  {dnsFilterState.recentBlocked.slice(0, 20).map((ev, idx) => (
                    <tr key={`${ev.timestampUnix}-${ev.domain}-${idx}`}>
                      <td className="mono">{formatClockTime(ev.timestampUnix)}</td>
                      <td className="mono">{ev.domain}</td>
                      <td>
                        <span className="chip">{ev.category}</span>
                      </td>
                      <td className="mono">{ev.sourceLabel}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {dnsErr && (
          <div className="alert-error" role="alert">
            {dnsErr}
          </div>
        )}
        {dnsMsg && <div className="alert-ok">{dnsMsg}</div>}
      </article>

      <article className="warning-box stack-md">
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
            <h2 className="card-title" style={{ marginBottom: '4px' }}>
              <LifeBuoy size={16} aria-hidden="true" />
              <span>{t.protection.emergencyTitle}</span>
            </h2>
            <p className="muted-text">{t.protection.emergencyDesc}</p>
          </div>
          <button
            type="button"
            className="btn btn-danger"
            disabled={!isTauriRuntime() || policyBusy}
            onClick={() => void onEmergencyRestore()}
          >
            <LifeBuoy size={15} aria-hidden="true" />
            <span>{t.protection.emergencyBtn}</span>
          </button>
        </div>

        {restoreReport && (
          <div className="alert-ok" role="status">
            {restoreReport.note} (filters removed: {restoreReport.filtersRemoved}, DNS flushed:{' '}
            {restoreReport.dnsFlushed ? t.common.yes : t.common.no})
          </div>
        )}
      </article>

      <article className="card">
        <h2 className="card-title">
          <GlobeLock size={16} aria-hidden="true" />
          <span>{t.protection.webrtcTitle}</span>
        </h2>
        <p className="muted-text">{t.protection.webrtcBody}</p>
      </article>
    </section>
  );
}
