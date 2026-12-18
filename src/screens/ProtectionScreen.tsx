import { useEffect, useState } from 'react';
import { GlobeLock, LifeBuoy, Network, Shield, ShieldAlert, Wifi } from 'lucide-react';
import { getDictionary, type Locale } from '../i18n';
import { isTauriRuntime } from '../lib/tauriBridge';
import type {
  DnsLeakMode,
  EmergencyRestoreReport,
  Ipv6Mode,
  KillSwitchMode,
  ProtectionPolicy,
  UiServiceProbe,
} from '../types/ipc';
import { StatusPill } from '../components/StatusPill';

interface ProtectionScreenProps {
  locale: Locale;
  probe: UiServiceProbe | null;
  policy: ProtectionPolicy;
  onApplyPolicy: (policy: ProtectionPolicy) => Promise<void>;
  onEmergencyRestore: () => Promise<EmergencyRestoreReport | null>;
  policyBusy: boolean;
  policyError: string | null;
  policySuccess: string | null;
  restoreReport: EmergencyRestoreReport | null;
}

export function ProtectionScreen({
  locale,
  probe,
  policy,
  onApplyPolicy,
  onEmergencyRestore,
  policyBusy,
  policyError,
  policySuccess,
  restoreReport,
}: ProtectionScreenProps) {
  const t = getDictionary(locale);
  const [draft, setDraft] = useState<ProtectionPolicy>(policy);
  const [customDnsText, setCustomDnsText] = useState(policy.customDns.join(', '));
  const [dohUrl, setDohUrl] = useState(policy.dohTemplate ?? 'https://dns.quad9.net/dns-query');
  const [dotHost, setDotHost] = useState(policy.dotHostname ?? 'dns.quad9.net');

  useEffect(() => {
    setDraft(policy);
    setCustomDnsText(policy.customDns.join(', '));
    if (policy.dohTemplate) setDohUrl(policy.dohTemplate);
    if (policy.dotHostname) setDotHost(policy.dotHostname);
  }, [policy]);

  const reachable = probe?.serviceReachable ?? false;
  const st = probe?.status ?? null;
  const canApply = isTauriRuntime() && reachable && !policyBusy;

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
