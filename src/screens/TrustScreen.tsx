import { useState } from 'react';
import { BookOpen, FileCheck2, Lock, ShieldAlert, ShieldCheck } from 'lucide-react';
import { getDictionary } from '../i18n';
import { isTauriRuntime, verifyAllProfilesIntegrity } from '../lib/tauriBridge';
import type { ProfileIntegrityReport, UiServiceProbe } from '../types/ipc';
import { StatusPill } from '../components/StatusPill';

export type TrustTab = 'privacy' | 'security' | 'about';

interface TrustScreenProps {
  probe: UiServiceProbe | null;
  initialTab?: TrustTab;
}

export function TrustScreen({ probe, initialTab = 'privacy' }: TrustScreenProps) {
  const t = getDictionary();
  const [tab, setTab] = useState<TrustTab>(initialTab);
  const [verifying, setVerifying] = useState(false);
  const [reports, setReports] = useState<ProfileIntegrityReport[] | null>(null);
  const [verifyErr, setVerifyErr] = useState<string | null>(null);

  const handleVerifyIntegrity = async () => {
    setVerifyErr(null);
    setVerifying(true);
    try {
      const res = await verifyAllProfilesIntegrity();
      setReports(res);
    } catch (err) {
      setVerifyErr(err instanceof Error ? err.message : String(err));
    } finally {
      setVerifying(false);
    }
  };

  return (
    <section aria-labelledby="trust-heading" className="stack-md">
      <header className="page-header">
        <h1 id="trust-heading" className="page-title">
          {t.trust.title}
        </h1>
        <p className="page-subtitle">{t.trust.subtitle}</p>
      </header>

      <div className="tab-bar" role="tablist" aria-label={t.trust.title}>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'privacy'}
          className="tab-btn"
          onClick={() => setTab('privacy')}
        >
          {t.trust.tabPrivacy}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'security'}
          className="tab-btn"
          onClick={() => setTab('security')}
        >
          {t.trust.tabSecurity}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'about'}
          className="tab-btn"
          onClick={() => setTab('about')}
        >
          {t.trust.tabAbout}
        </button>
      </div>

      {tab === 'privacy' && (
        <div role="tabpanel" className="stack-md">
          <p className="muted-text">{t.trust.privacyLead}</p>

          <article className="card">
            <h2 className="card-title">
              <Lock size={16} aria-hidden="true" />
              <span>{t.trust.privacyZeroTitle}</span>
            </h2>
            <p className="muted-text">{t.trust.privacyZeroItems}</p>
          </article>

          <article className="card">
            <h2 className="card-title">
              <ShieldCheck size={16} aria-hidden="true" />
              <span>{t.trust.privacyLocalTitle}</span>
            </h2>
            <p className="muted-text">{t.trust.privacyLocalItems}</p>
          </article>

          <article className="card">
            <h2 className="card-title">
              <FileCheck2 size={16} aria-hidden="true" />
              <span>{t.trust.privacyExportTitle}</span>
            </h2>
            <p className="muted-text">{t.trust.privacyExportItems}</p>
          </article>
        </div>
      )}

      {tab === 'security' && (
        <div role="tabpanel" className="stack-md">
          <article className="card stack-md">
            <h2 className="card-title" style={{ margin: 0 }}>
              <ShieldCheck size={16} aria-hidden="true" />
              <span>{t.trust.securityGuaranteesTitle}</span>
            </h2>

            <div>
              <h3 className="field-label" style={{ marginBottom: '4px' }}>
                {t.trust.securityDoesTitle}
              </h3>
              <p className="muted-text">{t.trust.securityDoesItems}</p>
            </div>

            <div>
              <h3 className="field-label" style={{ marginBottom: '4px' }}>
                {t.trust.securityLimitsTitle}
              </h3>
              <p className="muted-text">{t.trust.securityLimitsItems}</p>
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
              <div>
                <h2 className="card-title" style={{ marginBottom: '2px' }}>
                  <ShieldAlert size={16} aria-hidden="true" />
                  <span>{t.trust.tamperTitle}</span>
                </h2>
                <p className="muted-text">{t.trust.tamperDesc}</p>
              </div>
              <button
                type="button"
                className="btn btn-primary"
                disabled={!isTauriRuntime() || verifying}
                onClick={() => void handleVerifyIntegrity()}
              >
                <FileCheck2 size={15} aria-hidden="true" />
                <span>{verifying ? t.common.checking : t.trust.tamperCheckBtn}</span>
              </button>
            </div>

            {verifyErr && (
              <div className="alert-error" role="alert">
                {verifyErr}
              </div>
            )}

            {reports && reports.length === 0 && (
              <p className="muted-text">No saved WireGuard profiles stored locally yet.</p>
            )}

            {reports && reports.length > 0 && (
              <div className="server-list">
                {reports.map((r) => {
                  const tone =
                    r.status === 'verified'
                      ? 'safe'
                      : r.status === 'unhashed_legacy'
                        ? 'warn'
                        : 'danger';
                  return (
                    <div key={r.profileId} className="server-row">
                      <div>
                        <strong>{r.profileName}</strong>
                        <p className="muted-text" style={{ marginTop: '2px' }}>
                          {r.detail}
                        </p>
                      </div>
                      <StatusPill tone={tone} label={r.status} />
                    </div>
                  );
                })}
              </div>
            )}
          </article>
        </div>
      )}

      {tab === 'about' && (
        <div role="tabpanel" className="stack-md">
          <article className="card">
            <h2 className="card-title">
              <FileCheck2 size={16} aria-hidden="true" />
              <span>{t.trust.aboutVersionTitle}</span>
            </h2>
            <p className="muted-text">{t.trust.aboutVersionBody}</p>
            <dl className="kv-list" style={{ marginTop: '12px' }}>
              <dt>Version</dt>
              <dd className="mono">{probe?.appVersion ?? '1.0.2'}</dd>
              <dt>License</dt>
              <dd>MIT License (Open Source)</dd>
              <dt>Distribution</dt>
              <dd>Personal Offline Installer (Zero Auto-Updaters)</dd>
            </dl>
          </article>

          <article className="card">
            <h2 className="card-title">
              <BookOpen size={16} aria-hidden="true" />
              <span>{t.trust.aboutTrademarkTitle}</span>
            </h2>
            <p className="muted-text">{t.trust.aboutTrademarkBody}</p>
          </article>

          <article className="card">
            <h2 className="card-title">
              <BookOpen size={16} aria-hidden="true" />
              <span>Third-Party Fonts &amp; Open DNS Blocklists</span>
            </h2>
            <p className="muted-text">{t.trust.aboutNoticesList}</p>
          </article>
        </div>
      )}
    </section>
  );
}
