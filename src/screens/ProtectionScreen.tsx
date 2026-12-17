import { GlobeLock, Network, Shield } from 'lucide-react';
import { getDictionary, type Locale } from '../i18n';
import { DisabledActionNote } from '../components/DisabledActionNote';

interface ProtectionScreenProps {
  locale: Locale;
}

export function ProtectionScreen({ locale }: ProtectionScreenProps) {
  const t = getDictionary(locale);

  return (
    <section aria-labelledby="protection-heading" className="stack-md">
      <header className="page-header">
        <h1 id="protection-heading" className="page-title">
          {t.protection.title}
        </h1>
        <p className="page-subtitle">{t.protection.subtitle}</p>
      </header>

      <article className="card">
        <h2 className="card-title">
          <Shield size={16} aria-hidden="true" />
          <span>{t.protection.killSwitchTitle}</span>
        </h2>

        <div className="btn-row" role="group" aria-label={t.protection.killSwitchTitle}>
          <button
            type="button"
            className="btn"
            disabled
            aria-describedby="protection-wfp-reason"
          >
            {t.protection.modeOff}
          </button>
          <button
            type="button"
            className="btn"
            disabled
            aria-describedby="protection-wfp-reason"
          >
            {t.protection.modeDynamic}
          </button>
          <button
            type="button"
            className="btn"
            disabled
            aria-describedby="protection-wfp-reason"
          >
            {t.protection.modeStrict}
          </button>
        </div>

        <dl className="kv-list" style={{ marginTop: '14px' }}>
          <dt>{t.protection.modeOff}</dt>
          <dd>{t.protection.modeOffDesc}</dd>
          <dt>{t.protection.modeDynamic}</dt>
          <dd>{t.protection.modeDynamicDesc}</dd>
          <dt>{t.protection.modeStrict}</dt>
          <dd>{t.protection.modeStrictDesc}</dd>
        </dl>

        <DisabledActionNote
          id="protection-wfp-reason"
          prefix={t.common.disabledPrefix}
          reason={t.common.prompt4Reason}
        />
      </article>

      <div className="card-grid">
        <article className="card">
          <h2 className="card-title">
            <GlobeLock size={16} aria-hidden="true" />
            <span>{t.protection.dnsLeakTitle}</span>
          </h2>
          <p className="muted-text">{t.protection.dnsLeakDesc}</p>
        </article>

        <article className="card">
          <h2 className="card-title">
            <Network size={16} aria-hidden="true" />
            <span>{t.protection.splitTunnelTitle}</span>
          </h2>
          <p className="muted-text">{t.protection.splitTunnelDesc}</p>
        </article>
      </div>
    </section>
  );
}
