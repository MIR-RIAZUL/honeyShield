import { Activity, BookOpen, GlobeLock, Keyboard, Server, ShieldCheck } from 'lucide-react';
import { getDictionary } from '../i18n';

interface HelpScreenProps {
  onReopenOnboarding: () => void;
}

export function HelpScreen({ onReopenOnboarding }: HelpScreenProps) {
  const t = getDictionary();

  return (
    <section aria-labelledby="help-heading" className="stack-md">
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
            <h1 id="help-heading" className="page-title">
              {t.help.title}
            </h1>
            <p className="page-subtitle">{t.help.subtitle}</p>
          </div>
          <button type="button" className="btn" onClick={onReopenOnboarding}>
            <BookOpen size={14} aria-hidden="true" />
            <span>{t.help.reopenOnboardingBtn}</span>
          </button>
        </div>
      </header>

      <article className="card">
        <h2 className="card-title">
          <BookOpen size={16} aria-hidden="true" />
          <span>{t.help.getConfigTitle}</span>
        </h2>
        <p className="muted-text">{t.help.getConfigBody}</p>
      </article>

      <article className="card">
        <h2 className="card-title">
          <Server size={16} aria-hidden="true" />
          <span>{t.help.selfHostTitle}</span>
        </h2>
        <p className="muted-text">{t.help.selfHostBody}</p>
      </article>

      <article className="card">
        <h2 className="card-title">
          <Activity size={16} aria-hidden="true" />
          <span>{t.help.leakGuideTitle}</span>
        </h2>
        <p className="muted-text">{t.help.leakGuideBody}</p>
      </article>

      <article className="card">
        <h2 className="card-title">
          <GlobeLock size={16} aria-hidden="true" />
          <span>{t.help.webrtcGuideTitle}</span>
        </h2>
        <p className="muted-text">{t.help.webrtcGuideBody}</p>
      </article>

      <article className="card">
        <h2 className="card-title">
          <Keyboard size={16} aria-hidden="true" />
          <span>{t.help.shortcutsTitle}</span>
        </h2>
        <ul style={{ margin: 0, paddingLeft: '18px' }}>
          <li>{t.help.shortcutSwitch}</li>
          <li>{t.help.shortcutQuick}</li>
          <li>{t.help.shortcutTab}</li>
          <li>{t.help.shortcutArrows}</li>
        </ul>
      </article>

      <article className="card">
        <h2 className="card-title">
          <ShieldCheck size={16} aria-hidden="true" />
          <span>{t.help.bankingTitle}</span>
        </h2>
        <p className="muted-text">{t.help.bankingBody}</p>
      </article>
    </section>
  );
}
