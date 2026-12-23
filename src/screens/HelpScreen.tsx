import { BookOpen, Keyboard, ShieldCheck } from 'lucide-react';
import { getDictionary, type Locale } from '../i18n';

interface HelpScreenProps {
  locale: Locale;
}

export function HelpScreen({ locale }: HelpScreenProps) {
  const t = getDictionary(locale);

  return (
    <section aria-labelledby="help-heading" className="stack-md">
      <header className="page-header">
        <h1 id="help-heading" className="page-title">
          {t.help.title}
        </h1>
        <p className="page-subtitle">{t.help.subtitle}</p>
      </header>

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

      <article className="card">
        <h2 className="card-title">
          <ShieldCheck size={16} aria-hidden="true" />
          <span>{t.help.privacyTitle}</span>
        </h2>
        <p className="muted-text">{t.help.privacyBody}</p>
      </article>

      <article className="card">
        <h2 className="card-title">
          <BookOpen size={16} aria-hidden="true" />
          <span>{t.help.trademarkTitle}</span>
        </h2>
        <p className="muted-text">{t.help.trademarkBody}</p>
      </article>
    </section>
  );
}
