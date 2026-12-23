import { ArrowRight, BookOpen, ShieldCheck, Upload, X } from 'lucide-react';
import { useState } from 'react';
import { getDictionary } from '../i18n';

interface OnboardingBannerProps {
  onImportConfig: () => void;
  onOpenSelfHostGuide: () => void;
  onDismiss: () => void;
}

export function OnboardingBanner({
  onImportConfig,
  onOpenSelfHostGuide,
  onDismiss,
}: OnboardingBannerProps) {
  const t = getDictionary();
  const [step, setStep] = useState<1 | 2>(1);

  return (
    <aside
      className="onboarding-card stack-md"
      aria-label="First-run setup guide"
    >
      <div
        style={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: '12px',
          flexWrap: 'wrap',
        }}
      >
        <span className="chip mono">
          <ShieldCheck size={13} aria-hidden="true" />
          {t.onboarding.badge.replace('{step}', String(step))}
        </span>
        <button
          type="button"
          className="btn"
          style={{ padding: '4px 10px', fontSize: '12px' }}
          onClick={onDismiss}
        >
          <X size={13} aria-hidden="true" />
          <span>{t.onboarding.dismissBtn}</span>
        </button>
      </div>

      {step === 1 ? (
        <div className="stack-md" style={{ gap: '10px' }}>
          <h2 className="card-title" style={{ margin: 0, fontSize: '16px' }}>
            {t.onboarding.step1Title}
          </h2>
          <p className="muted-text">{t.onboarding.step1Body}</p>
          <div className="btn-row">
            <button type="button" className="btn btn-primary" onClick={onImportConfig}>
              <Upload size={14} aria-hidden="true" />
              <span>{t.onboarding.step1ImportBtn}</span>
            </button>
            <button type="button" className="btn" onClick={onOpenSelfHostGuide}>
              <BookOpen size={14} aria-hidden="true" />
              <span>{t.onboarding.step1GuideBtn}</span>
            </button>
            <button type="button" className="btn" onClick={() => setStep(2)}>
              <span>{t.onboarding.step2NextBtn}</span>
              <ArrowRight size={14} aria-hidden="true" />
            </button>
          </div>
        </div>
      ) : (
        <div className="stack-md" style={{ gap: '10px' }}>
          <h2 className="card-title" style={{ margin: 0, fontSize: '16px' }}>
            {t.onboarding.step2Title}
          </h2>
          <p className="muted-text">{t.onboarding.step2Body}</p>
          <div className="btn-row">
            <button type="button" className="btn" onClick={() => setStep(1)}>
              <span>Back</span>
            </button>
            <button type="button" className="btn btn-primary" onClick={onDismiss}>
              <span>{t.onboarding.step2FinishBtn}</span>
            </button>
          </div>
        </div>
      )}
    </aside>
  );
}
