import { Component, type ErrorInfo, type ReactNode } from 'react';
import { Copy, LifeBuoy, RotateCcw, ShieldAlert } from 'lucide-react';
import { emergencyRestore, isTauriRuntime } from '../lib/tauriBridge';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorMessage: string;
  stackPreview: string;
  consentReportVisible: boolean;
  copied: boolean;
  restoring: boolean;
  restoreNote: string | null;
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = {
    hasError: false,
    errorMessage: '',
    stackPreview: '',
    consentReportVisible: false,
    copied: false,
    restoring: false,
    restoreNote: null,
  };

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return {
      hasError: true,
      errorMessage: error.message || 'Unexpected rendering error.',
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    const scrub = (s: string) =>
      s
        .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, '[redacted-ip]')
        .replace(/[A-Za-z0-9+/]{42,44}=/g, '[redacted-key]');
    const combined = `${error.name}: ${error.message}\n${info.componentStack ?? ''}`;
    this.setState({ stackPreview: scrub(combined).slice(0, 1200) });
  }

  private handleReload = () => {
    window.location.reload();
  };

  private handleResetPrefsAndReload = () => {
    try {
      localStorage.removeItem('hs_theme');
      localStorage.removeItem('hs_motion');
      localStorage.removeItem('hs_text_scale');
    } catch {
      // Ignore storage failures.
    }
    window.location.reload();
  };

  private handleCopyCrashReport = async () => {
    const payload = JSON.stringify(
      {
        app: 'HoneyShield VPN',
        timestampUtc: new Date().toISOString(),
        error: this.state.errorMessage,
        redactedComponentTrace: this.state.stackPreview,
        note: 'Generated locally with explicit user action. Zero automatic telemetry.',
      },
      null,
      2,
    );
    try {
      await navigator.clipboard.writeText(payload);
      this.setState({ copied: true });
    } catch {
      // Clipboard unavailable.
    }
  };

  private handleEmergencyRestore = async () => {
    this.setState({ restoring: true, restoreNote: null });
    try {
      const rep = await emergencyRestore();
      this.setState({ restoreNote: rep.note });
    } catch (err) {
      this.setState({
        restoreNote: err instanceof Error ? err.message : String(err),
      });
    } finally {
      this.setState({ restoring: false });
    }
  };

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }

    return (
      <main
        style={{
          maxWidth: '640px',
          margin: '48px auto',
          padding: '24px',
        }}
      >
        <article className="card stack-md" role="alert">
          <h1 className="card-title" style={{ margin: 0, fontSize: '18px' }}>
            <ShieldAlert size={18} aria-hidden="true" />
            <span>Something interrupted the HoneyShield interface</span>
          </h1>
          <p className="muted-text">
            If your tunnel or Kill Switch is active, HoneyShieldService continues running safely in
            the background. Reload the interface or reset local UI display preferences below.
          </p>
          <p className="alert-error mono" style={{ margin: 0 }}>
            {this.state.errorMessage}
          </p>
          <div className="btn-row">
            <button type="button" className="btn btn-primary" onClick={this.handleReload}>
              <RotateCcw size={14} aria-hidden="true" />
              <span>Reload Interface</span>
            </button>
            <button type="button" className="btn" onClick={this.handleResetPrefsAndReload}>
              <span>Reset Display Preferences &amp; Reload</span>
            </button>
            {isTauriRuntime() && (
              <button
                type="button"
                className="btn btn-danger"
                disabled={this.state.restoring}
                onClick={() => void this.handleEmergencyRestore()}
              >
                <LifeBuoy size={14} aria-hidden="true" />
                <span>
                  {this.state.restoring ? 'Restoring…' : 'Emergency Restore Internet'}
                </span>
              </button>
            )}
          </div>
          {this.state.restoreNote && (
            <p className="alert-ok" role="status" style={{ margin: 0 }}>
              {this.state.restoreNote}
            </p>
          )}
          <div style={{ borderTop: '1px solid var(--border-hairline)', paddingTop: '12px' }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '13px' }}>
              <input
                type="checkbox"
                checked={this.state.consentReportVisible}
                onChange={(e) => this.setState({ consentReportVisible: e.target.checked })}
              />
              <span>
                Generate an optional, redacted crash summary (nothing is ever sent automatically)
              </span>
            </label>
            {this.state.consentReportVisible && (
              <div className="stack-md" style={{ marginTop: '10px' }}>
                <pre className="log-box" style={{ margin: 0 }}>
                  {this.state.stackPreview || this.state.errorMessage}
                </pre>
                <div className="btn-row">
                  <button
                    type="button"
                    className="btn"
                    onClick={() => void this.handleCopyCrashReport()}
                  >
                    <Copy size={14} aria-hidden="true" />
                    <span>{this.state.copied ? 'Copied Redacted Report' : 'Copy Redacted Report'}</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        </article>
      </main>
    );
  }
}
