import { useState } from 'react';
import { CheckCircle2, FileCode2, Save, Trash2 } from 'lucide-react';
import { getDictionary, type Locale } from '../i18n';
import { isTauriRuntime, validateConfigPreview } from '../lib/tauriBridge';
import type { ConfigSummary } from '../types/ipc';
import { DisabledActionNote } from '../components/DisabledActionNote';

interface ServersScreenProps {
  locale: Locale;
}

// Clearly synthetic RFC 5737 documentation IP + all-zero dummy base64 keys (not real keys).
const SYNTHETIC_EXAMPLE_CONF = `[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 10.2.0.2/32
DNS = 10.2.0.1
MTU = 1420

[Peer]
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25`;

export function ServersScreen({ locale }: ServersScreenProps) {
  const t = getDictionary(locale);
  const [rawText, setRawText] = useState('');
  const [summary, setSummary] = useState<ConfigSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  const runValidation = async (input: string) => {
    setError(null);
    try {
      const parsed = await validateConfigPreview(input);
      setSummary(parsed);
    } catch (err) {
      setSummary(null);
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <section aria-labelledby="servers-heading" className="stack-md">
      <header className="page-header">
        <h1 id="servers-heading" className="page-title">
          {t.servers.title}
        </h1>
        <p className="page-subtitle">{t.servers.subtitle}</p>
      </header>

      <article className="card stack-md">
        <div>
          <h2 className="card-title">
            <FileCode2 size={16} aria-hidden="true" />
            <span>{t.servers.validatorTitle}</span>
          </h2>
          <p className="muted-text">{t.servers.validatorHint}</p>
        </div>

        {!isTauriRuntime() && (
          <p className="muted-text">{t.servers.browserFallbackNote}</p>
        )}

        <div>
          <label
            htmlFor="wg-conf-input"
            style={{ display: 'block', fontWeight: 600, marginBottom: '6px' }}
          >
            {t.servers.textareaLabel}
          </label>
          <textarea
            id="wg-conf-input"
            className="config-textarea"
            value={rawText}
            onChange={(e) => setRawText(e.target.value)}
            placeholder={t.servers.textareaPlaceholder}
            spellCheck={false}
          />
        </div>

        <div className="btn-row">
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => void runValidation(rawText)}
          >
            <CheckCircle2 size={15} aria-hidden="true" />
            <span>{t.servers.validateBtn}</span>
          </button>

          <button
            type="button"
            className="btn"
            onClick={() => {
              setRawText(SYNTHETIC_EXAMPLE_CONF);
              void runValidation(SYNTHETIC_EXAMPLE_CONF);
            }}
          >
            <span>{t.servers.sampleValidBtn}</span>
          </button>

          <button
            type="button"
            className="btn"
            onClick={() => {
              setRawText('');
              setSummary(null);
              setError(null);
            }}
          >
            <Trash2 size={15} aria-hidden="true" />
            <span>{t.servers.clearBtn}</span>
          </button>

          <button
            type="button"
            className="btn"
            disabled
            aria-describedby="servers-save-reason"
          >
            <Save size={15} aria-hidden="true" />
            <span>{t.servers.importDisabledBtn}</span>
          </button>
        </div>

        <DisabledActionNote
          id="servers-save-reason"
          prefix={t.common.disabledPrefix}
          reason={t.common.prompt3Reason}
        />

        {error && (
          <div className="alert-error" role="alert">
            {error}
          </div>
        )}
      </article>

      <article className="card">
        <h2 className="card-title">{t.servers.resultTitle}</h2>
        {!summary ? (
          <p className="muted-text">{t.servers.emptyValidation}</p>
        ) : (
          <dl className="kv-list">
            <dt>{t.servers.privateKeyValid}</dt>
            <dd>{summary.hasPrivateKey ? t.common.yes : t.common.no}</dd>
            <dt>{t.servers.addressesCount}</dt>
            <dd className="mono">{summary.addresses.join(', ') || t.common.none}</dd>
            <dt>{t.servers.dnsCount}</dt>
            <dd className="mono">{summary.dnsCount}</dd>
            <dt>{t.servers.mtuLabel}</dt>
            <dd className="mono">{summary.mtu ?? t.common.unknown}</dd>
            <dt>{t.servers.peerCount}</dt>
            <dd className="mono">{summary.peers.length}</dd>
            {summary.peers.map((p, idx) => (
              <div key={idx} style={{ display: 'contents' }}>
                <dt>
                  Peer #{idx + 1} — {t.servers.endpointLabel}
                </dt>
                <dd className="mono">{p.endpointRedacted ?? t.common.none}</dd>
                <dt>
                  Peer #{idx + 1} — {t.servers.allowedIpsLabel}
                </dt>
                <dd className="mono">{p.allowedIps.join(', ') || t.common.none}</dd>
              </div>
            ))}
          </dl>
        )}
      </article>
    </section>
  );
}
