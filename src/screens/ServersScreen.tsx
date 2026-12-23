import { useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Download,
  FileCode2,
  KeyRound,
  Pencil,
  Power,
  QrCode,
  ShieldCheck,
  SlidersHorizontal,
  Star,
  Trash2,
  Upload,
  Zap,
} from 'lucide-react';
import { getDictionary } from '../i18n';
import { formatConfigError } from '../i18n/errors';
import { decodeQrImageFile } from '../lib/qrDecode';
import {
  autoProbeMtu,
  deleteProfile,
  exportProfileConfirmed,
  generateWireGuardKeypair,
  importManualProfile,
  importProfile,
  isTauriRuntime,
  probeProfile,
  renameProfile,
  setProfileFavorite,
  updateProfileMetadata,
  validateConfigPreview,
} from '../lib/tauriBridge';
import type { ConfigSummary, ProfileMetadata, SmartConnectScore } from '../types/ipc';

interface ServersScreenProps {
  profiles: ProfileMetadata[];
  selectedProfileId: string;
  serviceReachable: boolean;
  isConnected: boolean;
  onProfilesChanged: () => Promise<void>;
  onConnectProfile: (id: string) => void;
  onSmartConnect: () => void;
  smartScores: SmartConnectScore[];
}

type ImportTab = 'file' | 'paste' | 'qr' | 'manual';
type ListFilter = 'all' | 'favorites' | 'recent' | 'lowest_ping' | 'protocol';

// Clearly synthetic RFC 5737 IP + non-zero dummy base64 keys for preview testing.
const SYNTHETIC_EXAMPLE_CONF = `[Interface]
PrivateKey = ECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gI=
Address = 10.2.0.2/32
DNS = 10.2.0.1
MTU = 1420

[Peer]
PublicKey = ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0A=
Endpoint = 203.0.113.10:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25`;

export function ServersScreen({
  profiles,
  selectedProfileId,
  serviceReachable,
  isConnected,
  onProfilesChanged,
  onConnectProfile,
  onSmartConnect,
  smartScores,
}: ServersScreenProps) {
  const t = getDictionary();

  // List filter/search & row actions
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<ListFilter>('all');
  const [probingId, setProbingId] = useState<string | null>(null);
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameText, setRenameText] = useState('');
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editName, setEditName] = useState('');
  const [editCountry, setEditCountry] = useState('');
  const [editCity, setEditCity] = useState('');
  const [editMtu, setEditMtu] = useState('');
  const [editKeepalive, setEditKeepalive] = useState('');
  const [probingMtu, setProbingMtu] = useState(false);
  const [savingEdit, setSavingEdit] = useState(false);
  const [exportCandidate, setExportCandidate] = useState<ProfileMetadata | null>(null);
  const [listMessage, setListMessage] = useState<string | null>(null);
  const [listError, setListError] = useState<string | null>(null);

  // Importer state
  const [tab, setTab] = useState<ImportTab>('file');
  const [profileName, setProfileName] = useState('');
  const [rawText, setRawText] = useState('');
  const [summary, setSummary] = useState<ConfigSummary | null>(null);
  const [importError, setImportError] = useState<unknown>(null);
  const [importSuccess, setImportSuccess] = useState<string | null>(null);
  const [busyImport, setBusyImport] = useState(false);

  // Manual entry state
  const [mPrivateKey, setMPrivateKey] = useState('');
  const [mGeneratedPub, setMGeneratedPub] = useState<string | null>(null);
  const [mAddress, setMAddress] = useState('10.2.0.2/32');
  const [mDns, setMDns] = useState('10.2.0.1');
  const [mMtu, setMMtu] = useState('1420');
  const [mPeerPub, setMPeerPub] = useState('');
  const [mPsk, setMPsk] = useState('');
  const [mEndpoint, setMEndpoint] = useState('');
  const [mAllowedIps, setMAllowedIps] = useState('0.0.0.0/0, ::/0');
  const [mKeepalive, setMKeepalive] = useState('25');

  const filteredProfiles = profiles
    .filter((p) => {
      if (filter === 'favorites' && !p.favorite) return false;
      if (filter === 'recent' && !p.lastConnectedUnix) return false;
      if (filter === 'protocol' && !(p.protocol || 'WireGuardNT').toLowerCase().includes('wireguard')) {
        return false;
      }
      if (search.trim()) {
        const q = search.trim().toLowerCase();
        const ep = (p.summary.peers[0]?.endpointRedacted ?? '').toLowerCase();
        const country = (p.country ?? '').toLowerCase();
        const city = (p.city ?? '').toLowerCase();
        const proto = (p.protocol || 'WireGuardNT').toLowerCase();
        return (
          p.name.toLowerCase().includes(q) ||
          ep.includes(q) ||
          country.includes(q) ||
          city.includes(q) ||
          proto.includes(q)
        );
      }
      return true;
    })
    .sort((a, b) => {
      if (filter === 'recent') {
        return (b.lastConnectedUnix ?? 0) - (a.lastConnectedUnix ?? 0);
      }
      if (filter === 'lowest_ping') {
        return (a.lastPingMs ?? Number.MAX_SAFE_INTEGER) - (b.lastPingMs ?? Number.MAX_SAFE_INTEGER);
      }
      return Number(b.favorite) - Number(a.favorite) || a.name.localeCompare(b.name);
    });

  const handleValidatePreview = async (input: string) => {
    setImportError(null);
    setImportSuccess(null);
    try {
      const parsed = await validateConfigPreview(input);
      setSummary(parsed);
      return parsed;
    } catch (err) {
      setSummary(null);
      setImportError(err);
      return null;
    }
  };

  const handleConfFileSelected = async (file: File | undefined) => {
    if (!file) return;
    setImportError(null);
    setImportSuccess(null);
    const text = await file.text();
    setRawText(text);
    if (!profileName.trim()) {
      setProfileName(file.name.replace(/\.conf$/i, '').slice(0, 64));
    }
    await handleValidatePreview(text);
  };

  const handleQrFileSelected = async (file: File | undefined) => {
    if (!file) return;
    setImportError(null);
    setImportSuccess(null);
    try {
      const decoded = await decodeQrImageFile(file);
      setRawText(decoded);
      if (!profileName.trim()) {
        setProfileName(file.name.replace(/\.[^.]+$/, '').slice(0, 64));
      }
      await handleValidatePreview(decoded);
    } catch (err) {
      setSummary(null);
      setImportError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleSaveTextProfile = async () => {
    setImportError(null);
    setImportSuccess(null);
    const ok = await handleValidatePreview(rawText);
    if (!ok) return;
    const finalName = profileName.trim() || `WireGuard-${new Date().toISOString().slice(11, 19).replace(/:/g, '')}`;
    setBusyImport(true);
    try {
      const meta = await importProfile(finalName, rawText);
      setRawText('');
      setProfileName('');
      setSummary(null);
      setImportSuccess(`${meta.name} (DPAPI encrypted)`);
      await onProfilesChanged();
    } catch (err) {
      setImportError(err);
    } finally {
      setBusyImport(false);
    }
  };

  const handleSaveManual = async () => {
    setImportError(null);
    setImportSuccess(null);
    const finalName = profileName.trim() || 'Manual-Profile';
    setBusyImport(true);
    try {
      const meta = await importManualProfile(finalName, {
        privateKey: mPrivateKey,
        addresses: mAddress,
        dns: mDns,
        mtu: mMtu.trim() ? Number(mMtu) : null,
        publicKey: mPeerPub,
        presharedKey: mPsk.trim() ? mPsk : null,
        endpoint: mEndpoint,
        allowedIps: mAllowedIps,
        persistentKeepalive: mKeepalive.trim() ? Number(mKeepalive) : null,
      });
      setMPrivateKey('');
      setMPsk('');
      setMGeneratedPub(null);
      setProfileName('');
      setImportSuccess(`${meta.name} (DPAPI encrypted)`);
      await onProfilesChanged();
    } catch (err) {
      setImportError(err);
    } finally {
      setBusyImport(false);
    }
  };

  const handleGenerateKeypair = async () => {
    setImportError(null);
    try {
      const kp = await generateWireGuardKeypair();
      setMPrivateKey(kp.privateKey);
      setMGeneratedPub(kp.publicKey);
    } catch (err) {
      setImportError(err instanceof Error ? err.message : String(err));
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

      {/* Saved Profiles List */}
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
            <FileCode2 size={16} aria-hidden="true" />
            <span>{t.servers.savedListTitle}</span>
          </h2>

          <button
            type="button"
            className="btn btn-primary"
            disabled={!serviceReachable || profiles.length === 0 || isConnected}
            onClick={onSmartConnect}
          >
            <Zap size={15} aria-hidden="true" />
            <span>{t.servers.probeAllBtn}</span>
          </button>
        </div>

        <div className="btn-row" style={{ justifyContent: 'space-between' }}>
          <input
            type="search"
            className="field-input"
            style={{ maxWidth: '320px' }}
            placeholder={t.servers.searchPlaceholder}
            aria-label={t.servers.searchPlaceholder}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />

          <div className="segmented" role="group" aria-label="Filter profiles" style={{ flexWrap: 'wrap' }}>
            {(['all', 'favorites', 'recent', 'lowest_ping', 'protocol'] as const).map((f) => (
              <button
                key={f}
                type="button"
                className="segmented-btn"
                aria-pressed={filter === f}
                onClick={() => setFilter(f)}
              >
                {f === 'all'
                  ? t.servers.filterAll
                  : f === 'favorites'
                    ? t.servers.filterFavorites
                    : f === 'recent'
                      ? t.servers.filterRecent
                      : f === 'lowest_ping'
                        ? t.servers.filterLowestPing
                        : t.servers.filterProtocol}
              </button>
            ))}
          </div>
        </div>

        <p className="muted-text" style={{ fontSize: '12px' }}>
          {t.servers.byoFeedNote}
        </p>

        {listMessage && <div className="alert-ok">{listMessage}</div>}
        {listError && (
          <div className="alert-error" role="alert">
            {listError}
          </div>
        )}

        {exportCandidate && (
          <div className="warning-box stack-md" role="alertdialog" aria-label={t.servers.exportWarningTitle}>
            <div>
              <strong>{t.servers.exportWarningTitle}</strong>
              <p className="muted-text" style={{ marginTop: '4px' }}>
                {t.servers.exportWarningBody} ({exportCandidate.name})
              </p>
            </div>
            <div className="btn-row">
              <button
                type="button"
                className="btn btn-primary"
                onClick={async () => {
                  try {
                    const dest = await exportProfileConfirmed(exportCandidate.id, true);
                    setListMessage(`${t.servers.exportSavedMsg} ${dest}`);
                    setExportCandidate(null);
                  } catch (err) {
                    setListError(err instanceof Error ? err.message : String(err));
                    setExportCandidate(null);
                  }
                }}
              >
                {t.common.confirm}
              </button>
              <button type="button" className="btn" onClick={() => setExportCandidate(null)}>
                {t.common.cancel}
              </button>
            </div>
          </div>
        )}

        {filteredProfiles.length === 0 ? (
          <div className="empty-state">
            <p className="muted-text">{t.servers.emptyList}</p>
            <div className="btn-row">
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => setTab('paste')}
              >
                <FileCode2 size={14} aria-hidden="true" />
                <span>{t.servers.tabPaste}</span>
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => setTab('manual')}
              >
                <KeyRound size={14} aria-hidden="true" />
                <span>{t.servers.tabManual}</span>
              </button>
            </div>
          </div>
        ) : (
          <div className="server-list">
            {filteredProfiles.map((p) => {
              const score = smartScores.find((s) => s.id === p.id);
              const isSelected = p.id === selectedProfileId;
              return (
                <div
                  key={p.id}
                  className={`server-row ${isSelected ? 'server-row--selected' : ''}`}
                >
                  <div style={{ minWidth: '220px', flex: '1 1 260px' }}>
                    {renamingId === p.id ? (
                      <div className="btn-row">
                        <input
                          type="text"
                          className="field-input"
                          style={{ maxWidth: '220px' }}
                          value={renameText}
                          onChange={(e) => setRenameText(e.target.value)}
                          aria-label={t.servers.profileNameLabel}
                        />
                        <button
                          type="button"
                          className="btn btn-primary"
                          onClick={async () => {
                            try {
                              await renameProfile(p.id, renameText);
                              setRenamingId(null);
                              await onProfilesChanged();
                            } catch (err) {
                              setListError(err instanceof Error ? err.message : String(err));
                            }
                          }}
                        >
                          {t.common.confirm}
                        </button>
                        <button type="button" className="btn" onClick={() => setRenamingId(null)}>
                          {t.common.cancel}
                        </button>
                      </div>
                    ) : (
                      <div style={{ fontWeight: 650 }}>
                        {p.name}
                        {score && (
                          <span
                            className="mono"
                            style={{
                              marginLeft: '10px',
                              fontSize: '11.5px',
                              color: 'var(--accent)',
                            }}
                          >
                            {t.servers.smartScoreLabel}: {score.score}/100
                          </span>
                        )}
                      </div>
                    )}

                    <div className="server-meta mono">
                      <span>{p.summary.peers[0]?.endpointRedacted ?? '[redacted]'}</span>
                      <span>{p.summary.addresses.join(', ')}</span>
                      <span>
                        {p.lastPingMs != null
                          ? `${p.lastPingMs} ms · loss ${p.lastLossPct ?? 0}%`
                          : p.lastLossPct === 100
                            ? 'ICMP timeout'
                            : 'Not pinged'}
                      </span>
                    </div>

                    <div className="server-meta" style={{ marginTop: '6px' }}>
                      <span className="chip">
                        {p.country || p.city
                          ? [p.city, p.country].filter(Boolean).join(', ')
                          : t.servers.locationUnspecified}
                      </span>
                      <span className="chip mono">
                        {!p.protocol || p.protocol === 'wireguard_nt'
                          ? t.servers.protocolBadge
                          : p.protocol}
                      </span>
                      {p.configSha256 && (
                        <span className="chip">
                          <ShieldCheck size={12} aria-hidden="true" />
                          <span>SHA-256 Verified</span>
                        </span>
                      )}
                      {p.loadPct != null && (
                        <span className="chip mono">
                          {t.servers.loadApiLabel}: {p.loadPct}%
                        </span>
                      )}
                      {(p.mtuOverride ?? p.summary.mtu) != null && (
                        <span className="chip mono">MTU {p.mtuOverride ?? p.summary.mtu}</span>
                      )}
                      {(p.keepaliveOverride ?? p.summary.peers[0]?.persistentKeepalive) != null && (
                        <span className="chip mono">
                          KA {p.keepaliveOverride ?? p.summary.peers[0]?.persistentKeepalive}s
                        </span>
                      )}
                    </div>

                    {editingId === p.id && (
                      <div className="edit-panel stack-md">
                        <div className="field-grid">
                          <div>
                            <label className="field-label" htmlFor={`edit-name-${p.id}`}>
                              {t.servers.profileNameLabel}
                            </label>
                            <input
                              id={`edit-name-${p.id}`}
                              type="text"
                              className="field-input"
                              value={editName}
                              onChange={(e) => setEditName(e.target.value)}
                            />
                          </div>
                          <div>
                            <label className="field-label" htmlFor={`edit-country-${p.id}`}>
                              {t.servers.countryLabel}
                            </label>
                            <input
                              id={`edit-country-${p.id}`}
                              type="text"
                              className="field-input"
                              placeholder="e.g. United States"
                              value={editCountry}
                              onChange={(e) => setEditCountry(e.target.value)}
                            />
                          </div>
                          <div>
                            <label className="field-label" htmlFor={`edit-city-${p.id}`}>
                              {t.servers.cityLabel}
                            </label>
                            <input
                              id={`edit-city-${p.id}`}
                              type="text"
                              className="field-input"
                              placeholder="e.g. Dallas"
                              value={editCity}
                              onChange={(e) => setEditCity(e.target.value)}
                            />
                          </div>
                          <div>
                            <label className="field-label" htmlFor={`edit-mtu-${p.id}`}>
                              {t.servers.mtuOverrideLabel}
                            </label>
                            <div className="btn-row">
                              <input
                                id={`edit-mtu-${p.id}`}
                                type="number"
                                min={1280}
                                max={1500}
                                className="field-input mono"
                                placeholder="Auto (1420)"
                                value={editMtu}
                                onChange={(e) => setEditMtu(e.target.value)}
                              />
                              <button
                                type="button"
                                className="btn"
                                disabled={!isTauriRuntime() || probingMtu}
                                onClick={async () => {
                                  setListError(null);
                                  setProbingMtu(true);
                                  try {
                                    const res = await autoProbeMtu(p.id);
                                    if (res.pathMtu != null) {
                                      setEditMtu(String(res.pathMtu));
                                    }
                                    setListMessage(res.note);
                                  } catch (err) {
                                    setListError(err instanceof Error ? err.message : String(err));
                                  } finally {
                                    setProbingMtu(false);
                                  }
                                }}
                              >
                                {probingMtu ? t.common.checking : t.servers.autoProbeMtuBtn}
                              </button>
                            </div>
                          </div>
                          <div>
                            <label className="field-label" htmlFor={`edit-ka-${p.id}`}>
                              {t.servers.keepaliveOverrideLabel}
                            </label>
                            <div className="btn-row">
                              <input
                                id={`edit-ka-${p.id}`}
                                type="number"
                                min={0}
                                max={65535}
                                className="field-input mono"
                                placeholder="25"
                                value={editKeepalive}
                                onChange={(e) => setEditKeepalive(e.target.value)}
                              />
                              <button
                                type="button"
                                className="btn"
                                onClick={() => setEditKeepalive('25')}
                              >
                                25s
                              </button>
                              <button
                                type="button"
                                className="btn"
                                onClick={() => setEditKeepalive('15')}
                              >
                                15s (CGNAT)
                              </button>
                            </div>
                            <p className="muted-text" style={{ marginTop: '4px', fontSize: '11.5px' }}>
                              {t.servers.keepaliveGuide}
                            </p>
                          </div>
                        </div>

                        <div className="btn-row">
                          <button
                            type="button"
                            className="btn btn-primary"
                            disabled={savingEdit}
                            onClick={async () => {
                              setListError(null);
                              setSavingEdit(true);
                              try {
                                const parsedMtu = editMtu.trim() ? Number(editMtu.trim()) : null;
                                const parsedKa = editKeepalive.trim()
                                  ? Number(editKeepalive.trim())
                                  : null;
                                await updateProfileMetadata(p.id, {
                                  name: editName.trim() || null,
                                  country: editCountry.trim() ? editCountry.trim() : null,
                                  city: editCity.trim() ? editCity.trim() : null,
                                  mtuOverride:
                                    parsedMtu != null && Number.isFinite(parsedMtu)
                                      ? parsedMtu
                                      : null,
                                  keepaliveOverride:
                                    parsedKa != null && Number.isFinite(parsedKa) ? parsedKa : null,
                                });
                                setEditingId(null);
                                await onProfilesChanged();
                              } catch (err) {
                                setListError(err instanceof Error ? err.message : String(err));
                              } finally {
                                setSavingEdit(false);
                              }
                            }}
                          >
                            {t.common.confirm}
                          </button>
                          <button type="button" className="btn" onClick={() => setEditingId(null)}>
                            {t.common.cancel}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>

                  <div className="btn-row">
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={t.servers.favoriteLabel}
                      aria-pressed={p.favorite}
                      onClick={async () => {
                        await setProfileFavorite(p.id, !p.favorite);
                        await onProfilesChanged();
                      }}
                    >
                      <Star size={15} fill={p.favorite ? 'currentColor' : 'none'} aria-hidden="true" />
                    </button>

                    <button
                      type="button"
                      className="btn"
                      disabled={!isTauriRuntime() || probingId === p.id}
                      onClick={async () => {
                        setListError(null);
                        setProbingId(p.id);
                        try {
                          await probeProfile(p.id);
                          await onProfilesChanged();
                        } catch (err) {
                          setListError(err instanceof Error ? err.message : String(err));
                        } finally {
                          setProbingId(null);
                        }
                      }}
                    >
                      <Activity size={14} aria-hidden="true" />
                      <span>{probingId === p.id ? t.common.checking : t.servers.probeBtn}</span>
                    </button>

                    <button
                      type="button"
                      className="btn btn-primary"
                      disabled={!serviceReachable || isConnected}
                      onClick={() => onConnectProfile(p.id)}
                    >
                      <Power size={14} aria-hidden="true" />
                      <span>{t.servers.connectProfileBtn}</span>
                    </button>

                    <button
                      type="button"
                      className="btn"
                      aria-expanded={editingId === p.id}
                      onClick={() => {
                        if (editingId === p.id) {
                          setEditingId(null);
                        } else {
                          setEditingId(p.id);
                          setEditName(p.name);
                          setEditCountry(p.country ?? '');
                          setEditCity(p.city ?? '');
                          setEditMtu(p.mtuOverride != null ? String(p.mtuOverride) : '');
                          setEditKeepalive(
                            p.keepaliveOverride != null ? String(p.keepaliveOverride) : '',
                          );
                        }
                      }}
                    >
                      <SlidersHorizontal size={14} aria-hidden="true" />
                      <span>{t.servers.editBtn}</span>
                    </button>

                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={t.servers.renameBtn}
                      onClick={() => {
                        setRenamingId(p.id);
                        setRenameText(p.name);
                      }}
                    >
                      <Pencil size={14} aria-hidden="true" />
                    </button>

                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={t.servers.exportBtn}
                      onClick={() => {
                        setListMessage(null);
                        setListError(null);
                        setExportCandidate(p);
                      }}
                    >
                      <Download size={14} aria-hidden="true" />
                    </button>

                    <button
                      type="button"
                      className="icon-btn"
                      aria-label={t.servers.deleteBtn}
                      onClick={async () => {
                        await deleteProfile(p.id);
                        await onProfilesChanged();
                      }}
                    >
                      <Trash2 size={14} aria-hidden="true" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </article>

      {/* 4-Way Config Importer */}
      <article className="card stack-md">
        <div>
          <h2 className="card-title">{t.servers.importerTitle}</h2>
          <p className="muted-text">{t.app.localOnlyBadge}</p>
        </div>

        <div className="tab-bar" role="tablist" aria-label={t.servers.importerTitle}>
          {(
            [
              ['file', t.servers.tabFile, Upload],
              ['paste', t.servers.tabPaste, FileCode2],
              ['qr', t.servers.tabQr, QrCode],
              ['manual', t.servers.tabManual, KeyRound],
            ] as const
          ).map(([id, label, Icon]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              className="tab-btn"
              onClick={() => {
                setTab(id);
                setImportError(null);
                setImportSuccess(null);
              }}
            >
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px' }}>
                <Icon size={14} aria-hidden="true" />
                {label}
              </span>
            </button>
          ))}
        </div>

        <div style={{ maxWidth: '360px' }}>
          <label htmlFor="import-profile-name" className="field-label">
            {t.servers.profileNameLabel}
          </label>
          <input
            id="import-profile-name"
            type="text"
            className="field-input"
            value={profileName}
            onChange={(e) => setProfileName(e.target.value)}
            placeholder={t.servers.profileNamePlaceholder}
          />
        </div>

        {tab === 'file' && (
          <div className="stack-md">
            <label className="btn" style={{ width: 'fit-content' }}>
              <Upload size={15} aria-hidden="true" />
              <span>{t.servers.chooseConfBtn}</span>
              <input
                type="file"
                accept=".conf,.txt"
                style={{ display: 'none' }}
                onChange={(e) => void handleConfFileSelected(e.target.files?.[0])}
              />
            </label>
          </div>
        )}

        {tab === 'qr' && (
          <div className="stack-md">
            <p className="muted-text">{t.servers.qrHint}</p>
            <label className="btn" style={{ width: 'fit-content' }}>
              <QrCode size={15} aria-hidden="true" />
              <span>{t.servers.chooseQrBtn}</span>
              <input
                type="file"
                accept="image/png,image/jpeg,image/webp,image/svg+xml"
                style={{ display: 'none' }}
                onChange={(e) => void handleQrFileSelected(e.target.files?.[0])}
              />
            </label>
          </div>
        )}

        {(tab === 'paste' || (tab === 'file' && rawText) || (tab === 'qr' && rawText)) && (
          <div className="stack-md">
            <div>
              <label htmlFor="wg-conf-input" className="field-label">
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
                className="btn"
                onClick={() => void handleValidatePreview(rawText)}
              >
                <CheckCircle2 size={15} aria-hidden="true" />
                <span>{t.servers.validateOnlyBtn}</span>
              </button>

              <button
                type="button"
                className="btn btn-primary"
                disabled={!isTauriRuntime() || busyImport}
                onClick={() => void handleSaveTextProfile()}
              >
                <span>{t.servers.saveEncryptedBtn}</span>
              </button>

              <button
                type="button"
                className="btn"
                onClick={() => {
                  setRawText(SYNTHETIC_EXAMPLE_CONF);
                  void handleValidatePreview(SYNTHETIC_EXAMPLE_CONF);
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
                  setImportError(null);
                }}
              >
                <Trash2 size={15} aria-hidden="true" />
                <span>{t.servers.clearBtn}</span>
              </button>
            </div>
          </div>
        )}

        {tab === 'manual' && (
          <div className="stack-md">
            <div className="btn-row">
              <button
                type="button"
                className="btn"
                disabled={!isTauriRuntime()}
                onClick={() => void handleGenerateKeypair()}
              >
                <KeyRound size={15} aria-hidden="true" />
                <span>{t.servers.generateKeysBtn}</span>
              </button>
            </div>

            {mGeneratedPub && (
              <div className="alert-ok">
                <div>{t.servers.generatedPubHint}</div>
                <div className="mono">{mGeneratedPub}</div>
              </div>
            )}

            <div className="field-grid">
              <div>
                <label className="field-label" htmlFor="m-priv">
                  {t.servers.manualPrivateKey}
                </label>
                <input
                  id="m-priv"
                  type="password"
                  className="field-input mono"
                  value={mPrivateKey}
                  onChange={(e) => setMPrivateKey(e.target.value)}
                />
              </div>
              <div>
                <label className="field-label" htmlFor="m-addr">
                  {t.servers.manualAddress}
                </label>
                <input
                  id="m-addr"
                  type="text"
                  className="field-input mono"
                  value={mAddress}
                  onChange={(e) => setMAddress(e.target.value)}
                />
              </div>
              <div>
                <label className="field-label" htmlFor="m-dns">
                  {t.servers.manualDns}
                </label>
                <input
                  id="m-dns"
                  type="text"
                  className="field-input mono"
                  value={mDns}
                  onChange={(e) => setMDns(e.target.value)}
                />
              </div>
              <div>
                <label className="field-label" htmlFor="m-mtu">
                  {t.servers.manualMtu}
                </label>
                <input
                  id="m-mtu"
                  type="text"
                  className="field-input mono"
                  value={mMtu}
                  onChange={(e) => setMMtu(e.target.value)}
                />
              </div>
              <div>
                <label className="field-label" htmlFor="m-pub">
                  {t.servers.manualPeerPub}
                </label>
                <input
                  id="m-pub"
                  type="text"
                  className="field-input mono"
                  value={mPeerPub}
                  onChange={(e) => setMPeerPub(e.target.value)}
                />
              </div>
              <div>
                <label className="field-label" htmlFor="m-psk">
                  {t.servers.manualPsk}
                </label>
                <input
                  id="m-psk"
                  type="password"
                  className="field-input mono"
                  value={mPsk}
                  onChange={(e) => setMPsk(e.target.value)}
                />
              </div>
              <div>
                <label className="field-label" htmlFor="m-ep">
                  {t.servers.manualEndpoint}
                </label>
                <input
                  id="m-ep"
                  type="text"
                  className="field-input mono"
                  placeholder="203.0.113.10:51820"
                  value={mEndpoint}
                  onChange={(e) => setMEndpoint(e.target.value)}
                />
              </div>
              <div>
                <label className="field-label" htmlFor="m-aips">
                  {t.servers.manualAllowedIps}
                </label>
                <input
                  id="m-aips"
                  type="text"
                  className="field-input mono"
                  value={mAllowedIps}
                  onChange={(e) => setMAllowedIps(e.target.value)}
                />
              </div>
              <div>
                <label className="field-label" htmlFor="m-ka">
                  {t.servers.manualKeepalive}
                </label>
                <input
                  id="m-ka"
                  type="text"
                  className="field-input mono"
                  value={mKeepalive}
                  onChange={(e) => setMKeepalive(e.target.value)}
                />
                <p className="muted-text" style={{ marginTop: '4px', fontSize: '11.5px' }}>
                  {t.servers.keepaliveGuide}
                </p>
              </div>
            </div>

            <div className="btn-row">
              <button
                type="button"
                className="btn btn-primary"
                disabled={!isTauriRuntime() || busyImport}
                onClick={() => void handleSaveManual()}
              >
                <span>{t.servers.saveEncryptedBtn}</span>
              </button>
            </div>
          </div>
        )}

        {importError != null && (
            <div className="alert-error" role="alert">
              {formatConfigError(importError)}
            </div>
        )}
        {importSuccess && <div className="alert-ok">{importSuccess}</div>}

        <div>
          <h3 className="card-title">{t.servers.resultTitle}</h3>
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
                    Peer #{idx + 1} — {t.dashboard.endpointLabel}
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
        </div>
      </article>
    </section>
  );
}
