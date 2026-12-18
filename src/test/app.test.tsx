import { describe, expect, it, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import App from '../App';
import { en } from '../i18n/en';
import { bn } from '../i18n/bn';
import { formatConfigError } from '../i18n/errors';

function collectKeys(obj: Record<string, unknown>, prefix = ''): string[] {
  return Object.entries(obj).flatMap(([k, v]) => {
    const path = prefix ? `${prefix}.${k}` : k;
    if (v && typeof v === 'object') {
      return collectKeys(v as Record<string, unknown>, path);
    }
    expect(typeof v).toBe('string');
    expect((v as string).trim().length).toBeGreaterThan(0);
    return [path];
  });
}

describe('i18n parity & localized error mapping', () => {
  it('has identical non-empty keys in English and Bangla dictionaries', () => {
    const enKeys = collectKeys(en).sort();
    const bnKeys = collectKeys(bn).sort();
    expect(bnKeys).toEqual(enKeys);
  });

  it('maps ConfigValidationError codes to plain English and Bangla messages', () => {
    const err = { code: 'all_zero_key' as const, line: 2, message: 'raw' };
    expect(formatConfigError(err, 'en')).toContain('Line 2:');
    expect(formatConfigError(err, 'bn')).toContain('লাইন 2:');
  });
});

describe('HoneyShield App Prompt 3 UI', () => {
  beforeEach(() => {
    localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    document.documentElement.removeAttribute('data-reduced-motion');
  });

  it('navigates across all 7 screens and keeps Connect disabled when service offline', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    const connectBtn = screen.getByRole('button', { name: en.dashboard.connectBtn });
    expect(connectBtn).toBeDisabled();

    fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: new RegExp(en.nav.servers) }));
    expect(screen.getByRole('heading', { name: en.servers.title })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: new RegExp(en.nav.statistics) }));
    expect(screen.getByRole('heading', { name: en.statistics.title })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: new RegExp(en.nav.protection) }));
    expect(screen.getByRole('heading', { name: en.protection.title })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: new RegExp(en.nav.settings) }));
    expect(screen.getByRole('heading', { name: en.settings.title })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: new RegExp(en.nav.diagnostics) }));
    expect(screen.getByRole('heading', { name: en.diagnostics.title })).toBeInTheDocument();

    fireEvent.keyDown(window, { key: '7', ctrlKey: true });
    expect(screen.getByRole('heading', { name: en.help.title })).toBeInTheDocument();
  });

  it('switches theme, language (EN/BN), and reduced motion', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: 'বাংলা' }));
    expect(screen.getByRole('heading', { name: bn.dashboard.title })).toBeInTheDocument();
    expect(document.documentElement.lang).toBe('bn');

    fireEvent.click(screen.getByRole('button', { name: new RegExp(bn.nav.settings) }));
    fireEvent.click(screen.getByRole('button', { name: bn.settings.themeDark }));
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');

    fireEvent.click(screen.getByRole('button', { name: bn.settings.motionReduced }));
    expect(document.documentElement.getAttribute('data-reduced-motion')).toBe('true');
  });

  it('validates synthetic config and displays plain-language error on bad key in Paste tab', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: new RegExp(en.nav.servers) }));
    fireEvent.click(screen.getByRole('tab', { name: en.servers.tabPaste }));
    fireEvent.click(screen.getByRole('button', { name: en.servers.sampleValidBtn }));

    await waitFor(() => {
      expect(screen.getByText('[redacted]:51820')).toBeInTheDocument();
    });

    const textarea = screen.getByLabelText(en.servers.textareaLabel);
    fireEvent.change(textarea, { target: { value: '[Interface]\nPrivateKey = badkey' } });
    fireEvent.click(screen.getByRole('button', { name: en.servers.validateOnlyBtn }));

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent('Line 2:');
    });
  });

  it('renders Prompt 4 Protection controls, Emergency Restore, and Diagnostics leak check suite', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: new RegExp(en.nav.protection) }));
    expect(screen.getByRole('button', { name: en.protection.modeStrict })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: en.protection.emergencyBtn })).toBeInTheDocument();
    expect(screen.getByText(en.protection.webrtcBody)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: en.protection.dnsModeDoH }));
    expect(screen.getByLabelText(en.protection.dnsModeDoH)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: en.protection.modeStrict }));
    expect(screen.getByRole('button', { name: en.protection.modeStrict })).toHaveAttribute('aria-pressed', 'true');

    fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: new RegExp(en.nav.diagnostics) }));
    const leakBtn = screen.getByRole('button', { name: en.diagnostics.runLeakBtn });
    fireEvent.click(leakBtn);
    await waitFor(() => {
      expect(screen.getByText(en.diagnostics.checkWebRtc)).toBeInTheDocument();
    });
  });
});
