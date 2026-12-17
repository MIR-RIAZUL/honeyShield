import { describe, expect, it, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import App from '../App';
import { en } from '../i18n/en';
import { bn } from '../i18n/bn';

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

describe('i18n parity', () => {
  it('has identical non-empty keys in English and Bangla dictionaries', () => {
    const enKeys = collectKeys(en).sort();
    const bnKeys = collectKeys(bn).sort();
    expect(bnKeys).toEqual(enKeys);
  });
});

describe('HoneyShield App shell', () => {
  beforeEach(() => {
    localStorage.clear();
    document.documentElement.removeAttribute('data-theme');
    document.documentElement.removeAttribute('data-reduced-motion');
  });

  it('navigates across all 7 screens and supports keyboard shortcuts', async () => {
    render(<App />);
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: en.dashboard.title })).toBeInTheDocument();
    });

    fireEvent.click(screen.getByRole('button', { name: new RegExp(en.nav.servers) }));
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

  it('validates synthetic config with redacted endpoint preview', async () => {
    render(<App />);
    fireEvent.click(screen.getByRole('button', { name: new RegExp(en.nav.servers) }));
    fireEvent.click(screen.getByRole('button', { name: en.servers.sampleValidBtn }));

    await waitFor(() => {
      expect(screen.getByText('[redacted]:51820')).toBeInTheDocument();
    });
  });
});
