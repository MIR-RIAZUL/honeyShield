import React from 'react';
import ReactDOM from 'react-dom/client';

import '@fontsource/ibm-plex-sans/400.css';
import '@fontsource/ibm-plex-sans/500.css';
import '@fontsource/ibm-plex-sans/600.css';
import '@fontsource/ibm-plex-sans/700.css';
import '@fontsource/ibm-plex-mono/400.css';
import '@fontsource/ibm-plex-mono/600.css';

import './styles/tokens.css';
import './styles/app.css';
import App from './App';
import { ErrorBoundary } from './components/ErrorBoundary';

// Apply theme & text scale synchronously before React mounts to avoid any first-paint flash.
(() => {
  const params = new URLSearchParams(window.location.search);
  const qTheme = params.get('theme');
  const savedTheme = localStorage.getItem('hs_theme');
  const pref =
    qTheme === 'light' || qTheme === 'dark' || qTheme === 'auto'
      ? qTheme
      : savedTheme === 'light' || savedTheme === 'dark' || savedTheme === 'auto'
        ? savedTheme
        : 'auto';
  const resolved =
    pref === 'light' || pref === 'dark'
      ? pref
      : window.matchMedia?.('(prefers-color-scheme: dark)').matches
        ? 'dark'
        : 'light';
  document.documentElement.setAttribute('data-theme', resolved);
  document.documentElement.lang = 'en';

  const scale = localStorage.getItem('hs_text_scale');
  if (scale === '115' || scale === '130') {
    document.documentElement.setAttribute('data-text-scale', scale);
  }
})();

ReactDOM.createRoot(document.getElementById('root') as HTMLElement).render(
  <React.StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </React.StrictMode>,
);
