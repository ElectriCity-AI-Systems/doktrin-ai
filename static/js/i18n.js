/**
 * DOKTRIN-AI — Internationalization (i18n) module
 * Loads locale JSON and provides translation helpers.
 */

const DEFAULT_LOCALE = 'de';
const SUPPORTED_LOCALES = ['de', 'en'];
const FALLBACK_LOCALE = 'en';

let currentLocale = DEFAULT_LOCALE;
let translations = {};
let isReady = false;
let readyCallbacks = [];

async function loadLocale(locale) {
  const target = SUPPORTED_LOCALES.includes(locale) ? locale : FALLBACK_LOCALE;
  try {
    const res = await fetch(`/static/locales/${target}.json`, { cache: 'no-store' });
    if (!res.ok) throw new Error(`Failed to load locale ${target}`);
    translations = await res.json();
    currentLocale = target;
    document.documentElement.lang = target;
    isReady = true;
    readyCallbacks.forEach(cb => cb());
  } catch (err) {
    console.error('[i18n] load error', err);
    translations = {};
  }
}

export function initI18n() {
  const stored = localStorage.getItem('doktrin-locale');
  const browser = navigator.language?.slice(0, 2);
  const initial = stored || (SUPPORTED_LOCALES.includes(browser) ? browser : DEFAULT_LOCALE);
  loadLocale(initial);
}

export function setLocale(locale) {
  localStorage.setItem('doktrin-locale', locale);
  loadLocale(locale).then(() => {
    document.dispatchEvent(new CustomEvent('i18n:changed', { detail: { locale } }));
  });
}

export function getLocale() {
  return currentLocale;
}

export function onReady(cb) {
  if (isReady) cb();
  else readyCallbacks.push(cb);
}

export function t(key, fallback = '') {
  const parts = key.split('.');
  let node = translations;
  for (const part of parts) {
    if (node && typeof node === 'object' && part in node) {
      node = node[part];
    } else {
      return fallback || key;
    }
  }
  return typeof node === 'string' ? node : fallback || key;
}

export function formatDate(date, opts = {}) {
  const d = date instanceof Date ? date : new Date(date);
  return d.toLocaleString(currentLocale, { dateStyle: 'short', timeStyle: 'medium', ...opts });
}

export function formatNumber(num, opts = {}) {
  return new Intl.NumberFormat(currentLocale, opts).format(num);
}
