import { en, type TranslationKeys } from './en';
import { bn } from './bn';

export type Locale = 'en' | 'bn';

export const translations: Record<Locale, { [K in keyof TranslationKeys]: Record<string, string> }> = {
  en,
  bn,
};

export function getDictionary(locale: Locale) {
  return locale === 'bn' ? bn : en;
}
