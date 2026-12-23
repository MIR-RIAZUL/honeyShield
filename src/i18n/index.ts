import { en, type TranslationKeys } from './en';

export type Locale = 'en';

export const translations: Record<Locale, TranslationKeys> = {
  en,
};

export function getDictionary(_locale: Locale = 'en'): TranslationKeys {
  return translations.en;
}
