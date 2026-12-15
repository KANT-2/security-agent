import i18n from 'i18next'
import { initReactI18next } from 'react-i18next'
import ko from './ko.json'

/**
 * The words of the screen, one JSON file per language. Only Korean exists for now; to add a
 * language, add its file to `resources` and choose it with `lng`.
 *
 * Text from the model or the servers never goes into a translation as a value of `<Trans>`: Trans
 * parses its string as markup. Pass such text as the content of a component instead, which React
 * shows as plain text (SEC-06). `t()` returns plain strings, which React escapes.
 */
export const resources = { ko: { translation: ko } } as const

void i18n.use(initReactI18next).init({
  lng: 'ko',
  fallbackLng: 'ko',
  resources,
  initAsync: false,
  // React escapes what it renders.
  interpolation: { escapeValue: false },
  react: { transSupportBasicHtmlNodes: false, transKeepBasicHtmlNodesFor: [] },
})

if (typeof document !== 'undefined') document.documentElement.lang = i18n.language

export default i18n
