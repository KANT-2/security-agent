import './i18n/i18n'
import '@fontsource/ibm-plex-sans-kr/400.css'
import '@fontsource/ibm-plex-sans-kr/500.css'
import '@fontsource/ibm-plex-sans-kr/600.css'
import '@fontsource/ibm-plex-mono/400.css'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import App from './App.tsx'

// `?preview` in development shows the screen with made-up answers, without a server or a model.
if (import.meta.env.DEV && new URLSearchParams(location.search).has('preview')) {
  const { installPreviewApi } = await import('./preview/previewApi')
  installPreviewApi()
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
