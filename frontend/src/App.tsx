import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChatApp } from './chat/ChatApp'
import { goTarget } from './chat/goLink'
import { RedirectWarning } from './chat/RedirectWarning'

const PREVIEW = import.meta.env.DEV && new URLSearchParams(location.search).has('preview')

/** The chat, or on its own the warning before leaving for an address a model wrote (#133). */
export default function App() {
  const to = goTarget(window.location)
  return to === null ? <Chat /> : <RedirectWarning to={to} />
}

function Chat() {
  const { t } = useTranslation()
  const [client] = useState(() => new QueryClient({ defaultOptions: { queries: { retry: false } } }))
  return (
    <QueryClientProvider client={client}>
      {PREVIEW && <p className="preview-banner">{t('app.preview')}</p>}
      <ChatApp />
    </QueryClientProvider>
  )
}
