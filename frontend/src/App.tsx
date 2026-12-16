import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChatApp } from './chat/ChatApp'

const PREVIEW = import.meta.env.DEV && new URLSearchParams(location.search).has('preview')

export default function App() {
  const { t } = useTranslation()
  const [client] = useState(() => new QueryClient({ defaultOptions: { queries: { retry: false } } }))
  return (
    <QueryClientProvider client={client}>
      {PREVIEW && <p className="preview-banner">{t('app.preview')}</p>}
      <ChatApp />
    </QueryClientProvider>
  )
}
