import { QueryCache, QueryClient, QueryClientProvider, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ApiError, getJson, type PageSession, postEmpty } from './api/client'
import { SignInPage } from './auth/SignInPage'
import { ChatApp } from './chat/ChatApp'
import { goTarget } from './chat/goLink'
import { RedirectWarning } from './chat/RedirectWarning'
import { Problem } from './common/Problem'

const PREVIEW = import.meta.env.DEV && new URLSearchParams(location.search).has('preview')

/** The chat, or on its own the warning before leaving for an address a model wrote (#133). */
export default function App() {
  const to = goTarget(window.location)
  return to === null ? <Chat /> : <RedirectWarning to={to} />
}

/** A session that ended, as after 12 hours or when the user is disabled, asks to sign in again. */
function makeClient() {
  const client: QueryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
    queryCache: new QueryCache({
      onError: (error, query) => {
        if (error instanceof ApiError && error.status === 401 && query.queryKey[0] !== 'session') {
          void client.invalidateQueries({ queryKey: ['session'] })
        }
      },
    }),
  })
  return client
}

function Chat() {
  const { t } = useTranslation()
  const [client] = useState(makeClient)
  return (
    <QueryClientProvider client={client}>
      {PREVIEW && <p className="preview-banner">{t('app.preview')}</p>}
      <Gate />
    </QueryClientProvider>
  )
}

/**
 * Signing in first in production (WEB-01). In development nobody signs in and the page is the
 * first administrator's, as a banner says.
 */
function Gate() {
  const { t } = useTranslation()
  const client = useQueryClient()
  const session = useQuery({ queryKey: ['session'], queryFn: () => getJson<PageSession>('/api/auth') })

  async function signOut() {
    await postEmpty('/api/auth/sign-out')
    // Nothing read for this user stays for the next one.
    client.removeQueries({ predicate: (query) => query.queryKey[0] !== 'session' })
    client.setQueryData<PageSession>(['session'], { production: true, user: null })
  }

  if (session.isPending) return <p className="gate-note">{t('auth.checking')}</p>
  if (session.isError) {
    return (
      <Problem title={t('auth.sessionFailed')} error={session.error} onRetry={() => session.refetch()} retrying={session.isFetching} />
    )
  }
  const { production, user } = session.data
  if (production && !user) return <SignInPage />
  return (
    <>
      {!production && <p className="dev-banner">{t('app.development')}</p>}
      <ChatApp user={user} admin={!production || !!user?.admin} onSignOut={production ? signOut : undefined} />
    </>
  )
}
