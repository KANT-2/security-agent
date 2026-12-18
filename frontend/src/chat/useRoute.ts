import { useEffect, useState } from 'react'

/**
 * The open page: a conversation (none for a new one), the registered servers, or the warning
 * before leaving for an address a model wrote.
 */
export type Route =
  | { page: 'chat'; conversation: string | null }
  | { page: 'servers' }
  | { page: 'redirect'; to: string }

const CONVERSATION = /^#\/c\/([\w-]+)$/
const SERVERS = '#/servers'
const REDIRECT = '#/redirect-warning?'

function read(): Route {
  const hash = window.location.hash
  if (hash === SERVERS) return { page: 'servers' }
  if (hash.startsWith(REDIRECT)) {
    return { page: 'redirect', to: new URLSearchParams(hash.slice(REDIRECT.length)).get('q') ?? '' }
  }
  return { page: 'chat', conversation: CONVERSATION.exec(hash)?.[1] ?? null }
}

function hashOf(route: Route): string {
  if (route.page === 'servers') return SERVERS
  if (route.page === 'redirect') return redirectWarning(route.to)
  return route.conversation ? `#/c/${route.conversation}` : ''
}

/**
 * The page that warns before going to `to` (#133). The address stays after `#`, so it reaches no
 * server, not even this app's.
 */
export function redirectWarning(to: string): string {
  return `${REDIRECT}${new URLSearchParams({ q: to })}`
}

/**
 * The open page, kept in the address so reloading and going back work: #/c/<id> for a
 * conversation, #/servers for the servers, #/redirect-warning?q=<address> for the warning, and
 * nothing for a new conversation.
 */
export function useRoute(): [Route, (route: Route) => void] {
  const [current, setCurrent] = useState(read)

  useEffect(() => {
    const changed = () => setCurrent(read())
    window.addEventListener('hashchange', changed)
    return () => window.removeEventListener('hashchange', changed)
  }, [])

  function go(route: Route) {
    const hash = hashOf(route)
    if (window.location.hash !== hash) {
      window.history.pushState(null, '', hash || window.location.pathname + window.location.search)
    }
    setCurrent(route)
  }

  return [current, go]
}
