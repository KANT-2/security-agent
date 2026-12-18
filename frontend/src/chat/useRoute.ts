import { useEffect, useState } from 'react'

/** The open page: a conversation (none for a new one), or the registered servers. */
export type Route = { page: 'chat'; conversation: string | null } | { page: 'servers' }

const CONVERSATION = /^#\/c\/([\w-]+)$/
const SERVERS = '#/servers'

function read(): Route {
  const hash = window.location.hash
  if (hash === SERVERS) return { page: 'servers' }
  return { page: 'chat', conversation: CONVERSATION.exec(hash)?.[1] ?? null }
}

function hashOf(route: Route): string {
  if (route.page === 'servers') return SERVERS
  return route.conversation ? `#/c/${route.conversation}` : ''
}

/**
 * The open page, kept in the address so reloading and going back work: #/c/<id> for a
 * conversation, #/servers for the servers, and nothing for a new conversation.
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
