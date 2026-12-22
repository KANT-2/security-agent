import { useEffect, useState } from 'react'

/**
 * The open page: a conversation (none for a new one), the servers, the settings, the users, the
 * classifications, the checks, the suppressions, or the runbooks, the history or the collected values
 * of one server.
 */
export type Route =
  | { page: 'chat'; conversation: string | null }
  | { page: 'servers' }
  | { page: 'fix'; server: string; advisory: string | null }
  | { page: 'history'; server: string }
  | { page: 'collected'; server: string }
  | { page: 'settings' }
  | { page: 'users' }
  | { page: 'classifications' }
  | { page: 'checks' }
  | { page: 'suppressions' }

const CONVERSATION = /^#\/c\/([\w-]+)$/
const SERVERS = '#/servers'
const FIX = /^#\/fix\/([\w.-]+)(?:\/([^/]+))?$/
const HISTORY = /^#\/history\/([\w.-]+)$/
const COLLECTED = /^#\/collected\/([\w.-]+)$/
const SETTINGS = '#/settings'
const USERS = '#/users'
const CLASSIFICATIONS = '#/classifications'
const CHECKS = '#/checks'
const SUPPRESSIONS = '#/suppressions'

/** The address of a server's runbooks, or of the one of a vulnerability. */
export function fixLink(server: string, advisory: string | null = null): string {
  return `#/fix/${server}${advisory ? `/${encodeURIComponent(advisory)}` : ''}`
}

/** The text of an address, or null for one nobody can read. */
function decoded(text: string): string | null {
  try {
    return decodeURIComponent(text)
  } catch {
    return null
  }
}

function read(): Route {
  const hash = window.location.hash
  if (hash === SERVERS) return { page: 'servers' }
  if (hash === SETTINGS) return { page: 'settings' }
  if (hash === USERS) return { page: 'users' }
  if (hash === CLASSIFICATIONS) return { page: 'classifications' }
  if (hash === CHECKS) return { page: 'checks' }
  if (hash === SUPPRESSIONS) return { page: 'suppressions' }
  const fix = FIX.exec(hash)
  if (fix) return { page: 'fix', server: fix[1], advisory: fix[2] ? decoded(fix[2]) : null }
  const history = HISTORY.exec(hash)?.[1]
  if (history) return { page: 'history', server: history }
  const collected = COLLECTED.exec(hash)?.[1]
  if (collected) return { page: 'collected', server: collected }
  return { page: 'chat', conversation: CONVERSATION.exec(hash)?.[1] ?? null }
}

function hashOf(route: Route): string {
  if (route.page === 'servers') return SERVERS
  if (route.page === 'fix') return fixLink(route.server, route.advisory)
  if (route.page === 'history') return `#/history/${route.server}`
  if (route.page === 'collected') return `#/collected/${route.server}`
  if (route.page === 'settings') return SETTINGS
  if (route.page === 'users') return USERS
  if (route.page === 'classifications') return CLASSIFICATIONS
  if (route.page === 'checks') return CHECKS
  if (route.page === 'suppressions') return SUPPRESSIONS
  return route.conversation ? `#/c/${route.conversation}` : ''
}

/**
 * The open page, kept in the address so reloading and going back work: #/c/<id> for a
 * conversation, #/servers for the servers, #/fix/<server>[/<advisory>] for its runbooks,
 * #/history/<server> for its scans, #/collected/<server> for what was last collected, #/settings for the settings, #/users for the users,
 * #/classifications for the classifications, #/checks for the checks, #/suppressions for the
 * suppressions, and nothing for a new conversation.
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
