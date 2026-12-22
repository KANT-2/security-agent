import { useEffect, useState } from 'react'
import { SERVER_STATES, type ServerState } from '../overview/serverState'

/** The parts of a server's page, in the order they are shown. */
export const SERVER_TABS = ['results', 'history', 'collected', 'settings'] as const
export type ServerTab = (typeof SERVER_TABS)[number]

/** The pages that are only a name in the address. */
const PLAIN = ['settings', 'users', 'classifications', 'suppressions'] as const

/**
 * The open page. `home` is the bare address: where all servers stand for administrators, and a
 * new conversation for other users. `find` is what someone looked for from another page.
 */
export type Route =
  | { page: 'home' }
  | { page: 'overview'; find: string }
  | { page: 'chat'; conversation: string | null }
  | { page: 'servers'; state: ServerState | null }
  | { page: 'server'; server: string; tab: ServerTab; advisory: string | null }
  | { page: 'checks'; find: string }
  | { page: (typeof PLAIN)[number] }

const NEW = '#/new'
const CONVERSATION = /^#\/c\/([\w-]+)$/
const SERVERS = /^#\/servers(?:\?state=(\w+))?$/
const SERVER = /^#\/servers\/([\w.-]+)(?:\/(history|collected|settings))?$/
const FIX = /^#\/fix\/([\w.-]+)(?:\/([^/]+))?$/
// How the history and the collected values were addressed before a server had one page: alerts and
// bookmarks still hold these.
const OLD = /^#\/(history|collected)\/([\w.-]+)$/
const FOUND = /^#\/(overview|checks)(?:\/([^/]+))?$/

/** The address of one part of a server's page. */
export function serverLink(server: string, tab: ServerTab = 'results'): string {
  return `#/servers/${server}${tab === 'results' ? '' : `/${tab}`}`
}

/** The address of what to fix on a server, with the package of a vulnerability open. */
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
  const { hash } = window.location
  if (hash === NEW) return { page: 'chat', conversation: null }
  const conversation = CONVERSATION.exec(hash)?.[1]
  if (conversation) return { page: 'chat', conversation }
  const servers = SERVERS.exec(hash)
  if (servers) return { page: 'servers', state: SERVER_STATES.find((state) => state === servers[1]) ?? null }
  const server = SERVER.exec(hash)
  if (server) return { page: 'server', server: server[1], tab: (server[2] as ServerTab | undefined) ?? 'results', advisory: null }
  const fix = FIX.exec(hash)
  if (fix) return { page: 'server', server: fix[1], tab: 'results', advisory: fix[2] ? decoded(fix[2]) : null }
  const old = OLD.exec(hash)
  if (old) return { page: 'server', server: old[2], tab: old[1] as ServerTab, advisory: null }
  const found = FOUND.exec(hash)
  if (found) return { page: found[1] as 'overview' | 'checks', find: decoded(found[2] ?? '') ?? '' }
  const plain = PLAIN.find((page) => hash === `#/${page}`)
  return plain ? { page: plain } : { page: 'home' }
}

function hashOf(route: Route): string {
  switch (route.page) {
    case 'home':
      return ''
    case 'chat':
      return route.conversation ? `#/c/${route.conversation}` : NEW
    case 'servers':
      return `#/servers${route.state ? `?state=${route.state}` : ''}`
    case 'server':
      return route.advisory ? fixLink(route.server, route.advisory) : serverLink(route.server, route.tab)
    case 'overview':
    case 'checks':
      return `#/${route.page}${route.find ? `/${encodeURIComponent(route.find)}` : ''}`
    default:
      return `#/${route.page}`
  }
}

/** The open page, kept in the address so reloading, going back and sending a link work. */
export function useRoute(): [Route, (route: Route) => void] {
  const [current, setCurrent] = useState(read)

  useEffect(() => {
    const changed = () => setCurrent(read())
    window.addEventListener('hashchange', changed)
    // Going back to the bare address changes no hash in some browsers.
    window.addEventListener('popstate', changed)
    return () => {
      window.removeEventListener('hashchange', changed)
      window.removeEventListener('popstate', changed)
    }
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
