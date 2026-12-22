const KEY = 'vuln-agent.recent-servers'
const MOST = 3

/** The servers opened last in this browser, the latest first. Only their registered names are kept. */
export function recentServers(): string[] {
  try {
    const kept: unknown = JSON.parse(localStorage.getItem(KEY) ?? '[]')
    return Array.isArray(kept) ? kept.filter((name): name is string => typeof name === 'string').slice(0, MOST) : []
  } catch {
    return []
  }
}

export function rememberServer(name: string) {
  localStorage.setItem(KEY, JSON.stringify(withServer(name)))
}

/** The same with `name` first, as it will be once kept. */
export function withServer(name: string): string[] {
  return [name, ...recentServers().filter((other) => other !== name)].slice(0, MOST)
}
