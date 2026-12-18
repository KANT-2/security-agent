/** Addresses a model wrote are opened through the warning page at /go/<address> (#133). */
export const GO = '/go/'

/** The link that warns before going to `to`. The address is kept as written, so it shows on hover. */
export function goLink(to: string): string {
  return `${GO}${to}`
}

/**
 * The address a /go/ page warns about: everything after /go/, with its query and fragment, which
 * the browser split off. Null on any other page.
 */
export function goTarget(location: Pick<Location, 'pathname' | 'search' | 'hash'>): string | null {
  if (!location.pathname.startsWith(GO)) return null
  return location.pathname.slice(GO.length) + location.search + location.hash
}
