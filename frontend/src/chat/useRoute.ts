import { useEffect, useState } from 'react'

const PATTERN = /^#\/c\/([\w-]+)$/

function read(): string | null {
  return PATTERN.exec(window.location.hash)?.[1] ?? null
}

/** The open conversation, kept in the address as #/c/<id> so reloading and going back work. */
export function useRoute(): [string | null, (id: string | null) => void] {
  const [current, setCurrent] = useState(read)

  useEffect(() => {
    const changed = () => setCurrent(read())
    window.addEventListener('hashchange', changed)
    return () => window.removeEventListener('hashchange', changed)
  }, [])

  function open(id: string | null) {
    const hash = id ? `#/c/${id}` : ''
    if (window.location.hash !== hash) {
      window.history.pushState(null, '', hash || window.location.pathname + window.location.search)
    }
    setCurrent(id)
  }

  return [current, open]
}
