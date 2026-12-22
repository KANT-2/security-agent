import { useState } from 'react'

/** What a pager needs to show where the list is and to move in it. */
export interface PagerState {
  page: number
  size: number
  total: number
  onPage: (page: number) => void
}

/** One page of a list, back at the first one when what is looked for (`filter`) changes. */
export function usePaged<T>(items: T[], size: number, filter = ''): { shown: T[]; pager: PagerState } {
  const [at, setAt] = useState({ filter, page: 0 })
  // A list that got shorter shows its last page, not an empty one.
  const last = Math.max(0, Math.ceil(items.length / size) - 1)
  const page = at.filter === filter ? Math.min(at.page, last) : 0
  return {
    shown: items.slice(page * size, (page + 1) * size),
    pager: { page, size, total: items.length, onPage: (next) => setAt({ filter, page: next }) },
  }
}
