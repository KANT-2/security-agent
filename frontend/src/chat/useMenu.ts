import { type KeyboardEvent, useEffect, useLayoutEffect, useRef, useState } from 'react'

export interface Placement {
  below: boolean
  maxHeight: number
}

const ITEMS = '[role="menuitemradio"]:not(:disabled)'

/**
 * A button that opens a menu of choices. The menu opens towards the side with more room, and moves
 * left if it would pass the right edge, so the window never cuts it off. Arrow keys move between
 * choices; Escape and a click outside close it.
 */
export function useMenu() {
  const [open, setOpen] = useState(false)
  const [placement, setPlacement] = useState<Placement>({ below: false, maxHeight: 480 })
  const root = useRef<HTMLDivElement>(null)
  const button = useRef<HTMLButtonElement>(null)

  useLayoutEffect(() => {
    const menu = root.current?.querySelector<HTMLElement>('[role="menu"]')
    if (!menu) return
    const overflow = menu.getBoundingClientRect().right - (window.innerWidth - 8)
    if (overflow > 0) menu.style.marginLeft = `${-overflow}px`
  }, [open])

  useEffect(() => {
    if (!open) return
    const items = [...(root.current?.querySelectorAll<HTMLElement>(ITEMS) ?? [])]
    ;(items.find((item) => item.getAttribute('aria-checked') === 'true') ?? items[0])?.focus()
    const outside = (event: MouseEvent) => {
      if (!root.current?.contains(event.target as Node)) setOpen(false)
    }
    document.addEventListener('mousedown', outside)
    return () => document.removeEventListener('mousedown', outside)
  }, [open])

  function toggle() {
    const rect = button.current!.getBoundingClientRect()
    const above = rect.top - 16
    const below = window.innerHeight - rect.bottom - 16
    setPlacement({ below: below > above, maxHeight: Math.min(480, Math.max(above, below) - 8) })
    setOpen(!open)
  }

  function close() {
    setOpen(false)
    button.current?.focus()
  }

  function keyDown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault()
      close()
      return
    }
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return
    event.preventDefault()
    const items = [...(root.current?.querySelectorAll<HTMLElement>(ITEMS) ?? [])]
    const index = items.indexOf(document.activeElement as HTMLElement)
    const next = event.key === 'ArrowDown' ? index + 1 : index - 1
    items[(next + items.length) % items.length]?.focus()
  }

  return { open, placement, root, button, toggle, close, keyDown }
}
