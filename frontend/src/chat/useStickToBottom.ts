import { type RefObject, useCallback, useLayoutEffect, useRef, useState } from 'react'

/** How close to the bottom still counts as at the bottom, in pixels. */
const NEAR = 24

/**
 * Keeps a conversation scrolled to its newest message while the user is there, and leaves it
 * alone once they scroll up to read. The content is followed as it grows, whatever makes it
 * grow: streamed text, a card that loads its details, a taller box below.
 *
 * Only scrolling up lets go; scrolling back to the bottom holds on again.
 *
 * `top` names what is shown first. When it changes, what is put in above pushes the view down by
 * its own height, so the message the user was reading stays where it was. Scrolling done while
 * it was drawn is kept.
 */
export function useStickToBottom(content: RefObject<HTMLElement | null>, top: unknown) {
  const stuck = useRef(true)
  const [away, setAway] = useState(false)
  // The first message shown, and where it was in the conversation.
  const held = useRef<{ message: Element; at: number } | null>(null)

  const scroller = useCallback(() => content.current?.closest<HTMLElement>('.scroll') ?? null, [content])

  useLayoutEffect(() => {
    const box = scroller()
    const inner = content.current
    if (!box || !inner) return
    let last = box.scrollTop
    const onScroll = () => {
      const gap = box.scrollHeight - box.scrollTop - box.clientHeight
      if (gap < NEAR) stuck.current = true
      else if (box.scrollTop < last - 1) stuck.current = false
      last = box.scrollTop
      setAway(!stuck.current)
    }
    const follow = () => {
      if (!stuck.current) return
      box.scrollTop = box.scrollHeight
      last = box.scrollTop
    }
    box.addEventListener('scroll', onScroll, { passive: true })
    // Test environments have no layout and no ResizeObserver; they only miss the following.
    const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(follow)
    observer?.observe(inner)
    observer?.observe(box)
    follow()
    return () => {
      box.removeEventListener('scroll', onScroll)
      observer?.disconnect()
    }
  }, [content, scroller])

  // After earlier messages are put in, scroll down by their height. Text written below meanwhile,
  // or the user's own scrolling, does not change it.
  useLayoutEffect(() => {
    const box = scroller()
    const inner = content.current
    const hold = held.current
    held.current = null
    if (!box || !inner || !hold?.message.isConnected) return
    box.scrollTop += offset(hold.message, inner) - hold.at
  }, [content, scroller, top])

  /** Go to the newest message and stay there. */
  const toBottom = useCallback(() => {
    stuck.current = true
    setAway(false)
    const box = scroller()
    if (box) box.scrollTop = box.scrollHeight
  }, [scroller])

  /** Call before changing `top`. */
  const holdPosition = useCallback(() => {
    const inner = content.current
    const message = inner?.querySelector('.msg')
    if (inner && message) held.current = { message, at: offset(message, inner) }
  }, [content])

  return { away, toBottom, holdPosition }
}

function offset(element: Element, from: Element): number {
  return element.getBoundingClientRect().top - from.getBoundingClientRect().top
}
