import { act } from '@testing-library/react'

/** Stands in for the browser's IntersectionObserver, which the test environment lacks. */
export class Watcher {
  static all: Watcher[] = []
  watched: Element[] = []
  connected = true
  callback: IntersectionObserverCallback
  constructor(callback: IntersectionObserverCallback) {
    this.callback = callback
    Watcher.all.push(this)
  }
  observe(element: Element) {
    this.watched.push(element)
  }
  disconnect() {
    this.connected = false
  }
  /** The user scrolls near what this watcher watches. */
  reach() {
    const entries = this.watched.map((target) => ({ target, isIntersecting: true }) as IntersectionObserverEntry)
    act(() => this.callback(entries, this as unknown as IntersectionObserver))
  }
  static active(): Watcher | undefined {
    return Watcher.all.filter((watcher) => watcher.connected && watcher.watched.length > 0).at(-1)
  }
}
