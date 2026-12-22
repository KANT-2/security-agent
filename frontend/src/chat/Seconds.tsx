import { useEffect, useState } from 'react'
import { duration } from './duration'

/** Shorter waits are not told: every quick tool would flash a number. */
const TOLD_FROM = 3

/**
 * The seconds since `since`, counting. Hidden from screen readers, which would read out every
 * second; what goes on is told beside it. `children` show once the wait is long enough to tell.
 */
export function Seconds({ since, children }: { since: number; children?: React.ReactNode }) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(timer)
  }, [])
  const seconds = Math.floor((now - since) / 1000)
  if (seconds < TOLD_FROM) return null
  return (
    <>
      <span className="step-time" aria-hidden="true">
        {duration(seconds)}
      </span>
      {children}
    </>
  )
}
