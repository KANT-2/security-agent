import { CircleCheck } from 'lucide-react'
import { useEffect, useRef } from 'react'

/**
 * What the last decision on a list came to, said above it. The row or the button that was used can
 * leave with the decision, so the focus comes here. It is always there, so what is put in it is
 * read out.
 */
export function Notice({ text }: { text: string | null }) {
  const said = useRef<HTMLParagraphElement>(null)
  useEffect(() => {
    if (text) said.current?.focus()
  }, [text])
  return (
    <p ref={said} role="status" tabIndex={-1} className="ask-outcome ask-outcome-applied classification-notice">
      {text && (
        <>
          <CircleCheck size={16} aria-hidden="true" />
          <span>{text}</span>
        </>
      )}
    </p>
  )
}
