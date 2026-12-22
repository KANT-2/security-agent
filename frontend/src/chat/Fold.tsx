import { ChevronDown, ChevronRight } from 'lucide-react'
import { type ReactNode, useState } from 'react'

interface Props {
  label: string
  /** Called only while open, so a list of thousands costs nothing until it is asked for. */
  children: () => ReactNode
}

/** A list under a button that opens it. */
export function Fold({ label, children }: Props) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <button type="button" className="result-fold" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? <ChevronDown size={14} aria-hidden="true" /> : <ChevronRight size={14} aria-hidden="true" />}
        {label}
      </button>
      {open && children()}
    </>
  )
}
