import type { LucideIcon } from 'lucide-react'
import type { ReactNode } from 'react'

interface Props {
  icon: LucideIcon
  title: string
  /** What would be here, or what to do about it. */
  children?: ReactNode
  /** A link or button to the next step. */
  action?: ReactNode
  /** Nothing is known yet, which is not the same as nothing being wrong (CHK-04). */
  unknown?: boolean
}

/** What a list shows while it has nothing in it: why, and what to do next. */
export function Empty({ icon: Icon, title, children, action, unknown }: Props) {
  return (
    <div className={unknown ? 'empty empty-unknown' : 'empty'}>
      <span className="empty-icon">
        <Icon size={20} aria-hidden="true" />
      </span>
      <p className="empty-title">{title}</p>
      {children && <p className="empty-text">{children}</p>}
      {action}
    </div>
  )
}
