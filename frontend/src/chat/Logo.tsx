interface Props {
  size?: number
  /** Turning, it shows the agent is working. */
  spinning?: boolean
  className?: string
}

/**
 * The mark of vuln-agent: an iris closing on a small opening, its colors going around.
 * The drawing is public/logo.svg, also the favicon. It is decoration: a name or a status is
 * always beside it.
 */
export function Logo({ size = 20, spinning = false, className }: Props) {
  const classes = ['logo', spinning && 'logo-spin', className].filter(Boolean).join(' ')
  return <img className={classes} src="/logo.svg" width={size} height={size} alt="" aria-hidden="true" draggable={false} />
}
