/** Modules of light margin a scanner needs around the code. */
const QUIET = 4

/**
 * A QR code drawn from the server's rows of 1 (dark) and 0 (light). It is drawn here, so no
 * image is loaded and no markup is taken from the server. Always dark on white, as scanners need,
 * in either colour scheme.
 */
export function QrCode({ rows, label }: { rows: string[]; label: string }) {
  const size = rows.length + QUIET * 2
  const path = rows
    .flatMap((row, y) => [...row].map((module, x) => (module === '1' ? `M${x + QUIET} ${y + QUIET}h1v1h-1z` : '')))
    .join('')
  return (
    <svg className="qr" role="img" aria-label={label} viewBox={`0 0 ${size} ${size}`} shapeRendering="crispEdges">
      <rect width={size} height={size} fill="#ffffff" />
      <path d={path} fill="#000000" />
    </svg>
  )
}
