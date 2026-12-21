import { useTranslation } from 'react-i18next'
import { type DiffLine, lineDiff } from './lineDiff'

interface Props {
  source: string
  /** The version in use to compare with, or null to show the source alone. */
  before: string | null
}

// A comment runs from the first "//" outside a text to the end of the line.
const COMMENT = /^((?:"[^"]*"|\/(?!\/)|[^"/])*)(\/\/.*)$/

/**
 * A check's source as the administrator reads it before deciding (SRV-04). Every line is shown to
 * its end: a long one goes on below, set in and without a number, so nothing stays out of sight to
 * the right and the rest of a line does not pass for a line of its own. Comments look different
 * from the code, as they take no part in the verdict.
 */
export function SourceView({ source, before }: Props) {
  const { t } = useTranslation()
  const marks = {
    same: { sign: ' ', label: t('activation.lines.same') },
    added: { sign: '+', label: t('activation.lines.added') },
    removed: { sign: '−', label: t('activation.lines.removed') },
  }
  const lines: DiffLine[] =
    before === null ? source.split('\n').map((text) => ({ kind: 'same', text })) : lineDiff(before, source)
  return (
    <pre className="source">
      {lines.map((line, i) => {
        const [, code, comment] = COMMENT.exec(line.text) ?? [null, line.text, '']
        return (
          <span key={i} className={before === null ? 'line' : `line line-${line.kind}`}>
            {before !== null && (
              <span className="line-mark" aria-label={marks[line.kind].label}>
                {marks[line.kind].sign}
              </span>
            )}
            {code}
            {comment && <span className="line-comment">{comment}</span>}
          </span>
        )
      })}
    </pre>
  )
}
