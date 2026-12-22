import { useTranslation } from 'react-i18next'
import { AssistantText } from './AssistantText'
import { Logo } from './Logo'
import { toolName } from './toolNames'
import { VerdictCard } from './VerdictCard'
import type { AgentTurn, Part } from './conversation'

/** States written out beside the tool, so an empty result or a failure is not told by colour alone. */
const SHOWN = new Set(['empty', 'failed'])

/**
 * One answer of the agent: its text and the tools it ran, in the order they happened, then the
 * verdicts its tools made, as code made them (AGT-03). Words of code between them tell when the
 * text seems to go against the verdicts (AGT-02).
 */
export function AgentTurnView({ turn, writing }: { turn: AgentTurn; writing: boolean }) {
  const { t } = useTranslation()
  const groups = group(turn.parts)
  return (
    <>
      {groups.map((parts, i) =>
        parts[0].kind === 'text' ? (
          <div key={i} className="agent-text">
            <AssistantText text={parts[0].text} />
          </div>
        ) : (
          <ul key={i} className="steps" aria-label={t('turn.steps')}>
            {parts.map(
              (part, j) =>
                part.kind === 'tool' && (
                  <li key={j} className={`step step-${part.state}`}>
                    <span className="step-mark" aria-hidden="true" />
                    {toolName(part.tool)}
                    <span className={SHOWN.has(part.state) ? 'step-state' : 'visually-hidden'}>
                      {t(`turn.states.${part.state}`)}
                    </span>
                  </li>
                ),
            )}
          </ul>
        ),
      )}
      {turn.contradicts && turn.reports.length > 0 && (
        <p role="note" className="turn-contradicts">
          {t('verdicts.contradicts')}
        </p>
      )}
      {turn.reports.length > 0 && <VerdictCard reports={turn.reports} />}
      {writing && turn.parts.length === 0 && (
        <p className="thinking">
          <Logo size={18} spinning />
          {t('turn.thinking')}
        </p>
      )}
      {writing && turn.parts.length > 0 && <Logo size={18} spinning className="writing-mark" />}
      {turn.error && (
        <p role="alert" className="turn-error">
          {t('turn.failed', { reason: turn.error })}
        </p>
      )}
    </>
  )
}

/** Runs of text stay one block; runs of tools become one list. */
function group(parts: Part[]): Part[][] {
  const groups: Part[][] = []
  for (const part of parts) {
    const last = groups.at(-1)
    if (last && last[0].kind === 'tool' && part.kind === 'tool') last.push(part)
    else groups.push([part])
  }
  return groups
}
