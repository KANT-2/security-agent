import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { OpenResultSummary, Severity } from '../api/client'
import { DecisionForm } from './DecisionForm'
import { lowerThan } from '../chat/severity'

interface Props {
  result: OpenResultSummary & { severity: Severity }
  onDecided: (notice: string) => void
}

/** Lowering the severity of a vulnerability on the servers picked (AGT-04, #39). */
export function LowerForm({ result, onDecided }: Props) {
  const { t } = useTranslation()
  const { target, severity, lowerable } = result
  const choices = lowerThan(severity)
  const [picked, setPicked] = useState<Severity>(choices[0])
  const id = useId()
  // The rating can change while the form is open.
  const chosen = choices.includes(picked) ? picked : choices[0]
  return (
    <DecisionForm
      words="suppressions.lower"
      target={target}
      servers={lowerable}
      path="/api/suppressions/lowered"
      body={{ severity: chosen, lowered_from: severity }}
      onDecided={onDecided}
    >
      <div className="field">
        <label htmlFor={id}>{t('suppressions.lower.to')}</label>
        <select id={id} value={chosen} onChange={(event) => setPicked(event.target.value as Severity)}>
          {choices.map((each) => (
            <option key={each} value={each}>
              {t(`severity.${each}`)}
            </option>
          ))}
        </select>
      </div>
    </DecisionForm>
  )
}
