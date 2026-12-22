import { useTranslation } from 'react-i18next'
import type { OpenResultSummary } from '../api/client'
import { DecisionForm } from './DecisionForm'

interface Props {
  result: OpenResultSummary
  onDecided: (notice: string) => void
}

/** Hiding a result on the servers picked (AGT-04). A malicious package is asked about once more. */
export function SuppressForm({ result, onDecided }: Props) {
  const { t } = useTranslation()
  const { kind, target, malicious, servers } = result
  return (
    <DecisionForm
      words="suppressions.form"
      target={target}
      servers={servers}
      path="/api/suppressions"
      body={{ kind }}
      confirm={malicious ? (chosen) => t('suppressions.form.confirmMalicious', { target, servers: chosen }) : undefined}
      onDecided={onDecided}
    />
  )
}
