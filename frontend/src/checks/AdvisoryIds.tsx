import { Fragment } from 'react'
import { useTranslation } from 'react-i18next'

/** The vulnerabilities a check is about. The ids come from the model, and are text (SEC-06). */
export function AdvisoryIds({ ids }: { ids: string[] }) {
  const { t } = useTranslation()
  if (ids.length === 0) return t('checks.noAdvisories')
  return ids.map((id, i) => (
    <Fragment key={id}>
      {i > 0 && ', '}
      <code>{id}</code>
    </Fragment>
  ))
}
