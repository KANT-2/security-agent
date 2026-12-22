import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { InForceList } from './InForceList'
import { LoweredList } from './LoweredList'
import { OpenResultList } from './OpenResultList'

/**
 * Hiding results from the alerts until a date, or lowering their severity, for administrators (AGT-04). What is hidden now
 * comes first, with why, until when and by whom, so it is always seen that something is hidden.
 * The decisions go through the administrators' API, and the model has no part in them.
 *
 * Only the last decision is told, above the list it was made on, as a result goes from one list
 * to the other.
 */
export function SuppressionsPage() {
  const { t } = useTranslation()
  const [several, setSeveral] = useState(false)
  const [said, setSaid] = useState<{ list: 'inForce' | 'lowered' | 'open'; text: string } | null>(null)
  const notice = (list: 'inForce' | 'lowered' | 'open') => (said?.list === list ? said.text : null)
  return (
    <div className="page">
      <div className="page-head">
        <h1>{t('suppressions.title')}</h1>
        <p className="page-lead">{t('suppressions.lead')}</p>
      </div>
      <InForceList notice={notice('inForce')} onDecided={(text) => setSaid({ list: 'inForce', text })} />
      <LoweredList notice={notice('lowered')} onDecided={(text) => setSaid({ list: 'lowered', text })} />
      {/* Reading what is left on every server takes long, and what is on one is hidden on its page. */}
      <button type="button" className="button several-servers" aria-expanded={several} onClick={() => setSeveral(!several)}>
        {t(several ? 'suppressions.open.close' : 'suppressions.open.several')}
      </button>
      {several && <OpenResultList notice={notice('open')} onDecided={(text) => setSaid({ list: 'open', text })} />}
    </div>
  )
}
