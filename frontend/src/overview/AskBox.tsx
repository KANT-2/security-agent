import { useTranslation } from 'react-i18next'
import type { ModelSummary } from '../api/client'
import { Composer } from '../chat/Composer'
import type { ModelChoice } from '../chat/modelChoice'
import { useStart } from '../chat/useStart'
import { Problem } from '../common/Problem'

interface Props {
  models: ModelSummary[] | undefined
  choice: ModelChoice
  onChoice: (choice: ModelChoice) => void
  onStart: (text: string) => Promise<void>
}

/** Asks something from the overview, which starts a conversation. */
export function AskBox({ models, choice, onChoice, onStart }: Props) {
  const { t } = useTranslation()
  const { draft, setDraft, failed, start } = useStart(onStart)
  return (
    <>
      <Composer
        models={models}
        choice={choice}
        onChoice={onChoice}
        draft={draft}
        onDraft={setDraft}
        blocked={choice.model ? null : t('chat.pickModelFirst')}
        busy={false}
        onSend={(text) => void start(text)}
      />
      {failed && <Problem title={t('welcome.startFailed')} error={failed} />}
    </>
  )
}
