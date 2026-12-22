import { useMutation } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { postJson, type RunbookExplanation } from '../api/client'
import { AssistantText } from '../chat/AssistantText'

/**
 * A model's explanation of a runbook, only once an administrator asks for it (#209). It changes no
 * command or verdict (AGT-03), and its text is never read as HTML (SEC-06).
 */
export function RunbookExplain({ server, advisory }: { server: string; advisory: string }) {
  const { t } = useTranslation()
  const asked = useMutation({
    mutationFn: () =>
      postJson<RunbookExplanation>(`/api/servers/${encodeURIComponent(server)}/runbook/explanation`, { advisory_id: advisory }),
  })
  const { text, note, why } = asked.data ?? {}
  const failure = asked.error?.message ?? (why ? t(`runbook.explain.why.${why}`) : note)
  return (
    <section>
      <h3>{t('runbook.explain.title')}</h3>
      {text && (
        <div className="runbook-explanation">
          <AssistantText text={text} />
          <p className="page-note">{t('runbook.explain.mistakes')}</p>
        </div>
      )}
      {failure && !asked.isPending && (
        <p role="alert" className="ask-error">
          {t('runbook.explain.failed', { reason: failure })}
        </p>
      )}
      {!text && (
        <>
          <p className="page-note">{t('runbook.explain.lead')}</p>
          <button type="button" className="button" disabled={asked.isPending} onClick={() => asked.mutate()}>
            {asked.isPending ? t('runbook.explain.writing') : t('runbook.explain.start')}
          </button>
        </>
      )}
    </section>
  )
}
