import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { getJson, type ModelSummary, type ServerSummary } from '../api/client'
import { Composer } from './Composer'
import { Logo } from './Logo'
import type { ModelChoice } from './modelChoice'

interface Props {
  models: ModelSummary[] | undefined
  choice: ModelChoice
  onChoice: (choice: ModelChoice) => void
  /** Rejects if the conversation could not be made; the text is then put back. */
  onStart: (text: string) => Promise<void>
}

/** A new conversation: the question first, with examples about the registered servers. */
export function Welcome({ models, choice, onChoice, onStart }: Props) {
  const { t } = useTranslation()
  const [draft, setDraft] = useState('')
  const [failed, setFailed] = useState<string | null>(null)
  const servers = useQuery({ queryKey: ['servers'], queryFn: () => getJson<ServerSummary[]>('/api/servers') })
  const names = servers.data?.map((server) => server.name) ?? []
  const first = names[0] ?? 'web1'
  const suggestions = [
    t('welcome.suggestion.explain', { server: first }),
    t('welcome.suggestion.scan', { server: names[1] ?? first }),
    t('welcome.suggestion.telnet'),
    t('welcome.suggestion.facts'),
  ]

  async function start(text: string) {
    setFailed(null)
    try {
      await onStart(text)
    } catch (e) {
      setDraft(text)
      setFailed(e instanceof Error ? e.message : String(e))
    }
  }

  return (
    <div className="welcome">
      <Logo size={44} className="welcome-mark" />
      <h1>{t('welcome.title')}</h1>
      <p className="welcome-servers">
        {servers.isSuccess &&
          (names.length
            ? t('welcome.servers', { count: names.length, names: names.join(', ') })
            : <Trans i18nKey="welcome.noServers" components={{ page: <a href="#/servers" /> }} />)}
        {servers.isError && t('welcome.serversFailed', { reason: servers.error.message })}
      </p>
      <Composer
        centered
        models={models}
        choice={choice}
        onChoice={onChoice}
        draft={draft}
        onDraft={setDraft}
        blocked={choice.model ? null : t('chat.pickModelFirst')}
        busy={false}
        onSend={(text) => void start(text)}
      />
      {failed && (
        <p role="alert" className="turn-error">
          {t('welcome.startFailed', { reason: failed })}
        </p>
      )}
      <ul className="suggestions" aria-label={t('welcome.suggestions')}>
        {suggestions.map((text) => (
          <li key={text}>
            <button type="button" onClick={() => setDraft(text)}>
              {text}
            </button>
          </li>
        ))}
      </ul>
    </div>
  )
}
