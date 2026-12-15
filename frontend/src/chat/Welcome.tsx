import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, type ModelSummary, type ServerSummary } from '../api/client'
import { Composer } from './Composer'
import type { ModelChoice } from './modelChoice'

interface Props {
  models: ModelSummary[] | undefined
  choice: ModelChoice
  onChoice: (choice: ModelChoice) => void
  onStart: (text: string) => void
}

/** A new conversation: the question first, with examples about the registered servers. */
export function Welcome({ models, choice, onChoice, onStart }: Props) {
  const { t } = useTranslation()
  const [draft, setDraft] = useState('')
  const servers = useQuery({ queryKey: ['servers'], queryFn: () => getJson<ServerSummary[]>('/api/servers') })
  const names = servers.data?.map((server) => server.name) ?? []
  const first = names[0] ?? 'web1'
  const suggestions = [
    t('welcome.suggestion.explain', { server: first }),
    t('welcome.suggestion.telnet'),
    t('welcome.suggestion.facts'),
  ]
  return (
    <div className="welcome">
      <h1>{t('welcome.title')}</h1>
      <p className="welcome-servers">
        {servers.isSuccess &&
          (names.length
            ? t('welcome.servers', { count: names.length, names: names.join(', ') })
            : t('welcome.noServers'))}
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
        onSend={onStart}
      />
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
