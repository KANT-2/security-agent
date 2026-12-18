import { useQuery } from '@tanstack/react-query'
import { PanelLeft, SquarePen } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type ConversationSummary, getJson, type ModelSummary } from '../api/client'
import { ServersPage } from '../servers/ServersPage'
import { Composer } from './Composer'
import { isPending } from './conversation'
import { loadChoice, type ModelChoice, saveChoice, usableChoice } from './modelChoice'
import { type ListedConversation, Sidebar } from './Sidebar'
import { ThreadView } from './ThreadView'
import { useConversations } from './useConversations'
import { useRoute } from './useRoute'
import { Welcome } from './Welcome'

const WIDE = '(min-width: 52rem)'

/** The chat: conversations on the left, the open one or the servers in the middle (WEB-01). */
export function ChatApp() {
  const { t } = useTranslation()
  // The user's last choice is kept in this browser; nothing is picked on the first visit (MDL-01).
  const [stored, setStored] = useState<ModelChoice>(loadChoice)
  const [sidebar, setSidebar] = useState(() => window.matchMedia?.(WIDE).matches ?? true)
  const [route, go] = useRoute()
  const current = route.page === 'chat' ? route.conversation : null
  const open = (id: string | null) => go({ page: 'chat', conversation: id })
  const models = useQuery({
    queryKey: ['models'],
    queryFn: () => getJson<ModelSummary[]>('/api/models'),
  })
  const choice = usableChoice(stored, models.data)
  const chat = useConversations(choice)
  const listed = useQuery({
    queryKey: ['conversations'],
    queryFn: () => getJson<ConversationSummary[]>('/api/chat'),
    // A different tab can save a conversation without invalidating this tab's query.
    enabled: sidebar,
    refetchInterval: 15_000,
  })

  const { load } = chat
  useEffect(() => {
    if (current) void load(current)
  }, [current, load])

  const thread = current ? chat.threads[current] : undefined
  const conversations = merge(listed.data ?? [], chat.threads)

  function navigate(id: string | null) {
    open(id)
    if (!window.matchMedia?.(WIDE).matches) setSidebar(false)
  }

  function showServers() {
    go({ page: 'servers' })
    if (!window.matchMedia?.(WIDE).matches) setSidebar(false)
  }

  function choose(next: ModelChoice) {
    setStored(next)
    saveChoice(next)
  }

  async function remove(id: string, title: string) {
    if (!window.confirm(t('chat.confirmDelete', { title }))) return
    await chat.remove(id)
    if (id === current) navigate(null)
  }

  const blocked = !choice.model
    ? t('chat.pickModelFirst')
    : thread?.items.some(isPending)
      ? t('chat.settleRequestsFirst')
      : null

  return (
    <div className="app" data-sidebar={sidebar ? 'open' : 'closed'}>
      {sidebar && (
        <>
          <Sidebar
            conversations={conversations}
            current={current}
            serversOpen={route.page === 'servers'}
            failed={listed.isError ? listed.error.message : null}
            loading={listed.isPending}
            onNew={() => navigate(null)}
            onServers={showServers}
            onOpen={navigate}
            onDelete={remove}
            onClose={() => setSidebar(false)}
          />
          <div className="sidebar-backdrop" onClick={() => setSidebar(false)} />
        </>
      )}
      <div className="main">
        <header className="topbar">
          {!sidebar && (
            <>
              <button type="button" className="icon-button" aria-label={t('sidebar.open')} onClick={() => setSidebar(true)}>
                <PanelLeft size={18} aria-hidden="true" />
              </button>
              <button type="button" className="icon-button" aria-label={t('sidebar.newChat')} onClick={() => navigate(null)}>
                <SquarePen size={18} aria-hidden="true" />
              </button>
            </>
          )}
          <h1 className="topbar-title">{thread ? thread.title : ''}</h1>
        </header>
        <div className="scroll">
          {route.page === 'servers' ? (
            <ServersPage />
          ) : thread ? (
            <ThreadView
              key={thread.id}
              thread={thread}
              canRetry={!!choice.model && !thread.busy}
              onRetry={() => chat.retry(thread.id)}
              onDecide={(request, decision) => chat.decide(thread.id, request, decision)}
              onDecideRoot={(request, fact, decision) => chat.decideRoot(thread.id, request, fact, decision)}
              onAnswer={(request, values) => chat.answer(thread.id, request, values)}
              onSkip={() => chat.skip(thread.id)}
            />
          ) : (
            <Welcome models={models.data} choice={choice} onChoice={choose} onStart={async (text) => open(await chat.start(text))} />
          )}
        </div>
        {thread && !thread.missing && (
          <div className="dock">
            <Composer
              key={thread.id}
              models={models.data}
              choice={choice}
              onChoice={choose}
              blocked={blocked}
              busy={thread.busy}
              onSend={(text) => chat.send(thread.id, text)}
            />
          </div>
        )}
      </div>
    </div>
  )
}

/** The server's list, with conversations this page started that the server has not listed yet. */
function merge(listed: ConversationSummary[], threads: ReturnType<typeof useConversations>['threads']): ListedConversation[] {
  const known = new Set(listed.map((c) => c.thread_id))
  const local = Object.values(threads)
    .filter((thread) => !known.has(thread.id) && thread.items.length > 0)
    .map((thread) => ({ id: thread.id, title: thread.title, updated: new Date(), busy: thread.busy }))
  const remote = listed.map((c) => ({
    id: c.thread_id,
    title: threads[c.thread_id]?.title || c.title,
    updated: new Date(c.updated),
    busy: threads[c.thread_id]?.busy ?? false,
  }))
  return [...local, ...remote]
}
