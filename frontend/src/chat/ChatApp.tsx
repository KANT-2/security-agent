import { useQuery } from '@tanstack/react-query'
import { PanelLeft, SquarePen } from 'lucide-react'
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type ConversationSummary, getJson, type ModelSummary, type PageUser } from '../api/client'
import { ChecksPage } from '../checks/ChecksPage'
import { ClassificationsPage } from '../classifications/ClassificationsPage'
import { AskBox } from '../overview/AskBox'
import { OverviewPage } from '../overview/OverviewPage'
import { recentServers, rememberServer, withServer } from '../servers/recentServers'
import { ServerPage } from '../servers/ServerPage'
import { ServersPage } from '../servers/ServersPage'
import { SettingsPage } from '../settings/SettingsPage'
import { SuppressionsPage } from '../suppressions/SuppressionsPage'
import { UsersPage } from '../users/UsersPage'
import { Composer } from './Composer'
import { Finder } from './Finder'
import { isPending } from './conversation'
import { draftOf, dropDraft } from './drafts'
import { MainActivity } from './MainActivity'
import { loadChoice, type ModelChoice, saveChoice, usableChoice } from './modelChoice'
import { type ListedConversation, type MenuPage, Sidebar } from './Sidebar'
import { TerminalPanel } from './TerminalPanel'
import { ThreadView } from './ThreadView'
import { useConversations } from './useConversations'
import { useWaiting } from './useWaiting'
import { markSeen, seenResult, useMainConversation } from './useMainConversation'
import { type Route, useRoute } from './useRoute'
import { Welcome } from './Welcome'
import { WorkBar } from './WorkBar'
import { askConfirm } from '../common/askConfirm'

const WIDE = '(min-width: 52rem)'
const ADMIN_PAGES: Route['page'][] = ['overview', 'servers', 'server', 'users', 'classifications', 'checks', 'suppressions']

interface Props {
  /** The signed-in user, or in development the first administrator, if there is one. */
  user?: PageUser | null
  /**
   * Whether the page shows the servers, users, classifications, checks and suppressions pages and
   * the administrator's decisions.
   */
  admin?: boolean
  /** Signing out, in production only. */
  onSignOut?: () => Promise<void>
}

/** The chat: conversations on the left, the open one or the servers in the middle (WEB-01). */
export function ChatApp({ user = null, admin = true, onSignOut }: Props) {
  const { t } = useTranslation()
  // The user's last choice is kept in this browser; nothing is picked on the first visit (MDL-01).
  const [stored, setStored] = useState<ModelChoice>(loadChoice)
  const [sidebar, setSidebar] = useState(() => window.matchMedia?.(WIDE).matches ?? true)
  const [asked, go] = useRoute()
  // The administrator's shell stays open beside the page while they move around in it (REM-02).
  const [shell, setShell] = useState<string | null>(null)
  // The bare address is the overview for administrators. Their pages are only shown to them; the
  // server refuses them to others anyway.
  const route: Exclude<Route, { page: 'home' }> =
    asked.page === 'home' && admin
      ? { page: 'overview', find: '' }
      : asked.page === 'home' || (!admin && ADMIN_PAGES.includes(asked.page))
        ? { page: 'chat', conversation: null }
        : asked
  const current = route.page === 'chat' ? route.conversation : null
  const open = (id: string | null) => go({ page: 'chat', conversation: id })
  // Every page is shown in the same scrolled box, so a new one starts at its top. A conversation
  // starts at its end instead (useStickToBottom).
  const scroll = useRef<HTMLDivElement>(null)
  const address = JSON.stringify(route)
  useLayoutEffect(() => {
    if (!current && scroll.current) scroll.current.scrollTop = 0
  }, [address, current])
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

  // Where scheduled scans post results, and what the scheduled scan does (WEB-02).
  const main = useMainConversation()
  const mainId = main?.thread_id ?? null
  const latestResult = main?.latest_result_id ?? null

  const { load, addResults } = chat
  useEffect(() => {
    if (current) void load(current)
  }, [current, load])

  // A result posted while the page is open is added to the conversation without reloading.
  useEffect(() => {
    if (mainId && latestResult) void addResults(mainId)
  }, [mainId, latestResult, addResults])

  // Results in the open main conversation are seen; elsewhere they mark it in the list.
  useEffect(() => {
    if (current && current === mainId) markSeen(latestResult)
  }, [current, mainId, latestResult])

  const thread = current ? chat.threads[current] : undefined
  const isMain = !!current && current === mainId
  // Every piece of a streamed answer changes the threads, but not what the list shows of them.
  // Thousands of conversations are listed again only when that or the server's list changes,
  // not on every frame of an answer (WEB-01).
  const own = ownConversations(chat.threads)
  const conversations = useMemo(
    () => merge(listed.data ?? [], JSON.parse(own) as Own[], mainId),
    [listed.data, own, mainId],
  )

  const waiting = useWaiting(admin && (sidebar || route.page === 'overview'))
  const opened = route.page === 'server' ? route.server : null
  const recent = opened ? withServer(opened) : recentServers()
  useEffect(() => {
    if (opened) rememberServer(opened)
  }, [opened])

  // The tab says what is open, so several tabs can be told apart.
  const title =
    route.page === 'server'
      ? route.server
      : route.page !== 'chat'
        ? t(`${route.page}.title`)
        : isMain
          ? t('main.title')
          : (thread?.title ?? '')
  useEffect(() => {
    document.title = title ? `${title} - ${t('app.name')}` : t('app.name')
    return () => {
      document.title = t('app.name')
    }
  }, [title, t])

  // Over the page on a narrow screen, the sidebar closes with Escape as with a press beside it.
  useEffect(() => {
    if (!sidebar) return
    const close = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !event.defaultPrevented && !window.matchMedia?.(WIDE).matches) setSidebar(false)
    }
    window.addEventListener('keydown', close)
    return () => window.removeEventListener('keydown', close)
  }, [sidebar])

  async function openShell(server: string) {
    if (shell && shell !== server && !(await askConfirm(t('terminal.confirmClose'), t('confirm.close')))) return
    setShell(server)
  }

  function navigate(id: string | null) {
    open(id)
    if (!window.matchMedia?.(WIDE).matches) setSidebar(false)
  }

  function show(page: MenuPage) {
    if (page === 'overview' || page === 'checks') go({ page, find: '' })
    else if (page === 'servers') go({ page, state: null })
    else go({ page })
    if (!window.matchMedia?.(WIDE).matches) setSidebar(false)
  }

  function choose(next: ModelChoice) {
    setStored(next)
    saveChoice(next)
  }

  async function remove(id: string, title: string) {
    if (!(await askConfirm(t('chat.confirmDelete', { title }), t('confirm.delete')))) return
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
            main={mainId ? { id: mainId, unread: !isMain && !!latestResult && latestResult > seenResult() } : null}
            onMain={() => mainId && navigate(mainId)}
            current={current}
            page={route.page === 'server' ? 'servers' : route.page === 'chat' ? null : route.page}
            onPage={show}
            admin={admin}
            finder={admin && <Finder onGone={() => !window.matchMedia?.(WIDE).matches && setSidebar(false)} />}
            recent={admin ? recent : []}
            waiting={waiting}
            account={user?.login ?? null}
            onSignOut={onSignOut}
            failed={listed.error}
            onReload={() => listed.refetch()}
            loading={listed.isPending}
            onNew={() => navigate(null)}
            onOpen={navigate}
            onDelete={remove}
            onClose={() => setSidebar(false)}
          />
          <div className="sidebar-backdrop" onClick={() => setSidebar(false)} />
        </>
      )}
      <div className="workspace">
        <div className="main">
          <header className="topbar">
            {!sidebar && (
              <>
                <button type="button" className="icon-button topbar-open" aria-label={t('sidebar.open')} onClick={() => setSidebar(true)}>
                  <PanelLeft size={18} aria-hidden="true" />
                  <span className="topbar-menu">{t('sidebar.menu')}</span>
                </button>
                <button type="button" className="icon-button" aria-label={t('sidebar.newChat')} onClick={() => navigate(null)}>
                  <SquarePen size={18} aria-hidden="true" />
                </button>
              </>
            )}
            <h1 className="topbar-title">{isMain ? t('main.title') : thread ? thread.title : ''}</h1>
          </header>
          {/* Outside the scroll, so it stays in view while the conversation opens at its end. */}
          {route.page === 'chat' && isMain && main && <MainActivity activity={main.activity} />}
          {thread?.workServer && !thread.missing && <WorkBar key={thread.id} server={thread.workServer} onShell={(server) => void openShell(server)} />}
          <div className="scroll" ref={scroll}>
            {route.page === 'overview' ? (
              <OverviewPage find={route.find} waiting={waiting} activity={main?.activity ?? null}>
                <AskBox models={models.data} choice={choice} onChoice={choose} onStart={async (text) => open(await chat.start(text))} />
              </OverviewPage>
            ) : route.page === 'servers' ? (
              <ServersPage key={route.state} state={route.state} />
            ) : route.page === 'server' ? (
              <ServerPage key={route.server} server={route.server} tab={route.tab} advisory={route.advisory} onShell={(server) => void openShell(server)} />
            ) : route.page === 'settings' ? (
              <SettingsPage />
            ) : route.page === 'users' ? (
              <UsersPage me={user?.login ?? null} />
            ) : route.page === 'classifications' ? (
              <ClassificationsPage />
            ) : route.page === 'checks' ? (
              <ChecksPage key={route.find} find={route.find} />
            ) : route.page === 'suppressions' ? (
              <SuppressionsPage />
            ) : thread ? (
              <ThreadView
                key={thread.id}
                thread={thread}
                canDecide={admin}
                canRetry={!!choice.model && !thread.busy}
                onRetry={() => chat.retry(thread.id)}
                onDecide={(request, decision) => chat.decide(thread.id, request, decision)}
                onDecideRoot={(request, fact, decision) => chat.decideRoot(thread.id, request, fact, decision)}
                onSettleCommand={(request) => chat.settleCommand(thread.id, request)}
                onAnswer={(request, values) => chat.answer(thread.id, request, values)}
                onSkip={() => chat.skip(thread.id)}
              />
            ) : (
              <Welcome models={models.data} admin={admin} choice={choice} onChoice={choose} onStart={async (text) => open(await chat.start(text))} />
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
                initial={draftOf(thread.id)}
                onSend={(text) => {
                  dropDraft(thread.id)
                  void chat.send(thread.id, text)
                }}
              />
            </div>
          )}
        </div>
        {admin && shell && <TerminalPanel key={shell} server={shell} onClose={() => setShell(null)} />}
      </div>
    </div>
  )
}

/** What the list shows of a conversation open in this page: its id, title, whether it is busy and has messages. */
type Own = [id: string, title: string, busy: boolean, started: boolean]

/** The conversations open in this page as the list shows them, as one value to compare. */
function ownConversations(threads: ReturnType<typeof useConversations>['threads']): string {
  return JSON.stringify(Object.values(threads).map((t): Own => [t.id, t.title, t.busy, t.items.length > 0]))
}

/**
 * The server's list, with conversations this page started that the server has not listed yet.
 * The main conversation is shown on its own, not in the list.
 */
function merge(listed: ConversationSummary[], own: Own[], main: string | null): ListedConversation[] {
  const known = new Set(listed.map((c) => c.thread_id))
  if (main) known.add(main)
  const opened = new Map(own.map((conversation) => [conversation[0], conversation]))
  const local = own
    .filter(([id, , , started]) => !known.has(id) && started)
    .map(([id, title, busy]) => ({ id, title, updated: new Date(), busy }))
  const remote = listed.map((c) => {
    const [, title, busy] = opened.get(c.thread_id) ?? []
    return { id: c.thread_id, title: title || c.title, updated: new Date(c.updated), busy: busy ?? false, workServer: c.work_server ?? null }
  })
  return [...local, ...remote]
}
