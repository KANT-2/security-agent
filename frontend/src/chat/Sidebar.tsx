import type { TFunction } from 'i18next'
import { BellOff, CircleUserRound, FileCheck, LayoutDashboard, ListChecks, LogOut, PanelLeftClose, Server, Settings, SquarePen, Trash2, Users, Wrench } from 'lucide-react'
import { memo, type ReactNode, useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Problem } from '../common/Problem'
import { Logo } from './Logo'
import { serverLink } from './useRoute'

/** How many conversations the list shows at first, and adds as the user scrolls down. */
export const LIST_PAGE = 100

export interface ListedConversation {
  id: string
  title: string
  updated: Date
  busy: boolean
  /** The server of a remediation conversation (REM-01). */
  workServer?: string | null
}

const ICONS = {
  overview: LayoutDashboard,
  servers: Server,
  classifications: ListChecks,
  checks: FileCheck,
  suppressions: BellOff,
  users: Users,
  settings: Settings,
}

/** A page the menu leads to. */
export type MenuPage = keyof typeof ICONS

/** What is looked at every day, and below it what is decided now and then. */
const FIRST = ['overview', 'servers'] as const
const MANAGED = ['classifications', 'checks', 'suppressions', 'users'] as const

interface Props {
  conversations: ListedConversation[]
  /** The main conversation, where scheduled scans post results (WEB-02), if there is one. */
  main?: { id: string; unread: boolean } | null
  onMain?: () => void
  loading?: boolean
  current: string | null
  /** The page that is open, when it is not a conversation. */
  page: MenuPage | null
  /** The administrators' pages, and settings for everyone. */
  onPage: (page: MenuPage) => void
  /** Whether the administrators' pages are listed. */
  admin?: boolean
  /** Goes to something by its name. */
  finder?: ReactNode
  /** The servers opened last. */
  recent?: string[]
  /** How many things on a page wait for the administrator. */
  waiting?: Partial<Record<MenuPage, number>>
  /** The signed-in user's login, shown with signing out. */
  account?: string | null
  onSignOut?: () => Promise<void>
  /** Why the conversations could not be read. */
  failed: Error | null
  /** Reads them again. */
  onReload?: () => unknown
  onNew: () => void
  onOpen: (id: string) => void
  onDelete: (id: string, title: string) => void
  onClose: () => void
}

/**
 * The conversations, newest first, grouped by when they last changed. A long list shows its
 * newest conversations, and older ones as the user scrolls down. While an answer is written the
 * list is drawn again each frame; only the rows that changed are.
 */
export function Sidebar(props: Props) {
  const { conversations, current, page, admin = false, recent = [], failed, onNew, onClose } = props
  const { t } = useTranslation()
  // The same handlers on every render, calling the latest ones, so unchanged rows are skipped.
  const latest = useRef(props)
  useLayoutEffect(() => {
    latest.current = props
  })
  const onOpen = useCallback((id: string) => latest.current.onOpen(id), [])
  const onDelete = useCallback((id: string, title: string) => latest.current.onDelete(id, title), [])

  const [limit, setLimit] = useState(LIST_PAGE)
  const end = useRef<HTMLDivElement>(null)
  const more = conversations.length > limit
  // Scrolling near the end shows older conversations. If they do not fill the list, the new
  // watcher sees the end again and shows more.
  useEffect(() => {
    const target = end.current
    if (!target || typeof IntersectionObserver === 'undefined') return
    const observer = new IntersectionObserver(
      (entries) => entries.some((entry) => entry.isIntersecting) && setLimit((current) => current + LIST_PAGE),
      { root: target.closest('.conversations'), rootMargin: '0px 0px 400px 0px' },
    )
    observer.observe(target)
    return () => observer.disconnect()
  }, [limit, more])
  return (
    <aside className="sidebar" aria-label={t('sidebar.label')}>
      <div className="sidebar-top">
        <span className="wordmark">
          <Logo size={28} />
          {t('app.name')}
        </span>
        <button type="button" className="icon-button" aria-label={t('sidebar.close')} onClick={onClose}>
          <PanelLeftClose size={18} aria-hidden="true" />
        </button>
      </div>
      {props.finder}
      <div className="sidebar-pages">
        {admin && <Items pages={FIRST} {...props} />}
        {props.main && (
          <button
            type="button"
            className="new-chat main-chat"
            aria-current={props.main.id === current ? 'page' : undefined}
            onClick={props.onMain}
          >
            <Logo size={17} />
            {t('main.title')}
            {props.main.unread && <span className="main-unread" role="status" aria-label={t('main.unread')} />}
          </button>
        )}
        {admin && (
          <>
            <h2>{t('sidebar.manage')}</h2>
            <Items pages={MANAGED} {...props} />
          </>
        )}
      </div>
      <nav className="conversations" aria-label={t('sidebar.conversations')}>
        {recent.length > 0 && (
          <section>
            <h2>{t('sidebar.recentServers')}</h2>
            <ul>
              {recent.map((name) => (
                <li key={name} className="conversation">
                  <a href={serverLink(name)}>
                    <span className="conversation-title">{name}</span>
                  </a>
                </li>
              ))}
            </ul>
          </section>
        )}
        <button type="button" className="new-chat new-chat-primary" aria-current={!page && !current ? 'page' : undefined} onClick={onNew}>
          <SquarePen size={17} aria-hidden="true" />
          {t('sidebar.newChat')}
        </button>
        {groups(conversations.slice(0, limit), t).map(({ label, items }) => (
          <section key={label}>
            <h2>{label}</h2>
            <ul>
              {items.map((conversation) => (
                <Row
                  key={conversation.id}
                  id={conversation.id}
                  title={conversation.title}
                  busy={conversation.busy}
                  workServer={conversation.workServer ?? null}
                  current={conversation.id === current}
                  onOpen={onOpen}
                  onDelete={onDelete}
                />
              ))}
            </ul>
          </section>
        ))}
        {more && <div ref={end} className="conversations-more" aria-hidden="true" />}
        {conversations.length === 0 && !failed && !props.loading && (
          <p className="conversations-empty">{t('sidebar.empty')}</p>
        )}
        {failed && <Problem title={t('sidebar.failed')} error={failed} onRetry={props.onReload} />}
      </nav>
      {/* The user's own things together at the foot: settings, who is signed in, and a note. */}
      <div className="sidebar-foot">
        <Items pages={['settings']} {...props} />
        {props.onSignOut && (
          <div className="account">
            <CircleUserRound size={18} aria-hidden="true" className="account-icon" />
            <span className="account-login">{props.account}</span>
            <button type="button" className="icon-button" aria-label={t('sidebar.signOut')} title={t('sidebar.signOut')} onClick={() => void props.onSignOut?.()}>
              <LogOut size={16} aria-hidden="true" />
            </button>
          </div>
        )}
        <p className="sidebar-note">{t('sidebar.note')}</p>
      </div>
    </aside>
  )
}

/** Buttons that open pages of the menu. */
function Items({ pages, page, onPage, waiting }: { pages: readonly MenuPage[] } & Pick<Props, 'page' | 'onPage' | 'waiting'>) {
  const { t } = useTranslation()
  return pages.map((each) => {
    const Icon = ICONS[each]
    return (
      <button key={each} type="button" className="new-chat" aria-current={each === page ? 'page' : undefined} onClick={() => onPage(each)}>
        <Icon size={16} aria-hidden="true" />
        {t(`sidebar.${each}`)}
        <Waiting count={waiting?.[each]} />
      </button>
    )
  })
}

/** How many things on a page wait for the administrator; nothing when none does. */
function Waiting({ count = 0 }: { count?: number }) {
  const { t } = useTranslation()
  if (!count) return null
  return (
    <span className="waiting" title={t('sidebar.waiting', { count })}>
      <span aria-hidden="true">{count > 99 ? '99+' : count}</span>
      <span className="visually-hidden">{t('sidebar.waiting', { count })}</span>
    </span>
  )
}

interface RowProps {
  id: string
  title: string
  busy: boolean
  workServer: string | null
  current: boolean
  onOpen: (id: string) => void
  onDelete: (id: string, title: string) => void
}

const Row = memo(function Row({ id, title, busy, workServer, current, onOpen, onDelete }: RowProps) {
  const { t } = useTranslation()
  return (
    <li className="conversation" aria-current={current ? 'page' : undefined}>
      <a
        href={`#/c/${id}`}
        onClick={(event) => {
          event.preventDefault()
          onOpen(id)
        }}
      >
        {busy && <span className="conversation-busy" aria-label={t('sidebar.busy')} />}
        {workServer && <Wrench size={13} className="conversation-work" aria-label={t('sidebar.work', { server: workServer })} />}
        <span className="conversation-title">{title || t('sidebar.untitled')}</span>
      </a>
      <button
        type="button"
        className="icon-button conversation-delete"
        aria-label={t('sidebar.delete', { title })}
        disabled={busy}
        onClick={() => onDelete(id, title)}
      >
        <Trash2 size={15} aria-hidden="true" />
      </button>
    </li>
  )
})

function groups(conversations: ListedConversation[], t: TFunction) {
  const today = new Date()
  today.setHours(0, 0, 0, 0)
  const day = 24 * 60 * 60 * 1000
  const bounds: [string, number][] = [
    [t('sidebar.groups.today'), today.getTime()],
    [t('sidebar.groups.yesterday'), today.getTime() - day],
    [t('sidebar.groups.week'), today.getTime() - 7 * day],
    [t('sidebar.groups.older'), -Infinity],
  ]
  return bounds
    .map(([label, since], i) => ({
      label,
      items: conversations.filter((c) => {
        const time = c.updated.getTime()
        return time >= since && (i === 0 || time < bounds[i - 1][1])
      }),
    }))
    .filter((group) => group.items.length > 0)
}
