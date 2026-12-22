import type { TFunction } from 'i18next'
import { BellOff, CircleUserRound, FileCheck, ListChecks, LogOut, PanelLeftClose, Server, Settings, SquarePen, Trash2, Users, Wrench } from 'lucide-react'
import { memo, useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Problem } from '../common/Problem'
import { Logo } from './Logo'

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

interface Props {
  conversations: ListedConversation[]
  /** The main conversation, where scheduled scans post results (WEB-02), if there is one. */
  main?: { id: string; unread: boolean } | null
  onMain?: () => void
  loading?: boolean
  current: string | null
  /** Whether the servers page is open. */
  serversOpen: boolean
  /** Whether the settings page is open. */
  settingsOpen?: boolean
  onSettings?: () => void
  /** Whether the users page is open. */
  usersOpen?: boolean
  /** The users page, for administrators only. */
  onUsers?: () => void
  /** Whether the classifications page is open. */
  classificationsOpen?: boolean
  /** The classifications page, for administrators only (AGT-05). */
  onClassifications?: () => void
  /** Whether the checks page is open. */
  checksOpen?: boolean
  /** The checks page, for administrators only (SRV-04). */
  onChecks?: () => void
  /** Whether the suppressions page is open. */
  suppressionsOpen?: boolean
  /** The suppressions page, for administrators only (AGT-04). */
  onSuppressions?: () => void
  /** How many sign-ups and drafts of checks wait for the administrator. */
  waiting?: { users: number; checks: number }
  /** The signed-in user's login, shown with signing out. */
  account?: string | null
  onSignOut?: () => Promise<void>
  /** Why the conversations could not be read. */
  failed: Error | null
  /** Reads them again. */
  onReload?: () => unknown
  onNew: () => void
  /** The servers page, for administrators only. */
  onServers?: () => void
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
  const { conversations, current, serversOpen, failed, onNew, onServers, onClose } = props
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
  const pages = !!(onServers || props.onUsers || props.onClassifications || props.onChecks || props.onSuppressions)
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
      {/* The main conversation first if there is one, as before, then the one main action. */}
      <div className="sidebar-start">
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
        <button type="button" className="new-chat new-chat-primary" onClick={onNew}>
          <SquarePen size={17} aria-hidden="true" />
          {t('sidebar.newChat')}
        </button>
      </div>
      {/* The administrator's pages, a small group of their own. */}
      {pages && (
        <div className="sidebar-pages">
          {onServers && (
            <button type="button" className="new-chat" aria-current={serversOpen ? 'page' : undefined} onClick={onServers}>
              <Server size={16} aria-hidden="true" />
              {t('sidebar.servers')}
            </button>
          )}
          {props.onUsers && (
            <button type="button" className="new-chat" aria-current={props.usersOpen ? 'page' : undefined} onClick={props.onUsers}>
              <Users size={16} aria-hidden="true" />
              {t('sidebar.users')}
              <Waiting count={props.waiting?.users} />
            </button>
          )}
          {props.onClassifications && (
            <button
              type="button"
              className="new-chat"
              aria-current={props.classificationsOpen ? 'page' : undefined}
              onClick={props.onClassifications}
            >
              <ListChecks size={16} aria-hidden="true" />
              {t('sidebar.classifications')}
            </button>
          )}
          {props.onChecks && (
            <button type="button" className="new-chat" aria-current={props.checksOpen ? 'page' : undefined} onClick={props.onChecks}>
              <FileCheck size={16} aria-hidden="true" />
              {t('sidebar.checks')}
              <Waiting count={props.waiting?.checks} />
            </button>
          )}
          {props.onSuppressions && (
            <button
              type="button"
              className="new-chat"
              aria-current={props.suppressionsOpen ? 'page' : undefined}
              onClick={props.onSuppressions}
            >
              <BellOff size={16} aria-hidden="true" />
              {t('sidebar.suppressions')}
            </button>
          )}
        </div>
      )}
      <nav className="conversations" aria-label={t('sidebar.conversations')}>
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
        {props.onSettings && (
          <button
            type="button"
            className="new-chat sidebar-settings"
            aria-current={props.settingsOpen ? 'page' : undefined}
            onClick={props.onSettings}
          >
            <Settings size={16} aria-hidden="true" />
            {t('sidebar.settings')}
          </button>
        )}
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
