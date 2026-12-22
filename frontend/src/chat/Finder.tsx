import { useQuery } from '@tanstack/react-query'
import { type KeyboardEvent, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, type InUseSummary, type ServerSummary } from '../api/client'
import { IN_USE } from '../checks/checkLists'
import { overviewQuery } from '../overview/overviewQuery'
import { packageName } from '../overview/packageName'
import { serverLink } from './useRoute'

/** How many of each kind are offered. */
const MOST = 5

/**
 * Goes to a server, a package to fix or a check by its name, from any page. What it looks in is
 * read only once something is typed.
 */
export function Finder({ onGone }: { onGone: () => void }) {
  const { t } = useTranslation()
  const [text, setText] = useState('')
  const list = useId()
  const words = text.trim().toLowerCase()
  const enabled = words !== ''
  const servers = useQuery({ queryKey: ['servers'], queryFn: () => getJson<ServerSummary[]>('/api/servers'), enabled, staleTime: 60_000 })
  const checks = useQuery({ queryKey: IN_USE, queryFn: () => getJson<InUseSummary[]>('/api/checks/in-use'), enabled, staleTime: 60_000 })
  const overview = useQuery({ ...overviewQuery, enabled })
  const having = (name: string) => name.toLowerCase().includes(words)
  const groups = [
    { key: 'servers', found: (servers.data ?? []).map(({ name }) => ({ name, href: serverLink(name) })) },
    {
      key: 'packages',
      found: (overview.data?.packages ?? []).map((each) => ({ name: packageName(each), href: `#/overview/${encodeURIComponent(packageName(each))}` })),
    },
    {
      key: 'checks',
      found: [...new Set((checks.data ?? []).map(({ name }) => name))].map((name) => ({ name, href: `#/checks/${encodeURIComponent(name)}` })),
    },
  ].map((group) => ({ ...group, found: group.found.filter(({ name }) => having(name)).slice(0, MOST) }))
  const first = groups.flatMap(({ found }) => found)[0]
  const reading = [servers, checks, overview].some((query) => query.isPending)

  function leave() {
    setText('')
    onGone()
  }

  function keyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === 'Escape' && text) {
      event.preventDefault()
      setText('')
    }
    if (event.key === 'Enter' && !event.nativeEvent.isComposing && first) {
      window.location.hash = first.href
      leave()
    }
  }

  return (
    <div className="finder">
      <input
        type="search"
        className="search-box"
        autoComplete="off"
        aria-label={t('finder.label')}
        aria-controls={list}
        placeholder={t('finder.label')}
        value={text}
        onChange={(event) => setText(event.target.value)}
        onKeyDown={keyDown}
      />
      {enabled && (
        <div id={list} className="finder-found">
          {groups
            .filter(({ found }) => found.length > 0)
            .map(({ key, found }) => (
              <section key={key} aria-label={t(`finder.${key as 'servers'}`)}>
                <h2>{t(`finder.${key as 'servers'}`)}</h2>
                <ul>
                  {found.map(({ name, href }) => (
                    <li key={name}>
                      <a href={href} onClick={leave}>
                        {name}
                      </a>
                    </li>
                  ))}
                </ul>
              </section>
            ))}
          {!first && <p className="page-note">{t(reading ? 'finder.reading' : 'list.noMatch')}</p>}
        </div>
      )}
    </div>
  )
}
