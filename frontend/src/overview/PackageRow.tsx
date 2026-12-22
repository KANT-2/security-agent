import { useQuery } from '@tanstack/react-query'
import { useEffect, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, type PackageStanding, type PlaceStanding } from '../api/client'
import { fixLink } from '../chat/useRoute'
import { Pager } from '../common/Pager'
import { Problem } from '../common/Problem'
import { SearchBox } from '../common/SearchBox'
import { SeverityBadge } from '../common/SeverityBadge'
import { usePaged } from '../common/usePaged'
import { packageName } from './packageName'

/** One package to fix over all servers, and once opened the servers that have it. */
export function PackageRow({ standing }: { standing: PackageStanding }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const places = useId()
  const { malicious, fixable, exploited, running, vulnerabilities, servers } = standing
  const name = packageName(standing)
  const about = [
    ...(malicious ? [] : [t('overview.vulnerabilities', { n: vulnerabilities })]),
    ...(exploited ? [t('overview.exploited')] : []),
    ...(running ? [t('overview.running')] : []),
    ...(standing.package === 'kernel' && !standing.family ? [t('overview.reboot')] : []),
    ...(fixable || malicious ? [] : [t('runbook.noFix')]),
  ]
  return (
    <li className="fix-row" aria-label={name}>
      <div className="fix-head">
        <SeverityBadge severity={standing.severity} malicious={malicious} />
        <div className="fix-about">
          <h3>{t(malicious ? 'fix.remove' : fixable ? 'fix.update' : 'fix.wait', { name })}</h3>
          {about.length > 0 && <p>{about.join(', ')}</p>}
        </div>
        <p className="fix-count">{t('overview.servers', { count: servers })}</p>
        <button
          type="button"
          className="button"
          aria-expanded={open}
          aria-controls={places}
          aria-label={t(fixable || malicious ? 'fix.openOf' : 'fix.readOf', { name })}
          onClick={() => setOpen(!open)}
        >
          {t(open ? 'fix.close' : fixable || malicious ? 'fix.open' : 'fix.read')}
        </button>
      </div>
      <div id={places}>{open && <Places standing={standing} />}</div>
    </li>
  )
}

/** The servers that have the package, each leading to its fix. With a single one that opens at once. */
function Places({ standing }: { standing: PackageStanding }) {
  const { t } = useTranslation()
  const [asked, setAsked] = useState('')
  const query = new URLSearchParams({ package: standing.package, family: standing.family })
  const places = useQuery({
    queryKey: ['overview', 'places', standing.package, standing.family],
    queryFn: () => getJson<PlaceStanding[]>(`/api/overview/places?${query}`),
  })
  const words = asked.trim().toLowerCase()
  const found = (places.data ?? []).filter((place) => place.server.toLowerCase().includes(words))
  const { shown, pager } = usePaged(found, 10, words)
  const only = places.data?.length === 1 ? places.data[0] : null
  useEffect(() => {
    if (only) window.location.hash = fixLink(only.server, only.advisory_id)
  }, [only])
  if (places.isError) {
    return <Problem title={t('overview.placesFailed')} error={places.error} onRetry={() => places.refetch()} retrying={places.isFetching} />
  }
  if (!places.data) return <p className="page-note fix-body">{t('overview.placesLoading')}</p>
  return (
    <div className="fix-body">
      {places.data.length > 10 && <SearchBox label={t('servers.search')} value={asked} onChange={setAsked} />}
      {shown.length === 0 && <p className="page-note">{t('list.noMatch')}</p>}
      <ul className="place-list">
        {shown.map((place) => (
          <li key={place.server}>
            <SeverityBadge severity={place.severity} malicious={standing.malicious} />
            <a href={fixLink(place.server, place.advisory_id)}>{place.server}</a>
            <span className="page-note">{t('overview.vulnerabilities', { n: place.vulnerabilities })}</span>
          </li>
        ))}
      </ul>
      <Pager {...pager} />
    </div>
  )
}
