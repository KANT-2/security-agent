import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getJson, type VulnerabilityText } from '../api/client'
import { AssistantText } from '../chat/AssistantText'
import { goLink } from '../chat/goLink'
import { Pager } from './Pager'
import { Problem } from './Problem'
import { usePaged } from './usePaged'

/** How many are read and shown at once: a kernel has hundreds. */
export const WHY_PAGE = 3
/** Longer descriptions are cut until someone wants the rest. */
const LONG = 500

/**
 * Why each of these is vulnerable, in the words of the vulnerability data (AGT-02). They come from
 * outside, so they are text or Markdown without HTML, and links warn before leaving (SEC-06).
 */
export function WhyVulnerable({ ids }: { ids: string[] }) {
  const { t } = useTranslation()
  const { shown, pager } = usePaged(ids, WHY_PAGE)
  const texts = useQuery({
    queryKey: ['why', ...shown],
    queryFn: () => getJson<VulnerabilityText[]>(`/api/vulnerabilities?${new URLSearchParams(shown.map((id) => ['id', id]))}`),
    staleTime: Infinity,
  })
  return (
    <div className="why">
      {texts.isPending && <p className="page-note">{t('why.loading')}</p>}
      {texts.isError && (
        <Problem title={t('why.failed')} error={texts.error} onRetry={() => texts.refetch()} retrying={texts.isFetching} />
      )}
      {texts.data && (
        <ul className="why-list">
          {texts.data.map((text) => (
            <Why key={text.id} text={text} />
          ))}
        </ul>
      )}
      <Pager {...pager} />
    </div>
  )
}

function Why({ text }: { text: VulnerabilityText }) {
  const { t } = useTranslation()
  const [all, setAll] = useState(false)
  const { id, title, details, covers, left_out, markdown, source } = text
  const long = details.length > LONG
  const shown = long && !all ? `${details.slice(0, LONG).trimEnd()}…` : details
  const known = details || covers.some((each) => each.details)
  return (
    <li>
      <p className="why-title">
        <code>{id}</code> {title}
      </p>
      {shown && <div className="why-text" lang="en">{markdown ? <AssistantText text={shown} /> : <p>{shown}</p>}</div>}
      {long && (
        <button type="button" className="button button-quiet" aria-expanded={all} onClick={() => setAll(!all)}>
          {t(all ? 'why.less' : 'why.more')}
        </button>
      )}
      {covers.length > 0 && (
        <ul className="why-list">
          {covers.map((each) => (
            <Why key={each.id} text={each} />
          ))}
        </ul>
      )}
      {left_out > 0 && <p className="page-note">{t('why.leftOut', { n: left_out })}</p>}
      {!known && <p className="page-note">{t('why.none')}</p>}
      {covers.length === 0 && (
        <p className="why-source">
          {details && source && <>{t('why.source', { source })} </>}
          <a href={goLink(page(id))}>{t('why.page')}</a>
        </p>
      )}
    </li>
  )
}

/** The public page about it: NVD's for a CVE, and OSV's for the id of a record. */
function page(id: string) {
  const name = encodeURIComponent(id)
  return id.startsWith('CVE-') ? `https://nvd.nist.gov/vuln/detail/${name}` : `https://osv.dev/vulnerability/${name}`
}
