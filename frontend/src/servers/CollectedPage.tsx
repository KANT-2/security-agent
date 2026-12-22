import { useQuery } from '@tanstack/react-query'
import { ArrowLeft } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { getJson, type CollectedView } from '../api/client'
import { formatTime } from '../chat/resultText'
import { factValue } from '../checks/factValue'
import { withHiddenShown } from '../checks/withHiddenShown'
import { Problem } from '../common/Problem'

/**
 * What was last collected from one server, for administrators (CHK-06): each value checks judge
 * by, and why the others are not there (CHK-04). Values come from the server: text only (SEC-06).
 */
export function CollectedPage({ server }: { server: string }) {
  const { t, i18n } = useTranslation()
  const collected = useQuery({
    queryKey: ['server-collected', server],
    queryFn: () => getJson<CollectedView>(`/api/servers/${encodeURIComponent(server)}/collected`),
  })
  const view = collected.data
  const facts = view?.facts ?? []
  const missing = facts.filter((fact) => fact.missing)
  const read = facts.filter((fact) => !fact.missing)
  const about = (fact: { about: string }) => fact.about && <p className="collected-about">{withHiddenShown(fact.about)}</p>
  return (
    <div className="page">
      <div className="page-head">
        <a className="page-back" href={`#/history/${server}`}>
          <ArrowLeft size={15} aria-hidden="true" />
          {t('history.title', { server })}
        </a>
        <h1>{t('collected.title', { server })}</h1>
        <p className="page-lead">{t('collected.lead')}</p>
      </div>
      {collected.isPending && <p className="page-note">{t('collected.loading')}</p>}
      {collected.isError && (
        <Problem title={t('collected.failed')} error={collected.error} onRetry={() => collected.refetch()} retrying={collected.isFetching} />
      )}
      {view && !view.collected_at && <p className="page-note">{t('collected.never')}</p>}
      {view?.collected_at && (
        <>
          <p className="page-note">
            {t('collected.at', { time: formatTime(view.collected_at, i18n.language) })}{' '}
            {view.system && withHiddenShown(`${view.system} (${view.kernel})`)}
          </p>
          <section aria-labelledby="collected-packages">
            <h2 id="collected-packages">{t('collected.packages')}</h2>
            {Object.keys(view.packages ?? {}).length === 0 && <p className="page-note">{t('collected.noPackages')}</p>}
            <ul className="collected-counts">
              {Object.entries(view.packages ?? {}).map(([ecosystem, n]) => (
                <li key={ecosystem}>
                  <code>{ecosystem}</code> {t('collected.count', { n })}
                </li>
              ))}
            </ul>
          </section>
          {missing.length > 0 && (
            <section aria-labelledby="collected-missing">
              <h2 id="collected-missing">{t('collected.missing', { n: missing.length })}</h2>
              <dl className="collected-list">
                {missing.map((fact) => (
                  <div key={fact.name}>
                    <dt>
                      <code>{fact.name}</code>
                      {about(fact)}
                    </dt>
                    <dd>
                      {fact.missing && t(`unknownReasons.${fact.missing}`)}
                      {fact.detail && <p className="collected-about">{withHiddenShown(fact.detail)}</p>}
                    </dd>
                  </div>
                ))}
              </dl>
            </section>
          )}
          <section aria-labelledby="collected-read">
            <h2 id="collected-read">{t('collected.read', { n: read.length })}</h2>
            <dl className="collected-list">
              {read.map((fact) => (
                <div key={fact.name}>
                  <dt>
                    <code>{fact.name}</code>
                    {about(fact)}
                  </dt>
                  <dd>
                    <code>{factValue(fact.value, fact.octal)}</code>
                  </dd>
                </div>
              ))}
            </dl>
          </section>
        </>
      )}
    </div>
  )
}
