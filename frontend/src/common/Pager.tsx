import { useTranslation } from 'react-i18next'
import type { PagerState } from './usePaged'

/** Where a long list is, and going back and on in it. Nothing when all of it shows. */
export function Pager({ page, size, total, onPage }: PagerState) {
  const { t } = useTranslation()
  if (total <= size) return null
  const end = Math.min(total, (page + 1) * size)
  return (
    <div className="pager">
      <p role="status">{t('list.range', { total, from: page * size + 1, to: end })}</p>
      <button type="button" className="button" disabled={page === 0} onClick={() => onPage(page - 1)}>
        {t('list.previous')}
      </button>
      <button type="button" className="button" disabled={end >= total} onClick={() => onPage(page + 1)}>
        {t('list.next')}
      </button>
    </div>
  )
}
