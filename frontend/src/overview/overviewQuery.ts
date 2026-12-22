import { getJson, type Overview } from '../api/client'

export const OVERVIEW = ['overview']

/** Where all servers stand. Counting it over many servers takes seconds, so it is kept a while. */
export const overviewQuery = {
  queryKey: OVERVIEW,
  queryFn: () => getJson<Overview>('/api/overview'),
  staleTime: 60_000,
}
