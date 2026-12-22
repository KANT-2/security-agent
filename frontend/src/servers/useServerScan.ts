import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useRef, useState } from 'react'
import { getJson, postJson, type ServerScanView } from '../api/client'
import { asError } from '../common/asError'

/** How often the page asks how far a running scan is. */
const EVERY = 2000

/** What a scan of a server changes. */
const SCANNED = ['server-fixes', 'server-results', 'server-history', 'server-collected', 'runbook']

/**
 * The latest scan an administrator started of a server (#209). It runs in the web server, so
 * leaving the page does not stop it: the page asks how far it is only while it runs.
 */
export function useServerScan(server: string) {
  const client = useQueryClient()
  const path = `/api/servers/${encodeURIComponent(server)}/scan`
  const key = ['server-scan', server]
  const [starting, setStarting] = useState(false)
  const [refused, setRefused] = useState<Error | null>(null)
  /** Started on this page: its result is shown open once it ends. */
  const [mine, setMine] = useState(false)
  const found = useQuery({
    queryKey: key,
    queryFn: () => getJson<ServerScanView | null>(path),
    // A file decided on leaves the answer: reading it again now would take its row off the card.
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    refetchInterval: ({ state }) => (state.data?.state === 'running' ? EVERY : false),
  })

  // Once a scan followed here ends, everything read of the server is read again.
  const state = found.data?.state
  const before = useRef(state)
  useEffect(() => {
    if (before.current === 'running' && state !== 'running') {
      for (const queryKey of [...SCANNED.map((name) => [name, server]), ['overview']]) void client.invalidateQueries({ queryKey })
    }
    before.current = state
  }, [state, client, server])

  async function start() {
    setStarting(true)
    setRefused(null)
    try {
      client.setQueryData(key, await postJson<ServerScanView | null>(path))
      setMine(true)
    } catch (e) {
      setRefused(asError(e))
      // Another administrator may have started one: show it.
      void client.invalidateQueries({ queryKey: key })
    } finally {
      setStarting(false)
    }
  }

  return {
    scan: found.data ?? null,
    /** Why how far it is cannot be read. */
    unread: found.error,
    readAgain: found.refetch,
    busy: starting || found.data?.state === 'running',
    refused,
    mine,
    start,
  }
}
