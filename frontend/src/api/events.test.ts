// @vitest-environment node
import { expect, it } from 'vitest'
import { type ChatEvent, parseEvent, readEvents } from './events'

function streamOf(...chunks: string[]) {
  const encoder = new TextEncoder()
  return new Response(
    new ReadableStream({
      start(controller) {
        for (const chunk of chunks) controller.enqueue(encoder.encode(chunk))
        controller.close()
      },
    }),
  )
}

it('reads events that arrive split across chunks', async () => {
  const response = streamOf(
    'event: text\ndata: {"te',
    'xt": "Hel"}\n\nevent: text\r\ndata: {"text": "lo"}\r\n\r\n',
    ': ping\n\nevent: done\ndata: {"text": "Hello", "activation_requests": []}\n\n',
  )
  const events: ChatEvent[] = []
  for await (const event of readEvents(response)) events.push(event)
  expect(events).toEqual([
    { event: 'text', data: { text: 'Hel' } },
    { event: 'text', data: { text: 'lo' } },
    { event: 'done', data: { text: 'Hello', activation_requests: [] } },
  ])
})

it('skips keep-alive comments', () => {
  expect(parseEvent(': ping')).toBeNull()
})
