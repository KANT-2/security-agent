/** What was thrown, as an Error to keep and to show with Problem. */
export function asError(thrown: unknown): Error {
  return thrown instanceof Error ? thrown : new Error(String(thrown))
}
