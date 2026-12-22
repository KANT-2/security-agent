const waiting = new Map<string, string>()

/** Leaves a first message for a conversation of this page. The user reads it and sends it, or not. */
export function leaveDraft(conversation: string, text: string) {
  waiting.set(conversation, text)
}

/** The message left for a conversation, or empty. It stays until one is sent there. */
export function draftOf(conversation: string): string {
  return waiting.get(conversation) ?? ''
}

export function dropDraft(conversation: string) {
  waiting.delete(conversation)
}
