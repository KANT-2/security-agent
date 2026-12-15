import i18n from '../i18n/i18n'

/** What an agent tool does, in the words of the screen. Unknown tools show their own name. */
export function toolName(tool: string): string {
  const names: Record<string, string> = i18n.t('tools', { returnObjects: true })
  return names[tool] ?? tool
}
