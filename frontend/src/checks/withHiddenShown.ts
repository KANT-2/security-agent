/** Text the model wrote, with characters nobody sees written as their codes, such as \u{202e} (SEC-06). */
export function withHiddenShown(text: string): string {
  return text.replace(/[\p{C}\p{Zl}\p{Zp}]/gu, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`)
}
