/**
 * Saves `text` as a file called `name` through the browser's download. The text stays on this
 * computer: it becomes a blob: address of this page, which sends no request.
 */
export function downloadText(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain;charset=utf-8' }))
  const link = document.createElement('a')
  link.href = url
  link.download = name
  document.body.append(link)
  link.click()
  link.remove()
  // Some browsers start the download after click returns, so the address is let go of later.
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}
