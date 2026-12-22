/**
 * Give the page the style sheets the terminal writes into itself.
 *
 * xterm.js puts its colours and sizes in <style> elements, which the page's content security
 * policy ignores, as it ignores any style that did not come from this app's files (#133). The
 * policy stays as it is: a sheet made by this script is this app's own.
 */
export function adoptStyles(host: HTMLElement): () => void {
  let adopted: CSSStyleSheet[] = []

  function adopt() {
    const made = [...host.querySelectorAll('style')].map((element) => {
      const sheet = new CSSStyleSheet()
      sheet.replaceSync(element.textContent ?? '')
      return sheet
    })
    document.adoptedStyleSheets = [...document.adoptedStyleSheets.filter((sheet) => !adopted.includes(sheet)), ...made]
    adopted = made
  }

  const observer = new MutationObserver((changes) => {
    if (changes.some(({ target, addedNodes }) => isStyle(target) || isStyle(target.parentNode) || [...addedNodes].some(isStyle))) adopt()
  })
  observer.observe(host, { childList: true, characterData: true, subtree: true })
  adopt()
  return () => {
    observer.disconnect()
    document.adoptedStyleSheets = document.adoptedStyleSheets.filter((sheet) => !adopted.includes(sheet))
  }
}

function isStyle(node: Node | null): boolean {
  return node instanceof HTMLStyleElement
}
