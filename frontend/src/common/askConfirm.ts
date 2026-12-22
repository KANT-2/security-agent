import i18n from '../i18n/i18n'

/**
 * Asks before something that cannot simply be taken back, in a dialog of the page. `message` starts
 * with the question; what follows it is told below. `action` is what the button says that does it,
 * the same words as the one that asked. Resolves to false when it is closed any other way.
 *
 * Built without React, as handlers anywhere wait for its answer. Names in the message come from
 * outside: they are set as text, never as markup (SEC-06).
 */
export function askConfirm(message: string, action: string): Promise<boolean> {
  const cut = message.indexOf('?') + 1
  const dialog = document.createElement('dialog')
  dialog.className = 'confirm'
  const title = document.createElement('h2')
  title.id = 'confirm-title'
  title.textContent = cut > 0 ? message.slice(0, cut) : message
  dialog.setAttribute('aria-labelledby', title.id)
  dialog.append(title)
  const rest = cut > 0 ? message.slice(cut).trim() : ''
  if (rest) {
    const text = document.createElement('p')
    text.textContent = rest
    dialog.append(text)
  }
  const buttons = document.createElement('div')
  buttons.className = 'confirm-actions'
  const cancel = button(i18n.t('confirm.cancel'), 'button button-quiet')
  const act = button(action, 'button button-primary')
  buttons.append(cancel, act)
  dialog.append(buttons)
  document.body.append(dialog)
  return new Promise((resolve) => {
    const end = (answer: boolean) => {
      // Closing gives the focus back to where it was.
      if (dialog.open) dialog.close?.()
      dialog.remove()
      resolve(answer)
    }
    cancel.addEventListener('click', () => end(false))
    act.addEventListener('click', () => end(true))
    // Escape.
    dialog.addEventListener('cancel', (event) => {
      event.preventDefault()
      end(false)
    })
    dialog.showModal()
    // What cannot be taken back is not one careless Enter away.
    cancel.focus()
  })
}

function button(label: string, className: string): HTMLButtonElement {
  const made = document.createElement('button')
  made.type = 'button'
  made.className = className
  made.textContent = label
  return made
}
