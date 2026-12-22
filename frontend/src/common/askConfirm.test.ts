// @vitest-environment jsdom
import userEvent from '@testing-library/user-event'
import { screen } from '@testing-library/react'
import { expect, it } from 'vitest'
import { askConfirm } from './askConfirm'

it('asks in a dialog of the page, and only the named button means yes', async () => {
  const user = userEvent.setup()
  const asked = askConfirm('“<b>web1</b>” 서버의 등록을 지울까요? 함께 지워집니다.', '삭제')
  const dialog = screen.getByRole('dialog', { name: '“<b>web1</b>” 서버의 등록을 지울까요?' })
  expect(dialog).toHaveTextContent('함께 지워집니다.')
  // A name from outside stays text (SEC-06).
  expect(dialog.querySelector('b')).toBeNull()
  expect(screen.getByRole('button', { name: '아니요' })).toHaveFocus()
  await user.click(screen.getByRole('button', { name: '삭제' }))
  expect(await asked).toBe(true)
  expect(screen.queryByRole('dialog')).toBeNull()

  const again = askConfirm('닫을까요?', '닫기')
  await user.click(screen.getByRole('button', { name: '아니요' }))
  expect(await again).toBe(false)

  const escaped = askConfirm('닫을까요?', '닫기')
  screen.getByRole('dialog').dispatchEvent(new Event('cancel', { cancelable: true }))
  expect(await escaped).toBe(false)
  expect(screen.queryByRole('dialog')).toBeNull()
})
