import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Logo } from '../chat/Logo'
import { NewCredentials } from './NewCredentials'
import { SignInForm } from './SignInForm'

type Screen = 'sign-in' | 'sign-up' | 'set-up'

const HASHES: Record<Screen, string> = { 'sign-in': '', 'sign-up': '#/sign-up', 'set-up': '#/set-up' }
const TITLES = { 'sign-in': 'auth.titles.signIn', 'sign-up': 'auth.titles.signUp', 'set-up': 'auth.titles.setUp' } as const

function read(): Screen {
  if (window.location.hash === HASHES['sign-up']) return 'sign-up'
  if (window.location.hash === HASHES['set-up']) return 'set-up'
  return 'sign-in'
}

/**
 * The page before signing in (WEB-01): signing in, signing up, and setting up with an
 * administrator's code. #/sign-up and #/set-up open the other two, so an administrator can send
 * the set-up address with a code.
 */
export function SignInPage() {
  const { t } = useTranslation()
  const [screen, setScreen] = useState<Screen>(read)

  useEffect(() => {
    const changed = () => setScreen(read())
    window.addEventListener('hashchange', changed)
    return () => window.removeEventListener('hashchange', changed)
  }, [])

  function show(next: Screen) {
    const hash = HASHES[next]
    if (window.location.hash !== hash) {
      window.history.pushState(null, '', hash || window.location.pathname + window.location.search)
    }
    setScreen(next)
  }

  return (
    <main className="auth">
      <div className="auth-card">
        <p className="wordmark auth-wordmark">
          <Logo size={26} />
          {t('app.name')}
        </p>
        <h1>{t(TITLES[screen])}</h1>
        {screen === 'sign-in' ? <SignInForm /> : <NewCredentials key={screen} mode={screen} onSignIn={() => show('sign-in')} />}
        <nav className="auth-links" aria-label={t('auth.otherScreens')}>
          {screen !== 'sign-in' && (
            <button type="button" className="link-button" onClick={() => show('sign-in')}>
              {t('auth.toSignIn')}
            </button>
          )}
          {screen !== 'sign-up' && (
            <button type="button" className="link-button" onClick={() => show('sign-up')}>
              {t('auth.toSignUp')}
            </button>
          )}
          {screen !== 'set-up' && (
            <button type="button" className="link-button" onClick={() => show('set-up')}>
              {t('auth.toSetUp')}
            </button>
          )}
        </nav>
      </div>
    </main>
  )
}
