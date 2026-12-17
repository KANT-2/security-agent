import { ChevronRight, KeyRound } from 'lucide-react'
import { type FormEvent, type InputHTMLAttributes, type ReactNode, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { type HostKeySummary, postJson, type ServerForm, type ServerRegistration, type ServerSummary } from '../api/client'

interface Props {
  /** Called with the name once the server is saved. */
  onRegistered: (name: string) => Promise<void>
}

type Step = { step: 'editing' } | { step: 'reading' } | { step: 'comparing' | 'saving'; key: HostKeySummary }

type Fields = Record<keyof ServerForm, string>

const EMPTY: Fields = { name: '', address: '', port: '22', user: '', key_path: '' }

// Commands, not words: the same in every language.
const SETUP = {
  account: 'useradd --create-home scan',
  key: "ssh-keygen -t ed25519 -N '' -f ~/.ssh/vuln-agent",
  authorize: 'restrict ssh-ed25519 AAAA… vuln-agent',
} as const

/**
 * Registering a server in two steps (SRV-01, SRV-02). The agent reads the host key first, and
 * saves the server only after the administrator compared its fingerprint with the server's. The
 * fields stay locked meanwhile, so what is saved is what was compared. The server reads the key
 * again when saving and refuses a different one.
 */
export function RegisterServer({ onRegistered }: Props) {
  const { t } = useTranslation()
  const [fields, setFields] = useState<Fields>(EMPTY)
  const [step, setStep] = useState<Step>({ step: 'editing' })
  const [error, setError] = useState<string | null>(null)
  const locked = step.step !== 'editing'

  function form(): ServerForm {
    return {
      name: fields.name.trim(),
      address: fields.address.trim(),
      port: Number(fields.port),
      user: fields.user.trim(),
      key_path: fields.key_path.trim(),
    }
  }

  async function read(event: FormEvent) {
    event.preventDefault()
    setError(null)
    setStep({ step: 'reading' })
    try {
      const key = await postJson<HostKeySummary>('/api/servers/host-key', form())
      setStep({ step: 'comparing', key })
    } catch (e) {
      setError(message(e))
      setStep({ step: 'editing' })
    }
  }

  async function register(key: HostKeySummary) {
    setStep({ step: 'saving', key })
    const body: ServerRegistration = { ...form(), fingerprint: key.fingerprint }
    let saved: ServerSummary
    try {
      saved = await postJson<ServerSummary>('/api/servers', body)
    } catch (e) {
      setError(message(e))
      setStep({ step: 'editing' })
      return
    }
    setFields(EMPTY)
    setStep({ step: 'editing' })
    await onRegistered(saved.name)
  }

  /** The props of a field's input. A hinted field is described by its hint. */
  function field(name: keyof ServerForm, hinted = true): InputHTMLAttributes<HTMLInputElement> {
    return {
      id: `server-${name}`,
      'aria-describedby': hinted ? `server-${name}-hint` : undefined,
      value: fields[name],
      onChange: (event) => setFields((current) => ({ ...current, [name]: event.target.value })),
      autoComplete: 'off',
      spellCheck: false,
      required: true,
    }
  }

  return (
    <section className="register" aria-labelledby="register-server">
      <h2 id="register-server">{t('servers.register.title')}</h2>
      <details className="setup">
        <summary>
          <ChevronRight size={15} className="ask-chevron" aria-hidden="true" />
          {t('servers.register.setup')}
        </summary>
        <ol>
          {(Object.keys(SETUP) as (keyof typeof SETUP)[]).map((key) => (
            <li key={key}>
              {t(`servers.register.setupSteps.${key}`)}
              <code>{SETUP[key]}</code>
            </li>
          ))}
        </ol>
      </details>
      <form className="server-form" onSubmit={read}>
        <fieldset disabled={locked}>
          <Field id="server-name" label={t('servers.register.name')} hint={t('servers.register.nameHint')}>
            <input {...field('name')} placeholder="web1" />
          </Field>
          <div className="field-row">
            <Field id="server-address" label={t('servers.register.address')} hint={t('servers.register.addressHint')}>
              <input {...field('address')} placeholder="192.0.2.10" />
            </Field>
            <Field id="server-port" label={t('servers.register.port')}>
              <input {...field('port', false)} type="number" min={1} max={65535} inputMode="numeric" />
            </Field>
          </div>
          <Field id="server-user" label={t('servers.register.user')} hint={t('servers.register.userHint')}>
            <input {...field('user')} placeholder="scan" />
          </Field>
          <Field id="server-key_path" label={t('servers.register.keyPath')} hint={t('servers.register.keyPathHint')}>
            <input {...field('key_path')} placeholder="/home/agent/.ssh/vuln-agent" />
          </Field>
        </fieldset>
        {!(step.step === 'comparing' || step.step === 'saving') && (
          <div className="form-actions">
            <button type="submit" className="button button-primary" disabled={locked}>
              {step.step === 'reading' ? t('servers.register.reading') : t('servers.register.readHostKey')}
            </button>
          </div>
        )}
        {error && (
          <p role="alert" className="page-error">
            {t('servers.register.failed', { reason: error })}
          </p>
        )}
      </form>
      {(step.step === 'comparing' || step.step === 'saving') && (
        <CompareCard
          name={form().name}
          hostKey={step.key}
          saving={step.step === 'saving'}
          onConfirm={() => void register(step.key)}
          onCancel={() => setStep({ step: 'editing' })}
        />
      )}
    </section>
  )
}

interface FieldProps {
  id: string
  label: string
  hint?: string
  children: ReactNode
}

function Field({ id, label, hint, children }: FieldProps) {
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children}
      {hint && (
        <p id={`${id}-hint`} className="field-hint">
          {hint}
        </p>
      )}
    </div>
  )
}

interface CompareProps {
  name: string
  hostKey: HostKeySummary
  saving: boolean
  onConfirm: () => void
  onCancel: () => void
}

/** The host key to compare, with the command that prints it on the server (SRV-02). */
function CompareCard({ name, hostKey, saving, onConfirm, onCancel }: CompareProps) {
  const { t } = useTranslation()
  const card = useRef<HTMLElement>(null)
  // The card comes below the form, often out of sight.
  useEffect(() => {
    // Not returned: browsers may answer with a promise, which is no clean-up.
    void card.current?.scrollIntoView?.({ block: 'nearest' })
  }, [])
  return (
    <article ref={card} className="ask" aria-label={t('servers.compare.label', { name })}>
      <header className="ask-head">
        <span className="ask-icon" aria-hidden="true">
          <KeyRound size={18} />
        </span>
        <div className="ask-title">
          <h3>{t('servers.compare.title')}</h3>
          <p>{t('servers.compare.summary')}</p>
        </div>
      </header>
      <dl className="host-key">
        <dt>{t('servers.compare.fingerprint')}</dt>
        <dd>
          <code className="host-key-fingerprint">{hostKey.fingerprint}</code>
          <span className="host-key-type">{hostKey.algorithm}</span>
        </dd>
        <dt>{t('servers.compare.command')}</dt>
        <dd>
          <code>ssh-keygen -lf {hostKey.server_file}</code>
        </dd>
      </dl>
      <div className="ask-actions">
        <button type="button" className="button button-primary" disabled={saving} onClick={onConfirm}>
          {saving ? t('servers.compare.saving') : t('servers.compare.confirm')}
        </button>
        <button type="button" className="button button-quiet" disabled={saving} onClick={onCancel}>
          {t('servers.compare.cancel')}
        </button>
      </div>
    </article>
  )
}

function message(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}
