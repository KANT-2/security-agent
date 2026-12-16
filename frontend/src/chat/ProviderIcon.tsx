import anthropic from '@lobehub/icons-static-svg/icons/anthropic.svg'
import claude from '@lobehub/icons-static-svg/icons/claude-color.svg'
import gemini from '@lobehub/icons-static-svg/icons/gemini-color.svg'
import google from '@lobehub/icons-static-svg/icons/google-color.svg'
import openai from '@lobehub/icons-static-svg/icons/openai.svg'
import { Server } from 'lucide-react'

// The product mark goes beside a model, the company mark beside its group.
const MODEL_ICONS: Record<string, string> = { anthropic: claude, openai, google_genai: gemini }
const PROVIDER_ICONS: Record<string, string> = { anthropic, openai, google_genai: google }

interface Props {
  provider: string
  /** "model" for the product mark (Claude, Gemini), "provider" for the company mark. */
  mark?: 'model' | 'provider'
  size?: number
}

/** The provider's icon. Servers of one's own, such as vLLM or Ollama, get a plain server icon. */
export function ProviderIcon({ provider, mark = 'model', size = 18 }: Props) {
  const src = (mark === 'model' ? MODEL_ICONS : PROVIDER_ICONS)[provider]
  if (!src) return <Server className="provider-icon" size={size} aria-hidden="true" />
  return <img className="provider-icon" src={src} width={size} height={size} alt="" />
}
