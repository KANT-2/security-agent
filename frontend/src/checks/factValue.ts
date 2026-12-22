import { withHiddenShown } from './withHiddenShown'

/** A fact's value as people read it: permission bits in octal, such as 0o640 (2026-12-19). */
export function factValue(value: unknown, octal: boolean): string {
  return octal && typeof value === 'number' ? `0o${value.toString(8)}` : withHiddenShown(JSON.stringify(value))
}
