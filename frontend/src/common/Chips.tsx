interface Props<K extends string> {
  label: string
  /** Each with how many it shows. One that shows none is left out, unless it is chosen or first. */
  options: { key: K; label: string; count: number }[]
  value: K
  onChange: (key: K) => void
}

/** What part of a list to show, with how much there is of each. One is chosen at a time. */
export function Chips<K extends string>({ label, options, value, onChange }: Props<K>) {
  return (
    <div className="chips" role="group" aria-label={label}>
      {options
        .filter((option, index) => index === 0 || option.count > 0 || option.key === value)
        .map((option) => (
          <button
            key={option.key}
            type="button"
            className="chip"
            aria-pressed={option.key === value}
            onClick={() => onChange(option.key)}
          >
            {option.label} {option.count}
          </button>
        ))}
    </div>
  )
}
