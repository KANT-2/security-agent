interface Props {
  label: string
  value: string
  onChange: (value: string) => void
}

/** The box above a list to look for something in it. */
export function SearchBox({ label, value, onChange }: Props) {
  return (
    <input
      type="search"
      className="search-box"
      autoComplete="off"
      aria-label={label}
      placeholder={label}
      value={value}
      onChange={(event) => onChange(event.target.value)}
    />
  )
}
