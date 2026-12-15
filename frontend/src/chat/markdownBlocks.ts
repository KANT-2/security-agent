/** Footnotes and link definitions reach across blocks: text with them is not split. */
const REACHES_ACROSS = /\[\^[^\]\n]+\]|^ {0,3}\[[^\]\n]+\]:/m

/** The line that opens or closes fenced code, and its fence. */
const FENCE = /^ {0,3}(`{3,}|~{3,})/

/**
 * Splits Markdown into top-level blocks that read the same apart as together, so an answer being
 * written parses only its last block again, not all of it. A block starts at an unindented line
 * after a blank line, outside fenced code. Joined with line breaks, the blocks are the text again.
 */
export function markdownBlocks(text: string): string[] {
  if (REACHES_ACROSS.test(text)) return [text]
  const blocks: string[] = []
  let lines: string[] = []
  let fence: string | null = null
  let afterBlank = false
  for (const line of text.split('\n')) {
    if (fence === null && afterBlank && line !== '' && !/^\s/.test(line)) {
      blocks.push(lines.join('\n'))
      lines = []
    }
    lines.push(line)
    const marker = FENCE.exec(line)?.[1]
    if (fence === null) {
      if (marker) fence = marker
    } else if (marker && marker[0] === fence[0] && marker.length >= fence.length && line.trim() === marker) {
      fence = null
    }
    afterBlank = line.trim() === ''
  }
  blocks.push(lines.join('\n'))
  return blocks
}
