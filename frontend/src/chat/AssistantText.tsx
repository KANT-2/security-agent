import { memo } from 'react'
import Markdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import { markdownBlocks } from './markdownBlocks'

interface MarkdownNode {
  type: string
  children?: MarkdownNode[]
}

/** Turn raw HTML into plain text, so `<Directory>` in a config shows and `<script>` cannot run. */
function htmlAsText() {
  const walk = (node: MarkdownNode) => {
    if (node.type === 'html') node.type = 'text'
    node.children?.forEach(walk)
  }
  return walk
}

const plugins = [remarkGfm, htmlAsText]

/**
 * Text the model wrote, with tables and lists. HTML in it is shown as text, never interpreted
 * (SEC-06). Each block is drawn on its own, so while an answer is written only its last block is
 * read again.
 */
export function AssistantText({ text }: { text: string }) {
  return markdownBlocks(text).map((block, i) => <Block key={i} text={block} />)
}

const Block = memo(function Block({ text }: { text: string }) {
  return <Markdown remarkPlugins={plugins}>{text}</Markdown>
})
