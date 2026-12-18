import { memo } from 'react'
import Markdown, { type Components } from 'react-markdown'
import remarkGfm from 'remark-gfm'
import i18n from '../i18n/i18n'
import { markdownBlocks } from './markdownBlocks'
import { redirectWarning } from './useRoute'

interface MarkdownNode {
  type: string
  children?: MarkdownNode[]
  [field: string]: unknown
}

/** Turn raw HTML into plain text, so `<Directory>` in a config shows and `<script>` cannot run. */
function htmlAsText() {
  const walk = (node: MarkdownNode) => {
    if (node.type === 'html') node.type = 'text'
    node.children?.forEach(walk)
  }
  return walk
}

/**
 * Turn images into links to them, so showing an answer loads nothing: loading would send a request
 * to an address the model wrote, and the address can carry what the model knows (#133). An image
 * inside a link becomes words, as a link cannot hold a link.
 */
function imagesAsLinks() {
  const walk = (node: MarkdownNode, inLink: boolean) => {
    if (!node.children) return
    node.children = node.children.map((child) => {
      const image = child.type === 'image'
      if (!image && child.type !== 'imageReference') {
        walk(child, inLink || child.type === 'link' || child.type === 'linkReference')
        return child
      }
      const words = { type: 'text', value: i18n.t('chat.image', { alt: child.alt ?? '' }) }
      if (inLink) return words
      return image
        ? { type: 'link', url: child.url, title: child.title, children: [words] }
        : {
            type: 'linkReference',
            identifier: child.identifier,
            label: child.label,
            referenceType: child.referenceType,
            children: [words],
          }
    })
  }
  return (tree: MarkdownNode) => walk(tree, false)
}

const plugins = [remarkGfm, htmlAsText, imagesAsLinks]

const components: Components = {
  // A link leaves through the warning page, in a new tab so the conversation stays (#133). Links
  // within the answer, such as to its footnotes, stay as they are.
  a: ({ href, children, ...link }) => {
    if (!href) return <span>{children}</span>
    delete link.node
    if (href.startsWith('#')) return <a {...link} href={href}>{children}</a>
    return (
      <a href={redirectWarning(href)} target="_blank" rel="noopener noreferrer">
        {children}
      </a>
    )
  },
  // Images became links above. Should anything else draw one, show its words and load nothing.
  img: ({ alt }) => <span>{alt}</span>,
}

/**
 * Text the model wrote, with tables and lists. HTML in it is shown as text, never interpreted.
 * Images are never loaded, and links open a warning before leaving (SEC-06, #133). Each block is drawn on its own, so while an
 * answer is written only its last block is read again.
 */
export function AssistantText({ text }: { text: string }) {
  return markdownBlocks(text).map((block, i) => <Block key={i} text={block} />)
}

const Block = memo(function Block({ text }: { text: string }) {
  return (
    <Markdown remarkPlugins={plugins} components={components}>
      {text}
    </Markdown>
  )
})
