// Pure-data, zero-HTML declarative Markdown block & inline parser.
// Shared across AICopilotPanel and REHarnessPanel (re-exported via reHarnessState.js).

function findClosingBackticks(s, fromIdx, tickLen) {
  let j = fromIdx
  while (j < s.length) {
    if (s[j] === '`') {
      let len = 1
      while (j + len < s.length && s[j + len] === '`') len++
      if (len === tickLen) return j
      j += len
      continue
    }
    j++
  }
  return -1
}

/**
 * Split a GFM table row into trimmed cells.
 * Respects inline backtick code spans (e.g. `` `play_url|playurl|m3u8` ``)
 * as well as `\|` pipe escapes.
 */
export function splitTableRow(line) {
  let s = String(line || '').trim()
  if (s.startsWith('|')) s = s.slice(1)

  const cells = []
  let cur = ''
  let inCode = false
  let codeTickLen = 0

  for (let i = 0; i < s.length; i++) {
    const ch = s[i]

    if (inCode) {
      if (ch === '`') {
        let tickLen = 1
        while (i + tickLen < s.length && s[i + tickLen] === '`') tickLen++
        cur += s.slice(i, i + tickLen)
        i += tickLen - 1
        if (tickLen === codeTickLen) {
          inCode = false
          codeTickLen = 0
        }
        continue
      }
      cur += ch
      continue
    }

    if (ch === '`') {
      let tickLen = 1
      while (i + tickLen < s.length && s[i + tickLen] === '`') tickLen++
      if (findClosingBackticks(s, i + tickLen, tickLen) !== -1) {
        inCode = true
        codeTickLen = tickLen
      }
      cur += s.slice(i, i + tickLen)
      i += tickLen - 1
      continue
    }

    if (ch === '\\' && i + 1 < s.length && s[i + 1] === '|') {
      cur += '|'
      i++
      continue
    }

    if (ch === '|') {
      if (i === s.length - 1) {
        break
      }
      cells.push(cur.trim())
      cur = ''
      continue
    }

    cur += ch
  }

  cells.push(cur.trim())
  return cells
}

/**
 * Parse a GFM table separator row (e.g. `|---|---|`, `| --- | :---: | ---: |`, `|-|-|`, `|-|`).
 * Returns column alignment array ('left' | 'center' | 'right') or null if not a separator.
 */
export function parseTableSeparator(line) {
  const raw = String(line || '').trim()
  if (!raw.includes('|')) return null
  const cells = splitTableRow(raw)
  if (cells.length === 0) return null
  if (cells.length === 1 && !(raw.startsWith('|') && raw.endsWith('|'))) {
    return null
  }
  const alignments = []
  for (const cell of cells) {
    if (!/^:?-{1,}:?$/.test(cell)) return null
    const left = cell.startsWith(':')
    const right = cell.endsWith(':')
    if (left && right) alignments.push('center')
    else if (right) alignments.push('right')
    else alignments.push('left')
  }
  return alignments
}

const FENCE_OPEN_RE = /^\s*(`{3,}|~{3,})\s*([^\s`~]*)\s*$/
const HEADING_RE = /^\s*(#{1,6})\s+(.+?)(?:\s+#+)?\s*$/
const HR_RE = /^\s*(?:(?:- *){3,}|(?:\* *){3,}|(?:_ *){3,})$/
const BLOCKQUOTE_RE = /^\s*>\s?(.*)$/
const UL_ITEM_RE = /^\s*[-*+•]\s+(.+)$/
const OL_ITEM_RE = /^\s*\d+[.)]\s+(.+)$/

function isTableStart(lines, idx) {
  if (idx + 1 >= lines.length) return false
  const line = lines[idx]
  if (!line || !line.includes('|')) return false
  return Boolean(parseTableSeparator(lines[idx + 1]))
}

function isBlockBoundary(lines, idx) {
  if (idx >= lines.length) return true
  const line = lines[idx]
  if (!line || !line.trim()) return true
  if (FENCE_OPEN_RE.test(line)) return true
  if (HEADING_RE.test(line)) return true
  if (HR_RE.test(line)) return true
  if (BLOCKQUOTE_RE.test(line)) return true
  if (UL_ITEM_RE.test(line) || OL_ITEM_RE.test(line)) return true
  if (isTableStart(lines, idx)) return true
  return false
}

/**
 * Deterministic, pure-data Markdown block parser (zero raw HTML output).
 * Supports headings (h1-h6 normalized to 1-4), GFM tables, Mermaid diagrams,
 * fenced code blocks, blockquotes, ordered/unordered lists, horizontal rules,
 * and paragraphs (exposing both `text` and `lines` for soft line breaks).
 */
export function parseMarkdownBlocks(markdown) {
  const src = String(markdown || '').replace(/\r\n?/g, '\n')
  if (!src.trim()) return []

  const lines = src.split('\n')
  const blocks = []
  let i = 0
  let seq = 0

  while (i < lines.length) {
    const line = lines[i]
    if (!line.trim()) {
      i++
      continue
    }

    // 1. Fenced code block (or Mermaid diagram)
    const fenceMatch = line.match(FENCE_OPEN_RE)
    if (fenceMatch) {
      const fenceChar = fenceMatch[1][0]
      const fenceLen = fenceMatch[1].length
      const lang = String(fenceMatch[2] || '').trim().toLowerCase()
      const closeRe = new RegExp(`^\\s*${fenceChar === '`' ? '`' : '~'}{${fenceLen},}\\s*$`)
      const codeLines = []
      i++
      while (i < lines.length && !closeRe.test(lines[i])) {
        codeLines.push(lines[i])
        i++
      }
      if (i < lines.length) i++ // consume closing fence
      const code = codeLines.join('\n')
      if (lang === 'mermaid') {
        blocks.push({ id: `b-${++seq}`, type: 'mermaid', code })
      } else {
        blocks.push({ id: `b-${++seq}`, type: 'code', lang, code })
      }
      continue
    }

    // 2. Heading (# through ######, normalized to level 1..4)
    const headingMatch = line.match(HEADING_RE)
    if (headingMatch) {
      const level = Math.min(4, headingMatch[1].length)
      blocks.push({
        id: `b-${++seq}`,
        type: 'heading',
        level,
        text: headingMatch[2].trim(),
      })
      i++
      continue
    }

    // 3. GFM Table (header row + separator row + body rows)
    if (line.includes('|') && i + 1 < lines.length) {
      const alignments = parseTableSeparator(lines[i + 1])
      if (alignments) {
        const rawHeaders = splitTableRow(line)
        const colCount = Math.max(rawHeaders.length, alignments.length)
        const headers = Array.from({ length: colCount }, (_, c) => rawHeaders[c] || '')
        const normAlign = Array.from({ length: colCount }, (_, c) => alignments[c] || 'left')
        const rows = []
        i += 2
        while (i < lines.length) {
          const rowLine = lines[i]
          if (!rowLine.trim() || !rowLine.includes('|')) break
          if (
            FENCE_OPEN_RE.test(rowLine) ||
            HEADING_RE.test(rowLine) ||
            HR_RE.test(rowLine) ||
            BLOCKQUOTE_RE.test(rowLine)
          ) {
            break
          }
          const rawCells = splitTableRow(rowLine)
          const cells = Array.from({ length: colCount }, (_, c) => rawCells[c] || '')
          rows.push(cells)
          i++
        }
        blocks.push({
          id: `b-${++seq}`,
          type: 'table',
          headers,
          alignments: normAlign,
          rows,
        })
        continue
      }
    }

    // 4. Horizontal rule
    if (HR_RE.test(line)) {
      blocks.push({ id: `b-${++seq}`, type: 'hr' })
      i++
      continue
    }

    // 5. Blockquote
    if (BLOCKQUOTE_RE.test(line)) {
      const paragraphs = []
      let current = []
      while (i < lines.length) {
        const bqMatch = lines[i].match(BLOCKQUOTE_RE)
        if (!bqMatch) break
        const content = bqMatch[1].trim()
        if (!content) {
          if (current.length > 0) {
            paragraphs.push(current.join(' '))
            current = []
          }
        } else {
          current.push(content)
        }
        i++
      }
      if (current.length > 0) {
        paragraphs.push(current.join(' '))
      }
      if (paragraphs.length > 0) {
        blocks.push({ id: `b-${++seq}`, type: 'blockquote', paragraphs })
      }
      continue
    }

    // 6. Unordered / Ordered List
    const ulMatch = line.match(UL_ITEM_RE)
    const olMatch = !ulMatch ? line.match(OL_ITEM_RE) : null
    if (ulMatch || olMatch) {
      const ordered = Boolean(olMatch)
      const itemRe = ordered ? OL_ITEM_RE : UL_ITEM_RE
      const otherRe = ordered ? UL_ITEM_RE : OL_ITEM_RE
      const items = []
      while (i < lines.length) {
        const cur = lines[i]
        if (!cur.trim()) break
        if (
          HR_RE.test(cur) ||
          FENCE_OPEN_RE.test(cur) ||
          HEADING_RE.test(cur) ||
          BLOCKQUOTE_RE.test(cur) ||
          isTableStart(lines, i)
        ) {
          break
        }
        const m = cur.match(itemRe)
        if (m) {
          items.push(m[1].trim())
          i++
          continue
        }
        if (otherRe.test(cur)) {
          break
        }
        if (/^\s{2,}\S/.test(cur) && items.length > 0) {
          items[items.length - 1] = `${items[items.length - 1]} ${cur.trim()}`
          i++
          continue
        }
        break
      }
      blocks.push({ id: `b-${++seq}`, type: 'list', ordered, items })
      continue
    }

    // 7. Paragraph
    const paraLines = []
    while (i < lines.length) {
      if (paraLines.length > 0 && isBlockBoundary(lines, i)) break
      paraLines.push(lines[i].trim())
      i++
    }
    if (paraLines.length > 0) {
      blocks.push({
        id: `b-${++seq}`,
        type: 'paragraph',
        text: paraLines.join(' '),
        lines: paraLines,
      })
    }
  }

  return blocks
}

/**
 * Linear O(n) safe inline tokenizer for Markdown text (zero raw HTML).
 * Produces tokens of type: 'text' | 'code' | 'bold' | 'bold_code' | 'italic' | 'strike' | 'link'.
 */
export function parseInlineTokens(input) {
  const s = String(input || '')
  if (!s) return []

  const tokens = []
  let buf = ''
  let i = 0
  const n = s.length

  const flushBuf = () => {
    if (buf) {
      tokens.push({ type: 'text', text: buf })
      buf = ''
    }
  }

  while (i < n) {
    const ch = s[i]

    // 1. Inline code (`...` or ``...``)
    if (ch === '`') {
      let tickLen = 1
      while (i + tickLen < n && s[i + tickLen] === '`') tickLen++
      const end = findClosingBackticks(s, i + tickLen, tickLen)
      if (end !== -1 && end > i + tickLen) {
        flushBuf()
        let code = s.slice(i + tickLen, end)
        if (
          code.length >= 2 &&
          code.startsWith(' ') &&
          code.endsWith(' ') &&
          code.trim().length > 0
        ) {
          code = code.slice(1, -1)
        }
        tokens.push({ type: 'code', text: code })
        i = end + tickLen
        continue
      }
      buf += s.slice(i, i + tickLen)
      i += tickLen
      continue
    }

    // 2. Bold (**...**) including **`code`** and allowing single * inside bold
    if (ch === '*' && s[i + 1] === '*') {
      const end = s.indexOf('**', i + 2)
      if (end !== -1 && end > i + 2) {
        const inner = s.slice(i + 2, end)
        if (inner.trim().length > 0) {
          flushBuf()
          if (
            inner.length >= 3 &&
            inner.startsWith('`') &&
            inner.endsWith('`') &&
            !inner.slice(1, -1).includes('`')
          ) {
            tokens.push({ type: 'bold_code', text: inner.slice(1, -1) })
          } else {
            tokens.push({ type: 'bold', text: inner })
          }
          i = end + 2
          continue
        }
      }
    }

    // 3. Strikethrough (~~...~~)
    if (ch === '~' && s[i + 1] === '~') {
      const end = s.indexOf('~~', i + 2)
      if (end !== -1 && end > i + 2) {
        const inner = s.slice(i + 2, end)
        if (inner.trim().length > 0) {
          flushBuf()
          tokens.push({ type: 'strike', text: inner })
          i = end + 2
          continue
        }
      }
    }

    // 4. Italic (*...*)
    if (ch === '*' && s[i + 1] !== '*' && s[i + 1] !== ' ' && s[i + 1] !== undefined) {
      const end = s.indexOf('*', i + 1)
      if (end !== -1 && end > i + 1 && s[end - 1] !== ' ' && s[end + 1] !== '*') {
        flushBuf()
        tokens.push({ type: 'italic', text: s.slice(i + 1, end) })
        i = end + 1
        continue
      }
    }

    // 5. Safe HTTP(S) Markdown link [label](https://...)
    if (ch === '[') {
      const closeBracket = s.indexOf(']', i + 1)
      if (closeBracket !== -1 && s[closeBracket + 1] === '(') {
        let closeParen = -1
        let depth = 0
        for (let p = closeBracket + 2; p < n; p++) {
          const pc = s[p]
          if (pc === '(') {
            depth++
          } else if (pc === ')') {
            if (depth === 0) {
              closeParen = p
              break
            }
            depth--
          }
        }
        if (closeParen !== -1) {
          const label = s.slice(i + 1, closeBracket)
          const href = s.slice(closeBracket + 2, closeParen).trim()
          if (label && /^https?:\/\/[^\s]+$/i.test(href)) {
            flushBuf()
            tokens.push({ type: 'link', text: label, href })
            i = closeParen + 1
            continue
          }
        }
      }
    }

    buf += ch
    i++
  }

  flushBuf()
  return tokens
}
