import './lib/tokens.css'
import './lib/locales/common.js'
import './lib/locales/reLab.js'
import './lib/locales/gateway.js'
import './lib/locales/recon.js'
import './lib/locales/ai.js'
import './lib/locales/aiAgent.js'
import './lib/locales/aiSwarm.js'
import './lib/locales/swarmMaster.js'
import './lib/locales/stageHandoff.js'
import './lib/locales/oneShotIntel.js'
import './lib/locales/swarmDigest.js'
import './lib/locales/blackboard3d.js'
import './lib/locales/callGraph.js'
import './lib/locales/reHarness.js'
import './lib/locales/notebook.js'
import './lib/locales/pipeline.js'
import './lib/locales/pkgVault.js'
import './lib/locales/onboarding.js'
import './lib/locales/workspace.js'
import './lib/locales/captureDoctor.js'
import './lib/locales/copilot.js'
import './lib/locales/privacy.js'
import './lib/locales/notify.js'
import './lib/locales/avd.js'
import './lib/locales/freeRelay.js'
import './lib/locales/marketplace.js'
import './lib/locales/premium.js'
import './lib/locales/platform.js'
import './lib/locales/breakthrough.js'
import { applyTheme } from './lib/theme.js'
import App from './App.svelte'

// Apply default Obsidian theme synchronously before first paint to prevent FOUC
applyTheme('dark')

const TEXT_INPUT_TYPES = new Set(['', 'text', 'search', 'url', 'email'])

function sanitizeInputElement(el) {
  if (!el || el.nodeType !== 1) return
  if (el.getAttribute('data-allow-autocorrect') === 'true') return
  const tag = el.tagName
  if (tag === 'TEXTAREA') {
    el.setAttribute('autocapitalize', 'none')
    el.setAttribute('autocorrect', 'off')
    el.setAttribute('autocomplete', 'off')
    el.setAttribute('spellcheck', 'false')
    el.spellcheck = false
    return
  }
  if (tag === 'INPUT') {
    const type = (el.getAttribute('type') || '').toLowerCase()
    if (!TEXT_INPUT_TYPES.has(type)) return
    el.setAttribute('autocapitalize', 'none')
    el.setAttribute('autocorrect', 'off')
    el.setAttribute('autocomplete', 'off')
    el.setAttribute('spellcheck', 'false')
    el.spellcheck = false
  }
}

function sanitizeSubtree(root) {
  if (!root || root.nodeType !== 1) return
  sanitizeInputElement(root)
  if (typeof root.querySelectorAll === 'function') {
    root.querySelectorAll('input, textarea').forEach(sanitizeInputElement)
  }
}

// Disable macOS WKWebView auto-capitalization, smart quotes & autocorrect globally
function disableInputAutoCorrect() {
  if (typeof document === 'undefined' || !document.body) return
  sanitizeSubtree(document.body)
  if (typeof MutationObserver === 'undefined') return
  const observer = new MutationObserver((mutations) => {
    for (const m of mutations) {
      for (const node of m.addedNodes) {
        if (node.nodeType === 1) sanitizeSubtree(node)
      }
    }
  })
  observer.observe(document.body, { childList: true, subtree: true })
}

const app = new App({
  target: document.getElementById('app'),
})

disableInputAutoCorrect()

export default app
