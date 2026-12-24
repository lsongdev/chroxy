import { html } from 'https://cdn.jsdelivr.net/gh/lsongdev/scripts@acc3e822678301b1f8185bd5f1d7385061b3d7ec/react/react.js';
import { CopyButton } from 'https://cdn.jsdelivr.net/gh/lsongdev/scripts@acc3e822678301b1f8185bd5f1d7385061b3d7ec/react/components/copy-button.js';

// A selectable, single-line value and its copy action. Uses input.css and
// button.css from the shared stylesheets library.
export function CopyInput({ value, label, className = '' }) {
  return html`<div class=${`input-group copy-input ${className}`.trim()}>
    <input class="input mono" type="text" readonly value=${value} aria-label=${label} />
    <${CopyButton} text=${value} className="button button-secondary" title=${`Copy ${label}`} />
  </div>`;
}
