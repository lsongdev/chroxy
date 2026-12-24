import { CopyInput } from './copy-input.js';
import { html, useEffect, useRef, useState } from 'https://cdn.jsdelivr.net/gh/lsongdev/scripts@acc3e822678301b1f8185bd5f1d7385061b3d7ec/react/react.js';
import { Badge } from 'https://cdn.jsdelivr.net/gh/lsongdev/scripts@acc3e822678301b1f8185bd5f1d7385061b3d7ec/react/components/badge.js';
import { isHTTPExchange as exchange, previewMode } from './record.js';
import { KeyValue } from 'https://cdn.jsdelivr.net/gh/lsongdev/scripts@acc3e822678301b1f8185bd5f1d7385061b3d7ec/react/components/key-value.js';

export const noFilters = { target: '', protocol: '', status: '', ingress: '', connection: '', since: '', until: '' };
const protocols = { http: 'HTTP', https: 'HTTPS', tls: 'TLS', dns: 'DNS', tcp: 'TCP', udp: 'UDP' };
const ingresses = {
  'http-client': 'HTTP client socket', 'explicit-http': 'Explicit HTTP proxy',
  'http-connect': 'HTTP CONNECT', 'https-debug': 'HTTPS debugging',
  'socks5-tcp': 'SOCKS5 TCP', 'socks5-udp': 'SOCKS5 UDP',
};
const statuses = { active: 'Active', completed: 'Complete', error: 'Error', '2xx': '2xx', '3xx': '3xx', '4xx': '4xx', '5xx': '5xx' };
const display = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
const clock = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
const notes = {
  disabled: 'Body not captured',
  unavailable: 'Preview expired or unavailable',
  missing: 'Preview dropped',
  truncated: 'Preview truncated',
  available: 'Preview available',
};
const allTabs = ['Request', 'Response', 'Connection', 'Timing'];
const transportTabs = ['Connection', 'Timing'];

function size(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  const unit = bytes < 1048576 ? 'KiB' : 'MiB';
  return `${display.format(bytes / (unit === 'KiB' ? 1024 : 1048576))} ${unit}`;
}

function duration(record) {
  if (record.dns) return '—';
  if (!record.ended) return '—';
  const ns = value => {
    const fraction = value.match(/\.(\d+)Z$/)?.[1] || '';
    return Number(fraction.padEnd(9, '0')) % 1e6;
  };
  // ISO timestamps carry sub-millisecond precision that Date.parse rounds down.
  const ms = Math.max(0, Date.parse(record.ended) - Date.parse(record.started) +
    (ns(record.ended) - ns(record.started)) / 1e6);
  if (ms < 1) return '<1 ms';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${display.format(ms / 1000)} s`;
}

function when(value) {
  return value ? dateTime.format(new Date(value)) : '—';
}

function recordName(record) {
  return record.target || record.peer || 'Unknown target';
}

function recordStatus(record) {
  if (record.dns) return [record.dns.response ? 'Reply' : 'Query', 'info'];
  if (record.error === 'capture paused') return ['Paused', 'neutral'];
  if (record.error) return ['Error', 'danger'];
  if (!record.status) return record.ended ? ['Closed', 'neutral'] : ['Active', 'info'];
  const family = Math.floor(record.status / 100);
  const tone = { 2: 'success', 3: 'info', 4: 'warning', 5: 'danger' }[family] || 'neutral';
  return [record.status, tone];
}

function Status({ record }) {
  const [label, tone] = recordStatus(record);
  return html`<span class=${`record-status tone-${tone}`} title=${record.error || undefined}>${label}</span>`;
}

export function Toolbar({ stats, updatingCapture, toggleCapture }) {
  const paused = stats?.capturePaused;
  const label = paused ? 'Start capture' : 'Pause capture';
  return html`<header class="navbar topbar">
    <span class="navbar-brand">Chroxy</span>
    <button class="button button-secondary capture-button" type="button" onClick=${toggleCapture}
      disabled=${!stats || updatingCapture} aria-label=${label} title=${label}>
      <span class=${paused ? 'capture-icon icon-play' : 'capture-icon icon-pause'} aria-hidden="true"></span>
    </button>
  </header>`;
}

export function StatusBar({ stats, live, clear, clearing }) {
  const countWarning = stats && (stats.dropped || stats.failed || stats.skippedPreviews);
  const storageWarning = stats && ((stats.storage !== 'ready' && stats.storage !== 'disabled') || countWarning);
  const capturing = Boolean(stats && !stats.capturePaused);
  const liveLabel = live === 'Live' && stats ? (stats.capturePaused ? 'Capture paused' :
    capturing ? 'Capturing' : 'Capture unavailable') : live;
  return html`<footer class="statusbar">
    <span class=${`live-state ${live === 'Live' && capturing ? 'is-live' : 'is-waiting'}`} role="status">${liveLabel}</span>
    <span class="status-divider" aria-hidden="true"></span>
    <span class=${`storage-status ${storageWarning ? 'has-warning' : ''}`}>
      ${stats ? html`<span>Storage ${stats.storage}</span>
        ${stats.quotaBytes > 0 && html`<span class="status-usage mono">${size(stats.usedBytes)} / ${size(stats.quotaBytes)}</span>`}`
        : 'Checking storage…'}
    </span>
    ${stats && html`<span class=${countWarning ? 'status-counts has-warning' : 'status-counts'}>
      <span>${stats.dropped} archive dropped</span><span>${stats.failed} write failures</span><span>${stats.skippedPreviews} skipped previews</span>
    </span>`}
    <div class="status-actions">
      ${stats?.httpsDebug && html`<a class="button button-ghost" href="/api/ca.pem">Download CA</a>`}
      <button class="button button-ghost" type="button" disabled=${clearing}
        onClick=${clear}>${clearing ? 'Clearing…' : 'Clear traffic'}</button>
    </div>
  </footer>`;
}

function Filters({ values, apply, reset, shown, followLive, toggleFollow }) {
  const [advanced, setAdvanced] = useState(Boolean(values.ingress || values.connection || values.since || values.until));
  const [error, setError] = useState('');
  const count = [values.ingress, values.connection, values.since, values.until].filter(Boolean).length;
  const active = Object.values(values).some(Boolean);
  function submit(event) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const next = Object.fromEntries(Object.keys(noFilters).map(key => [key, data.get(key).trim()]));
    if (next.since && next.until && new Date(next.since) > new Date(next.until)) {
      setAdvanced(true);
      setError('From must be earlier than To.');
      return;
    }
    setError('');
    apply(next);
  }
  return html`<form class="filters" onSubmit=${submit}>
    <div class="pane-heading traffic-heading">
      <div class="traffic-title">
        <h1 id="traffic-heading">Traffic</h1><span class="shown-count" title="Matches within the 1024 most recent records">${shown}</span>
      </div>
      <div class="filter-bar">
      <label class="target-field">
        <span class="sr-only">Filter target</span>
        <input name="target" type="search" placeholder="Filter target" maxLength="255" defaultValue=${values.target} />
      </label>
      <label><span class="sr-only">Protocol</span><select name="protocol">
        <option value="">Protocol</option>
        ${Object.entries(protocols).map(([value, label]) => html`<option value=${value} selected=${value === values.protocol}>${label}</option>`)}
      </select></label>
      <label><span class="sr-only">Status</span><select name="status">
        <option value="">Status</option>
        ${Object.entries(statuses).map(([value, label]) => html`<option value=${value} selected=${value === values.status}>${label}</option>`)}
      </select></label>
      <button class="button button-secondary filter-toggle" type="button" aria-expanded=${advanced}
        aria-controls="advanced-filters" onClick=${() => setAdvanced(!advanced)}>
        More${count > 0 && html`<span class="filter-count">${count}</span>`}
      </button>
      <button class="button button-secondary" type="submit">Apply</button>
      </div>
      <button class="button button-secondary live-button" type="button" aria-pressed=${followLive}
        title=${followLive ? 'Stop following latest traffic' : 'Follow latest traffic'}
        onClick=${toggleFollow}>
        <span class="live-dot" aria-hidden="true"></span>Live
      </button>
    </div>
    <div class="filter-fields" id="advanced-filters" hidden=${!advanced}>
      <label>Ingress <select name="ingress">
        <option value="">All entrances</option>
        ${Object.entries(ingresses).map(([value, label]) => html`<option value=${value} selected=${value === values.ingress}>${label}</option>`)}
      </select></label>
      <label>Connection ID <input name="connection" maxLength="26" defaultValue=${values.connection} /></label>
      <label>From <input name="since" type="datetime-local" defaultValue=${values.since} /></label>
      <label>To <input name="until" type="datetime-local" defaultValue=${values.until} /></label>
    </div>
    ${error && html`<p class="inline-error" role="alert">${error}</p>`}
    ${active && html`<div class="active-filters">
      <span>Filters applied${values.connection && html`<span class="connection-filter mono">${values.connection}</span>`}</span>
      <button class="button button-ghost" type="button" onClick=${reset}>Reset filters</button>
    </div>`}
  </form>`;
}

function Empty({ title, children, type = 'traffic' }) {
  return html`<div class="empty">
    <span class=${`empty-mark empty-${type}`} aria-hidden="true"></span>
    <h3>${title}</h3>${children && html`<p>${children}</p>`}
  </div>`;
}

export function TrafficList({ filters, filterKey, apply, resetFilters, records, busy, error, table, selected, select, followLive, toggleFollow, stopFollow }) {
  const active = Object.values(filters).some(Boolean);
  return html`<section class="traffic" aria-labelledby="traffic-heading">
    <${Filters} key=${filterKey} values=${filters} apply=${apply} reset=${resetFilters} shown=${records.length}
      followLive=${followLive} toggleFollow=${toggleFollow} />
    ${error && html`<p class="inline-error" role="alert">${error}</p>`}
    <div class="table-scroll" ref=${table} aria-busy=${busy} tabindex="0" role="region" aria-label="Recorded traffic"
      onWheel=${event => {
        const view = event.currentTarget;
        if (followLive && event.deltaY > 0 && view.scrollHeight > view.clientHeight) stopFollow();
      }}
      onScroll=${event => {
        if (followLive && event.currentTarget.scrollTop > 1) stopFollow();
      }}>
      <table class="traffic-table">
        <colgroup><col /><col class="method-col" /><col class="status-col" /><col class="bytes-col" />
          <col class="duration-col" /><col class="time-col" /></colgroup>
        <thead><tr>
          <th scope="col">Target / peer</th><th scope="col">Method</th><th scope="col">Status</th>
          <th scope="col" class="numeric">Received</th><th scope="col" class="numeric">Duration</th>
          <th scope="col" class="numeric">Started</th>
        </tr></thead>
        <tbody>${records.map(record => html`<tr key=${record.id} data-record-id=${record.id} class=${record.id === selected ? 'selected' : ''}
          onClick=${event => select(record.id, event.currentTarget.querySelector('button'))}>
          <td><button type="button" class="record-link" aria-pressed=${record.id === selected} title=${recordName(record)}>
            <span class="record-target">${recordName(record)}</span>
            <span class="record-protocol">${protocols[record.protocol] || record.protocol}${record.httpAlpnOffered && ' · HTTP offered'}</span>
          </button></td>
          <td class="mono method">${record.method || '—'}</td><td><${Status} record=${record} /></td>
          <td class="mono numeric">${size(record.received.bytes)}</td>
          <td class="mono numeric">${duration(record)}</td>
          <td class="mono numeric clock" title=${when(record.started)}>${clock.format(new Date(record.started))}</td>
        </tr>`)}</tbody>
      </table>
      ${records.length === 0 && html`<${Empty} title=${busy ? 'Loading traffic…' :
        error ? 'Traffic unavailable' : active ? 'No matching traffic' : 'No traffic yet'}>
        ${!busy && !error && (active ? 'Adjust the filters and try again.' : 'Send a request through Chroxy to inspect it here.')}
      <//>`}
    </div>
  </section>`;
}

function Preview({ record, direction, loadPreview }) {
  const body = record[direction];
  const [data, setData] = useState(null);
  const [format, setMode] = useState(null);
  const mode = format || previewMode(body, data);
  const [error, setError] = useState('');
  useEffect(() => {
    if (!body.saved) return;
    const controller = new AbortController();
    loadPreview(record.id, direction, controller.signal).then(bytes => {
      if (!controller.signal.aborted) setData(bytes);
    }).catch(err => {
      if (!controller.signal.aborted) setError(err.status === 404 ? 'Preview expired or unavailable.' : err.message);
    });
    return () => controller.abort();
  }, [record.id, direction, body.saved, loadPreview]);
  const loading = !data && !error;
  let output = '';
  let invalidJSON = false;
  if (data && body.saved) {
    output = new TextDecoder().decode(data);
    if (mode === 'json') {
      try { output = JSON.stringify(JSON.parse(output), null, 2); }
      catch { invalidJSON = true; }
    }
    if (mode === 'hex') {
      const lines = [];
      for (let i = 0; i < data.length; i += 16) {
        const line = Array.from(data.subarray(i, i + 16), byte => byte.toString(16).padStart(2, '0')).join(' ');
        lines.push(`${i.toString(16).padStart(4, '0')}  ${line}`);
      }
      output = lines.join('\n');
    }
  }

  return html`<section class="preview-block" aria-label="Body preview">
    <div class="block-heading">
      <h3>Body <span class="muted body-size mono">${size(body.bytes)}</span></h3>
      ${data && body.saved > 0 && html`<label class="preview-format">
        <span class="sr-only">Preview format</span>
        <select value=${mode} onChange=${event => setMode(event.currentTarget.value)}>
          <option value="text">Text</option><option value="json">JSON</option><option value="hex">Hex</option>
        </select>
      </label>`}
    </div>
    ${body.saved > 0 ? html`<div class="preview-content" aria-busy=${loading}>
      ${body.state === 'truncated' && html`<p class="preview-note">Preview truncated to ${size(body.saved)}.</p>`}
      ${data ? html`${invalidJSON && html`<p class="preview-note">Incomplete or invalid JSON. Showing the captured text.</p>`}
        <pre class="mono" data-format=${mode} tabindex="0" aria-label="Captured bytes">${output}</pre>`
        : loading && html`<p class="preview-note" role="status">Loading preview…</p>`}
      ${error && html`<p class="inline-error" role="alert">${error}</p>`}
    </div>` : html`<p class="preview-placeholder">${notes[body.state] || 'No captured body.'}</p>`}
  </section>`;
}

function Exchange({ record, direction, loadPreview }) {
  const body = record[direction];
  const request = direction === 'sent';
  const headers = request ? record.request : record.response;
  const fallback = body.mediaType ? [{ name: 'Content-Type', value: body.mediaType }] : [];
  const fields = headers?.fields || fallback;
  return html`<div class="panel-content">
    <section class="detail-block">
      <div class="block-heading"><h3>Headers</h3>
        ${headers?.version && html`<span class="muted mono">${headers.version}</span>`}
      </div>
      ${fields.length ? html`<dl class="http-headers">
        ${fields.map((field, i) => html`<div key=${i}><dt>${field.name}</dt><dd class="mono">${field.value}</dd></div>`)}
      </dl>` : html`<p class="preview-placeholder">No headers recorded.</p>`}
      ${headers?.truncated && html`<p class="preview-placeholder">Headers truncated.</p>`}
    </section>
    <${Preview} key=${`${record.id}:${direction}:${body.saved}`} record=${record} direction=${direction} loadPreview=${loadPreview} />
  </div>`;
}

function Connection({ record, showConnection }) {
  const isFlow = exchange(record) || !!record.dns;
  const connectionID = isFlow ? record.connectionId : record.connectionId || record.id;
  return html`<div class="panel-content">
    <section class="detail-block">
      <div class="block-heading"><h3>Connection metadata</h3></div>
      <${KeyValue} items=${[
        ['Protocol', protocols[record.protocol] || record.protocol],
        ['Ingress', ingresses[record.ingress] || record.ingress],
        ['Identification', record.evidence],
        ['Client ALPN', record.httpAlpnOffered && 'HTTP offered'],
        ['Target', record.target || '—'], ['Peer', record.peer || '—'],
        ['Connection ID', connectionID && html`<span class="mono">${connectionID}</span>`],
        ['Flow ID', (isFlow || record.connectionId) && html`<span class="mono">${record.id}</span>`],
        ['Error', record.error],
      ]} />
      ${(record.connectionId || record.ingress === 'http-client') && html`
        <button type="button" class="button button-secondary block-action" onClick=${() => showConnection(connectionID)}>
          Filter to connection
        </button>`}
    </section>
    <section class="detail-block">
      <div class="block-heading"><h3>Transfer</h3></div>
      <${KeyValue} items=${[
        ['Client to target', size(record.sent.bytes)], ['Target to client', size(record.received.bytes)],
      ]} />
    </section>
  </div>`;
}

function DNSDetails({ dns }) {
  return html`<div class="panel-content"><section class="detail-block">
    <div class="block-heading"><h3>DNS metadata</h3></div>
    <${KeyValue} items=${[
      ['Message', dns.response ? 'Response' : 'Query'], ['Transaction ID', dns.id],
      ['Operation', dns.opcode], ['Record type', dns.type?.replace(/^Type/, '')],
      ['Response code', dns.rcode?.replace(/^RCode/, '')], ['Truncated', dns.truncated ? 'Yes' : 'No'],
    ]} />
  </section></div>`;
}

function Timing({ record }) {
  return html`<div class="panel-content"><section class="detail-block">
    <div class="block-heading"><h3>Lifecycle</h3></div>
    <${KeyValue} items=${[
      ['Started', when(record.started)], ['Ended', record.ended ? when(record.ended) : 'In progress'],
      ['Elapsed', duration(record)],
    ]} />
  </section></div>`;
}

export function Inspector({ selected, record, error, showConnection, close, loadPreview }) {
  const [active, setActive] = useState(null);
  const heading = useRef(null);
  const tablist = useRef(null);
  useEffect(() => {
    if (selected && matchMedia('(max-width: 800px)').matches) heading.current?.focus({ preventScroll: true });
  }, [selected]);
  const isHTTP = exchange(record);
  const tabs = record?.dns ? ['DNS', ...transportTabs] : isHTTP ? allTabs : transportTabs;
  const tab = tabs.includes(active) ? active : (isHTTP ? 'Response' : tabs[0]);
  function handleTabs(event) {
    const index = tabs.indexOf(tab);
    const next = {
      ArrowLeft: (index - 1 + tabs.length) % tabs.length,
      ArrowRight: (index + 1) % tabs.length,
      Home: 0,
      End: tabs.length - 1,
    }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    setActive(tabs[next]);
    tablist.current?.querySelectorAll('[role=tab]')[next]?.focus();
  }
  return html`<aside class="inspector" aria-labelledby="inspector-heading">
    <div class="pane-heading">
      <h2 id="inspector-heading" ref=${heading} tabindex="-1">Inspector</h2>
      ${selected && html`<button class="button button-ghost inspector-close" type="button" onClick=${close}>
        <span class="close-wide">Close</span><span class="close-compact">Back to traffic</span>
      </button>`}
    </div>
    ${error && html`<div class="inspector-empty" role="alert"><${Empty} type="inspect" title="Record unavailable">${error}<//></div>`}
    ${!error && !record && html`<div class="inspector-empty">
      <${Empty} type="inspect" title="Loading record…" /></div>`}
    ${record && html`
      <div class="record-summary">
        <div class="summary-line">
          <${Badge} variant="info">${record.method || protocols[record.protocol]}<//>
          <span class="summary-kind">${record.method && protocols[record.protocol]}</span>
        </div>
        ${record.url ? html`<${CopyInput} value=${record.url} label="Request URL" className="record-url" />` : html`<h3>${recordName(record)}</h3>`}
        <div class="summary-stats">
          <${Status} record=${record} />
          <span class="mono">${size(record.received.bytes)} received</span>
          <span class="mono">${record.ended ? duration(record) : 'In progress'}</span>
        </div>
        ${record.error && html`<p class=${record.error === 'capture paused' ? 'muted' : 'record-error'}>${record.error}</p>`}
      </div>
      <div class="inspector-tabs" role="tablist" aria-label="Record detail" ref=${tablist} onKeyDown=${handleTabs}>
        ${tabs.map(label => html`<button type="button" role="tab" id=${`tab-${label}`} aria-controls=${`panel-${label}`}
          aria-selected=${tab === label} tabindex=${tab === label ? 0 : -1} onClick=${() => setActive(label)}>${label}</button>`)}
      </div>
      ${tabs.map(label => html`<div class="inspector-scroll" role="tabpanel" key=${label} id=${`panel-${label}`}
        aria-labelledby=${`tab-${label}`} hidden=${tab !== label} tabindex="0">
        ${label === 'Request' && tab === label && html`<${Exchange} record=${record} direction="sent" loadPreview=${loadPreview} />`}
        ${label === 'Response' && tab === label && html`<${Exchange} record=${record} direction="received" loadPreview=${loadPreview} />`}
        ${label === 'Connection' && html`<${Connection} record=${record} showConnection=${showConnection} />`}
        ${label === 'DNS' && html`<${DNSDetails} dns=${record.dns} />`}
        ${label === 'Timing' && html`<${Timing} record=${record} />`}
      </div>`)}
    `}
  </aside>`;
}
