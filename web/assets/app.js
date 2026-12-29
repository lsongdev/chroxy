import { html, render, useEffect, useLayoutEffect, useRef, useState } from 'https://cdn.jsdelivr.net/gh/lsongdev/scripts@acc3e822678301b1f8185bd5f1d7385061b3d7ec/react/react.js';
import { bindSplitter } from 'https://cdn.jsdelivr.net/gh/lsongdev/scripts@acc3e822678301b1f8185bd5f1d7385061b3d7ec/dom/resizable.js';
import { Inspector, StatusBar, Toolbar, TrafficList, noFilters } from './workbench.js';

async function api(path, options = {}) {
  const res = await fetch(path, { ...options, cache: 'no-store' });
  if (!res.ok) {
    const err = new Error((await res.text()).trim() || `HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return res;
}

async function loadPreview(id, direction, signal) {
  const res = await api(`/api/records/${id}/preview/${direction}`, { signal });
  return new Uint8Array(await res.arrayBuffer());
}

function scrollAnchor(view) {
  if (!view || !view.clientHeight) return null;
  const top = view.getBoundingClientRect().top;
  const headerEnd = view.querySelector('thead th').getBoundingClientRect().bottom;
  const row = Array.from(view.querySelectorAll('[data-record-id]')).find(item =>
    item.getBoundingClientRect().bottom > Math.max(top, headerEnd));
  return row && { id: row.dataset.recordId, offset: row.getBoundingClientRect().top - top, scrollTop: view.scrollTop };
}

function Traffic() {
  const [updatingCapture, setUpdatingCapture] = useState(false);
  const rowFocus = useRef(null);
  const divider = useRef(null);
  const [filters, setFilters] = useState(noFilters);
  const [filterKey, setFilterKey] = useState(0);
  const [records, setRecords] = useState([]);
  const [stats, setStats] = useState(null);
  const [live, setLive] = useState('Connecting');
  const [followLive, setFollowLive] = useState(true);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(true);
  const [detailRefresh, setDetailRefresh] = useState(0);
  const [selected, setSelected] = useState('');
  const [detail, setDetail] = useState(null);
  const [detailError, setDetailError] = useState('');
  const [clearing, setClearing] = useState(false);
  const table = useRef(null);
  const cursor = useRef(0);
  const current = useRef({});
  const pull = useRef(null);
  const anchor = useRef(null);
  current.current = { selected, ready, followLive };

  useEffect(() => {
    const controller = new AbortController();
    api('/api/status', { signal: controller.signal }).then(res => res.json()).then(setStats).catch(() => {});
    return () => controller.abort();
  }, []);

  useLayoutEffect(() => {
    if (!divider.current) return;
    return bindSplitter(divider.current, {
      initialRatio: 0.57,
      minBefore: 420,
      minAfter: 310,
      media: '(min-width: 801px)',
      storageKey: 'chroxy.traffic-split',
    });
  }, [selected]);

  useLayoutEffect(() => {
    const view = table.current;
    const mark = anchor.current;
    anchor.current = null;
    if (!view) return;
    if (followLive) {
      view.scrollTop = 0;
      return;
    }
    if (!mark) return;
    const top = view.getBoundingClientRect().top;
    const row = view.querySelector(`[data-record-id="${mark.id}"]`);
    if (row) view.scrollTop += row.getBoundingClientRect().top - top - mark.offset;
    else view.scrollTop = mark.scrollTop;
  }, [records, followLive]);

  useEffect(() => {
    const controller = new AbortController();
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(filters)) {
      if (value) params.set(key, key === 'since' || key === 'until' ? new Date(value).getTime() : value);
    }
    let pending = false;
    let rerun = false;
    let initial = true;
    setBusy(true);
    async function load() {
      if (controller.signal.aborted) return;
      if (pending) { rerun = true; return; }
      pending = true;
      try {
        const res = await api(`/api/recent?${params}`, { signal: controller.signal });
        const result = await res.json();
        if (controller.signal.aborted) return;
        if (!initial && !current.current.followLive) anchor.current = scrollAnchor(table.current);
        setRecords(result.records);
        setError('');
        if (!current.current.ready) {
          cursor.current = result.cursor;
          setReady(true);
        }
      } catch (err) {
        if (!controller.signal.aborted) setError(err.message);
      } finally {
        pending = false;
        initial = false;
        if (!controller.signal.aborted) setBusy(false);
        if (rerun) { rerun = false; load(); }
      }
    }
    pull.current = load;
    load();
    return () => controller.abort();
  }, [filters]);

  useEffect(() => {
    if (!ready) return;
    let stopped = false;
    let socket;
    let retry;
    let delay = 500;
    function open() {
      socket = new WebSocket(`ws://${location.host}/api/events?after=${cursor.current}`);
      socket.onopen = () => { delay = 500; setLive('Live'); };
      socket.onmessage = event => {
        const message = JSON.parse(event.data);
        setStats(message.stats);
        if (message.reset) {
          if (current.current.selected) setDetailRefresh(value => value + 1);
          setReady(false);
          current.current.ready = false;
          pull.current?.();
          stopped = true;
          socket.close();
          return;
        }
        const events = message.events || [];
        if (!events.length) return;
        cursor.current = events.at(-1).id;
        const { selected } = current.current;
        if (selected && events.some(event => event.recordId === selected)) setDetailRefresh(value => value + 1);
        pull.current?.();
      };
      socket.onclose = () => {
        if (stopped) return;
        setLive('Reconnecting');
        retry = setTimeout(open, delay);
        delay = Math.min(delay * 2, 10000);
      };
    }
    open();
    return () => { stopped = true; clearTimeout(retry); socket?.close(); };
  }, [ready]);

  useEffect(() => {
    if (!selected) return;
    const controller = new AbortController();
    api(`/api/records/${selected}`, { signal: controller.signal }).then(res => res.json()).then(record => {
      if (controller.signal.aborted) return;
      setDetail(record);
      setDetailError('');
    }).catch(err => {
      if (controller.signal.aborted) return;
      setDetail(null);
      setDetailError(err.status === 404 ? 'This record expired.' : err.message);
    });
    return () => controller.abort();
  }, [selected, detailRefresh]);

  function apply(next) {
    anchor.current = null;
    if (table.current) table.current.scrollTop = 0;
    setFilters({ ...next });
  }
  function select(id, row) {
    if (id === selected) return;
    if (row) rowFocus.current = row;
    setDetail(null);
    setDetailError('');
    setSelected(id);
  }
  function closeSelection() {
    select('');
    requestAnimationFrame(() => rowFocus.current?.focus({ preventScroll: true }));
  }
  function showConnection(connection) {
    apply({ ...noFilters, connection });
    setFilterKey(value => value + 1);
    if (matchMedia('(max-width: 800px)').matches) closeSelection();
  }
  function resetFilters() {
    apply(noFilters);
    setFilterKey(value => value + 1);
  }
  async function toggleCapture() {
    if (!stats || updatingCapture) return;
    setUpdatingCapture(true);
    try {
      const res = await api('/api/capture', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ paused: !stats.capturePaused }),
      });
      setStats(await res.json());
    } catch (err) {
      setError(err.message);
      api('/api/status').then(res => res.json()).then(setStats).catch(() => {});
    } finally {
      setUpdatingCapture(false);
    }
  }
  async function clear() {
    if (!confirm('Clear the live window and any available saved traffic and previews?')) return;
    setClearing(true);
    try {
      await api('/api/history', { method: 'DELETE' });
      select('');
      if (table.current) table.current.scrollTop = 0;
      pull.current?.();
    }
    catch (err) { setError(err.message); }
    finally { setClearing(false); }
  }

  return html`<div class="shell">
    <${Toolbar} stats=${stats}
      updatingCapture=${updatingCapture} toggleCapture=${toggleCapture} />
    <main class=${selected ? 'workspace has-selection' : 'workspace'}>
      <${TrafficList} filters=${filters} filterKey=${filterKey} apply=${apply} resetFilters=${resetFilters}
        records=${records} busy=${busy} error=${error} table=${table}
        selected=${selected} select=${select}
        followLive=${followLive} toggleFollow=${() => setFollowLive(value => !value)} stopFollow=${() => setFollowLive(false)} />
      ${selected && html`<div class="panel-divider" ref=${divider}
        aria-label="Resize Traffic and Inspector panels" title="Drag to resize or double-click to reset"></div>`}
      ${selected && html`<${Inspector} key=${selected} selected=${selected} record=${detail} error=${detailError}
        showConnection=${showConnection} close=${closeSelection}
        loadPreview=${loadPreview} />`}
    </main>
    <${StatusBar} stats=${stats} live=${live} clear=${clear} clearing=${clearing} />
  </div>`;
}

const root = document.querySelector('#app');
root.replaceChildren();
render(html`<${Traffic} />`, root);
