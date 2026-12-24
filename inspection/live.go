package inspection

import (
	"bytes"
	"container/list"
	"strings"
	"sync"
	"time"
)

const LiveLimit = 1024
const livePreviewBudget = 8 << 20
const liveEventLimit = 4096

type Event struct {
	ID       int64  `json:"id"`
	RecordID string `json:"recordId"`
	Phase    string `json:"phase"`
}
type Filters struct {
	Recent                               bool
	Ingress                              string
	Before, Since, Until                 int64
	Limit                                int
	Protocol, Target, Connection, Status string
}
type Page struct {
	Records []Record `json:"records"`
	Next    int64    `json:"next"`
	Cursor  int64    `json:"cursor"`
}
type liveRecord struct {
	record         Record
	sent, received []byte
}

// Live is a bounded, independent real-time view, not a disk-backed cache.
// It retains only permitted preview bytes and never reads the archive.
type Live struct {
	mu      sync.RWMutex
	records map[string]*list.Element
	order   *list.List
	used    int
	cursor  int64
	events  []Event
	oldest  int64
}

func NewLive() *Live {
	return &Live{records: make(map[string]*list.Element), order: list.New(), events: make([]Event, liveEventLimit), oldest: 1}
}
func (l *Live) emit(id, phase string) {
	l.cursor++
	if l.cursor-l.oldest >= liveEventLimit {
		l.oldest = l.cursor - liveEventLimit + 1
	}
	l.events[(l.cursor-1)%liveEventLimit] = Event{ID: l.cursor, RecordID: id, Phase: phase}
}
func previewMeta(meta *Body, data []byte) {
	if len(data) == 0 {
		return
	}
	meta.Saved = len(data)
	meta.State = "available"
	if meta.Bytes > int64(meta.Saved) {
		meta.State = "truncated"
	}
}
func (l *Live) discard(r *liveRecord) {
	l.used -= len(r.sent) + len(r.received)
	if len(r.sent) > 0 {
		r.record.Sent.Saved = 0
		r.record.Sent.State = "unavailable"
	}
	if len(r.received) > 0 {
		r.record.Received.Saved = 0
		r.record.Received.State = "unavailable"
	}
	r.sent, r.received = nil, nil
}
func (l *Live) Publish(o Observation) {
	l.mu.Lock()
	defer l.mu.Unlock()
	r := o.Record
	e := l.records[r.ID]
	if e == nil {
		if l.order.Len() == LiveLimit {
			old := l.order.Back()
			v := old.Value.(*liveRecord)
			l.discard(v)
			delete(l.records, v.record.ID)
			l.order.Remove(old)
		}
		e = l.order.PushFront(&liveRecord{})
		l.records[r.ID] = e
	}
	v := e.Value.(*liveRecord)
	l.discard(v)
	previewMeta(&r.Sent, o.Sent)
	previewMeta(&r.Received, o.Received)
	v.record, v.sent, v.received = r, o.Sent, o.Received
	l.used += len(v.sent) + len(v.received)
	// Preserve metadata when old previews exceed the separate byte budget.
	for old := l.order.Back(); l.used > livePreviewBudget && old != nil; old = old.Prev() {
		l.discard(old.Value.(*liveRecord))
	}
	phase := "started"
	if o.Identified {
		phase = "identified"
	}
	if r.Ended != nil {
		phase = "completed"
		if r.Error != "" {
			phase = "error"
		}
	}
	l.emit(r.ID, phase)
}
func (l *Live) EndActive() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now().UTC()
	changed := false
	for e := l.order.Front(); e != nil; e = e.Next() {
		r := &e.Value.(*liveRecord).record
		if r.Ended == nil {
			r.Ended = &now
			r.Error = "capture paused"
			changed = true
		}
	}
	if changed {
		l.emit("", "reset")
	}
}
func (l *Live) Clear() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.records = make(map[string]*list.Element)
	l.order.Init()
	l.used = 0
	l.oldest = l.cursor + 1
	l.emit("", "reset")
}
func (l *Live) Detail(id string) (Record, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	e := l.records[id]
	if e == nil {
		return Record{}, false
	}
	return e.Value.(*liveRecord).record, true
}
func (l *Live) Preview(id, dir string) ([]byte, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	e := l.records[id]
	if e == nil {
		return nil, false
	}
	v := e.Value.(*liveRecord)
	if dir == "sent" {
		return bytes.Clone(v.sent), true
	}
	return bytes.Clone(v.received), true
}
func (l *Live) Recent(f Filters) Page {
	l.mu.RLock()
	defer l.mu.RUnlock()
	p := Page{Cursor: l.cursor, Records: []Record{}}
	for e := l.order.Front(); e != nil; e = e.Next() {
		r := e.Value.(*liveRecord).record
		if matchesFilter(r, f) {
			p.Records = append(p.Records, r)
		}
	}
	return p
}
func matchesFilter(r Record, f Filters) bool {
	if f.Ingress != "" && r.Ingress != f.Ingress {
		return false
	}
	switch f.Protocol {
	case "":
	case "http-client":
		if r.Ingress != "http-client" {
			return false
		}
	case "connect":
		if r.Ingress != "http-connect" {
			return false
		}
	case "socks5":
		if r.Ingress != "socks5-tcp" {
			return false
		}
	case "socks-udp":
		if r.Ingress != "socks5-udp" || r.Protocol == "dns" {
			return false
		}
	default:
		if r.Protocol != f.Protocol {
			return false
		}
	}
	if f.Target != "" && !strings.Contains(strings.ToLower(r.Target), strings.ToLower(f.Target)) {
		return false
	}
	if f.Connection != "" && f.Connection != r.ID && f.Connection != r.ConnectionID {
		return false
	}
	if f.Since > 0 && r.Started.UnixMilli() < f.Since {
		return false
	}
	if f.Until > 0 && r.Started.UnixMilli() > f.Until {
		return false
	}
	switch f.Status {
	case "active":
		return r.Ended == nil
	case "completed":
		return r.Ended != nil && r.Error == ""
	case "error":
		return r.Error != ""
	case "2xx", "3xx", "4xx", "5xx":
		return r.Status/100 == int(f.Status[0]-'0')
	}
	return true
}
func (l *Live) Events(after int64) ([]Event, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if after > l.cursor || (after < l.cursor && after < l.oldest-1) {
		return nil, true
	}
	var result []Event
	for n := after + 1; n <= l.cursor && len(result) < 128; n++ {
		e := l.events[(n-1)%liveEventLimit]
		if e.ID != n || e.Phase == "reset" {
			return nil, true
		}
		result = append(result, e)
	}
	return result, false
}
