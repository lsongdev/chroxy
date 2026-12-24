package inspection

import (
	"crypto/rand"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lsongdev/chroxy/protocol"
)

const (
	queueSize    = 256
	previewSlots = 64
	probeSlots   = 64
	MaxPreview   = 64 << 10
)

type Record struct {
	ID           string        `json:"id"`
	ConnectionID string        `json:"connectionId,omitempty"`
	Protocol     string        `json:"protocol"`
	Ingress      string        `json:"ingress,omitempty"`
	Evidence     string        `json:"evidence,omitempty"`
	HTTPALPN     bool          `json:"httpAlpnOffered,omitempty"`
	Peer         string        `json:"peer,omitempty"`
	Target       string        `json:"target,omitempty"`
	Method       string        `json:"method,omitempty"`
	URL          string        `json:"url,omitempty"`
	Request      *HTTPHeaders  `json:"request,omitempty"`
	Response     *HTTPHeaders  `json:"response,omitempty"`
	Status       int           `json:"status,omitempty"`
	Started      time.Time     `json:"started"`
	Ended        *time.Time    `json:"ended,omitempty"`
	Error        string        `json:"error,omitempty"`
	Sent         Body          `json:"sent"`
	Received     Body          `json:"received"`
	DNS          *protocol.DNS `json:"dns,omitempty"`
	epoch        uint64
}

// HTTPHeaders describes the parsed HTTP message, independently of body retention.
type HTTPHeaders struct {
	Version   string      `json:"version,omitempty"`
	Fields    []HTTPField `json:"fields"`
	Truncated bool        `json:"truncated,omitempty"`
}

type HTTPField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Body struct {
	Bytes     int64  `json:"bytes"`
	MediaType string `json:"mediaType,omitempty"`
	Encoded   bool   `json:"encoded,omitempty"`
	Saved     int    `json:"saved"`
	State     string `json:"state,omitempty"`
}

// SameCapture reports whether both records belong to the same capture interval.
func (r Record) SameCapture(other Record) bool {
	return r.ID != "" && other.ID != "" && r.epoch == other.epoch
}

type Observation struct {
	Record     Record
	Identified bool
	Sent       []byte
	Received   []byte
	dns        []byte
}

type StorageStats struct {
	State string
	Used  int64
	Quota int64
}

type Sink interface {
	Write(Observation) error
	Maintain() error
	Clear() error
	EndActive() error
	Stats() StorageStats
}

type Observer struct {
	store    Sink
	live     *Live
	disabled bool
	queue    chan Observation
	slots    chan struct{}
	probes   chan struct{}
	stop     chan struct{}
	done     chan struct{}
	mu       sync.Mutex
	persist  sync.Mutex
	closed   bool
	epoch    atomic.Uint64 // Odd values represent a paused capture interval.
	dropped  atomic.Uint64
	failed   atomic.Uint64
	skipped  atomic.Uint64
}

func NewObserver(store Sink, disabled ...bool) *Observer {
	o := &Observer{
		store: store, live: NewLive(), disabled: len(disabled) > 0 && disabled[0], queue: make(chan Observation, queueSize),
		slots: make(chan struct{}, previewSlots), probes: make(chan struct{}, probeSlots), stop: make(chan struct{}), done: make(chan struct{}),
	}
	go o.run()
	return o
}

type Stats struct {
	CapturePaused bool   `json:"capturePaused"`
	Dropped       uint64 `json:"dropped"`
	Failed        uint64 `json:"failed"`
	Skipped       uint64 `json:"skippedPreviews"`
	Storage       string `json:"storage"`
	Used          int64  `json:"usedBytes"`
	Quota         int64  `json:"quotaBytes"`
}

func (o *Observer) Stats() Stats {
	s := Stats{CapturePaused: o.epoch.Load()%2 != 0, Dropped: o.dropped.Load(), Failed: o.failed.Load(), Skipped: o.skipped.Load(), Storage: "unavailable"}
	if o.disabled {
		s.Storage = "disabled"
	}
	if o.store != nil {
		state := o.store.Stats()
		s.Storage, s.Used, s.Quota = state.State, state.Used, state.Quota
	}
	return s
}

// SetPaused stops recording new traffic and discards incomplete previews.
func (o *Observer) SetPaused(paused bool) error {
	o.persist.Lock()
	defer o.persist.Unlock()
	o.mu.Lock()
	if (o.epoch.Load()%2 != 0) != paused {
		o.epoch.Add(1)
		if paused {
			o.live.EndActive()
		}
	}
	o.mu.Unlock()
	if paused && o.store != nil {
		if err := o.store.EndActive(); err != nil {
			o.failed.Add(1)
			return err
		}
	}
	return nil
}

func (o *Observer) NewRecord(protocol, peer string) Record {
	epoch := o.epoch.Load()
	if epoch%2 != 0 {
		return Record{epoch: epoch}
	}
	return Record{ID: rand.Text(), Protocol: protocol, Peer: peer, Started: time.Now().UTC(), epoch: epoch}
}

func (o *Observer) Start(r Record) {
	o.enqueue(Observation{Record: r})
}

func (o *Observer) Finish(r Record, sent, recv *Meter) {
	end := time.Now().UTC()
	r.Ended = &end
	var item Observation
	if sent != nil {
		r.Sent, item.Sent = sent.take()
	}
	if recv != nil {
		r.Received, item.Received = recv.take()
	}
	item.Record = r
	o.enqueue(item)
}

// ObserveDNS takes a bounded copy after forwarding. Decoding is bounded; the independent archive receives only metadata.
func (o *Observer) ObserveDNS(parent Record, target string, payload []byte, received bool) {
	if len(payload) == 0 || o.epoch.Load()%2 != 0 {
		return
	}
	r := o.NewRecord("dns", parent.Peer)
	if r.SameCapture(parent) {
		r.ConnectionID = parent.ID
	}
	r.Ingress, r.Evidence = parent.Ingress, "DNS datagram"
	r.Target, r.Ended = target, &r.Started
	if received {
		r.Received.Bytes = int64(len(payload))
	} else {
		r.Sent.Bytes = int64(len(payload))
	}
	o.enqueue(Observation{Record: r, dns: append([]byte(nil), payload[:min(len(payload), protocol.MaxDNSObservation)]...)})
}

// Publish to memory independently of disk; archival backpressure never blocks
// the forwarding path, and the bounded previews are shared immutably.
func (o *Observer) enqueue(item Observation) {
	defer o.release(item)
	if item.Record.ID == "" {
		return
	}
	if item.dns != nil {
		item.Record.DNS = protocol.DecodeDNS(item.dns)
		if item.Record.DNS == nil {
			return
		}
		item.dns = nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || item.Record.epoch != o.epoch.Load() {
		return
	}
	o.live.Publish(item)
	if o.store != nil {
		select {
		case o.queue <- item:
		default:
			o.dropped.Add(1)
		}
	}
}

func (o *Observer) Live() *Live { return o.live }

func (o *Observer) release(item Observation) {
	for _, body := range [][]byte{item.Sent, item.Received} {
		if body != nil {
			<-o.slots
		}
	}
}

func (o *Observer) run() {
	defer close(o.done)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	write := func(item Observation) {
		o.persist.Lock()
		defer o.persist.Unlock()
		if item.Record.epoch != o.epoch.Load() {
			return
		}
		if err := o.store.Write(item); err != nil {
			o.failed.Add(1)
		}
	}
	for {
		select {
		case item := <-o.queue:
			write(item)
		case <-tick.C:
			if o.store != nil && o.store.Maintain() != nil {
				o.failed.Add(1)
			}
		case <-o.stop:
			for {
				select {
				case item := <-o.queue:
					write(item)
				default:
					return
				}
			}
		}
	}
}

func (o *Observer) Close() {
	o.mu.Lock()
	if !o.closed {
		o.closed = true
		close(o.stop)
	}
	o.mu.Unlock()
	<-o.done
}

func (o *Observer) Clear() error {
	o.persist.Lock()
	defer o.persist.Unlock()
	o.mu.Lock()
	o.epoch.Add(2)
	o.live.Clear()
	o.mu.Unlock()
	if o.store == nil {
		return nil
	}
	return o.store.Clear()
}

// A Meter is used by one direction of a transfer. The global slot stays
// reserved until publication in the bounded live window.
type Meter struct {
	mu       sync.Mutex
	closed   bool
	observer *Observer
	body     Body
	limit    int
	epoch    uint64
	data     []byte
	probe    *streamProbe
}

func (o *Observer) Meter(record Record, body Body, limit int) *Meter {
	return &Meter{observer: o, epoch: record.epoch, body: body, limit: min(limit, MaxPreview)}
}

func (m *Meter) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return len(p), nil
	}
	if m.epoch%2 != 0 || m.epoch != m.observer.epoch.Load() {
		m.discard()
		return len(p), nil
	}
	m.body.Bytes += int64(len(p))
	if m.probe != nil {
		m.probe.observe(p)
	}
	if len(p) == 0 || m.limit <= len(m.data) {
		return len(p), nil
	}
	if m.data == nil {
		select {
		case m.observer.slots <- struct{}{}:
			m.data = make([]byte, 0, m.limit)
		default:
			m.limit = 0
			m.body.State = "missing"
			m.observer.skipped.Add(1)
			return len(p), nil
		}
	}
	m.data = append(m.data, p[:min(len(p), m.limit-len(m.data))]...)
	return len(p), nil
}

func (m *Meter) take() (Body, []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	m.releaseProbe()
	if m.body.State == "" && m.body.Bytes > 0 {
		m.body.State = "disabled"
	}
	data := m.data
	m.data = nil
	return m.body, data
}

func (m *Meter) discard() {
	m.releaseProbe()
	if m.data != nil {
		m.data = nil
		<-m.observer.slots
	}
	m.limit = 0
	m.body.State = ""
}

func (m *Meter) releaseProbe() {
	if m.probe != nil {
		m.probe.release()
		m.probe = nil
	}
}
