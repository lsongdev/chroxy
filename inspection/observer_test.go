package inspection

import (
	"sync"
	"testing"
	"time"
)

type slowSink struct {
	first   sync.Once
	entered chan struct{}
	resume  chan struct{}
}

func (s *slowSink) Write(Observation) error {
	s.first.Do(func() {
		close(s.entered)
		<-s.resume
	})
	return nil
}
func (s *slowSink) Maintain() error     { return nil }
func (s *slowSink) EndActive() error    { return nil }
func (s *slowSink) Clear() error        { return nil }
func (s *slowSink) Stats() StorageStats { return StorageStats{State: "ready"} }

func TestBoundsWhileWriterIsBlocked(t *testing.T) {
	sink := &slowSink{entered: make(chan struct{}), resume: make(chan struct{})}
	o := NewObserver(sink)
	defer o.Close()
	defer close(sink.resume)
	o.Start(o.NewRecord("http", ""))
	select {
	case <-sink.entered:
	case <-time.After(time.Second):
		t.Fatal("writer did not dequeue")
	}
	for range queueSize {
		o.Start(o.NewRecord("http", ""))
	}
	o.Start(o.NewRecord("http", ""))
	if o.Stats().Dropped != 1 {
		t.Fatal("record count did not enforce the queue bound")
	}
	meters := make([]*Meter, previewSlots+1)
	for i := range meters {
		meters[i] = o.Meter(o.NewRecord("http", ""), Body{MediaType: "text/plain"}, MaxPreview)
		meters[i].Write([]byte("fixture"))
	}
	if o.Stats().Skipped != 1 {
		t.Fatal("preview capacity did not enforce the byte bound")
	}
	for _, meter := range meters {
		o.Finish(o.NewRecord("http", ""), meter, nil)
	}
	if len(o.slots) != 0 {
		t.Fatal("dropped observations leaked preview reservations")
	}
}
