package inspection

import (
	"bytes"
	"fmt"
	"testing"
	"time"
)

func TestLiveIndependentOfBlockedArchive(t *testing.T) {
	sink := &slowSink{entered: make(chan struct{}), resume: make(chan struct{})}
	o := NewObserver(sink)
	defer o.Close()
	defer close(sink.resume)
	first := o.NewRecord("http", "")
	o.Start(first)
	select {
	case <-sink.entered:
	case <-time.After(time.Second):
		t.Fatal("archive not starting")
	}
	var latest Record
	for i := range LiveLimit + 5 {
		latest = o.NewRecord("http", "")
		latest.Target = fmt.Sprintf("fixture-%d.invalid", i)
		o.Start(latest)
	}
	p := o.Live().Recent(Filters{})
	if len(p.Records) != LiveLimit || p.Records[0].ID != latest.ID {
		t.Fatalf("unexpected live window size or newest row: %d", len(p.Records))
	}
	if _, ok := o.Live().Detail(first.ID); ok {
		t.Fatal("oldest visible record not evicted")
	}
	if o.Stats().Dropped == 0 {
		t.Fatal("archive saturation not counted")
	}
	filtered := o.Live().Recent(Filters{Target: latest.Target})
	if len(filtered.Records) != 1 || filtered.Records[0].ID != latest.ID {
		t.Fatal("live filtering not correct")
	}
	events, reset := o.Live().Events(p.Cursor - 1)
	if reset || len(events) != 1 || events[0].RecordID != latest.ID {
		t.Fatal("live events depend on blocked archive")
	}
}
func TestLivePreviewBudgetAndReset(t *testing.T) {
	l := NewLive()
	data := bytes.Repeat([]byte("x"), MaxPreview)
	for i := range LiveLimit {
		id := fmt.Sprint(i)
		r := Record{ID: id, Protocol: "http", Started: time.Now(), Sent: Body{Bytes: MaxPreview}}
		l.Publish(Observation{Record: r, Sent: data})
	}
	if l.used > livePreviewBudget {
		t.Fatalf("body budget %d exceeded", l.used)
	}
	if r, ok := l.Detail("0"); !ok || r.Sent.Saved != 0 || r.Sent.State != "unavailable" {
		t.Fatal("preview eviction removed metadata or left invalid saved size")
	}
	old := l.Recent(Filters{}).Cursor
	l.Clear()
	if len(l.Recent(Filters{}).Records) != 0 {
		t.Fatal("clear retained live events")
	}
	if _, reset := l.Events(old); !reset {
		t.Fatal("clear did not invalidate cursor")
	}
	for i := range liveEventLimit + 10 {
		l.Publish(Observation{Record: Record{ID: fmt.Sprint(i), Started: time.Now()}})
	}
	if _, reset := l.Events(old); !reset {
		t.Fatal("obsolete event cursor did not reset")
	}
}
