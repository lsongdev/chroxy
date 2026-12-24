package storage

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lsongdev/chroxy/inspection"
)

func openTest(t *testing.T, dir string, retention time.Duration) *Store {
	t.Helper()
	s, err := Open(dir, MinQuota, retention)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func writeTest(t *testing.T, s *Store, r inspection.Record, data []byte) {
	t.Helper()
	if err := s.Write(inspection.Observation{Record: r, Received: data}); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryAndExclusiveOwnership(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "capture")
	s := openTest(t, dir, time.Hour)
	if other, err := Open(dir, MinQuota, time.Hour); err == nil {
		other.Close()
		t.Fatal("the same SQLite and WAL directory was opened twice")
	}
	now := time.Now().UTC()
	active := inspection.Record{ID: "open-fixture", Protocol: "http", Started: now}
	completed := inspection.Record{ID: "finished-fixture", Protocol: "http", Started: now, Ended: &now, Received: inspection.Body{Bytes: 32}}
	writeTest(t, s, active, nil)
	writeTest(t, s, completed, []byte("synthetic"))
	before, err := s.History(ctx, Filters{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s = openTest(t, dir, time.Hour)
	if _, reset, err := s.Events(ctx, before.Cursor); err != nil || !reset {
		t.Fatalf("restart did not reset the live cursor: %v, %v", reset, err)
	}
	r, err := s.Detail(ctx, active.ID)
	if err != nil || r.Ended == nil || r.Error != "interrupted" {
		t.Fatalf("interrupted transaction: %+v, %v", r, err)
	}
	if got, err := s.Preview(ctx, completed.ID, "received"); err != nil || string(got) != "synthetic" {
		t.Fatalf("recovered preview %q, %v", got, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate loss of a durable segment and verify no unrelated body can
	// be served under the old reference once a new log is created.
	path := filepath.Join(dir, "bodies", "00000000000000000001")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	s = openTest(t, dir, time.Hour)
	defer s.Close()
	replacement := completed
	replacement.ID = "different-fixture"
	writeTest(t, s, replacement, []byte("different"))
	r, err = s.Detail(ctx, completed.ID)
	if err != nil || r.Received.State != "unavailable" || r.Received.Saved != 0 {
		t.Fatalf("missing preview metadata: %+v, %v", r, err)
	}
	if got, err := s.Preview(ctx, completed.ID, "received"); err != nil || got != nil {
		t.Fatalf("missing preview read %q, %v", got, err)
	}
}

func TestBodyQuotaRollingExpiryAndCursor(t *testing.T) {
	ctx := context.Background()
	s := openTest(t, filepath.Join(t.TempDir(), "capture"), time.Hour)
	defer s.Close()
	now := time.Now().UTC()
	payload := bytes.Repeat([]byte("a"), inspection.MaxPreview)
	observer := inspection.NewObserver(nil)
	defer observer.Close()
	var first, last string
	for i := 0; i < 140; i++ {
		r := observer.NewRecord("http", "")
		r.Ended, r.Received.Bytes = &now, int64(len(payload))
		writeTest(t, s, r, payload)
		if i == 0 {
			first = r.ID
		}
		last = r.ID
	}
	if err := s.Maintain(); err != nil {
		t.Fatal(err)
	}
	n, err := directorySize(s.bodyDir)
	if err != nil || n > s.bodyBudget() || s.Stats().Used > MinQuota {
		t.Fatalf("quota not reclaimed: %d bytes, status %+v, %v", n, s.Stats(), err)
	}
	old, err := s.Detail(ctx, first)
	if err != nil || old.Received.State != "unavailable" {
		t.Fatalf("older metadata lost or reference retained: %+v, %v", old, err)
	}
	if got, err := s.Preview(ctx, last, "received"); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("newest preview missing, got length %d, %v", len(got), err)
	}
	page, err := s.History(ctx, Filters{Limit: 2})
	if err != nil || len(page.Records) != 2 || page.Next == 0 {
		t.Fatalf("expected a page and cursor: %+v, %v", page, err)
	}

	if _, err := s.db.Exec("UPDATE records SET updated_ms=1; UPDATE events SET recorded_ms=1"); err != nil {
		t.Fatal(err)
	}
	if err := s.Maintain(); err != nil {
		t.Fatal(err)
	}
	n, err = directorySize(s.bodyDir)
	if err != nil || n != 0 {
		t.Fatalf("expired segments still occupy %d bytes, %v", n, err)
	}
	if _, reset, err := s.Events(ctx, page.Cursor-1); err != nil || !reset {
		t.Fatalf("expected reset for expired cursor: %v, %v", reset, err)
	}
	if err := s.Clear(); err != nil {
		t.Fatal(err)
	}
	writeTest(t, s, observer.NewRecord("http", ""), nil)
	next, err := s.History(ctx, Filters{Limit: 2})
	if err != nil || len(next.Records) != 1 || next.Cursor <= page.Cursor {
		t.Fatalf("event IDs reused after clearing: %+v, %v", next, err)
	}
}

func TestRecentWindowFiltersAndLegacyIngress(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "capture")
	s, err := Open(dir, 64<<20, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	started := time.Now().UTC()
	for i := range RecentLimit + 1 {
		r := inspection.Record{ID: fmt.Sprintf("fixture-%04d", i), Protocol: "tcp", Ingress: "socks5-tcp", Started: started}
		switch i {
		case 0:
			r.Protocol, r.Ingress = "http", ""
		case 1:
			r.Protocol, r.Ingress = "socks5", ""
		case RecentLimit:
			r.Protocol = "http"
		}
		if err := s.Write(inspection.Observation{Record: r}); err != nil {
			t.Fatal(err)
		}
	}
	p, err := s.History(ctx, Filters{Recent: true})
	if err != nil || len(p.Records) != RecentLimit || p.Next != 0 || p.Records[RecentLimit-1].ID != "fixture-0001" {
		t.Fatalf("recent window size=%d next=%d err=%v", len(p.Records), p.Next, err)
	}
	if old := p.Records[RecentLimit-1]; old.Protocol != "tcp" || old.Ingress != "socks5-tcp" {
		t.Fatalf("legacy record was not normalized: %+v", old)
	}
	filtered, err := s.History(ctx, Filters{Recent: true, Protocol: "http", Ingress: "socks5-tcp"})
	if err != nil || len(filtered.Records) != 1 {
		t.Fatalf("protocol and ingress filters: %d rows %v", len(filtered.Records), err)
	}
	filtered, err = s.History(ctx, Filters{Recent: true, Protocol: "http"})
	if err != nil || len(filtered.Records) != 1 {
		t.Fatalf("recent filter resurrected an old record: %d rows %v", len(filtered.Records), err)
	}
	if _, err := s.Detail(ctx, "fixture-0000"); err != nil {
		t.Fatalf("display-window eviction removed durable history: %v", err)
	}
}
