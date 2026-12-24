package storage

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lsongdev/chroxy/inspection"
	"github.com/tidwall/wal"
	_ "modernc.org/sqlite"
)

const (
	MinQuota    = 16 << 20
	segmentSize = 1 << 20
)

var ErrUnavailable = errors.New("capture storage unavailable")

type Store struct {
	db              *sql.DB
	dir, bodyDir    string
	quota, bodyUsed int64
	retention       time.Duration
	log             *wal.Log
	mu              sync.Mutex // Serializes WAL access and SQLite mutations that reference it.
	used            atomic.Int64
	bodyUnavailable atomic.Bool
	degraded        atomic.Bool
}

const schema = `
CREATE TABLE IF NOT EXISTS records (
  seq INTEGER NOT NULL, id TEXT PRIMARY KEY, connection_id TEXT NOT NULL,
  protocol TEXT NOT NULL, target TEXT NOT NULL, started_ms INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL, status INTEGER NOT NULL, finished INTEGER NOT NULL,
  data BLOB NOT NULL, sent_ref INTEGER NOT NULL, recv_ref INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS records_seq ON records(seq);
CREATE INDEX IF NOT EXISTS records_connection ON records(connection_id, seq);
CREATE INDEX IF NOT EXISTS records_protocol ON records(protocol, seq);
CREATE INDEX IF NOT EXISTS records_target ON records(target, seq);
CREATE INDEX IF NOT EXISTS records_started ON records(started_ms);
CREATE INDEX IF NOT EXISTS records_updated ON records(updated_ms);
CREATE INDEX IF NOT EXISTS records_sent ON records(sent_ref) WHERE sent_ref > 0;
CREATE INDEX IF NOT EXISTS records_recv ON records(recv_ref) WHERE recv_ref > 0;
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, recorded_ms INTEGER NOT NULL,
  record_id TEXT NOT NULL, phase TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_recorded ON events(recorded_ms);
`

func Open(dir string, quota int64, retention time.Duration) (*Store, error) {
	if quota < MinQuota || retention <= 0 {
		return nil, errors.New("invalid capture quota or retention")
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(dir); err != nil {
		return nil, err
	} else if !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("capture directory must be private (0700) and a directory")
	}
	dbPath := filepath.ToSlash(filepath.Join(dir, "index.sqlite"))
	if !strings.HasPrefix(dbPath, "/") {
		dbPath = "/" + dbPath
	}
	dsn := url.URL{Scheme: "file", Path: dbPath}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &Store{db: db, dir: dir, bodyDir: filepath.Join(dir, "bodies"), quota: quota, retention: retention}
	if err := s.init(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) init() error {
	// Reserve room for a rollback journal and WAL segment rewrites. A
	// successful schema transaction takes the SQLite lock before opening WAL.
	if _, err := s.db.Exec(`PRAGMA busy_timeout=500; PRAGMA locking_mode=EXCLUSIVE;
		PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA secure_delete=ON; PRAGMA auto_vacuum=FULL;` + schema); err != nil {
		return err
	}
	// Take the exclusive writer lock even when the schema already exists.
	if _, err := s.db.Exec("BEGIN EXCLUSIVE; COMMIT;"); err != nil {
		return err
	}
	if err := s.setPageLimit(); err != nil {
		return err
	}
	if err := s.openLog(); err != nil {
		s.bodyUnavailable.Store(true)
	}
	if err := s.recoverRecords(); err != nil {
		return err
	}
	return s.Maintain()
}

func (s *Store) recoverRecords() error {
	first, last := uint64(1), uint64(0)
	if s.log != nil {
		var err error
		if first, err = s.log.FirstIndex(); err != nil {
			return err
		}
		if last, err = s.log.LastIndex(); err != nil {
			return err
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	interrupted, err := finishActive(tx, now, "interrupted")
	if err != nil {
		return err
	}
	missing, err := tx.Exec(`UPDATE records SET
		sent_ref=CASE WHEN sent_ref BETWEEN ? AND ? THEN sent_ref ELSE 0 END,
		recv_ref=CASE WHEN recv_ref BETWEEN ? AND ? THEN recv_ref ELSE 0 END
		WHERE (sent_ref > 0 AND sent_ref NOT BETWEEN ? AND ?)
		   OR (recv_ref > 0 AND recv_ref NOT BETWEEN ? AND ?)`,
		first, last, first, last, first, last, first, last)
	if err != nil {
		return err
	}
	b, err := missing.RowsAffected()
	if err != nil {
		return err
	}
	if interrupted+b > 0 {
		if err := insertReset(tx, now.UnixMilli()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// EndActive records the end of observation for transfers that outlive a pause.
func (s *Store) EndActive() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	count, err := finishActive(tx, now, "capture paused")
	if err != nil {
		return err
	}
	if count > 0 {
		if err := insertReset(tx, now.UnixMilli()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func finishActive(tx *sql.Tx, now time.Time, reason string) (int64, error) {
	result, err := tx.Exec(`UPDATE records SET finished=1, updated_ms=?,
		data=json_set(data, '$.ended', ?, '$.error', ?)
		WHERE finished=0`, now.UnixMilli(), now.Format(time.RFC3339Nano), reason)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func insertReset(tx *sql.Tx, now int64) error {
	_, err := tx.Exec("INSERT INTO events(recorded_ms,record_id,phase) VALUES(?,'','reset')", now)
	return err
}

func (s *Store) openLog() error {
	if info, err := os.Lstat(s.bodyDir); err == nil && !info.IsDir() {
		return errors.New("body log path must be a directory")
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	log, err := wal.Open(s.bodyDir, &wal.Options{
		AllowEmpty: true, SegmentSize: segmentSize, SegmentCacheSize: 1,
		DirPerms: 0700, FilePerms: 0600,
	})
	if err != nil {
		return err
	}
	used, err := directorySize(s.bodyDir)
	if err != nil {
		log.Close()
		return err
	}
	s.log, s.bodyUsed = log, used
	return nil
}

func (s *Store) setPageLimit() error {
	var pageSize int64
	if err := s.db.QueryRow("PRAGMA page_size").Scan(&pageSize); err != nil {
		return err
	}
	_, err := s.db.Exec(fmt.Sprintf("PRAGMA max_page_count=%d", s.quota/4/pageSize))
	return err
}

func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var err error
	if s.log != nil {
		err = s.log.Close()
	}
	return errors.Join(err, s.db.Close())
}

func (s *Store) Write(item inspection.Observation) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := item.Record
	sent, sentErr := s.saveBody(r.ID, "sent", item.Sent, &r.Sent)
	recv, recvErr := s.saveBody(r.ID, "received", item.Received, &r.Received)
	err := s.saveRecord(r, sent, recv, item.Identified)
	if err != nil {
		s.degraded.Store(true)
		// Reclaim old rows if a metadata burst filled the SQLite budget.
		_, _ = s.db.Exec(`DELETE FROM events WHERE seq IN (SELECT seq FROM events ORDER BY seq LIMIT 128);
			DELETE FROM records WHERE id IN (SELECT id FROM records ORDER BY seq LIMIT 64);`)
	}
	return errors.Join(err, sentErr, recvErr)
}

func (s *Store) saveRecord(r inspection.Record, sent, recv uint64, identified bool) error {
	phase := "started"
	if identified {
		phase = "identified"
	}
	if r.Ended != nil {
		phase = "completed"
		if r.Error != "" {
			phase = "error"
		}
	}
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UnixMilli()
	event, err := tx.Exec("INSERT INTO events(recorded_ms, record_id, phase) VALUES(?,?,?)", now, r.ID, phase)
	if err != nil {
		return err
	}
	seq, err := event.LastInsertId()
	if err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO records VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET protocol=excluded.protocol, target=excluded.target, updated_ms=excluded.updated_ms,
		status=excluded.status, finished=excluded.finished, data=excluded.data,
		sent_ref=excluded.sent_ref, recv_ref=excluded.recv_ref`,
		seq, r.ID, r.ConnectionID, r.Protocol, r.Target, r.Started.UnixMilli(), now,
		r.Status, r.Ended != nil, data, sent, recv)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) bodyBudget() int64 {
	return s.quota/2 - 2*segmentSize
}

func (s *Store) saveBody(id, direction string, data []byte, meta *inspection.Body) (uint64, error) {
	if len(data) == 0 {
		return 0, nil
	}
	meta.State = "missing"
	if len(data) > inspection.MaxPreview {
		return 0, errors.New("preview exceeds storage record limit")
	}
	if s.log == nil || s.bodyUnavailable.Load() {
		return 0, ErrUnavailable
	}
	payload := append([]byte(id+":"+direction+"\n"), data...)
	if err := s.trimToBudget(int64(len(payload)) + 10); err != nil {
		s.bodyUnavailable.Store(true)
		return 0, err
	}
	last, err := s.log.LastIndex()
	if err != nil {
		s.bodyUnavailable.Store(true)
		return 0, err
	}
	index := last + 1
	// WAL fsync happens before the SQLite transaction references this index.
	if err := s.log.Write(index, payload); err != nil {
		s.bodyUnavailable.Store(true)
		return 0, err
	}
	s.bodyUsed += int64(len(payload)) + 10 // conservative until next size check
	meta.Saved = len(data)
	meta.State = "available"
	if meta.Bytes > int64(meta.Saved) {
		meta.State = "truncated"
	}
	return index, nil
}

func (s *Store) trimToBudget(extra int64) error {
	if s.bodyUsed+extra <= s.bodyBudget() {
		return nil
	}
	segments, err := s.segments()
	if err != nil {
		return err
	}
	last, err := s.log.LastIndex()
	if err != nil {
		return err
	}
	used := s.bodyUsed
	for i, segment := range segments {
		used -= segment.size
		if used+extra <= s.bodyBudget() {
			next := last + 1
			if i+1 < len(segments) {
				next = segments[i+1].start
			}
			return s.trim(next)
		}
	}
	return errors.New("body log cannot fit in capture quota")
}

func (s *Store) trim(next uint64) error {
	// Invalidate references before removing any segment. SQLite itself never
	// stores preview bytes.
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, col := range []string{"sent_ref", "recv_ref"} {
		if _, err := tx.Exec("UPDATE records SET "+col+"=0 WHERE "+col+">0 AND "+col+"<?", next); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if err := s.log.TruncateFront(next); err != nil {
		return err
	}
	s.bodyUsed, err = directorySize(s.bodyDir)
	return err
}

type segment struct {
	start uint64
	size  int64
}

func (s *Store) segments() ([]segment, error) {
	entries, err := os.ReadDir(s.bodyDir)
	if err != nil {
		return nil, err
	}
	var result []segment
	for _, entry := range entries {
		index, err := strconv.ParseUint(entry.Name(), 10, 64)
		if err != nil || len(entry.Name()) != 20 || entry.IsDir() {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		result = append(result, segment{index, info.Size()})
	}
	return result, nil
}

func directorySize(dir string) (int64, error) {
	var size int64
	err := filepath.WalkDir(dir, func(_ string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		info, err := entry.Info()
		if err == nil {
			size += info.Size()
		}
		return err
	})
	return size, err
}

func (s *Store) Maintain() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.prune()
	s.degraded.Store(err != nil)
	return err
}

func (s *Store) prune() error {
	defer func() {
		used, _ := directorySize(s.bodyDir)
		for _, name := range []string{"index.sqlite", "index.sqlite-journal", "index.sqlite-wal", "index.sqlite-shm"} {
			if info, err := os.Stat(filepath.Join(s.dir, name)); err == nil {
				used += info.Size()
			}
		}
		s.used.Store(used)
	}()
	cutoff := time.Now().Add(-s.retention).UnixMilli()
	maxRecords := s.quota / (16 << 10)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, deletion := range []struct {
		sql string
		arg int64
	}{
		{"DELETE FROM events WHERE recorded_ms < ?", cutoff},
		{"DELETE FROM records WHERE updated_ms < ?", cutoff},
		{"DELETE FROM events WHERE seq <= (SELECT seq FROM events ORDER BY seq DESC LIMIT 1 OFFSET ?)", maxRecords * 2},
		{"DELETE FROM records WHERE seq <= (SELECT seq FROM records ORDER BY seq DESC LIMIT 1 OFFSET ?)", maxRecords},
	} {
		if _, err := tx.Exec(deletion.sql, deletion.arg); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}

	if s.log == nil || s.bodyUnavailable.Load() {
		return nil
	}
	var oldest int64
	if err := s.db.QueryRow(`SELECT COALESCE(MIN(ref),0) FROM (
		SELECT MIN(sent_ref) AS ref FROM records WHERE sent_ref > 0
		UNION ALL SELECT MIN(recv_ref) FROM records WHERE recv_ref > 0)`).Scan(&oldest); err != nil {
		return err
	}
	first, err := s.log.FirstIndex()
	if err != nil {
		return err
	}
	last, err := s.log.LastIndex()
	if err != nil {
		return err
	}
	if last >= first {
		next := last + 1
		if oldest > 0 {
			segments, err := s.segments()
			if err != nil {
				return err
			}
			next = first
			for _, seg := range segments {
				if seg.start > uint64(oldest) {
					break
				}
				next = seg.start
			}
		}
		if next > first {
			if err := s.trim(next); err != nil {
				return err
			}
		}
	}
	return s.trimToBudget(0)
}

func (s *Store) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM records; DELETE FROM events;"); err != nil {
		return err
	}
	if err := insertReset(tx, time.Now().UnixMilli()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if s.log != nil && !s.bodyUnavailable.Load() {
		last, err := s.log.LastIndex()
		if err != nil {
			return err
		}
		if err := s.trim(last + 1); err != nil {
			s.bodyUnavailable.Store(true)
			return err
		}
	} else {
		if s.log != nil {
			_ = s.log.Close()
			s.log = nil
		}
		if err := s.removeSegments(); err != nil {
			return err
		}
		if err := s.openLog(); err != nil {
			return err
		}
		s.bodyUnavailable.Store(false)
	}
	return s.prune()
}

// Reset only files with a WAL segment or recovery name. Leave unrelated
// files intact even if an operator pointed Chroxy at an existing directory.
func (s *Store) removeSegments() error {
	info, err := os.Lstat(s.bodyDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("body log path must be a directory")
	}
	entries, err := os.ReadDir(s.bodyDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || len(name) < 20 {
			continue
		}
		index, err := strconv.ParseUint(name[:20], 10, 64)
		if err != nil || index == 0 {
			continue
		}
		switch name[20:] {
		case "", ".START", ".END", ".START.TEMP", ".END.TEMP":
			if err := os.Remove(filepath.Join(s.bodyDir, name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// A corrupted log can contain gaps even when first and last indexes look
// valid. The direction and record ID prevent serving bytes from a reused index.
func (s *Store) body(id, direction string, index uint64, expected int) (data []byte) {
	defer func() {
		if recover() != nil {
			data = nil
		}
	}()
	if index == 0 || s.log == nil || expected <= 0 || expected > inspection.MaxPreview {
		return nil
	}
	payload, err := s.log.Read(index)
	if err != nil {
		return nil
	}
	data, ok := bytes.CutPrefix(payload, []byte(id+":"+direction+"\n"))
	if !ok || len(data) != expected {
		return nil
	}
	return data
}

func (s *Store) Preview(ctx context.Context, id, direction string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, sent, recv, err := scanRecord(s.db.QueryRowContext(ctx,
		"SELECT data, sent_ref, recv_ref FROM records WHERE id=?", id))
	if err != nil {
		return nil, err
	}
	if direction == "sent" {
		return s.body(id, direction, sent, r.Sent.Saved), nil
	}
	return s.body(id, direction, recv, r.Received.Saved), nil
}

func (s *Store) Stats() inspection.StorageStats {
	state := "ready"
	if s.degraded.Load() || s.bodyUnavailable.Load() {
		state = "degraded"
	}
	return inspection.StorageStats{State: state, Used: s.used.Load(), Quota: s.quota}
}
