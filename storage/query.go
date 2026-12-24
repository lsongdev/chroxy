package storage

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/lsongdev/chroxy/inspection"
)

const RecentLimit = 1024

type Filters = inspection.Filters
type Page = inspection.Page
type Event = inspection.Event

func (s *Store) History(ctx context.Context, f Filters) (Page, error) {
	p := Page{Records: []inspection.Record{}}
	if f.Recent {
		f.Limit = RecentLimit
	} else if f.Limit <= 0 || f.Limit > 100 {
		f.Limit = 50
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return p, err
	}
	defer tx.Rollback()
	if err := tx.QueryRowContext(ctx, cursorSQL).Scan(&p.Cursor); err != nil {
		return p, err
	}
	query := "SELECT seq,data,sent_ref,recv_ref FROM records WHERE 1=1"
	var args []any
	add := func(clause string, arg any) {
		query += clause
		args = append(args, arg)
	}
	if f.Recent {
		add(" AND seq >= COALESCE((SELECT seq FROM records ORDER BY seq DESC LIMIT 1 OFFSET ?),0)", RecentLimit-1)
	} else if f.Before > 0 {
		add(" AND seq < ?", f.Before)
	}
	if f.Since > 0 {
		add(" AND started_ms >= ?", f.Since)
	}
	if f.Until > 0 {
		add(" AND started_ms <= ?", f.Until)
	}
	const ingress = `COALESCE(json_extract(data,'$.ingress'), CASE protocol
		WHEN 'http-client' THEN 'http-client' WHEN 'connect' THEN 'http-connect'
		WHEN 'socks5' THEN 'socks5-tcp' WHEN 'socks-udp' THEN 'socks5-udp'
		WHEN 'http' THEN 'explicit-http' WHEN 'https' THEN 'https-debug'
		WHEN 'dns' THEN 'socks5-udp' END)`
	if f.Ingress != "" {
		add(" AND "+ingress+" = ?", f.Ingress)
	}
	switch f.Protocol {
	case "": // any
	case "tcp":
		query += " AND protocol IN ('tcp','http-client','connect','socks5')"
	case "udp":
		query += " AND protocol IN ('udp','socks-udp')"
	case "http-client", "connect", "socks5", "socks-udp":
		// Existing consumers can still filter by the old proxy names.
		add(" AND "+ingress+" = ?", legacyIngress(f.Protocol))
		if f.Protocol == "socks-udp" {
			query += " AND protocol != 'dns'"
		}
	default:
		add(" AND protocol = ?", f.Protocol)
	}
	if f.Target != "" {
		add(" AND instr(lower(target), ?) > 0", strings.ToLower(f.Target))
	}
	if f.Connection != "" {
		add(" AND (connection_id = ? OR id = ?)", f.Connection)
		args = append(args, f.Connection)
	}
	switch f.Status {
	case "active":
		query += " AND finished = 0"
	case "completed":
		query += " AND finished = 1 AND json_extract(data,'$.error') IS NULL"
	case "error":
		query += " AND json_extract(data,'$.error') IS NOT NULL"
	case "2xx", "3xx", "4xx", "5xx":
		query += " AND status BETWEEN ? AND ?"
		base := int(f.Status[0]-'0') * 100
		args = append(args, base, base+99)
	}
	add(" ORDER BY seq DESC LIMIT ?", f.Limit+1)
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	var prev int64
	for rows.Next() {
		if len(p.Records) == f.Limit {
			p.Next = prev
			break
		}
		var data []byte
		var sent, recv uint64
		if err := rows.Scan(&prev, &data, &sent, &recv); err != nil {
			return p, err
		}
		r, err := decodeRecord(data, sent, recv)
		if err != nil {
			return p, err
		}
		p.Records = append(p.Records, r)
	}
	if err := rows.Err(); err != nil {
		return p, err
	}
	rows.Close()
	return p, tx.Commit()
}

func legacyIngress(protocol string) string {
	switch protocol {
	case "http":
		return "explicit-http"
	case "https":
		return "https-debug"
	case "dns", "socks-udp":
		return "socks5-udp"
	case "http-client":
		return "http-client"
	case "connect":
		return "http-connect"
	case "socks5":
		return "socks5-tcp"
	default:
		return ""
	}
}

type scanner interface{ Scan(...any) error }

func scanRecord(row scanner) (inspection.Record, uint64, uint64, error) {
	var data []byte
	var sent, recv uint64
	if err := row.Scan(&data, &sent, &recv); err != nil {
		return inspection.Record{}, 0, 0, err
	}
	r, err := decodeRecord(data, sent, recv)
	return r, sent, recv, err
}

func decodeRecord(data []byte, sent, recv uint64) (inspection.Record, error) {
	var r inspection.Record
	if err := json.Unmarshal(data, &r); err != nil {
		return r, err
	}
	if r.Ingress == "" {
		r.Ingress = legacyIngress(r.Protocol)
		switch r.Protocol {
		case "http-client", "connect", "socks5":
			r.Protocol = "tcp"
		case "socks-udp":
			r.Protocol = "udp"
		}
	}
	if sent == 0 && r.Sent.Saved > 0 {
		r.Sent.Saved, r.Sent.State = 0, "unavailable"
	}
	if recv == 0 && r.Received.Saved > 0 {
		r.Received.Saved, r.Received.State = 0, "unavailable"
	}
	return r, nil
}

func (s *Store) Detail(ctx context.Context, id string) (inspection.Record, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, sent, recv, err := scanRecord(s.db.QueryRowContext(ctx,
		"SELECT data, sent_ref, recv_ref FROM records WHERE id=?", id))
	if err != nil {
		return r, err
	}
	if sent > 0 && s.body(id, "sent", sent, r.Sent.Saved) == nil {
		r.Sent.Saved, r.Sent.State = 0, "unavailable"
	}
	if recv > 0 && s.body(id, "received", recv, r.Received.Saved) == nil {
		r.Received.Saved, r.Received.State = 0, "unavailable"
	}
	return r, nil
}

const cursorSQL = "SELECT COALESCE((SELECT seq FROM sqlite_sequence WHERE name='events'),0)"

func (s *Store) Events(ctx context.Context, after int64) ([]Event, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	var oldest, latest int64
	if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MIN(seq),0) FROM events").Scan(&oldest); err != nil {
		return nil, false, err
	}
	if err := tx.QueryRowContext(ctx, cursorSQL).Scan(&latest); err != nil {
		return nil, false, err
	}
	if after > latest || (after < latest && (oldest == 0 || after < oldest-1)) {
		return nil, true, nil
	}
	rows, err := tx.QueryContext(ctx, "SELECT seq,record_id,phase FROM events WHERE seq>? ORDER BY seq LIMIT 128", after)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var events []Event
	expected := after + 1
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.ID, &e.RecordID, &e.Phase); err != nil {
			return nil, false, err
		}
		if e.ID != expected || e.Phase == "reset" {
			return nil, true, nil
		}
		expected++
		events = append(events, e)
	}
	if len(events) == 0 && after != latest && rows.Err() == nil {
		return nil, true, nil
	}
	return events, false, rows.Err()
}
