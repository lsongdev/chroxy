package web

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/lsongdev/chroxy/inspection"
	"github.com/lsongdev/chroxy/storage"
)

//go:embed assets
var assets embed.FS

type Server struct {
	ctx      context.Context
	host     string
	store    *storage.Store
	observer *inspection.Observer
	publicCA []byte
	mux      *http.ServeMux
	requests chan struct{}
	sockets  chan struct{}
}

func New(ctx context.Context, host string, store *storage.Store, observer *inspection.Observer, publicCA []byte) *Server {
	s := &Server{ctx: ctx, host: host, store: store, observer: observer, publicCA: publicCA,
		mux: http.NewServeMux(), requests: make(chan struct{}, 24), sockets: make(chan struct{}, 8)}
	s.mux.HandleFunc("GET /api/ca.pem", s.api(downloadCA(s.publicCA, "chroxy-ca.pem")))
	s.mux.HandleFunc("GET /api/status", s.api(s.status))
	s.mux.HandleFunc("PUT /api/capture", s.api(s.setCapture))
	s.mux.HandleFunc("GET /api/history", s.api(s.history))
	s.mux.HandleFunc("GET /api/recent", s.api(s.history))
	s.mux.HandleFunc("GET /api/records/{id}", s.api(s.detail))
	s.mux.HandleFunc("GET /api/records/{id}/preview/{direction}", s.api(s.preview))
	s.mux.HandleFunc("DELETE /api/history", s.api(s.clear))
	s.mux.HandleFunc("GET /api/events", s.stream)
	files, err := fs.Sub(assets, "assets")
	if err != nil {
		panic(err)
	}
	s.mux.Handle("GET /", http.FileServerFS(files))
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self' https://cdn.jsdelivr.net/gh/lsongdev/scripts@acc3e822678301b1f8185bd5f1d7385061b3d7ec/; "+
		"style-src 'self' https://cdn.jsdelivr.net/gh/lsongdev/stylesheets@a59406453c0b044adf27c032359c946f2b13f2fc/; "+
		"connect-src 'self' ws://"+s.host+"; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	if r.Host != s.host {
		http.Error(w, "invalid management host", http.StatusForbidden)
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+s.host {
		http.Error(w, "invalid management origin", http.StatusForbidden)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		switch r.Header.Get("Sec-Fetch-Site") {
		case "cross-site", "same-site":
			http.Error(w, "management requests must be same-origin", http.StatusForbidden)
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) api(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case s.requests <- struct{}{}:
			defer func() { <-s.requests }()
		default:
			http.Error(w, "management API busy", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		handler(w, r.WithContext(ctx))
	}
}

func jsonResponse(w http.ResponseWriter, data any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(data)
}

type statusResponse struct {
	inspection.Stats
	HTTPSDebug bool `json:"httpsDebug"`
}

func (s *Server) captureStatus() statusResponse {
	return statusResponse{Stats: s.observer.Stats(), HTTPSDebug: len(s.publicCA) > 0}
}

func downloadCA(public []byte, name string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if len(public) == 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		_, _ = w.Write(public)
	}
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	jsonResponse(w, s.captureStatus())
}

func (s *Server) setCapture(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Paused *bool `json:"paused"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || input.Paused == nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "expected a capture state", http.StatusBadRequest)
		return
	}
	if err := s.observer.SetPaused(*input.Paused); err != nil {
		http.Error(w, "capture paused but active records could not be finalized", http.StatusServiceUnavailable)
		return
	}
	jsonResponse(w, s.captureStatus())
}

func (s *Server) history(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	before, a := nonnegative(q.Get("before"))
	since, b := nonnegative(q.Get("since"))
	until, c := nonnegative(q.Get("until"))
	limit, d := nonnegative(q.Get("limit"))
	protocol, target, connection, status := q.Get("protocol"), q.Get("target"), q.Get("connection"), q.Get("status")
	ingress := q.Get("ingress")
	if !(a && b && c && d) || limit > 100 || (until > 0 && since > until) || len(protocol) > 16 || len(ingress) > 16 || len(target) > 255 || len(connection) > 26 || len(status) > 16 {
		http.Error(w, "invalid history filter", http.StatusBadRequest)
		return
	}
	filters := inspection.Filters{Before: before, Since: since, Until: until, Limit: int(limit), Protocol: protocol, Ingress: ingress, Target: target, Connection: connection, Status: status}
	if r.URL.Path == "/api/recent" {
		jsonResponse(w, s.observer.Live().Recent(filters))
		return
	}
	if s.store == nil {
		http.Error(w, "capture storage unavailable", http.StatusServiceUnavailable)
		return
	}
	p, err := s.store.History(r.Context(), filters)
	if err != nil {
		http.Error(w, "history unavailable", http.StatusServiceUnavailable)
		return
	}
	jsonResponse(w, p)
}

func nonnegative(s string) (int64, bool) {
	if s == "" {
		return 0, true
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil && n >= 0
}

func recordID(r *http.Request) string {
	id := r.PathValue("id")
	if len(id) != 26 {
		return ""
	}
	for _, c := range id {
		if !(c >= 'A' && c <= 'Z') && !(c >= '2' && c <= '7') {
			return ""
		}
	}
	return id
}

func (s *Server) detail(w http.ResponseWriter, r *http.Request) {
	id := recordID(r)
	if record, ok := s.observer.Live().Detail(id); ok {
		jsonResponse(w, record)
		return
	}
	if s.store == nil {
		http.NotFound(w, r)
		return
	}
	record, err := s.store.Detail(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "record unavailable", http.StatusServiceUnavailable)
		return
	}
	jsonResponse(w, record)
}
func (s *Server) preview(w http.ResponseWriter, r *http.Request) {
	direction, id := r.PathValue("direction"), recordID(r)
	if direction != "sent" && direction != "received" {
		http.NotFound(w, r)
		return
	}
	data, ok := s.observer.Live().Preview(id, direction)
	if !ok && s.store != nil {
		var err error
		data, err = s.store.Preview(r.Context(), id, direction)
		if errors.Is(err, sql.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, "preview unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	if data == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=preview.bin")
	_, _ = w.Write(data)
}

func (s *Server) clear(w http.ResponseWriter, _ *http.Request) {
	if err := s.observer.Clear(); err != nil {
		http.Error(w, "capture could not be cleared completely", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type streamMessage struct {
	Events []storage.Event `json:"events,omitempty"`
	Reset  bool            `json:"reset,omitempty"`
	Stats  statusResponse  `json:"stats"`
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != "http://"+s.host {
		http.Error(w, "invalid management origin", http.StatusForbidden)
		return
	}
	after, ok := nonnegative(r.URL.Query().Get("after"))
	if !ok {
		http.Error(w, "invalid event cursor", http.StatusBadRequest)
		return
	}
	select {
	case s.sockets <- struct{}{}:
		defer func() { <-s.sockets }()
	default:
		http.Error(w, "too many live connections", http.StatusServiceUnavailable)
		return
	}
	upgrader := websocket.Upgrader{HandshakeTimeout: 3 * time.Second}
	conn, err := upgrader.Upgrade(w, r, w.Header().Clone())
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(1024)
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	conn.SetPongHandler(func(string) error { return conn.SetReadDeadline(time.Now().Add(20 * time.Second)) })
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()
	poll := time.NewTicker(500 * time.Millisecond)
	defer poll.Stop()
	ping := time.NewTicker(5 * time.Second)
	defer ping.Stop()
	var lastStats statusResponse
	for {
		select {
		case <-closed:
			return
		case <-s.ctx.Done():
			return
		case <-ping.C:
			if conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(2*time.Second)) != nil {
				return
			}
		case <-poll.C:
			msg := streamMessage{Stats: s.captureStatus()}
			msg.Events, msg.Reset = s.observer.Live().Events(after)
			if len(msg.Events) == 0 && !msg.Reset && msg.Stats == lastStats {
				continue
			}
			lastStats = msg.Stats
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			if err := conn.WriteJSON(msg); err != nil || msg.Reset {
				return
			}
			if n := len(msg.Events); n > 0 {
				after = msg.Events[n-1].ID
			}
		}
	}
}
