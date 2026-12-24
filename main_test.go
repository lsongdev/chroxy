package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/lsongdev/chroxy/inspection"
	"github.com/lsongdev/chroxy/storage"
	"github.com/lsongdev/socks-go/socks"
)

type lines chan string

func (w lines) Write(p []byte) (int, error) {
	w <- string(p)
	return len(p), nil
}

// testConfig builds the typed equivalent of the default HTTP and SOCKS5
// inbounds with plaintext previews for the loopback origin.
func testConfig(data, upstream string, preview int) config {
	out := &outboundConfig{Type: "direct"}
	if upstream != "" {
		out = &outboundConfig{Type: "socks5", URL: upstream}
	}
	c := config{webAddr: "127.0.0.1:0", dataDir: data, quota: storage.MinQuota, retention: time.Hour, preview: preview,
		typed: &typedConfig{
			Inbound:  []inboundConfig{{Name: "HTTP", Type: "http", Listen: "127.0.0.1:0"}, {Name: "SOCKS5", Type: "socks5", Listen: "127.0.0.1:0"}},
			Outbound: out,
		}}
	c.typed.Inspection.Decrypt = []string{"127.0.0.1"}
	return c
}

func boot(t *testing.T, upstream, data string, preview int) map[string]string {
	t.Helper()
	return bootConfig(t, testConfig(data, upstream, preview))
}

func bootConfig(t *testing.T, c config) map[string]string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	count := len(c.typed.Inbound)
	if c.webAddr != "off" && c.webAddr != "" {
		count++
	}
	out := make(lines, count)
	done := make(chan error, 1)
	go func() { done <- run(ctx, c, out, io.Discard) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Chroxy exit: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Chroxy did not stop")
		}
	})
	services := map[string]string{}
	for range count {
		select {
		case line := <-out:
			items := strings.Fields(line)
			services[items[0]] = items[1]
		case <-time.After(5 * time.Second):
			t.Fatal("Chroxy listeners did not start")
		}
	}
	return services
}

func throughProxy(t *testing.T, address string, transport *http.Transport) *http.Client {
	t.Helper()
	u, err := url.Parse("http://" + address)
	if err != nil {
		t.Fatal(err)
	}
	transport.Proxy = http.ProxyURL(u)
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}
}

func getBody(t *testing.T, client *http.Client, req *http.Request, wantStatus int) []byte {
	t.Helper()
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != wantStatus {
		t.Fatalf("%s %s got %d, want %d (%q)", req.Method, req.URL, res.StatusCode, wantStatus, data)
	}
	return data
}

func request(t *testing.T, method, address string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, address, body)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func api(t *testing.T, method, address string, status int) []byte {
	t.Helper()
	req := request(t, method, address, nil)
	return getBody(t, &http.Client{Timeout: 5 * time.Second}, req, status)
}

func history(t *testing.T, base, query string) storage.Page {
	t.Helper()
	var p storage.Page
	if err := json.Unmarshal(api(t, "GET", base+"api/history"+query, 200), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func waitFor(t *testing.T, match func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !match() {
		if time.Now().After(deadline) {
			t.Fatal("condition did not become true")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDirectHTTPConnectSOCKSAndWeb(t *testing.T) {
	const preview = 128
	svc := boot(t, "", filepath.Join(t.TempDir(), "capture"), preview)
	big := bytes.Repeat([]byte("x"), 2<<20)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		switch r.URL.Path {
		case "/big":
			if r.URL.Query().Get("token") != "synthetic-query" || r.Header.Get("Proxy-Authorization") != "" {
				t.Error("HTTP query or hop headers forwarded incorrectly")
			}
			_, _ = w.Write(big)
		case "/session":
			w.Header().Set("Set-Cookie", "synthetic=fixture")
			w.Header().Add("X-Debug", "one")
			w.Header().Add("X-Debug", "two")
			_, _ = w.Write([]byte("synthetic-credential-body"))
		default:
			_, _ = io.Copy(w, r.Body)
		}
	}))
	defer origin.Close()

	baseline := history(t, svc["Web"], "").Cursor
	wsAddress := strings.Replace(svc["Web"], "http://", "ws://", 1) + "api/events?after=" + strconv.FormatInt(baseline, 10)
	originHeader := http.Header{"Origin": {strings.TrimSuffix(svc["Web"], "/")}}
	dialer := websocket.Dialer{HandshakeTimeout: 3 * time.Second}
	ws, _, err := dialer.Dial(wsAddress, originHeader)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()

	client := throughProxy(t, svc["HTTP"], &http.Transport{})
	if got := getBody(t, client, request(t, "GET", origin.URL+"/big?token=synthetic-query&limit=10", nil), 200); !bytes.Equal(got, big) {
		t.Fatalf("large response changed, received %d bytes", len(got))
	}
	post := request(t, "POST", origin.URL+"/session", strings.NewReader("synthetic-login-data"))
	post.Header.Set("Content-Type", "text/plain")
	post.Header.Set("Authorization", "Bearer synthetic-header-fixture")
	post.Header.Set("Cookie", "synthetic-client=fixture")
	getBody(t, client, post, 200)
	_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	var live struct{ Events []storage.Event }
	for len(live.Events) == 0 {
		if err := ws.ReadJSON(&live); err != nil {
			t.Fatalf("WebSocket events: %v", err)
		}
	}

	var recorded []inspection.Record
	waitFor(t, func() bool {
		recorded = history(t, svc["Web"], "?protocol=http").Records
		return len(recorded) == 2 && recorded[0].Ended != nil && recorded[1].Ended != nil
	})
	if recorded[0].ConnectionID == "" || recorded[0].ConnectionID != recorded[1].ConnectionID {
		t.Fatal("keep-alive exchanges did not share a Connection ID")
	}
	session, large := recorded[0], recorded[1]
	sessionPrefix := svc["Web"] + "api/records/" + session.ID
	if got := api(t, "GET", sessionPrefix+"/preview/sent", 200); string(got) != "synthetic-login-data" {
		t.Fatal("request body omitted solely because of authorization headers")
	}
	if got := api(t, "GET", sessionPrefix+"/preview/received", 200); string(got) != "synthetic-credential-body" {
		t.Fatal("response body omitted solely because of Set-Cookie")
	}
	if detail := api(t, "GET", sessionPrefix, 200); bytes.Contains(detail, []byte("synthetic-header-fixture")) ||
		bytes.Contains(detail, []byte("synthetic-client")) || bytes.Contains(detail, []byte("synthetic=fixture")) {
		t.Fatal("sensitive header values were stored as metadata")
	}
	if large.Received.Bytes != int64(len(big)) || large.Received.Saved != preview || large.Received.State != "truncated" {
		t.Fatalf("unexpected body metadata %+v", large.Received)
	}
	prefix := svc["Web"] + "api/records/" + large.ID
	detail := api(t, "GET", prefix, 200)
	if bytes.Contains(detail, []byte("synthetic-query")) || !strings.Contains(large.URL, "/big?token=[redacted]&limit=10") {
		t.Fatal("request path and ordinary query not retained, or sensitive query leaked")
	}
	if session.Request == nil || session.Response == nil || session.Request.Version != "HTTP/1.1" {
		t.Fatal("parsed HTTP headers missing")
	}
	var repeated []string
	for _, field := range session.Response.Fields {
		if field.Name == "X-Debug" {
			repeated = append(repeated, field.Value)
		}
	}
	if strings.Join(repeated, ",") != "one,two" {
		t.Fatal("repeated response headers not preserved")
	}
	for _, field := range session.Request.Fields {
		if field.Name == "Authorization" && field.Value != "[redacted]" {
			t.Fatal("authorization value not redacted")
		}
	}
	if got := api(t, "GET", prefix+"/preview/received", 200); !bytes.Equal(got, big[:preview]) {
		t.Fatal("saved preview differs")
	}
	first := history(t, svc["Web"], "?protocol=http&limit=1&status=2xx")
	second := history(t, svc["Web"], "?protocol=http&limit=1&before="+strconv.FormatInt(first.Next, 10))
	if first.Next == 0 || len(second.Records) != 1 || second.Records[0].ID != large.ID {
		t.Fatal("cursor did not return the older flow")
	}

	tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "trusted TLS")
	}))
	defer tlsOrigin.Close()
	untrusted := throughProxy(t, svc["HTTP"], &http.Transport{})
	if res, err := untrusted.Get(tlsOrigin.URL); err == nil {
		res.Body.Close()
		t.Fatal("client accepted the untrusted TLS origin")
	}
	trusted := throughProxy(t, svc["HTTP"], tlsOrigin.Client().Transport.(*http.Transport).Clone())
	if got := getBody(t, trusted, request(t, "GET", tlsOrigin.URL, nil), 200); string(got) != "trusted TLS" {
		t.Fatalf("CONNECT response %q", got)
	}
	trusted.CloseIdleConnections()
	waitFor(t, func() bool {
		for _, record := range history(t, svc["Web"], "?protocol=connect").Records {
			if record.Protocol == "tls" && record.Ended != nil && record.Received.Bytes > 0 && record.Received.Saved == 0 {
				return true
			}
		}
		return false
	})

	socksClient := &socks.Client{Addr: svc["SOCKS5"]}
	socksHTTP := &http.Client{Transport: &http.Transport{DialContext: socksClient.DialContext}, Timeout: 5 * time.Second}
	defer socksHTTP.CloseIdleConnections()
	getBody(t, socksHTTP, request(t, "GET", origin.URL+"/big?token=synthetic-query", nil), 200)
	waitFor(t, func() bool {
		recs := history(t, svc["Web"], "?protocol=http&ingress=socks5-tcp").Records
		return len(recs) == 1 && recs[0].Ended == nil && recs[0].Evidence != ""
	})
	socksHTTP.CloseIdleConnections()
	assertUDPRejected(t, svc["SOCKS5"])
	if _, err := socksClient.Dial("udp", "127.0.0.1:12345"); err == nil {
		t.Fatal("socks-go advertised UDP dialing")
	}
	waitFor(t, func() bool {
		recs := history(t, svc["Web"], "?ingress=socks5-tcp").Records
		rejected := history(t, svc["Web"], "?protocol=udp&ingress=socks5-udp").Records
		return len(recs) == 1 && recs[0].Protocol == "http" && recs[0].Ended != nil &&
			len(rejected) == 1 && rejected[0].Error == "SOCKS command unsupported"
	})

	getBody(t, http.DefaultClient, request(t, "GET", svc["Web"]+"api/history", nil), 200)
	spoof := request(t, "GET", svc["Web"]+"api/history", nil)
	spoof.Host = "local-fixture.invalid"
	getBody(t, http.DefaultClient, spoof, 403)
	cross := request(t, "DELETE", svc["Web"]+"api/history", nil)
	cross.Header.Set("Origin", "http://local-fixture.invalid")
	getBody(t, http.DefaultClient, cross, 403)
	fromOtherPort := request(t, "GET", svc["Web"]+"api/history", nil)
	fromOtherPort.Header.Set("Sec-Fetch-Site", "same-site")
	getBody(t, http.DefaultClient, fromOtherPort, 403)
	_, rejection, err := dialer.Dial(wsAddress, http.Header{"Origin": {"http://local-fixture.invalid"}})
	if err == nil || rejection == nil || rejection.StatusCode != 403 {
		t.Fatalf("foreign WebSocket origin got %v, %v", rejection, err)
	}
	rejection.Body.Close()

	client.CloseIdleConnections()
	waitFor(t, func() bool {
		for _, rec := range history(t, svc["Web"], "?protocol=http-client").Records {
			if rec.ID == large.ConnectionID {
				return rec.Ended != nil && rec.Received.Bytes > int64(len(big))
			}
		}
		return false
	})
	cursor := history(t, svc["Web"], "").Cursor
	api(t, "DELETE", svc["Web"]+"api/history", 204)
	if p := history(t, svc["Web"], ""); len(p.Records) != 0 || p.Cursor <= cursor {
		t.Fatalf("clear left records or reused an event cursor: %+v", p)
	}
}

func assertUDPRejected(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		t.Fatal(err)
	}
	method := make([]byte, 2)
	if _, err := io.ReadFull(conn, method); err != nil || !bytes.Equal(method, []byte{5, 0}) {
		t.Fatalf("SOCKS method: %v %v", method, err)
	}
	if _, err := conn.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(conn, reply); err != nil || reply[1] != byte(socks.ReplyCommandNotSupported) {
		t.Fatalf("UDP ASSOCIATE reply: %v %v", reply, err)
	}
}

func TestConfiguredSOCKSUpstreamAndUnavailableCapture(t *testing.T) {
	var requests atomic.Int32
	server := &socks.Server{
		Auth: socks.StaticAuth(map[string]string{"fixture": "synthetic"}),
		Handler: func(ctx context.Context, req *socks.Request) error {
			requests.Add(1)
			return req.Forward(ctx, nil)
		},
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = server.Serve(ln) }()
	defer server.Close()
	defer ln.Close()
	// An unusable data path exercises the CLI's degraded startup.
	badData := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(badData, nil, 0600); err != nil {
		t.Fatal(err)
	}
	svc := boot(t, "socks5://fixture:synthetic@"+ln.Addr().String(), badData, 0)
	api(t, "GET", svc["Web"]+"api/history", 503)
	if got := api(t, "GET", svc["Web"]+"api/status", 200); !bytes.Contains(got, []byte(`"storage":"unavailable"`)) {
		t.Fatalf("expected storage error in status: %s", got)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "via SOCKS")
	}))
	defer origin.Close()
	client := throughProxy(t, svc["HTTP"], &http.Transport{})
	if got := getBody(t, client, request(t, "GET", origin.URL, nil), 200); string(got) != "via SOCKS" || requests.Load() != 1 {
		t.Fatalf("expected upstream route: %q, requests=%d", got, requests.Load())
	}
	socksClient := &socks.Client{Addr: svc["SOCKS5"]}
	plain, _ := strings.CutPrefix(origin.URL, "http://")
	conn, err := socksClient.Dial("tcp", plain)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if requests.Load() != 2 {
		t.Fatalf("SOCKS chain was not used: %d", requests.Load())
	}
	missing := &socks.Client{Addr: svc["SOCKS5"]}
	if _, err := missing.Dial("tcp", "127.0.0.1:0"); !errors.Is(err, socks.ReplyNotAllowed) {
		t.Fatalf("expected forbidden port, got %v", err)
	}
}

func TestCapturePausePreservesForwarding(t *testing.T) {
	svc := boot(t, "", filepath.Join(t.TempDir(), "capture"), 64)
	started, release := make(chan struct{}), make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if r.URL.Path == "/active" {
			close(started)
			<-release
		}
		_, _ = io.WriteString(w, "synthetic response")
	}))
	defer origin.Close()
	// Release the in-flight exchange even if a check fails.
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	client := throughProxy(t, svc["HTTP"], &http.Transport{})
	first := request(t, "GET", origin.URL+"/active", nil)
	finished := make(chan string, 1)
	go func() {
		res, err := client.Do(first)
		if err != nil {
			finished <- err.Error()
			return
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err == nil && res.StatusCode == http.StatusOK {
			finished <- string(body)
		} else {
			finished <- "forwarding failed"
		}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight HTTP request did not start")
	}
	var id string
	waitFor(t, func() bool {
		records := history(t, svc["Web"], "?protocol=http").Records
		if len(records) != 1 {
			return false
		}
		id = records[0].ID
		return records[0].Ended == nil
	})
	control := func(paused bool) {
		t.Helper()
		req := request(t, "PUT", svc["Web"]+"api/capture", strings.NewReader(fmt.Sprintf(`{"paused":%t}`, paused)))
		req.Header.Set("Content-Type", "application/json")
		res := getBody(t, http.DefaultClient, req, 200)
		var state inspection.Stats
		if err := json.Unmarshal(res, &state); err != nil || state.CapturePaused != paused {
			t.Fatalf("capture state %s, %v", res, err)
		}
	}
	foreign := request(t, "PUT", svc["Web"]+"api/capture", strings.NewReader(`{"paused":true}`))
	foreign.Header.Set("Origin", "http://127.0.0.1:1")
	getBody(t, http.DefaultClient, foreign, 403)
	var initial inspection.Stats
	if err := json.Unmarshal(api(t, "GET", svc["Web"]+"api/status", 200), &initial); err != nil || initial.CapturePaused {
		t.Fatalf("foreign request changed the capture state: %+v, %v", initial, err)
	}
	control(true)
	var record inspection.Record
	if err := json.Unmarshal(api(t, "GET", svc["Web"]+"api/records/"+id, 200), &record); err != nil ||
		record.Ended == nil || record.Error != "capture paused" {
		t.Fatalf("active record was not finalized by pause: %+v, %v", record, err)
	}
	pausedCursor := history(t, svc["Web"], "").Cursor
	close(release)
	if got := <-finished; got != "synthetic response" {
		t.Fatalf("pause interrupted forwarding: %q", got)
	}
	if got := getBody(t, client, request(t, "GET", origin.URL+"/paused", nil), 200); string(got) != "synthetic response" {
		t.Fatalf("new traffic did not forward while paused: %q", got)
	}
	control(false)
	if got := history(t, svc["Web"], "").Cursor; got != pausedCursor {
		t.Fatalf("traffic was recorded during pause: cursor advanced from %d to %d", pausedCursor, got)
	}
	api(t, "GET", svc["Web"]+"api/records/"+id+"/preview/received", 404)
	getBody(t, client, request(t, "GET", origin.URL+"/resumed", nil), 200)
	waitFor(t, func() bool {
		records := history(t, svc["Web"], "?protocol=http").Records
		return len(records) == 2 && records[0].Ended != nil && records[0].Received.Saved > 0
	})
}

func TestConnectPreservesBufferedFirstPayload(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/fixture" {
			t.Errorf("first tunneled request changed: %s", r.URL.Path)
		}
		_, _ = io.WriteString(w, "first payload")
	}))
	defer origin.Close()
	svc := boot(t, "", filepath.Join(t.TempDir(), "capture"), 0)
	conn, err := net.DialTimeout("tcp", svc["HTTP"], 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	addr := strings.TrimPrefix(origin.URL, "http://")
	// The initial request may already be in net/http's buffer at hijack.
	if _, err := fmt.Fprintf(conn, "CONNECT %[1]s HTTP/1.1\r\nHost: %[1]s\r\n\r\nGET /fixture HTTP/1.1\r\nHost: %[1]s\r\nConnection: close\r\n\r\n", addr); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(conn)
	connected, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil || connected.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: %v %v", connected, err)
	}
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK || string(body) != "first payload" {
		t.Fatalf("tunneled response %q, %v", body, err)
	}
	_ = conn.Close()
	waitFor(t, func() bool {
		records := history(t, svc["Web"], "?protocol=http&ingress=http-connect").Records
		return len(records) == 1 && records[0].Ended != nil
	})
}

func TestCaptureAllHTTPBodyTypes(t *testing.T) {
	const limit = 16
	svc := boot(t, "", filepath.Join(t.TempDir(), "capture"), limit)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if media := r.Header.Get("Content-Type"); media != "" {
			w.Header().Set("Content-Type", media)
		} else {
			// Suppress Go's automatic Content-Type sniffing.
			w.Header()["Content-Type"] = nil
		}
		if encoding := r.Header.Get("Content-Encoding"); encoding != "" {
			w.Header().Set("Content-Encoding", encoding)
		}
		_, _ = io.Copy(w, r.Body)
	}))
	defer origin.Close()
	client := throughProxy(t, svc["HTTP"], &http.Transport{DisableCompression: true})
	for i, fixture := range []struct {
		media, encoding, wantMedia string
		payload                    []byte
	}{
		{"application/octet-stream", "", "application/octet-stream", []byte{0, 255, 8, 9, 42}},
		{"image/png", "", "image/png", append([]byte{137, 80, 78, 71}, bytes.Repeat([]byte{0}, 32)...)},
		{"text/html; charset=utf-8", "", "text/html", []byte("<p>hello</p>")},
		{"application/problem+json", "", "application/problem+json", []byte(`{"ok":true}`)},
		{"application/x-test", "", "application/x-test", []byte{1, 2, 3}},
		{"", "", "", []byte{0, 2, 255}},
		{"application/json", "gzip", "application/json", []byte{31, 139, 8, 0, 255}},
	} {
		req := request(t, "POST", origin.URL, bytes.NewReader(fixture.payload))
		if fixture.media != "" {
			req.Header.Set("Content-Type", fixture.media)
		}
		if fixture.encoding != "" {
			req.Header.Set("Content-Encoding", fixture.encoding)
		}
		if got := getBody(t, client, req, 200); !bytes.Equal(got, fixture.payload) {
			t.Fatalf("fixture %d: forwarded bytes changed", i)
		}
		var rec inspection.Record
		waitFor(t, func() bool {
			page := history(t, svc["Web"], "?protocol=http")
			if len(page.Records) != i+1 || page.Records[0].Ended == nil {
				return false
			}
			rec = page.Records[0]
			return true
		})
		want := fixture.payload[:min(len(fixture.payload), limit)]
		for _, direction := range []string{"sent", "received"} {
			body := rec.Sent
			if direction == "received" {
				body = rec.Received
			}
			if body.MediaType != fixture.wantMedia || body.Encoded != (fixture.encoding != "") ||
				body.Saved != len(want) || body.Bytes != int64(len(fixture.payload)) {
				t.Fatalf("fixture %d %s: unexpected body metadata %+v", i, direction, body)
			}
			if got := api(t, "GET", svc["Web"]+"api/records/"+rec.ID+"/preview/"+direction, 200); !bytes.Equal(got, want) {
				t.Fatalf("fixture %d %s: preview bytes changed", i, direction)
			}
		}
	}
}
