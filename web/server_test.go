package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lsongdev/chroxy/inspection"
)

const testHost = "127.0.0.1:8890"

func newTestServer(t *testing.T) *Server {
	t.Helper()
	observer := inspection.NewObserver(nil)
	t.Cleanup(observer.Close)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return New(ctx, testHost, nil, observer, nil)
}

func TestManagementGuards(t *testing.T) {
	s := newTestServer(t)
	cases := []struct {
		name, method, path, host string
		headers                  map[string]string
		want                     int
	}{
		{"status ok", "GET", "/api/status", testHost, nil, http.StatusOK},
		{"dns rebinding host", "GET", "/api/status", "evil.example:8890", nil, http.StatusForbidden},
		{"foreign origin", "GET", "/api/status", testHost, map[string]string{"Origin": "http://evil.example"}, http.StatusForbidden},
		{"same origin", "GET", "/api/status", testHost, map[string]string{"Origin": "http://" + testHost}, http.StatusOK},
		{"cross-site fetch", "GET", "/api/status", testHost, map[string]string{"Sec-Fetch-Site": "cross-site"}, http.StatusForbidden},
		{"same-site fetch", "DELETE", "/api/history", testHost, map[string]string{"Sec-Fetch-Site": "same-site"}, http.StatusForbidden},
		{"missing CA", "GET", "/api/ca.pem", testHost, nil, http.StatusNotFound},
		{"events need origin", "GET", "/api/events", testHost, nil, http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "http://"+tc.host+tc.path, nil)
			r.Host = tc.host
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", w.Code, tc.want, w.Body.String())
			}
			if got := w.Header().Get("X-Frame-Options"); got != "DENY" {
				t.Fatalf("missing security headers, X-Frame-Options=%q", got)
			}
		})
	}
}

func TestSetCaptureRejectsMalformedInput(t *testing.T) {
	s := newTestServer(t)
	for _, body := range []string{``, `{}`, `{"paused":true,"x":1}`, `{"paused":true}{}`, `{"paused":"yes"}`} {
		r := httptest.NewRequest("PUT", "http://"+testHost+"/api/capture", strings.NewReader(body))
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("body %q: status %d, want 400", body, w.Code)
		}
	}
	r := httptest.NewRequest("PUT", "http://"+testHost+"/api/capture", strings.NewReader(`{"paused":true}`))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"capturePaused":true`) {
		t.Fatalf("pause: status %d body %s", w.Code, w.Body.String())
	}
}

func TestAPIConcurrencyLimit(t *testing.T) {
	s := newTestServer(t)
	for range cap(s.requests) {
		s.requests <- struct{}{}
	}
	r := httptest.NewRequest("GET", "http://"+testHost+"/api/status", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503 when saturated", w.Code)
	}
}
