package inbound

import (
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/lsongdev/chroxy/inspection"
)

type exchange struct {
	record     inspection.Record
	sent, recv *inspection.Meter
	preview    bool
}

func safeMethod(method string) string {
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE":
		return method
	default:
		return "OTHER"
	}
}

// Preserve the escaped path and ordinary query fields in the parsed URL.
// Credential-bearing fields are marked rather than written to the archive.
func inspectedURL(u *url.URL) string {
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if len(path) > 1024 {
		path = path[:1024] + "…"
	}
	result := u.Scheme + "://" + u.Host + path
	if u.RawQuery != "" || u.ForceQuery {
		result += "?" + inspectedQuery(u.RawQuery)
	}
	return result
}

func sensitiveField(name string) bool {
	lower := strings.ToLower(name)
	for _, sensitive := range []string{"authorization", "authenticate", "cookie", "token", "api-key", "api_key", "apikey", "secret", "password", "credential", "signature", "session", "private"} {
		if strings.Contains(lower, sensitive) {
			return true
		}
	}
	switch lower {
	case "key", "code", "auth", "state", "sig", "pass", "access", "x-amz-security-token", "x-amz-signature":
		return true
	}
	return false
}

func inspectedQuery(query string) string {
	// Limit scanning and retention even if a client sends a very long target.
	const max = 2048
	truncated := len(query) > max
	if truncated {
		query = query[:max]
	}
	items := strings.Split(query, "&")
	if truncated {
		// Do not keep a potentially partial parameter or name.
		items = items[:len(items)-1]
	}
	for i, item := range items {
		name, _, hasValue := strings.Cut(item, "=")
		if !hasValue {
			continue
		}
		decoded, err := url.QueryUnescape(name)
		if err != nil || sensitiveField(decoded) {
			items[i] = name + "=[redacted]"
		}
	}
	result := strings.Join(items, "&")
	if truncated {
		result += "&…"
	}
	if len(result) > max {
		result = result[:max] + "…"
	}
	return result
}

func headerValue(name, value string) string {
	lower := strings.ToLower(name)
	if sensitiveField(name) {
		return "[redacted]"
	}
	if lower == "referer" || lower == "location" || lower == "content-location" || lower == "origin" {
		if parsed, err := url.Parse(value); err == nil && (parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil) {
			parsed.RawQuery = inspectedQuery(parsed.RawQuery)
			if parsed.User != nil || parsed.Fragment != "" {
				parsed.User, parsed.Fragment, parsed.RawFragment = nil, "", ""
				return parsed.String() + " [redacted URL parts]"
			}
			return parsed.String()
		}
	}
	if lower == "link" && (strings.Contains(value, "?") || strings.Contains(value, "#")) {
		return "[redacted URL parts]"
	}
	return value
}

// Parsed HTTP headers are bounded separately from the body preview. Preserve
// repeated values instead of combining them, and mark truncated metadata.
func snapshotHeaders(h http.Header, version, host string, length int64, transfer []string) *inspection.HTTPHeaders {
	fields := &inspection.HTTPHeaders{Version: version, Fields: []inspection.HTTPField{}}
	const budget = 4096
	used := 0
	add := func(name, value string) {
		value = headerValue(name, value)
		if len(value) > 768 {
			value = value[:768] + "…"
			fields.Truncated = true
		}
		if len(name) > 128 || used+len(name)+len(value) > budget || len(fields.Fields) >= 64 {
			fields.Truncated = true
			return
		}
		used += len(name) + len(value)
		fields.Fields = append(fields.Fields, inspection.HTTPField{Name: name, Value: value})
	}
	if host != "" {
		add("Host", host)
	}
	if length > 0 && h.Get("Content-Length") == "" {
		add("Content-Length", strconv.FormatInt(length, 10))
	}
	if len(transfer) > 0 && h.Get("Transfer-Encoding") == "" {
		add("Transfer-Encoding", strings.Join(transfer, ", "))
	}
	keys := make([]string, 0, len(h))
	for key := range h {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, value := range h[key] {
			add(key, value)
		}
	}
	return fields
}

// HTTP body metadata describes the bytes as transferred. Content type is
// advisory; it must not decide whether an otherwise permitted body is saved.
func bodyMetadata(h http.Header) inspection.Body {
	media, _, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil || len(media) > 128 {
		media = ""
	}
	encoding := strings.TrimSpace(h.Get("Content-Encoding"))
	return inspection.Body{MediaType: media, Encoded: encoding != "" && !strings.EqualFold(encoding, "identity")}
}

func (p *Proxy) observeResponse(res *http.Response) error {
	state := res.Request.Context().Value(exchangeKey{}).(*exchange)
	state.record.Status = res.StatusCode
	limit := 0
	if state.preview {
		state.record.Response = snapshotHeaders(res.Header, res.Proto, "", res.ContentLength, res.TransferEncoding)
		limit = p.previewLimit
	}
	state.recv = p.observer.Meter(state.record, bodyMetadata(res.Header), limit)
	res.Body = meteredBody{res.Body, state.recv}
	return nil
}

type meteredBody struct {
	io.ReadCloser
	meter *inspection.Meter
}

func (b meteredBody) Read(buf []byte) (int, error) {
	n, err := b.ReadCloser.Read(buf)
	b.meter.Write(buf[:n])
	return n, err
}
