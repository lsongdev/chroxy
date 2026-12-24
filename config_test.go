package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfigFileAndCLIOverrides(t *testing.T) {
	dir := t.TempDir()
	cfg := []byte(`inbound:
  - {name: http, type: http, listen: "127.0.0.1:8102"}
  - {name: socks, type: socks5, listen: "127.0.0.1:8103"}
outbound:
  type: direct
  udp-targets: ["127.0.0.1:53535"]
web:
  listen: "off"
inspection:
  preview-bytes: 0
  dns-targets: ["127.0.0.1:53535"]
storage:
  quota-mib: 64
  max-age: 48h
`)
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, cfg, 0600); err != nil {
		t.Fatal(err)
	}
	c, err := parse([]string{"-d", dir, "-web", "127.0.0.1:0", "-quota-mib", "128"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if c.dataDir != dir || c.webAddr != "127.0.0.1:0" || len(c.typed.Inbound) != 2 ||
		c.typed.Inbound[0].Listen != "127.0.0.1:8102" || c.typed.Inbound[1].Type != "socks5" ||
		c.typed.Outbound.Type != "direct" || len(c.typed.Outbound.UDPTargets) != 1 || len(c.dnsTargets) != 1 ||
		c.preview != 0 || c.quota != 128<<20 || c.retention != 48*time.Hour {
		t.Fatalf("unexpected merged config: %+v %+v", c, c.typed)
	}
	contents, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(contents, cfg) {
		t.Fatal("startup parsing modified the config")
	}
}

func TestConfigDefaultsAndErrors(t *testing.T) {
	dir := t.TempDir()
	c, err := parse([]string{"-data", dir}, io.Discard)
	if err != nil || c.webAddr != "127.0.0.1:8890" || len(c.typed.Inbound) != 2 || c.typed.Outbound.Type != "direct" ||
		c.preview != 64<<10 || c.quota != 512<<20 || c.retention != 7*24*time.Hour {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	for _, test := range []struct{ yaml, reason string }{
		{"inspection:\n  typo: true\n", "check keys and types"},
		{"storage:\n  max-age: 0s\n", "storage.max-age"},
		{"listeners:\n  http: off\n", "check keys and types"},
		{"inbound: [{name: http, type: http, listen: '127.0.0.1:0'}]\noutbound: {type: direct, udp-targets: ['127.0.0.1:53']}\n", "SOCKS5 inbound"},
		{"{}\n---\n{}\n", "single document"},
	} {
		if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(test.yaml), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := parse([]string{"-d", dir}, io.Discard); err == nil || !strings.Contains(err.Error(), test.reason) {
			t.Fatalf("config %q: expected %q, got %v", test.yaml, test.reason, err)
		}
	}
}
