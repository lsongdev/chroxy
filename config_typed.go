package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lsongdev/chroxy/certificate"
	"github.com/lsongdev/chroxy/inspection"
	"github.com/lsongdev/chroxy/outbound"
	"gopkg.in/yaml.v3"
)

type inboundConfig struct {
	Name   string `yaml:"name"`
	Type   string `yaml:"type"`
	Listen string `yaml:"listen"`
}

type outboundConfig struct {
	Type       string   `yaml:"type"`
	URL        string   `yaml:"url"`
	UDPTargets []string `yaml:"udp-targets"`
}

func (o outboundConfig) spec() (string, error) {
	switch o.Type {
	case "direct":
		if o.URL != "" {
			return "", errors.New("direct outbound cannot have a URL")
		}
		return "direct", nil
	case "socks5":
		if !strings.HasPrefix(o.URL, "socks5://") {
			return "", errors.New("socks5 outbound requires a socks5:// URL")
		}
		return o.URL, nil
	default:
		return "", errors.New("unsupported outbound type")
	}
}

type typedConfig struct {
	Inbound     []inboundConfig    `yaml:"inbound"`
	Outbound    *outboundConfig    `yaml:"outbound"`
	Certificate certificate.Config `yaml:"certificate"`
	Web         struct {
		Listen *string `yaml:"listen"`
	} `yaml:"web"`
	Inspection struct {
		Decrypt []string  `yaml:"decrypt"`
		Bytes   *int      `yaml:"preview-bytes"`
		DNS     *[]string `yaml:"dns-targets"`
	} `yaml:"inspection"`
	Storage struct {
		Enabled *bool          `yaml:"enabled"`
		Quota   *int64         `yaml:"quota-mib"`
		MaxAge  *time.Duration `yaml:"max-age"`
	} `yaml:"storage"`
}

// applyTypedConfig loads the optional config.yaml; without one the default
// inbounds and a direct outbound apply.
func applyTypedConfig(c *config, quotaMiB *int64, visited map[string]bool) error {
	const maxSize = 64 << 10
	var from typedConfig
	path := filepath.Join(c.dataDir, "config.yaml")
	info, err := os.Stat(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil {
		if !info.Mode().IsRegular() || info.Size() > maxSize {
			return errors.New("config.yaml must be a regular file of at most 64 KiB")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if len(data) > maxSize {
			return errors.New("config.yaml exceeds 64 KiB")
		}
		if err := decodeTyped(data, &from); err != nil {
			return err
		}
		if from.Certificate.InlineKeys() {
			if err := certificate.CheckPrivateConfig(info.Mode()); err != nil {
				return err
			}
		}
	}
	if from.Inbound == nil {
		from.Inbound = []inboundConfig{{Name: "http", Type: "http", Listen: "127.0.0.1:8888"}, {Name: "socks", Type: "socks5", Listen: "127.0.0.1:1080"}}
	}
	if from.Outbound == nil {
		from.Outbound = &outboundConfig{Type: "direct"}
	}
	// Explicit shared flags override the file.
	setFromFile(&c.webAddr, from.Web.Listen, visited["web"])
	setFromFile(&c.preview, from.Inspection.Bytes, visited["preview-bytes"])
	setFromFile(&c.dnsTargets, from.Inspection.DNS, visited["dns-targets"])
	setFromFile(quotaMiB, from.Storage.Quota, visited["quota-mib"])
	setFromFile(&c.retention, from.Storage.MaxAge, visited["retention"])
	c.typed = &from
	return nil
}

func decodeTyped(data []byte, from *typedConfig) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(from); errors.Is(err, io.EOF) {
		return nil
	} else if err != nil {
		// YAML errors can include the value, including private PEM or proxy credentials.
		return errors.New("config.yaml: expected inbound array and single outbound object without inbound.outbound; check keys and types")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("config.yaml must contain a single document")
	}
	return nil
}

func validName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, ch := range s {
		if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
			return false
		}
	}
	return true
}

func (t *typedConfig) validate(webAddr string, dns []string) error {
	if t.Outbound == nil || len(t.Inbound) > 32 {
		return errors.New("configure a single outbound and at most 32 inbounds")
	}
	if webAddr == "" || (len(t.Inbound) == 0 && webAddr == "off") {
		return errors.New("at least one listener is required")
	}
	spec, err := t.Outbound.spec()
	if err != nil {
		return fmt.Errorf("outbound: %w", err)
	}
	if _, err := outbound.TCP(spec); err != nil {
		return fmt.Errorf("outbound: %w", err)
	}
	if _, err := outbound.UDP(spec, t.Outbound.UDPTargets, dns); err != nil {
		return fmt.Errorf("outbound: %w", err)
	}
	socksEnabled := false
	httpEnabled := false
	inNames := map[string]bool{"web": true, "Web": true}
	addresses := map[string]bool{}
	if webAddr != "off" && !strings.HasSuffix(webAddr, ":0") {
		addresses[webAddr] = true
	}
	for i := range t.Inbound {
		in := &t.Inbound[i]
		if !validName(in.Name) || inNames[in.Name] {
			return errors.New("inbound names must be unique identifiers (web is reserved)")
		}
		inNames[in.Name] = true
		if in.Type != "http" && in.Type != "socks5" {
			return errors.New("inbound type must be http or socks5")
		}
		if in.Listen == "" || in.Listen == "off" {
			return errors.New("inbound requires a loopback listen address; omit disabled entries")
		}
		if addresses[in.Listen] {
			return errors.New("duplicate listen address")
		}
		if !strings.HasSuffix(in.Listen, ":0") {
			addresses[in.Listen] = true
		}
		httpEnabled = httpEnabled || in.Type == "http"
		socksEnabled = socksEnabled || in.Type == "socks5"
	}
	if !httpEnabled && !socksEnabled && len(t.Inspection.Decrypt) > 0 {
		return errors.New("inspection.decrypt requires a TCP inbound")
	}
	if _, err := inspection.NewDecryption(nil, t.Inspection.Decrypt); err != nil {
		return fmt.Errorf("inspection.decrypt: %w", err)
	}
	if t.Certificate.BoringFail && len(t.Inspection.Decrypt) == 0 {
		return errors.New("certificate.boringfail requires inspection.decrypt scope")
	}
	if !socksEnabled && (len(t.Outbound.UDPTargets) > 0 || len(dns) > 0) {
		return errors.New("UDP targets require a SOCKS5 inbound")
	}
	if err := t.Certificate.Validate(); err != nil {
		return err
	}
	return nil
}
