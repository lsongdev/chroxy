package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/lsongdev/chroxy/certificate"
	"github.com/lsongdev/chroxy/inbound"
	"github.com/lsongdev/chroxy/inspection"
	"github.com/lsongdev/chroxy/outbound"
	"github.com/lsongdev/chroxy/storage"
	"github.com/lsongdev/chroxy/web"
)

type servingEndpoint struct {
	name     string
	listener net.Listener
	serve    func(net.Listener) error
	stop     func()
}

func run(ctx context.Context, c config, stdout, stderr io.Writer) error {
	t := c.typed
	if err := t.validate(c.webAddr, c.dnsTargets); err != nil {
		return err
	}
	// Bind and validate all services before any accept goroutine begins.
	endpoints := make([]servingEndpoint, 0, len(t.Inbound)+1)
	defer func() {
		for _, e := range endpoints {
			_ = e.listener.Close()
		}
	}()
	debug := len(t.Inspection.Decrypt) > 0
	for _, in := range t.Inbound {
		ln, err := listen(in.Listen)
		if err != nil {
			return fmt.Errorf("inbound %s: %w", in.Name, err)
		}
		endpoints = append(endpoints, servingEndpoint{name: in.Name, listener: ln})
	}
	webListener, err := listen(c.webAddr)
	if err != nil {
		return fmt.Errorf("web listener: %w", err)
	}
	if webListener != nil {
		defer webListener.Close()
	}
	var store *storage.Store
	if t.Storage.Enabled == nil || *t.Storage.Enabled {
		store, err = storage.Open(c.dataDir, c.quota, c.retention)
		if err != nil {
			fmt.Fprintf(stderr, "Capture storage unavailable: %v\n", err)
		} else {
			defer store.Close()
		}
	}
	var sink inspection.Sink
	if store != nil {
		sink = store
	}
	observer := inspection.NewObserver(sink, t.Storage.Enabled != nil && !*t.Storage.Enabled)
	defer observer.Close()
	material, err := certificate.Load(t.Certificate, c.dataDir)
	if err != nil {
		return err
	}
	var provider inspection.CertificateProvider = material
	if material.BoringFail != nil {
		provider = material.BoringFail
	}
	var policy *inspection.Decryption
	if debug {
		policy, err = inspection.NewDecryption(provider, t.Inspection.Decrypt)
		if err != nil {
			return fmt.Errorf("inspection.decrypt: %w", err)
		}
	}
	spec, err := t.Outbound.spec()
	if err != nil {
		return err
	}
	dial, err := outbound.TCP(spec)
	if err != nil {
		return err
	}
	if material.BoringFail != nil {
		material.BoringFail.SetDialer(dial)
		if debug {
			fmt.Fprintf(stderr, "warning: CVE-2026-114015 boringfail experiment enabled (%s); non-vulnerable TLS clients will reject the malformed leaf\n", material.BoringFail.Mode())
		}
	}
	packets, err := outbound.UDP(spec, t.Outbound.UDPTargets, c.dnsTargets)
	if err != nil {
		return err
	}
	proxies := make([]*inbound.Proxy, 0, len(t.Inbound))
	defer func() {
		for _, p := range proxies {
			p.Close()
			p.Wait()
		}
	}()
	for i, in := range t.Inbound {
		p := inbound.New(observer, dial, c.preview)
		proxies = append(proxies, p)
		if policy != nil {
			p.ConfigureCertificatePolicy(policy, material.Roots)
		}
		if in.Type == "http" {
			server := p.HTTPServer()
			endpoints[i].serve = func(ln net.Listener) error { return server.Serve(p.HTTPListener(ln)) }
			endpoints[i].stop = func() { _ = server.Close() }
		} else {
			p.ConfigureUDP(packets)
			server := p.SocksServer()
			endpoints[i].serve = server.Serve
			endpoints[i].stop = func() {
				_ = server.Close()
				shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = server.Shutdown(shutdownCtx)
			}
		}
	}
	webCtx, cancelWeb := context.WithCancel(context.Background())
	defer cancelWeb()
	if webListener != nil {
		var ca []byte
		if debug {
			ca = material.Public
		}
		server := &http.Server{Handler: web.New(webCtx, webListener.Addr().String(), store, observer, ca), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
		endpoints = append(endpoints, servingEndpoint{name: "Web", listener: webListener, serve: server.Serve, stop: func() {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = server.Shutdown(shutdownCtx)
		}})
	}
	serveErrors := make(chan error, len(endpoints))
	for _, e := range endpoints {
		go func() { serveErrors <- e.serve(e.listener) }()
		addr := e.listener.Addr().String()
		if e.name == "Web" {
			addr = "http://" + addr + "/"
		}
		fmt.Fprintln(stdout, e.name, addr)
	}
	var result error
	select {
	case <-ctx.Done():
	case result = <-serveErrors:
	}
	cancelWeb()
	for _, p := range proxies {
		p.Close()
	}
	for _, e := range endpoints {
		e.stop()
	}
	for _, p := range proxies {
		p.Wait()
	}
	if errors.Is(result, http.ErrServerClosed) {
		return nil
	}
	return result
}
