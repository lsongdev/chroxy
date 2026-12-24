package outbound

import (
	"net/netip"
	"testing"
)

func TestUDPRoutes(t *testing.T) {
	if routes, err := UDP("direct", nil, nil); routes != nil || err != nil {
		t.Fatalf("UDP should be disabled by default: %v %v", routes, err)
	}
	targets := []string{"127.0.0.1:53535", "[::1]:53535"}
	if _, err := UDP("socks5://127.0.0.1:1080", targets, nil); err == nil {
		t.Fatal("configured an implicit UDP bypass around the SOCKS upstream")
	}
	if _, err := UDP("direct", targets, []string{"127.0.0.1:53"}); err == nil {
		t.Fatal("accepted out-of-scope DNS target")
	}
	if _, err := UDP("direct", []string{"224.0.0.1:53"}, nil); err == nil {
		t.Fatal("accepted multicast destination")
	}
	routes, err := UDP("direct", targets, targets[1:])
	if err != nil || !routes.Allows(netip.MustParseAddrPort(targets[0])) || !routes.InspectDNS(netip.MustParseAddrPort(targets[1])) {
		t.Fatalf("valid scoped routes: %v %v", routes, err)
	}
}
