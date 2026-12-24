package outbound

import (
	"errors"
	"net"
	"net/netip"
	"strings"
)

const MaxUDPTargets = 8

// PacketRoutes permits direct UDP only to configured IP:port destinations.
type PacketRoutes struct {
	targets map[netip.AddrPort]bool
	dns     map[netip.AddrPort]bool
}

func UDP(upstream string, targets, resolvers []string) (*PacketRoutes, error) {
	if len(targets) == 0 && len(resolvers) == 0 {
		return nil, nil
	}
	if upstream != "" && upstream != "direct" {
		return nil, errors.New("UDP requires direct outbound; the TCP upstream has no UDP capability")
	}
	if len(targets) > MaxUDPTargets || len(resolvers) > MaxUDPTargets {
		return nil, errors.New("too many UDP targets")
	}
	r := &PacketRoutes{targets: make(map[netip.AddrPort]bool), dns: make(map[netip.AddrPort]bool)}
	for _, target := range targets {
		address, err := packetAddress(target)
		if err != nil {
			return nil, err
		}
		r.targets[address] = true
	}
	for _, resolver := range resolvers {
		address, err := packetAddress(resolver)
		if err != nil {
			return nil, err
		}
		if !r.targets[address] {
			return nil, errors.New("DNS targets must also be allowed UDP targets")
		}
		r.dns[address] = true
	}
	return r, nil
}

func packetAddress(raw string) (netip.AddrPort, error) {
	target, err := netip.ParseAddrPort(strings.TrimSpace(raw))
	if err != nil || target.Port() == 0 || target.Addr().Zone() != "" {
		return netip.AddrPort{}, errors.New("UDP targets must be exact numeric IP:port destinations")
	}
	ip := target.Addr().Unmap()
	if !ip.IsGlobalUnicast() && !ip.IsLoopback() {
		return netip.AddrPort{}, errors.New("UDP targets must be unicast or loopback")
	}
	return netip.AddrPortFrom(ip, target.Port()), nil
}

func (r *PacketRoutes) Allows(target netip.AddrPort) bool {
	return r.targets[target]
}

func (r *PacketRoutes) InspectDNS(target netip.AddrPort) bool {
	return r.dns[target]
}

func (r *PacketRoutes) Dial(target netip.AddrPort) (*net.UDPConn, error) {
	if !r.Allows(target) {
		return nil, errors.New("UDP target is outside the configured scope")
	}
	return net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(target))
}
