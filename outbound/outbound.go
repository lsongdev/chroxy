// Package outbound selects how Chroxy establishes outbound TCP connections.
package outbound

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/lsongdev/socks-go/socks"
)

type TCPDialer func(context.Context, string, string) (net.Conn, error)

// TCP accepts direct or a SOCKS5 URL. UDP uses separate, explicitly
// configured routes so a TCP-only upstream cannot accidentally bypass them.
func TCP(spec string) (TCPDialer, error) {
	const timeout = 10 * time.Second
	if spec == "" || spec == "direct" {
		direct := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		return func(ctx context.Context, network, address string) (net.Conn, error) {
			switch network {
			case "tcp", "tcp4", "tcp6":
				return direct.DialContext(ctx, network, address)
			default:
				return nil, errors.New("outbound transport only supports TCP")
			}
		}, nil
	}
	if !strings.HasPrefix(spec, "socks5://") {
		return nil, errors.New("unsupported upstream, use direct or a socks5:// URL")
	}
	u, err := url.Parse(spec)
	if err != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("invalid SOCKS5 upstream URL")
	}
	client, err := socks.NewClient(spec)
	if err != nil {
		// Configuration may contain credentials.
		return nil, errors.New("invalid SOCKS5 upstream URL")
	}
	client.Timeout = timeout
	return client.DialContext, nil
}
