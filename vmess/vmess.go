// Package vmess adapts the maintained sing-vmess implementation to the
// small client API used by the SPS service.
package vmess

import (
	"fmt"
	"net"
	"strconv"

	singvmess "github.com/sagernet/sing-vmess"
	M "github.com/sagernet/sing/common/metadata"
)

// Security method constants retained for compatibility with the service
// configuration that predates the sing-vmess integration.
const (
	SecurityAESGCM       = byte(3)
	SecurityChacha20Poly = byte(4)
	SecurityNone         = byte(5)
)

// ClientConfig holds connection parameters for a VMess client.
type ClientConfig struct {
	UUID     string
	Security byte
	AlterId  uint16
}

// Dial opens a VMess TCP tunnel to target through rawConn.
func Dial(rawConn net.Conn, target string, cfg ClientConfig) (net.Conn, error) {
	if rawConn == nil {
		return nil, fmt.Errorf("vmess: nil connection")
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("vmess: invalid target %q", target)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 || host == "" || (net.ParseIP(host) == nil && len(host) > 255) {
		return nil, fmt.Errorf("vmess: invalid target %q", target)
	}
	destination := M.ParseSocksaddr(target)
	if !destination.IsValid() || destination.Port == 0 {
		return nil, fmt.Errorf("vmess: invalid target %q", target)
	}

	security, err := securityName(cfg.Security)
	if err != nil {
		return nil, err
	}
	client, err := singvmess.NewClient(cfg.UUID, security, int(cfg.AlterId))
	if err != nil {
		return nil, fmt.Errorf("vmess: create client: %w", err)
	}
	conn, err := client.DialConn(rawConn, destination)
	if err != nil {
		return nil, fmt.Errorf("vmess: handshake: %w", err)
	}
	return conn, nil
}

func securityName(security byte) (string, error) {
	switch security {
	case 0, SecurityAESGCM:
		return "aes-128-gcm", nil
	case SecurityChacha20Poly:
		return "chacha20-poly1305", nil
	case SecurityNone:
		return "none", nil
	default:
		return "", fmt.Errorf("vmess: unsupported security method %d", security)
	}
}
