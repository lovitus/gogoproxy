package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"goproxy/internal/stunaddr"
	"goproxy/socksudp"
	"goproxy/utils"

	"github.com/miekg/dns"
	"github.com/pion/stun/v4"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func init() {
	rootCmd.AddCommand(toolsCmd)
	toolsCmd.AddCommand(toolsPortCmd)
	toolsCmd.AddCommand(toolsIPCmd)
	toolsCmd.AddCommand(toolsNATTypeCmd)
	toolsCmd.AddCommand(toolsS5UDPCmd)

	toolsCmd.Flags().StringP("action", "a", "", "legacy action: port|ip|nattype|s5udp")
	toolsCmd.Flags().StringP("host", "H", "", "host to check for -a port")
	toolsCmd.Flags().IntP("port", "p", 80, "port to check for -a port")
	toolsCmd.Flags().StringP("server", "s", "stun.voipgate.com:3478", "RFC5780 STUN server for -a nattype")
	toolsCmd.Flags().DurationP("timeout", "t", 3*time.Second, "timeout")
	toolsCmd.Flags().String("s5addr", "", "SOCKS5 server address ([socks5://][user:pass@]host:port) for -a s5udp")
	toolsCmd.Flags().String("s5dns", "8.8.8.8:53", "DNS server address for -a s5udp")
	toolsCmd.Flags().String("s5domain", "www.baidu.com", "domain to resolve for -a s5udp")
	toolsCmd.Flags().Bool("debug", false, "enable debug logging")
	toolsCmd.Flags().Bool("warn", false, "only log warnings and errors")
	toolsCmd.Flags().Bool("nolog", false, "disable logging output")
	toolsCmd.Flags().String("log", "", "log file path")

	toolsPortCmd.Flags().StringP("host", "H", "", "host to check")
	toolsPortCmd.Flags().IntP("port", "p", 80, "port to check")
	toolsPortCmd.Flags().DurationP("timeout", "t", 3*time.Second, "timeout")
	toolsNATTypeCmd.Flags().StringP("server", "s", "stun.voipgate.com:3478", "RFC5780 STUN server")
	toolsNATTypeCmd.Flags().DurationP("timeout", "t", 3*time.Second, "timeout")

	toolsS5UDPCmd.Flags().String("s5addr", "", "SOCKS5 server address ([socks5://][user:pass@]host:port)")
	toolsS5UDPCmd.Flags().String("s5dns", "8.8.8.8:53", "DNS server address")
	toolsS5UDPCmd.Flags().String("s5domain", "www.baidu.com", "domain to resolve")
	toolsS5UDPCmd.Flags().DurationP("timeout", "t", 3*time.Second, "timeout")
	toolsS5UDPCmd.Flags().Bool("debug", false, "enable debug logging")
	toolsS5UDPCmd.Flags().Bool("warn", false, "only log warnings and errors")
	toolsS5UDPCmd.Flags().Bool("nolog", false, "disable logging output")
	toolsS5UDPCmd.Flags().String("log", "", "log file path")
}

var toolsCmd = &cobra.Command{
	Use:   "tools",
	Short: "Miscellaneous tools",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		setupLogging(cmd.Flags())
		action, _ := cmd.Flags().GetString("action")
		if action == "" {
			return cmd.Help()
		}
		return runToolsAction(cmd.Flags(), action)
	},
}

var toolsPortCmd = &cobra.Command{
	Use:   "port",
	Short: "Check if a TCP port is reachable",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		f := cmd.Flags()
		host, _ := f.GetString("host")
		port, _ := f.GetInt("port")
		timeout, _ := f.GetDuration("timeout")
		return runToolsPort(host, port, timeout)
	},
}

var toolsIPCmd = &cobra.Command{
	Use:   "ip",
	Short: "Show outbound IP address",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		return runToolsIP()
	},
}

var toolsNATTypeCmd = &cobra.Command{
	Use:     "nattype",
	Aliases: []string{"nat"},
	Short:   "Detect NAT mapping/filtering behavior using STUN RFC5780",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		f := cmd.Flags()
		server, _ := f.GetString("server")
		timeout, _ := f.GetDuration("timeout")
		return runToolsNATType(server, timeout)
	},
}

var toolsS5UDPCmd = &cobra.Command{
	Use:   "s5udp",
	Short: "Test SOCKS5 UDP relay via DNS query",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		f := cmd.Flags()
		setupLogging(f)
		s5addr, _ := f.GetString("s5addr")
		s5dns, _ := f.GetString("s5dns")
		s5domain, _ := f.GetString("s5domain")
		timeout, _ := f.GetDuration("timeout")
		return runToolsS5UDP(s5addr, s5dns, s5domain, timeout)
	},
}

func runToolsAction(f *pflag.FlagSet, action string) error {
	switch normalizeToolsAction(action) {
	case "port":
		host, _ := f.GetString("host")
		port, _ := f.GetInt("port")
		timeout, _ := f.GetDuration("timeout")
		return runToolsPort(host, port, timeout)
	case "ip":
		return runToolsIP()
	case "nattype":
		server, _ := f.GetString("server")
		timeout, _ := f.GetDuration("timeout")
		return runToolsNATType(server, timeout)
	case "s5udp":
		s5addr, _ := f.GetString("s5addr")
		s5dns, _ := f.GetString("s5dns")
		s5domain, _ := f.GetString("s5domain")
		timeout, _ := f.GetDuration("timeout")
		return runToolsS5UDP(s5addr, s5dns, s5domain, timeout)
	default:
		return fmt.Errorf("unknown tools action %q", action)
	}
}

func normalizeToolsAction(action string) string {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "nat", "nattype", "nat-type":
		return "nattype"
	case "port", "check-port":
		return "port"
	case "ip", "outip", "out-ip":
		return "ip"
	case "s5udp", "s5-udp":
		return "s5udp"
	default:
		return strings.ToLower(strings.TrimSpace(action))
	}
}

func parseS5Addr(raw string) (hostPort, user, pass string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", fmt.Errorf("tools s5udp: --s5addr is required")
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", "", "", fmt.Errorf("tools s5udp: invalid --s5addr %q: %w", raw, err)
		}
		scheme := strings.ToLower(u.Scheme)
		if scheme != "socks5" && scheme != "socks" {
			return "", "", "", fmt.Errorf("tools s5udp: unsupported scheme %q in --s5addr", u.Scheme)
		}
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
			return "", "", "", fmt.Errorf("tools s5udp: invalid --s5addr %q", raw)
		}
		if u.User != nil {
			user = u.User.Username()
			pass, _ = u.User.Password()
		}
		hostPort = u.Host
	} else if at := strings.LastIndex(raw, "@"); at >= 0 {
		auth := raw[:at]
		hostPort = raw[at+1:]
		if u, p, ok := strings.Cut(auth, ":"); ok {
			user, pass = u, p
		} else {
			user = auth
		}
	} else {
		hostPort = raw
	}
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil || host == "" {
		return "", "", "", fmt.Errorf("tools s5udp: invalid --s5addr %q: expected host:port", raw)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", "", "", fmt.Errorf("tools s5udp: invalid port in --s5addr %q", raw)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), user, pass, nil
}

func normalizeS5DNS(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("tools s5udp: --s5dns is required")
	}
	if host, portStr, err := net.SplitHostPort(raw); err == nil {
		if host == "" {
			return "", fmt.Errorf("tools s5udp: invalid --s5dns %q", raw)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", fmt.Errorf("tools s5udp: invalid port in --s5dns %q", raw)
		}
		return net.JoinHostPort(host, strconv.Itoa(port)), nil
	}
	host := strings.TrimPrefix(strings.TrimSuffix(raw, "]"), "[")
	if host == "" {
		return "", fmt.Errorf("tools s5udp: invalid --s5dns %q", raw)
	}
	return net.JoinHostPort(host, "53"), nil
}

func runToolsS5UDP(s5addr, s5dns, s5domain string, timeout time.Duration) error {
	return runToolsS5UDPTo(context.Background(), os.Stdout, s5addr, s5dns, s5domain, timeout)
}

func runToolsS5UDPTo(ctx context.Context, out io.Writer, s5addr, s5dns, s5domain string, timeout time.Duration) error {
	hostPort, user, pass, err := parseS5Addr(s5addr)
	if err != nil {
		return err
	}
	dnsAddr, err := normalizeS5DNS(s5dns)
	if err != nil {
		return err
	}
	s5domain = strings.TrimSpace(s5domain)
	if s5domain == "" {
		return fmt.Errorf("tools s5udp: --s5domain is required")
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	assoc, err := socksudp.DialAssociationAuthWithDialer(ctx, hostPort, user, pass, timeout, &net.Dialer{Timeout: timeout})
	if err != nil {
		return fmt.Errorf("tools s5udp: associate %s: %w", hostPort, err)
	}
	defer assoc.Close()
	utils.Info("proxies socks5 udp on %s", assoc.RemoteAddr())

	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(s5domain), dns.TypeA)
	query.RecursionDesired = true
	packed, err := query.Pack()
	if err != nil {
		return fmt.Errorf("tools s5udp: pack dns query: %w", err)
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := assoc.SetDeadline(deadline); err != nil {
		return fmt.Errorf("tools s5udp: set deadline: %w", err)
	}
	if _, err := assoc.WriteTo(packed, dnsAddr); err != nil {
		return fmt.Errorf("tools s5udp: send query to %s: %w", dnsAddr, err)
	}
	buf := make([]byte, 65535)
	n, _, err := assoc.ReadFrom(buf)
	if err != nil {
		return fmt.Errorf("tools s5udp: read reply from %s: %w", dnsAddr, err)
	}
	var reply dns.Msg
	if err := reply.Unpack(buf[:n]); err != nil {
		return fmt.Errorf("tools s5udp: unpack dns reply: %w", err)
	}
	if reply.Id != query.Id {
		return fmt.Errorf("tools s5udp: unexpected dns transaction id %d (want %d)", reply.Id, query.Id)
	}
	if reply.Rcode != dns.RcodeSuccess || len(reply.Answer) == 0 {
		return fmt.Errorf("tools s5udp: dns query for %s failed: rcode=%s answers=%d", s5domain, dns.RcodeToString[reply.Rcode], len(reply.Answer))
	}
	for _, rr := range reply.Answer {
		fmt.Fprintln(out, rr.String())
	}
	return nil
}

func runToolsPort(host string, port int, timeout time.Duration) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("tools port: --host is required")
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("tools port: --port must be between 1 and 65535")
	}
	if timeout <= 0 {
		return fmt.Errorf("tools port: --timeout must be positive")
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		fmt.Printf("CLOSED  %s\n", addr)
		return nil
	}
	conn.Close()
	fmt.Printf("OPEN    %s\n", addr)
	return nil
}

func runToolsIP() error {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return err
	}
	defer conn.Close()
	localAddr := conn.LocalAddr().(*net.UDPAddr)
	fmt.Println(localAddr.IP.String())
	return nil
}

func runToolsNATType(server string, timeout time.Duration) error {
	result, err := detectNATType(server, timeout)
	if result.external != "" {
		fmt.Printf("MAPPING    %s\n", result.mapping)
		fmt.Printf("FILTERING  %s\n", result.filtering)
		fmt.Printf("EXTERNAL   %s\n", result.external)
	}
	return err
}

type natTypeResult struct {
	mapping   string
	filtering string
	external  string
}

func detectNATType(server string, timeout time.Duration) (natTypeResult, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	c, err := newSTUNConn(server)
	if err != nil {
		return natTypeResult{}, err
	}
	defer c.close()
	resp, err := c.roundTrip(stun.MustBuild(stun.TransactionID, stun.BindingRequest), c.remote, c.remote, timeout)
	if err != nil {
		return natTypeResult{}, fmt.Errorf("initial STUN binding: %w", err)
	}
	other := resp.other
	result := natTypeResult{mapping: "unknown", filtering: "unknown", external: resp.mapped.String()}
	if result.external == c.conn.LocalAddr().String() {
		result.mapping = "endpoint independent (no NAT)"
	}
	if other == nil {
		if result.mapping == "unknown" {
			result.mapping = "unknown (STUN server lacks OTHER-ADDRESS)"
		}
		return result, nil
	}
	if other.IP.Equal(c.remote.IP) || other.Port == c.remote.Port {
		return result, errors.New("STUN OTHER-ADDRESS must supply a different IPv4 address and port")
	}
	// Sending to the alternate endpoints first would open pinholes that
	// change the outcome of the filtering tests on this same UDP socket.
	result.filtering, err = detectFiltering(c, other, timeout)
	if result.mapping == "unknown" {
		var mapErr error
		result.mapping, mapErr = detectMapping(c, result.external, other, timeout)
		err = errors.Join(err, mapErr)
	}
	return result, err
}

type stunConn struct {
	conn   *net.UDPConn
	remote *net.UDPAddr
}

func newSTUNConn(server string) (*stunConn, error) {
	remote, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return nil, err
	}
	probe, err := net.DialUDP("udp4", nil, remote)
	if err != nil {
		return nil, fmt.Errorf("select STUN route: %w", err)
	}
	localIP := append(net.IP(nil), probe.LocalAddr().(*net.UDPAddr).IP...)
	if err := probe.Close(); err != nil {
		return nil, fmt.Errorf("close STUN route probe: %w", err)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localIP})
	if err != nil {
		return nil, err
	}
	return &stunConn{conn: conn, remote: remote}, nil
}

func (c *stunConn) close() {
	_ = c.conn.Close()
}

type stunBinding struct {
	mapped *net.UDPAddr
	other  *net.UDPAddr
}

var errNoBindingResponse = errors.New("no STUN binding response")

func (c *stunConn) roundTrip(msg *stun.Message, dst, expected *net.UDPAddr, timeout time.Duration) (*stunBinding, error) {
	deadline := time.Now().Add(timeout)
	if err := c.conn.SetWriteDeadline(deadline); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	for retry := 500 * time.Millisecond; ; retry = min(2*retry, 8*time.Second) {
		if _, err := c.conn.WriteToUDP(msg.Raw, dst); err != nil {
			return nil, fmt.Errorf("send STUN binding: %w", err)
		}
		wait := time.Now().Add(retry)
		if wait.After(deadline) {
			wait = deadline
		}
		if err := c.conn.SetReadDeadline(wait); err != nil {
			return nil, err
		}
		for {
			n, peer, err := c.conn.ReadFromUDP(buf)
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					if wait.Before(deadline) && time.Now().Before(deadline) {
						break
					}
					return nil, fmt.Errorf("%w: %w", errNoBindingResponse, err)
				}
				return nil, fmt.Errorf("receive STUN binding: %w", err)
			}
			fromExpected := peer.IP.Equal(expected.IP) && peer.Port == expected.Port
			fromServer := peer.IP.Equal(dst.IP) && peer.Port == dst.Port
			// A partial CHANGE-REQUEST implementation may change only one
			// coordinate. Its reply is evidence of a server error, not a timeout.
			if !(peer.IP.Equal(expected.IP) || peer.IP.Equal(dst.IP)) ||
				!(peer.Port == expected.Port || peer.Port == dst.Port) {
				continue
			}
			resp := &stun.Message{Raw: buf[:n]}
			if !stun.IsMessage(resp.Raw) || resp.Decode() != nil || resp.TransactionID != msg.TransactionID {
				continue
			}
			if resp.Type == stun.BindingError {
				if !fromServer && !fromExpected {
					continue
				}
				var code stun.ErrorCodeAttribute
				if err := code.GetFrom(resp); err != nil {
					return nil, fmt.Errorf("invalid STUN error response: %w", err)
				}
				return nil, fmt.Errorf("STUN server returned error %d", code.Code)
			}
			if resp.Type != stun.BindingSuccess {
				continue
			}
			if !fromExpected {
				return nil, errors.New("STUN server did not use the requested response address")
			}
			return stunAddrs(resp)
		}
	}
}

func detectMapping(c *stunConn, external string, other *net.UDPAddr, timeout time.Duration) (string, error) {
	otherSamePort := *other
	otherSamePort.Port = c.remote.Port
	query := func(addr *net.UDPAddr) (string, error) {
		resp, err := c.roundTrip(stun.MustBuild(stun.TransactionID, stun.BindingRequest), addr, addr, timeout)
		if err != nil {
			return "", fmt.Errorf("STUN mapping test at %s: %w", addr, err)
		}
		return resp.mapped.String(), nil
	}
	second, err := query(&otherSamePort)
	if err != nil {
		return "unknown", err
	}
	if second == external {
		return "endpoint independent", nil
	}
	third, err := query(other)
	if err != nil {
		return "unknown", err
	}
	if second == third {
		return "address dependent", nil
	}
	return "address and port dependent", nil
}

func detectFiltering(c *stunConn, other *net.UDPAddr, timeout time.Duration) (string, error) {
	req := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	req.Add(stun.AttrChangeRequest, []byte{0, 0, 0, 6})
	if _, err := c.roundTrip(req, c.remote, other, timeout); err == nil {
		return "endpoint independent", nil
	} else if !errors.Is(err, errNoBindingResponse) {
		return "unknown", fmt.Errorf("STUN filtering test (change IP and port): %w", err)
	}
	portOnly := *c.remote
	portOnly.Port = other.Port
	req = stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	req.Add(stun.AttrChangeRequest, []byte{0, 0, 0, 2})
	if _, err := c.roundTrip(req, c.remote, &portOnly, timeout); err == nil {
		return "address dependent", nil
	} else if !errors.Is(err, errNoBindingResponse) {
		return "unknown", fmt.Errorf("STUN filtering test (change port): %w", err)
	}
	return "address and port dependent", nil
}

func stunAddrs(msg *stun.Message) (*stunBinding, error) {
	mapped, err := stunaddr.IPv4(msg, stun.AttrXORMappedAddress)
	if err != nil {
		return nil, fmt.Errorf("STUN XOR-MAPPED-ADDRESS: %w", err)
	}
	other, err := stunaddr.IPv4(msg, stun.AttrOtherAddress)
	if err != nil && !errors.Is(err, stun.ErrAttributeNotFound) {
		return nil, fmt.Errorf("STUN OTHER-ADDRESS: %w", err)
	}
	return &stunBinding{mapped: mapped, other: other}, nil
}
