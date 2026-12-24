package cmd

import (
	"time"

	"github.com/spf13/cobra"
	svctun "goproxy/services/tun"
	"goproxy/utils"
)

func init() {
	rootCmd.AddCommand(tunCmd)
	f := tunCmd.Flags()
	f.StringP("name", "n", "", "TUN interface name (e.g. tun0, auto if empty)")
	f.StringP("inet4", "4", "198.18.0.1/30", "IPv4 address/prefix for TUN interface")
	f.StringP("inet6", "6", "", "IPv6 address/prefix for TUN interface (optional)")
	f.Uint32P("mtu", "", 9000, "TUN MTU")
	f.BoolP("auto-route", "A", false, "auto-install OS routing rules (requires root)")
	f.StringP("stack", "", "", "TCP/IP stack: gvisor|mixed|system (default: auto)")
	f.StringP("socks5", "P", "", "upstream SOCKS5 proxy [socks5://][user:pass@]host:port (empty = direct)")
	f.DurationP("udp-timeout", "", 60*time.Second, "UDP session idle timeout")
	f.BoolP("daemon", "D", false, "run as daemon")
	f.BoolP("forever", "f", false, "auto-restart")
	f.StringP("log-file", "L", "", "log file path")
	f.StringP("log", "", "", "log file path (alias for --log-file)")
	f.BoolP("debug", "", false, "debug logging")
	f.BoolP("warn", "", false, "only log warnings and errors")
	f.BoolP("nolog", "", false, "disable logging output")
}

var tunCmd = &cobra.Command{
	Use:   "tun",
	Short: "TUN transparent proxy (requires root/CAP_NET_ADMIN)",
	Args:  cobra.NoArgs,
	Long: `Creates a TUN network interface and routes all traffic through the proxy.

Requires root or CAP_NET_ADMIN privileges.

Example (forward all traffic through a local SOCKS5 proxy):
  sudo proxy tun --auto-route --socks5 127.0.0.1:1080`,
	RunE: func(cmd *cobra.Command, args []string) error {
		f := cmd.Flags()
		setupLogging(f)
		if mustBool(f, "daemon") {
			utils.Daemonize()
		}
		if mustBool(f, "forever") {
			utils.Forever(logPath(f))
		}

		cfg := svctun.Config{
			Name:         mustStr(f, "name"),
			Inet4Address: mustStr(f, "inet4"),
			Inet6Address: mustStr(f, "inet6"),
			Stack:        mustStr(f, "stack"),
			AutoRoute:    mustBool(f, "auto-route"),
			Socks5Proxy:  mustStr(f, "socks5"),
			UDPTimeout:   mustDuration(f, "udp-timeout"),
		}
		mtu, _ := f.GetUint32("mtu")
		cfg.MTU = mtu

		svc, err := svctun.New(cfg)
		if err != nil {
			return err
		}

		return runService(cmd.Context(), svc)
	},
}
