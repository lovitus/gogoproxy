package cmd

import (
	"time"

	"github.com/spf13/cobra"
	svcudp "goproxy/services/udp"
	"goproxy/utils"
)

func init() {
	rootCmd.AddCommand(udpCmd)
	f := udpCmd.Flags()
	f.StringSliceP("local", "p", []string{":33080"}, "local UDP listen address(es)")
	f.StringArrayP("parent", "P", nil, "parent address (repeatable)")
	f.StringP("parent-type", "T", "udp", "parent protocol: tcp|tls|udp|kcp")
	f.StringP("cert", "C", "proxy.crt", "TLS certificate file")
	f.StringP("key", "K", "proxy.key", "TLS key file")
	addTLSCAFlag(f)
	f.VarP(&durationValue{10 * time.Second, time.Millisecond}, "timeout", "t", "dial timeout (bare values are milliseconds)")
	f.VarP(&durationValue{60 * time.Second, time.Second}, "gc-interval", "i", "UDP flow idle GC interval (bare values are seconds)")
	f.VarP(&durationValue{5 * time.Second, time.Second}, "check-parent-interval", "I", "check parent health every interval seconds, 0 disables checks")
	f.StringP("rate-limit", "r", "0", "per-client packet flow rate limit bytes/sec, supports K/M/G suffix (0=unlimited)")
	f.StringP("limit", "l", "", "alias for --rate-limit")
	f.StringP("ip-rate", "", "0", "total byte/sec limit per client IP, supports K/M/G suffix (0=unlimited)")
	f.StringP("port-rate", "", "0", "total byte/sec limit per listen port, supports K/M/G suffix (0=unlimited)")
	f.StringP("traffic-url", "", "", "traffic report callback URL")
	f.StringP("traffic-mode", "", "normal", "traffic report mode: normal|fast")
	durationSecondsFlag(f, "traffic-interval", 5*time.Second, "fast traffic report interval (bare values are seconds)")
	f.BoolP("fast-global", "", false, "use one global batch reporter for fast traffic mode")
	f.StringP("encrypt-key", "e", "", "AES encrypt key")
	f.BoolP("compress", "c", false, "compress traffic")
	f.StringP("kcp-key", "", defaultKCPKey, "KCP key")
	addKCPTuningFlags(f)
	f.StringP("ip-allow", "", "", "IP allow-list file")
	f.StringP("ip-deny", "", "", "IP deny-list file")
	f.BoolP("lock-port", "", false, "always use parent port instead of mirroring local listen port")
	f.BoolP("bind-listen", "B", false, "bind outbound UDP socket to the listener IP when possible")
	f.StringArrayP("bind-ip", "", nil, "bind outbound IP rule ip:listen_port or ip:* (repeatable)")
	durationSecondsFlag(f, "bind-refresh", 5*time.Second, "local interface refresh interval (bare values are seconds)")
	f.BoolP("daemon", "D", false, "run as daemon")
	f.BoolP("forever", "f", false, "auto-restart")
	f.StringP("log-file", "L", "", "log file")
	f.StringP("log", "", "", "log file path (alias for --log-file)")
	f.BoolP("debug", "", false, "debug logging")
	f.BoolP("warn", "", false, "only log warnings and errors")
	f.BoolP("nolog", "", false, "disable logging output")
}

var udpCmd = &cobra.Command{
	Use:   "udp",
	Short: "UDP port forwarding proxy",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		f := cmd.Flags()
		setupLogging(f)
		if mustBool(f, "daemon") {
			utils.Daemonize()
		}
		if mustBool(f, "forever") {
			utils.Forever(logPath(f))
		}
		locals, err := mustExpandedAddrs(f, "local")
		if err != nil {
			return err
		}
		certBytes, keyBytes, err := mustCertBytes(f)
		if err != nil {
			return err
		}
		caBytes, err := mustCABytes(f)
		if err != nil {
			return err
		}
		rateLimit, err := mustByteRateAlias(f, "rate-limit", "limit")
		if err != nil {
			return err
		}
		ipRate, err := mustByteRate(f, "ip-rate")
		if err != nil {
			return err
		}
		portRate, err := mustByteRate(f, "port-rate")
		if err != nil {
			return err
		}
		var lbRetryTime time.Duration
		var lbDisableHealthCheck bool
		if f.Changed("check-parent-interval") {
			if interval := mustDuration(f, "check-parent-interval"); interval == 0 {
				lbDisableHealthCheck = true
			} else {
				lbRetryTime = interval
			}
		}
		cfg := svcudp.Config{
			LocalAddrs:           locals,
			ParentAddrs:          mustStringSlice(f, "parent"),
			ParentType:           mustStr(f, "parent-type"),
			CertFile:             mustStr(f, "cert"),
			KeyFile:              mustStr(f, "key"),
			CertBytes:            certBytes,
			KeyBytes:             keyBytes,
			CABytes:              caBytes,
			Timeout:              mustDuration(f, "timeout"),
			GCInterval:           mustDuration(f, "gc-interval"),
			LBRetryTime:          lbRetryTime,
			LBDisableHealthCheck: lbDisableHealthCheck,
			RateLimit:            rateLimit,
			IPRate:               ipRate,
			PortRate:             portRate,
			TrafficURL:           mustStr(f, "traffic-url"),
			TrafficMode:          mustStr(f, "traffic-mode"),
			TrafficInterval:      mustDuration(f, "traffic-interval"),
			FastGlobal:           mustBool(f, "fast-global"),
			EncryptKey:           mustStr(f, "encrypt-key"),
			Compress:             mustBool(f, "compress"),
			KCPKey:               mustStr(f, "kcp-key"),
			KCPConfig:            mustKCPConfig(f),
			IPAllowFile:          mustStr(f, "ip-allow"),
			IPDenyFile:           mustStr(f, "ip-deny"),
			LockPort:             mustBool(f, "lock-port"),
			BindListen:           mustBool(f, "bind-listen"),
			BindIPs:              mustStringSlice(f, "bind-ip"),
			BindRefresh:          mustDuration(f, "bind-refresh"),
		}
		svc, err := svcudp.New(cfg)
		if err != nil {
			return err
		}
		return runService(cmd.Context(), svc)
	},
}
