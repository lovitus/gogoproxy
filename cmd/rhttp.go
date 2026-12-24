package cmd

import (
	"time"

	"github.com/spf13/cobra"
	svcrhttp "goproxy/services/rhttp"
	"goproxy/utils"
)

func init() {
	rootCmd.AddCommand(rhttpCmd)
	f := rhttpCmd.Flags()
	config := f.StringP("config", "c", "", "rhttp TOML config file")
	f.StringVar(config, "conf", "", "alias for --config")
	f.StringSliceP("local", "p", []string{":8080"}, "local listen address(es)")
	f.StringP("cert", "C", "", "TLS cert (enables HTTPS)")
	f.StringP("key", "K", "", "TLS key")
	f.StringArrayP("backend", "b", nil, "backend URL (repeatable)")
	durationMillisFlag(f, "timeout", 30*time.Second, "backend timeout")
	f.StringArrayP("rewrite", "", nil, "URL rewrite: src=dst (repeatable)")
	f.StringP("lb-method", "", "roundrobin", "load balancing: roundrobin|leastconn|leasttime|hash|weight|batch")
	f.StringP("lb-retrytime", "", "5s", "load-balance health-check interval; bare numbers are milliseconds")
	f.StringP("lb-timeout", "", "", "load-balance health-check timeout; bare numbers are milliseconds")
	f.BoolP("lb-hashtarget", "", false, "hash load balancing by request target")
	f.BoolP("lb-onlyha", "", false, "use high-availability failover mode")
	f.StringP("ip-allow", "", "", "IP allow file")
	f.StringP("ip-deny", "", "", "IP deny file")
	f.BoolP("daemon", "D", false, "daemon")
	f.BoolP("forever", "f", false, "auto-restart")
	f.StringP("log-file", "L", "", "log file")
	f.StringP("log", "", "", "log file path (alias for --log-file)")
	f.BoolP("debug", "", false, "debug")
	f.BoolP("warn", "", false, "only log warnings and errors")
	f.BoolP("nolog", "", false, "disable logging output")
}

var rhttpCmd = &cobra.Command{
	Use:   "rhttp",
	Short: "Reverse HTTP proxy",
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
		backends := mustStringSlice(f, "backend")
		rewrites := mustStringSlice(f, "rewrite")
		locals := mustStringSlice(f, "local")
		if mustStr(f, "config") != "" && !f.Changed("local") {
			locals = nil
		}
		certBytes, keyBytes, err := mustCertBytes(f)
		if err != nil {
			return err
		}
		lbRetry, err := parseDurationMillis(mustStr(f, "lb-retrytime"), 5*time.Second)
		if err != nil {
			return err
		}
		lbTimeout, err := parseDurationMillis(mustStr(f, "lb-timeout"), mustDuration(f, "timeout"))
		if err != nil {
			return err
		}
		cfg := svcrhttp.Config{
			ConfigFile:   mustStr(f, "config"),
			LocalAddrs:   locals,
			CertFile:     mustStr(f, "cert"),
			KeyFile:      mustStr(f, "key"),
			CertBytes:    certBytes,
			KeyBytes:     keyBytes,
			Backends:     backends,
			Timeout:      mustDuration(f, "timeout"),
			Rewrites:     rewrites,
			LBMethod:     mustStr(f, "lb-method"),
			LBRetryTime:  lbRetry,
			LBTimeout:    lbTimeout,
			LBHashTarget: mustBool(f, "lb-hashtarget"),
			LBOnlyHA:     mustBool(f, "lb-onlyha"),
			IPAllowFile:  mustStr(f, "ip-allow"),
			IPDenyFile:   mustStr(f, "ip-deny"),
		}
		svc, err := svcrhttp.New(cfg)
		if err != nil {
			return err
		}
		return runService(cmd.Context(), svc)
	},
}
