package cmd

import (
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"
	svcdns "goproxy/services/dns"
	"goproxy/utils"
)

func init() {
	rootCmd.AddCommand(dnsCmd)
	f := dnsCmd.Flags()
	f.StringSliceP("local", "p", []string{":53"}, "local DNS listen address(es) for TCP and UDP")
	f.StringArrayP("parent", "P", nil, "upstream DNS resolver or proxy address (repeatable)")
	proto := f.StringP("parent-service-type", "S", "http", "parent proxy protocol: http|socks|dns")
	f.StringVar(proto, "parent-proto", "http", "alias for --parent-service-type")
	f.StringP("parent-auth", "A", "", "parent proxy credentials user:pass")
	f.StringP("parent-type", "T", "tcp", "parent protocol: tcp|tls|kcp")
	f.StringSliceP("dns-address", "q", []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}, "DNS server(s), fastest response wins")
	f.Var(f.Lookup("dns-address").Value, "query", "alias for --dns-address")
	f.VarP(&durationValue{5 * time.Minute, time.Second}, "dns-ttl", "e", "positive answer idle lifetime in seconds (0 uses the answer TTL)")
	f.StringP("cache-file", "f", filepath.Join(filepath.Dir(os.Args[0]), "cache.dat"), "DNS cache file (empty disables persistence)")
	f.StringP("hosts", "", "", "hosts override file")
	forward := f.String("forward", "", "domain forward rules file")
	f.StringVar(forward, "resolve-rules", "", "alias for --forward")
	f.StringP("default", "", "proxy", "default resolver mode: proxy|direct|system")
	f.StringP("dns-interface", "", "", "network interface used for direct DNS queries")
	f.StringP("ip-allow", "", "", "IP allow file")
	f.StringP("ip-deny", "", "", "IP deny file")
	f.StringP("cert", "C", "proxy.crt", "TLS cert")
	f.StringP("key", "K", "proxy.key", "TLS key")
	addTLSCAFlag(f)
	f.VarP(&durationValue{15 * time.Second, time.Millisecond}, "timeout", "i", "query timeout (bare values are milliseconds)")
	f.String("encrypt-key", "", "fallback parent-side AES key")
	key := f.StringP("parent-key", "Z", "", "parent-side AES key")
	f.StringVar(key, "parent-encrypt", "", "alias for --parent-key")
	compress := f.BoolP("parent-compress", "M", false, "compress the parent connection")
	f.BoolVarP(compress, "compress", "c", false, "alias for --parent-compress")
	f.StringP("kcp-key", "", defaultKCPKey, "KCP key")
	addKCPTuningFlags(f)
	f.BoolP("daemon", "D", false, "daemon mode")
	f.Bool("forever", false, "auto-restart")
	f.StringP("log-file", "L", "", "log file")
	f.StringP("log", "", "", "log file path (alias for --log-file)")
	f.BoolP("debug", "", false, "debug")
	f.BoolP("warn", "", false, "only log warnings and errors")
	f.BoolP("nolog", "", false, "disable logging output")
}

var dnsCmd = &cobra.Command{
	Use:   "dns",
	Short: "Secure DNS proxy",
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
		certBytes, keyBytes, err := mustCertBytes(f)
		if err != nil {
			return err
		}
		caBytes, err := mustCABytes(f)
		if err != nil {
			return err
		}
		cfg := svcdns.Config{
			LocalAddrs:       mustStringSlice(f, "local"),
			ParentAddrs:      mustStringSlice(f, "parent"),
			ParentProto:      mustStr(f, "parent-service-type"),
			ParentAuth:       mustStr(f, "parent-auth"),
			ParentType:       mustStr(f, "parent-type"),
			CertFile:         mustStr(f, "cert"),
			KeyFile:          mustStr(f, "key"),
			CertBytes:        certBytes,
			KeyBytes:         keyBytes,
			CABytes:          caBytes,
			Timeout:          mustDuration(f, "timeout"),
			EncryptKey:       mustStr(f, "encrypt-key"),
			ParentEncryptKey: mustStr(f, "parent-key"),
			Compress:         mustBool(f, "parent-compress"),
			KCPKey:           mustStr(f, "kcp-key"),
			KCPConfig:        mustKCPConfig(f),
			QueryServers:     mustStringSlice(f, "dns-address"),
			CacheTTL:         mustDuration(f, "dns-ttl"),
			CacheFile:        mustStr(f, "cache-file"),
			HostsFile:        mustStr(f, "hosts"),
			ForwardFile:      mustStr(f, "forward"),
			DefaultMode:      mustStr(f, "default"),
			DNSInterface:     mustStr(f, "dns-interface"),
			IPAllowFile:      mustStr(f, "ip-allow"),
			IPDenyFile:       mustStr(f, "ip-deny"),
		}
		svc, err := svcdns.New(cfg)
		if err != nil {
			return err
		}
		return runService(cmd.Context(), svc)
	},
}
