package cmd

import (
	"errors"
	"os"
	"strings"
	"time"

	svchttp "goproxy/services/http"
	"goproxy/utils"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func init() {
	rootCmd.AddCommand(httpCmd)

	f := httpCmd.Flags()
	f.StringSliceP("local", "p", []string{":33080"}, "local listen address(es)")
	f.StringP("local-type", "t", "tcp", "local transport: tcp|tcps|tls|kcp|ws|wss|h2|h2c|quic")
	f.StringP("cert", "C", "proxy.crt", "TLS certificate file")
	f.StringP("key", "K", "proxy.key", "TLS key file")
	addTLSCAFlag(f)
	f.StringArrayP("parent", "P", nil, "parent proxy address (repeatable)")
	f.StringP("parent-type", "T", "", "parent transport (required with -P or --jumper): tcp|tcps|tls|kcp|ssh|ws|wss|h2|h2c|quic")
	f.BoolP("parent-tls-single", "", false, "use one-way TLS when dialing parent TLS transport")
	f.Bool("local-tls-single", false, "use server-only certificate authentication on TLS-based listeners")
	f.BoolP("always", "", false, "always use parent proxy")
	f.StringP("intelligent", "", "parent", "routing mode for unknown targets: intelligent|direct|parent")
	f.StringP("blocked", "b", "blocked.txt", "parent routing list (also looks for blocked when omitted)")
	f.StringP("direct", "d", "direct.txt", "direct routing list (also looks for direct when omitted)")
	f.StringP("stop", "", "", "domain deny-list file")
	f.StringP("only", "", "", "domain allow-list file")
	f.StringP("stop-port", "", "", "port deny-list file")
	// -g is the v15.2 HTTP gateway flag. Keep local-bind-ips available as a
	// long-only compatibility extension because the upstream manual assigns -g
	// to gateway addresses.
	f.StringArray("local-bind-ips", nil, localBindIPsHelp)
	f.StringP("gateway", "g", "", "public gateway host(s) that bypass parents on non-listening ports")
	f.StringArrayP("auth", "a", nil, "basic auth user:pass (repeatable)")
	f.StringP("auth-file", "F", "", "auth file, one user:pass per line")
	f.StringP("auth-url", "", "", "API auth URL")
	f.StringP("auth-proxy", "", "", "proxy for auth, control and traffic callbacks (same formats as --jumper)")
	f.BoolP("auth-nouser", "", false, "allow empty credentials while still calling auth API")
	durationSecondsFlag(f, "auth-cache", 0, "successful auth cache duration (bare values are seconds)")
	durationSecondsFlag(f, "auth-fail-cache", 0, "failed auth cache duration (bare values are seconds)")
	f.Int64P("max-conns", "", 0, "service-wide concurrent connection limit for requests without a user or IP quota (0=unlimited)")
	f.Int64P("max-conns-rate", "", 20, "max accepted connections per second (0=unlimited)")
	f.StringP("rate-limit", "r", "0", "per-conn rate limit bytes/sec, supports K/M/G suffix (0=unlimited)")
	f.StringP("limit", "l", "", "alias for --rate-limit")
	f.StringP("traffic-url", "", "", "traffic report callback URL")
	f.StringP("traffic-mode", "", "normal", "traffic report mode: normal|fast")
	durationSecondsFlag(f, "traffic-interval", 5*time.Second, "fast traffic report interval (bare values are seconds)")
	f.BoolP("fast-global", "", false, "use one global batch reporter for fast traffic mode")
	f.StringP("control-url", "", "", "control callback URL")
	durationSecondsFlag(f, "control-sleep", 30*time.Second, "control callback interval (bare values are seconds)")
	f.BoolP("control-gzip", "", false, "gzip control callback POST body")
	f.StringP("lb-method", "", "roundrobin", "load balance: roundrobin|leastconn|leasttime|hash|weight|batch")
	f.StringP("lb-retrytime", "", "5s", "load-balance health-check interval; bare numbers are milliseconds")
	f.StringP("lb-timeout", "", "", "load-balance health-check timeout; bare numbers are milliseconds (default: --timeout)")
	f.BoolP("lb-hashtarget", "", false, "hash load balancing by target address")
	f.BoolP("lb-onlyha", "", false, "only use high-availability failover mode")
	f.VarP(&durationValue{5 * time.Second, time.Second}, "check-parent-interval", "I", "check parent health every interval seconds, 0 disables checks")
	durationMillisFlag(f, "timeout", 5*time.Second, "dial timeout")
	f.IntP("http-header-buffer", "", 4096, "HTTP request header read buffer size in bytes")
	durationMillisFlag(f, "http-header-timeout", 0, "HTTP request header read timeout (0 inherits --timeout)")
	f.BoolP("disable-proxy-host", "", false, "do not add Proxy-Host header when forwarding HTTP requests to an HTTP parent")
	durationMillisFlag(f, "http-timeout", 3*time.Second, "direct reachability probe timeout")
	durationSecondsFlag(f, "interval", 10*time.Second, "direct reachability probe interval (bare values are seconds)")
	addOutboundDNSFlags(f)
	addProxyStreamFlags(f)
	f.StringP("parent-auth", "", "", "parent proxy credentials user:pass")
	f.StringP("kcp-key", "", defaultKCPKey, "KCP encryption key")
	addKCPTuningFlags(f)
	addWSCipherFlags(f, "local", "parent")
	addTCPSFlags(f, false)
	f.StringP("ip-allow", "", "", "IP allow-list file")
	f.StringP("ip-deny", "", "", "IP deny-list file")
	f.StringP("ip-limit", "", "", "IP policy file: ip:conns:rate:upstream")
	f.BoolP("daemon", "D", false, "run as daemon")
	f.BoolP("forever", "f", false, "auto-restart on crash")
	f.StringP("log-file", "L", "", "log file path")
	f.StringP("log", "", "", "log file path (alias for --log-file)")
	f.BoolP("debug", "", false, "enable debug logging")
	f.BoolP("warn", "", false, "only log warnings and errors")
	f.BoolP("nolog", "", false, "disable logging output")
	f.StringP("ssh-user", "u", "", "SSH username")
	sshPass := f.StringP("ssh-pass", "A", "", "SSH password")
	f.StringVar(sshPass, "ssh-password", "", "SSH password")
	f.StringP("ssh-key", "S", "", "SSH private key file")
	f.StringP("ssh-keysalt", "s", "", "SSH private key passphrase")
	f.StringP("ssh-known-hosts", "", "", "SSH known_hosts file path for parent host key verification")
	f.StringP("ssh-host-key-sha256", "", "", "pinned OpenSSH SHA256 host key fingerprint for SSH parent")
	f.BoolP("bind-listen", "", false, "bind outbound connection to the listener IP when possible")
	f.StringArrayP("bind-ip", "", nil, "bind outbound IP rule ip:listen_port or ip:* (repeatable)")
	durationSecondsFlag(f, "bind-refresh", 5*time.Second, "local interface refresh interval (bare values are seconds)")
	f.StringP("jumper", "J", "", "proxy for tcp, tls, ws or wss parents (http://, https://, socks5://, socks5s://, ss://)")
	f.StringP("geoip", "", "", "MaxMind MMDB file for GeoIP routing")
	f.StringP("geosite", "", "", "GeoSite domain list file for routing")
	f.StringP("geo-country", "", "", "ISO country code: route matching destinations via parent (e.g. CN)")
	f.StringP("hosts", "", "", "host overrides (ip@domain,... or hosts file, supports file://, base64://, str://)")
}

var httpCmd = &cobra.Command{
	PreRunE: validateTCPSFlags,
	Use:     "http",
	Short:   "HTTP/HTTPS proxy",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		f := cmd.Flags()
		parents := mustStringSlice(f, "parent")
		if len(parents) == 1 && parents[0] == "" {
			parents = nil
		}
		parentType := mustStr(f, "parent-type")
		if len(parents) != 0 && parentType == "" {
			allSchemed := true
			for _, p := range parents {
				if !strings.Contains(p, "://") {
					allSchemed = false
					break
				}
			}
			if allSchemed {
				parentType = "tcp"
			} else {
				return errors.New("parent type unkown,use -T <tls|tcp|ssh|kcp|ws|wss|tcps>")
			}
		}
		if mustStr(f, "jumper") != "" {
			switch parentType {
			case "tls", "tcp", "ws", "wss":
			default:
				return errors.New("jumper only worked of -T with tls | tcp | ws | wss")
			}
		}

		daemon, _ := f.GetBool("daemon")
		forever, _ := f.GetBool("forever")

		setupLogging(f)
		if daemon {
			utils.Daemonize()
		}
		if forever {
			utils.Forever(logPath(f))
		}

		locals, _ := f.GetStringSlice("local")
		locals, err := utils.ExpandAddrSpecs(locals)
		if err != nil {
			return err
		}
		authPairs := mustStringSlice(f, "auth")
		timeout, _ := f.GetDuration("timeout")
		maxConns, _ := f.GetInt64("max-conns")
		rateLimit, err := mustByteRateAlias(f, "rate-limit", "limit")
		if err != nil {
			return err
		}
		lbMethod, _ := f.GetString("lb-method")
		lbRetryTime, err := mustDurationMillis(f, "lb-retrytime", 5*time.Second)
		if err != nil {
			return err
		}
		lbTimeout, err := mustDurationMillis(f, "lb-timeout", timeout)
		if err != nil {
			return err
		}
		lbDisableHealthCheck := false
		if f.Changed("check-parent-interval") {
			checkInterval := mustDuration(f, "check-parent-interval")
			if checkInterval == 0 {
				lbDisableHealthCheck = true
			} else if !f.Changed("lb-retrytime") {
				lbRetryTime = checkInterval
			}
		}
		httpHeaderTimeout := mustDuration(f, "http-header-timeout")
		certBytes, keyBytes, err := mustCertBytes(f)
		if err != nil {
			return err
		}
		caBytes, err := mustCABytes(f)
		if err != nil {
			return err
		}

		cfg := svchttp.Config{
			LocalAddrs:           locals,
			LocalType:            mustStr(f, "local-type"),
			LocalTLSSingle:       mustBool(f, "local-tls-single"),
			LocalWS:              wsCipherFlags(f, "local"),
			ParentWS:             wsCipherFlags(f, "parent"),
			LocalTCPS:            tcpsCipherFlags(f, "local"),
			ParentTCPS:           tcpsCipherFlags(f, "parent"),
			CertFile:             mustStr(f, "cert"),
			KeyFile:              mustStr(f, "key"),
			CertBytes:            certBytes,
			KeyBytes:             keyBytes,
			CABytes:              caBytes,
			ParentAddrs:          parents,
			ParentType:           parentType,
			ParentTLSSingle:      mustBool(f, "parent-tls-single"),
			Always:               mustBool(f, "always"),
			Intelligent:          mustStr(f, "intelligent"),
			ProbeInterval:        mustDuration(f, "interval"),
			ProbeTimeout:         mustDuration(f, "http-timeout"),
			BlockedFile:          httpRoutingList(f, "blocked"),
			DirectFile:           httpRoutingList(f, "direct"),
			StopFile:             mustStr(f, "stop"),
			OnlyFile:             mustStr(f, "only"),
			StopPortFile:         mustStr(f, "stop-port"),
			LocalBindIPs:         mustStringSlice(f, "local-bind-ips"),
			GatewayIP:            mustStr(f, "gateway"),
			AuthFile:             mustStr(f, "auth-file"),
			AuthPairs:            authPairs,
			AuthURL:              mustStr(f, "auth-url"),
			AuthProxy:            mustStr(f, "auth-proxy"),
			AuthNoUser:           mustBool(f, "auth-nouser"),
			AuthCache:            mustDuration(f, "auth-cache"),
			AuthFailCache:        mustDuration(f, "auth-fail-cache"),
			MaxConns:             maxConns,
			MaxConnsRate:         mustInt64(f, "max-conns-rate"),
			RateLimit:            rateLimit,
			LBMethod:             lbMethod,
			LBTimeout:            lbTimeout,
			LBRetryTime:          lbRetryTime,
			LBHashTarget:         mustBool(f, "lb-hashtarget"),
			LBOnlyHA:             mustBool(f, "lb-onlyha"),
			LBDisableHealthCheck: lbDisableHealthCheck,
			EncryptKey:           mustStr(f, "encrypt-key"),
			Compress:             mustBool(f, "compress"),
			LocalEncryptKey:      mustStr(f, "local-encrypt"),
			ParentEncryptKey:     mustStr(f, "parent-encrypt"),
			LocalCompress:        mustBool(f, "local-compress"),
			ParentCompress:       mustBool(f, "parent-compress"),
			ParentAuth:           mustStr(f, "parent-auth"),
			KCPKey:               mustStr(f, "kcp-key"),
			KCPConfig:            mustKCPConfig(f),
			IPAllowFile:          mustStr(f, "ip-allow"),
			IPDenyFile:           mustStr(f, "ip-deny"),
			IPLimitFile:          mustStr(f, "ip-limit"),
			Timeout:              timeout,
			HTTPHeaderBuffer:     mustInt(f, "http-header-buffer"),
			HTTPHeaderTimeout:    httpHeaderTimeout,
			DisableProxyHost:     mustBool(f, "disable-proxy-host"),
			DNSAddresses:         mustStringSlice(f, "dns-address"),
			DNSTTL:               mustDuration(f, "dns-ttl"),
			DNSInterface:         mustStr(f, "dns-interface"),
			HostsFile:            mustStr(f, "hosts"),
			TrafficURL:           mustStr(f, "traffic-url"),
			TrafficMode:          mustStr(f, "traffic-mode"),
			TrafficInterval:      mustDuration(f, "traffic-interval"),
			FastGlobal:           mustBool(f, "fast-global"),
			ControlURL:           mustStr(f, "control-url"),
			ControlSleep:         mustDuration(f, "control-sleep"),
			ControlGzip:          mustBool(f, "control-gzip"),
			SSHUser:              mustStr(f, "ssh-user"),
			SSHPass:              mustStr(f, "ssh-pass"),
			SSHKey:               mustStr(f, "ssh-key"),
			SSHKeyPassphrase:     mustStr(f, "ssh-keysalt"),
			SSHKnownHosts:        mustStr(f, "ssh-known-hosts"),
			SSHHostKeySHA256:     mustStr(f, "ssh-host-key-sha256"),
			BindListen:           mustBool(f, "bind-listen"),
			BindIPs:              mustStringSlice(f, "bind-ip"),
			BindRefresh:          mustDuration(f, "bind-refresh"),
			Jumper:               mustStr(f, "jumper"),
			GeoIPFile:            mustStr(f, "geoip"),
			GeoSiteFile:          mustStr(f, "geosite"),
			GeoCountry:           mustStr(f, "geo-country"),
		}

		svc, err := svchttp.New(cfg)
		if err != nil {
			return err
		}
		return runService(cmd.Context(), svc)
	},
}

func httpRoutingList(f *pflag.FlagSet, name string) string {
	ref := mustStr(f, name)
	if f.Changed(name) {
		return ref
	}
	// Old installs use .txt files. The v15.2 archive uses extensionless
	// names. Only an absent implicit file is optional.
	for _, path := range []string{ref, name} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			return path
		}
	}
	return ""
}
