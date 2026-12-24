package cmd

import (
	"time"

	svcsps "goproxy/services/sps"
	"goproxy/utils"

	"github.com/spf13/cobra"
)

// Public factory settings in the v15.2 SPS CLI, also used for bare -S ss parents.
const (
	defaultSPSMethod = "aes-256-cfb"
	defaultSPSKey    = "sspassword"
)

func init() {
	rootCmd.AddCommand(spsCmd)
	f := spsCmd.Flags()
	f.BoolP("help", "", false, "help for sps")
	f.StringSliceP("local", "p", []string{":33080"}, "local listen address(es)")
	f.StringArrayP("local-bind-ips", "g", nil, localBindIPsHelp)
	f.StringP("local-type", "t", "tcp", "local transport: tcp|tcps|tls|kcp|ws|wss|h2|h2c|quic")
	f.StringP("cert", "C", "proxy.crt", "TLS cert")
	f.StringP("key", "K", "proxy.key", "TLS key")
	addTLSCAFlag(f)
	f.StringArrayP("parent", "P", nil, "parent address (repeatable)")
	f.StringP("parent-type", "T", "tcp", "parent transport: tcp|tcps|tls|kcp|ssh|ws|wss|h2|h2c|quic")
	f.BoolP("parent-tls-single", "", false, "use one-way TLS when dialing parent TLS transport")
	f.Bool("local-tls-single", false, "use server-only certificate authentication on TLS-based listeners")
	f.StringP("ssh-known-hosts", "", "", "SSH known_hosts file path for parent host key verification")
	f.StringP("ssh-host-key-sha256", "", "", "pinned OpenSSH SHA256 host key fingerprint for SSH parent")
	proto := f.StringP("parent-service-type", "S", "http", "parent proxy protocol: http|socks|ss")
	f.StringVar(proto, "parent-proto", "http", "alias for --parent-service-type")
	f.StringP("ss-method", "h", defaultSPSMethod, "local Shadowsocks method")
	f.StringP("ss-key", "j", defaultSPSKey, "local Shadowsocks password (factory default is public)")
	f.StringP("parent-ss-method", "H", defaultSPSMethod, "parent Shadowsocks method")
	f.StringP("parent-ss-key", "J", defaultSPSKey, "parent Shadowsocks password")
	f.StringArrayP("auth", "a", nil, "user:pass (repeatable)")
	f.StringP("auth-file", "F", "", "auth file")
	f.StringP("auth-url", "", "", "API auth URL")
	f.StringP("auth-proxy", "", "", "proxy for auth, control and traffic callbacks (same formats as --jumper)")
	f.BoolP("auth-nouser", "", false, "allow empty credentials while still calling auth API")
	durationSecondsFlag(f, "auth-cache", 0, "successful auth cache duration (bare values are seconds)")
	durationSecondsFlag(f, "auth-fail-cache", 0, "failed auth cache duration (bare values are seconds)")
	f.VarP(&durationValue{5 * time.Second, time.Millisecond}, "timeout", "i", "timeout (bare values are milliseconds)")
	f.IntP("http-header-buffer", "", 4096, "HTTP request header read buffer size in bytes")
	durationMillisFlag(f, "http-header-timeout", 0, "HTTP request header read timeout (0 inherits --timeout)")
	f.BoolP("disable-proxy-host", "", false, "do not add Proxy-Host header when forwarding HTTP requests to an HTTP parent")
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
	addOutboundDNSFlags(f)
	addProxyStreamFlags(f)
	f.StringP("parent-auth", "A", "", "parent proxy credentials user:pass")
	f.StringP("kcp-key", "", defaultKCPKey, "KCP key")
	addKCPTuningFlags(f)
	addWSCipherFlags(f, "local", "parent")
	addTCPSFlags(f, false)
	f.StringP("ip-allow", "", "", "IP allow file")
	f.StringP("ip-deny", "", "", "IP deny file")
	f.StringP("ip-limit", "", "", "IP policy file: ip:conns:rate:upstream")
	f.StringP("stop", "", "", "domain deny-list file")
	f.StringP("only", "", "", "domain allow-list file")
	f.StringP("stop-port", "", "", "port deny-list file")
	rewrite := f.String("rewrite", "", "target rewrite rules file")
	f.StringVar(rewrite, "rewriter-rules", "", "alias for --rewrite")
	f.BoolP("ssudp", "", false, "enable Shadowsocks UDP on the TCP listen port")
	f.StringP("ssudp-addr", "", "", "custom listen address(es) for Shadowsocks UDP (default: TCP listen ports)")
	f.BoolP("udp", "", false, "enable SOCKS5 UDP ASSOCIATE")
	addUDPPortFlag(f)
	f.BoolP("udp-compat", "", false, "SOCKS5 UDP compatibility mode for non-RFC clients")
	durationSecondsFlag(f, "udp-gc", 2*time.Minute, "SOCKS5 UDP idle timeout after outstanding datagrams finish (bare values are seconds)")
	f.BoolP("udp-port-cache", "", false, "reuse upstream SOCKS5 UDP associations per client flow")
	f.StringP("udp-key-rule", "", "src", "UDP association cache key rule: src|src-local")
	f.BoolP("redir", "", false, "transparent proxy mode using Linux SO_ORIGINAL_DST")
	f.BoolP("sniff-domain", "", false, "sniff HTTP Host or TLS SNI for traffic reporting")
	f.BoolP("luminati", "", false, "unsupported Luminati/Bright Data vendor mode; returns an error")
	f.BoolP("disable-http", "", false, "disable HTTP protocol")
	f.BoolP("disable-socks", "", false, "disable SOCKS5 protocol")
	f.BoolP("disable-ss", "", false, "disable Shadowsocks protocol")
	f.BoolP("bind-listen", "", false, "bind outbound connection to the listener IP when possible")
	f.StringArrayP("bind-ip", "", nil, "bind outbound IP rule ip:listen_port or ip:* (repeatable)")
	durationSecondsFlag(f, "bind-refresh", 5*time.Second, "local interface refresh interval (bare values are seconds)")
	f.StringP("jumper", "", "", udpJumperHelp)
	f.StringP("geoip", "", "", "MaxMind MMDB file for GeoIP routing")
	f.StringP("geosite", "", "", "GeoSite domain list file for routing")
	f.StringP("geo-country", "", "", "ISO country code: route matching destinations via parent (e.g. CN)")
	f.StringP("hosts", "", "", "host overrides (ip@domain,... or hosts file, supports file://, base64://, str://)")
	f.BoolP("daemon", "D", false, "daemon mode")
	f.BoolP("forever", "f", false, "auto-restart")
	f.StringP("log-file", "L", "", "log file")
	f.StringP("log", "", "", "log file path (alias for --log-file)")
	f.BoolP("debug", "", false, "debug")
	f.BoolP("warn", "", false, "only log warnings and errors")
	f.BoolP("nolog", "", false, "disable logging output")
}

var spsCmd = &cobra.Command{
	PreRunE: validateTCPSFlags,
	Use:     "sps",
	Short:   "SPS protocol converter (HTTP+SOCKS5 → any upstream)",
	Args:    cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		f := cmd.Flags()
		if mustBool(f, "help") {
			return cmd.Help()
		}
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
		timeout := mustDuration(f, "timeout")
		lbRetryTime, err := mustDurationMillis(f, "lb-retrytime", 5*time.Second)
		if err != nil {
			return err
		}
		lbTimeout, err := mustDurationMillis(f, "lb-timeout", timeout)
		if err != nil {
			return err
		}
		udpPort, udpFixed := mustUDPPort(f)
		httpHeaderTimeout := mustDuration(f, "http-header-timeout")
		cfg := svcsps.Config{
			LocalAddrs:        locals,
			LocalBindIPs:      mustStringSlice(f, "local-bind-ips"),
			LocalType:         mustStr(f, "local-type"),
			LocalTLSSingle:    mustBool(f, "local-tls-single"),
			LocalWS:           wsCipherFlags(f, "local"),
			ParentWS:          wsCipherFlags(f, "parent"),
			LocalTCPS:         tcpsCipherFlags(f, "local"),
			ParentTCPS:        tcpsCipherFlags(f, "parent"),
			CertFile:          mustStr(f, "cert"),
			KeyFile:           mustStr(f, "key"),
			CertBytes:         certBytes,
			KeyBytes:          keyBytes,
			CABytes:           caBytes,
			ParentAddrs:       mustStringSlice(f, "parent"),
			ParentType:        mustStr(f, "parent-type"),
			ParentProto:       mustStr(f, "parent-proto"),
			ParentTLSSingle:   mustBool(f, "parent-tls-single"),
			SSHKnownHosts:     mustStr(f, "ssh-known-hosts"),
			SSHHostKeySHA256:  mustStr(f, "ssh-host-key-sha256"),
			SSMethod:          mustStr(f, "ss-method"),
			SSKey:             mustStr(f, "ss-key"),
			ParentSSMethod:    mustStr(f, "parent-ss-method"),
			ParentSSKey:       mustStr(f, "parent-ss-key"),
			AuthPairs:         mustStringSlice(f, "auth"),
			AuthFile:          mustStr(f, "auth-file"),
			AuthURL:           mustStr(f, "auth-url"),
			AuthProxy:         mustStr(f, "auth-proxy"),
			AuthNoUser:        mustBool(f, "auth-nouser"),
			AuthCache:         mustDuration(f, "auth-cache"),
			AuthFailCache:     mustDuration(f, "auth-fail-cache"),
			Timeout:           timeout,
			HTTPHeaderBuffer:  mustInt(f, "http-header-buffer"),
			HTTPHeaderTimeout: httpHeaderTimeout,
			DisableProxyHost:  mustBool(f, "disable-proxy-host"),
			MaxConns:          mustInt64(f, "max-conns"),
			MaxConnsRate:      mustInt64(f, "max-conns-rate"),
			RateLimit:         rateLimit,
			TrafficURL:        mustStr(f, "traffic-url"),
			TrafficMode:       mustStr(f, "traffic-mode"),
			TrafficInterval:   mustDuration(f, "traffic-interval"),
			FastGlobal:        mustBool(f, "fast-global"),
			ControlURL:        mustStr(f, "control-url"),
			ControlSleep:      mustDuration(f, "control-sleep"),
			ControlGzip:       mustBool(f, "control-gzip"),
			DNSAddresses:      mustStringSlice(f, "dns-address"),
			DNSTTL:            mustDuration(f, "dns-ttl"),
			DNSInterface:      mustStr(f, "dns-interface"),
			HostsFile:         mustStr(f, "hosts"),
			LBMethod:          mustStr(f, "lb-method"),
			LBTimeout:         lbTimeout,
			LBRetryTime:       lbRetryTime,
			LBHashTarget:      mustBool(f, "lb-hashtarget"),
			LBOnlyHA:          mustBool(f, "lb-onlyha"),
			EncryptKey:        mustStr(f, "encrypt-key"),
			Compress:          mustBool(f, "compress"),
			LocalEncryptKey:   mustStr(f, "local-encrypt"),
			ParentEncryptKey:  mustStr(f, "parent-encrypt"),
			LocalCompress:     mustBool(f, "local-compress"),
			ParentCompress:    mustBool(f, "parent-compress"),
			ParentAuth:        mustStr(f, "parent-auth"),
			KCPKey:            mustStr(f, "kcp-key"),
			KCPConfig:         mustKCPConfig(f),
			IPAllowFile:       mustStr(f, "ip-allow"),
			IPDenyFile:        mustStr(f, "ip-deny"),
			IPLimitFile:       mustStr(f, "ip-limit"),
			StopFile:          mustStr(f, "stop"),
			OnlyFile:          mustStr(f, "only"),
			StopPortFile:      mustStr(f, "stop-port"),
			RewriteFile:       mustStr(f, "rewrite"),
			UDPEnabled:        mustBool(f, "udp") || udpFixed,
			UDPFixed:          udpFixed,
			UDPPort:           udpPort,
			SSUDPEnabled:      mustBool(f, "ssudp"),
			SSUDPAddr:         mustStr(f, "ssudp-addr"),
			UDPCompat:         mustBool(f, "udp-compat"),
			UDPIdle:           mustDuration(f, "udp-gc"),
			UDPPortCache:      mustBool(f, "udp-port-cache"),
			UDPKeyRule:        mustStr(f, "udp-key-rule"),
			Redir:             mustBool(f, "redir"),
			SniffDomain:       mustBool(f, "sniff-domain"),
			Luminati:          mustBool(f, "luminati"),
			DisableHTTP:       mustBool(f, "disable-http"),
			DisableSocks:      mustBool(f, "disable-socks"),
			DisableSS:         mustBool(f, "disable-ss"),
			BindListen:        mustBool(f, "bind-listen"),
			BindIPs:           mustStringSlice(f, "bind-ip"),
			BindRefresh:       mustDuration(f, "bind-refresh"),
			Jumper:            mustStr(f, "jumper"),
			GeoIPFile:         mustStr(f, "geoip"),
			GeoSiteFile:       mustStr(f, "geosite"),
			GeoCountry:        mustStr(f, "geo-country"),
		}
		svc, err := svcsps.New(cfg)
		if err != nil {
			return err
		}
		return runService(cmd.Context(), svc)
	},
}
