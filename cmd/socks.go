package cmd

import (
	"time"

	svcs5 "goproxy/services/socks5"
	"goproxy/utils"

	"github.com/spf13/cobra"
)

func init() {
	rootCmd.AddCommand(socksCmd)
	f := socksCmd.Flags()
	f.StringSliceP("local", "p", []string{":33080"}, "local listen address(es)")
	f.StringP("local-type", "t", "tcp", "local protocol: tcp|tcps|tls|kcp|ws|wss")
	f.StringP("cert", "C", "proxy.crt", "TLS cert")
	f.StringP("key", "K", "proxy.key", "TLS key")
	addTLSCAFlag(f)
	f.StringArrayP("parent", "P", nil, "parent SOCKS5 address (repeatable)")
	f.StringP("parent-type", "T", "tcp", "parent protocol: tcp|tcps|tls|kcp|ssh|ws|wss")
	f.BoolP("parent-tls-single", "", false, "use one-way TLS when dialing parent TLS transport")
	f.Bool("local-tls-single", false, "use server-only certificate authentication on TLS-based listeners")
	f.StringP("ssh-user", "u", "", "SSH user")
	sshPass := f.StringP("ssh-pass", "D", "", "SSH password")
	f.StringVar(sshPass, "ssh-password", "", "SSH password")
	f.StringP("ssh-key", "S", "", "SSH private key file")
	f.StringP("ssh-keysalt", "s", "", "SSH private key passphrase")
	f.StringP("ssh-known-hosts", "", "", "SSH known_hosts file path for parent host key verification")
	f.StringP("ssh-host-key-sha256", "", "", "pinned OpenSSH SHA256 host key fingerprint for SSH parent")
	f.StringArrayP("auth", "a", nil, "user:pass auth (repeatable)")
	f.StringP("auth-file", "F", "", "auth file")
	f.StringP("auth-url", "", "", "API auth URL")
	f.StringP("auth-proxy", "", "", "proxy for auth, control and traffic callbacks (same formats as --jumper)")
	f.BoolP("auth-nouser", "", false, "allow anonymous clients and use offered username/password for configured credential checks")
	durationSecondsFlag(f, "auth-cache", 0, "successful auth cache duration (bare values are seconds)")
	durationSecondsFlag(f, "auth-fail-cache", 0, "failed auth cache duration (bare values are seconds)")
	durationMillisFlag(f, "timeout", 5*time.Second, "dial timeout")
	durationSecondsFlag(f, "interval", 10*time.Second, "direct reachability probe interval (bare values are seconds)")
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
	f.StringP("blocked", "b", "", "blocked domain list file (use parent)")
	f.StringP("direct", "d", "", "direct domain list file (bypass parent)")
	f.BoolP("always", "", false, "always use parent proxy")
	f.StringArrayP("local-bind-ips", "g", nil, localBindIPsHelp)
	f.StringP("intelligent", "", "parent", "routing mode for unknown targets: intelligent|direct|parent")
	f.StringP("geoip", "", "", "MaxMind MMDB file for GeoIP routing")
	f.StringP("geosite", "", "", "GeoSite domain list file for routing")
	f.StringP("geo-country", "", "", "ISO country code: route matching destinations via parent (e.g. CN)")
	f.StringP("hosts", "", "", "host overrides (ip@domain,... or hosts file, supports file://, base64://, str://)")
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
	f.BoolP("udp", "", false, "enable UDP ASSOCIATE")
	addUDPPortFlag(f)
	f.BoolP("udp-compat", "", false, "SOCKS5 UDP compatibility mode for non-RFC clients")
	durationSecondsFlag(f, "udp-gc", 2*time.Minute, "SOCKS5 UDP idle timeout after outstanding datagrams finish (bare values are seconds)")
	f.BoolP("udp-port-cache", "", false, "reuse upstream SOCKS5 UDP associations per client flow")
	f.StringP("udp-key-rule", "", "src", "UDP association cache key rule: src|src-local")
	f.BoolP("bind-listen", "", false, "bind outbound connection to the listener IP when possible")
	f.StringArrayP("bind-ip", "", nil, "bind outbound IP rule ip:listen_port or ip:* (repeatable)")
	durationSecondsFlag(f, "bind-refresh", 5*time.Second, "local interface refresh interval (bare values are seconds)")
	f.StringP("jumper", "", "", udpJumperHelp)
	f.BoolP("daemon", "", false, "daemon mode")
	f.BoolP("forever", "f", false, "auto-restart")
	f.StringP("log-file", "L", "", "log file")
	f.StringP("log", "", "", "log file path (alias for --log-file)")
	f.BoolP("debug", "", false, "debug")
	f.BoolP("warn", "", false, "only log warnings and errors")
	f.BoolP("nolog", "", false, "disable logging output")
}

var socksCmd = &cobra.Command{
	PreRunE: validateTCPSFlags,
	Use:     "socks",
	Short:   "SOCKS5 proxy",
	Args:    cobra.NoArgs,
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
		cfg := svcs5.Config{
			LocalAddrs:       locals,
			LocalBindIPs:     mustStringSlice(f, "local-bind-ips"),
			LocalType:        mustStr(f, "local-type"),
			LocalTLSSingle:   mustBool(f, "local-tls-single"),
			LocalWS:          wsCipherFlags(f, "local"),
			ParentWS:         wsCipherFlags(f, "parent"),
			LocalTCPS:        tcpsCipherFlags(f, "local"),
			ParentTCPS:       tcpsCipherFlags(f, "parent"),
			CertFile:         mustStr(f, "cert"),
			KeyFile:          mustStr(f, "key"),
			CertBytes:        certBytes,
			KeyBytes:         keyBytes,
			CABytes:          caBytes,
			ParentAddrs:      mustStringSlice(f, "parent"),
			ParentType:       mustStr(f, "parent-type"),
			ParentTLSSingle:  mustBool(f, "parent-tls-single"),
			SSHUser:          mustStr(f, "ssh-user"),
			SSHPass:          mustStr(f, "ssh-pass"),
			SSHKey:           mustStr(f, "ssh-key"),
			SSHKeyPassphrase: mustStr(f, "ssh-keysalt"),
			SSHKnownHosts:    mustStr(f, "ssh-known-hosts"),
			SSHHostKeySHA256: mustStr(f, "ssh-host-key-sha256"),
			AuthPairs:        mustStringSlice(f, "auth"),
			AuthFile:         mustStr(f, "auth-file"),
			AuthURL:          mustStr(f, "auth-url"),
			AuthProxy:        mustStr(f, "auth-proxy"),
			AuthNoUser:       mustBool(f, "auth-nouser"),
			AuthCache:        mustDuration(f, "auth-cache"),
			AuthFailCache:    mustDuration(f, "auth-fail-cache"),
			Timeout:          timeout,
			MaxConns:         mustInt64(f, "max-conns"),
			MaxConnsRate:     mustInt64(f, "max-conns-rate"),
			RateLimit:        rateLimit,
			TrafficURL:       mustStr(f, "traffic-url"),
			TrafficMode:      mustStr(f, "traffic-mode"),
			TrafficInterval:  mustDuration(f, "traffic-interval"),
			FastGlobal:       mustBool(f, "fast-global"),
			ControlURL:       mustStr(f, "control-url"),
			ControlSleep:     mustDuration(f, "control-sleep"),
			ControlGzip:      mustBool(f, "control-gzip"),
			DNSAddresses:     mustStringSlice(f, "dns-address"),
			DNSTTL:           mustDuration(f, "dns-ttl"),
			DNSInterface:     mustStr(f, "dns-interface"),
			HostsFile:        mustStr(f, "hosts"),
			LBMethod:         mustStr(f, "lb-method"),
			LBTimeout:        lbTimeout,
			LBRetryTime:      lbRetryTime,
			LBHashTarget:     mustBool(f, "lb-hashtarget"),
			LBOnlyHA:         mustBool(f, "lb-onlyha"),
			EncryptKey:       mustStr(f, "encrypt-key"),
			Compress:         mustBool(f, "compress"),
			LocalEncryptKey:  mustStr(f, "local-encrypt"),
			ParentEncryptKey: mustStr(f, "parent-encrypt"),
			LocalCompress:    mustBool(f, "local-compress"),
			ParentCompress:   mustBool(f, "parent-compress"),
			ParentAuth:       mustStr(f, "parent-auth"),
			BlockedFile:      mustStr(f, "blocked"),
			DirectFile:       mustStr(f, "direct"),
			Always:           mustBool(f, "always"),
			Intelligent:      mustStr(f, "intelligent"),
			ProbeInterval:    mustDuration(f, "interval"),
			GeoIPFile:        mustStr(f, "geoip"),
			GeoSiteFile:      mustStr(f, "geosite"),
			GeoCountry:       mustStr(f, "geo-country"),
			KCPKey:           mustStr(f, "kcp-key"),
			KCPConfig:        mustKCPConfig(f),
			IPAllowFile:      mustStr(f, "ip-allow"),
			IPDenyFile:       mustStr(f, "ip-deny"),
			IPLimitFile:      mustStr(f, "ip-limit"),
			StopFile:         mustStr(f, "stop"),
			OnlyFile:         mustStr(f, "only"),
			StopPortFile:     mustStr(f, "stop-port"),
			UDPEnabled:       mustBool(f, "udp") || udpFixed,
			UDPFixed:         udpFixed,
			UDPPort:          udpPort,
			UDPCompat:        mustBool(f, "udp-compat"),
			UDPIdle:          mustDuration(f, "udp-gc"),
			UDPPortCache:     mustBool(f, "udp-port-cache"),
			UDPKeyRule:       mustStr(f, "udp-key-rule"),
			BindListen:       mustBool(f, "bind-listen"),
			BindIPs:          mustStringSlice(f, "bind-ip"),
			BindRefresh:      mustDuration(f, "bind-refresh"),
			Jumper:           mustStr(f, "jumper"),
		}
		svc, err := svcs5.New(cfg)
		if err != nil {
			return err
		}
		return runService(cmd.Context(), svc)
	},
}
