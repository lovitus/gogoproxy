package cmd

import (
	"errors"
	"fmt"
	"strings"
	"time"

	svctcp "goproxy/services/tcp"
	"goproxy/transport"
	"goproxy/utils"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func init() {
	rootCmd.AddCommand(tcpCmd)
	f := tcpCmd.Flags()
	f.StringSliceP("local", "p", []string{":33080"}, "local listen address(es)")
	f.StringP("local-type", "t", "tcp", "local protocol: tcp|tcps|tls|kcp|ws|wss")
	f.StringP("cert", "C", "proxy.crt", "TLS certificate file")
	f.StringP("key", "K", "proxy.key", "TLS key file")
	addTLSCAFlag(f)
	f.StringArrayP("parent", "P", nil, "parent address (repeatable)")
	f.StringP("parent-type", "T", "tcp", "parent protocol: tcp|tcps|tls|udp|kcp|ws|wss")
	f.BoolP("parent-tls-single", "", false, "use one-way TLS when dialing parent TLS transport")
	durationMillisFlag(f, "timeout", 10*time.Second, "dial timeout")
	f.Int64P("max-conns", "", 0, "max concurrent connections")
	f.Int64P("max-conns-rate", "", 20, "max accepted connections per second (0=unlimited)")
	f.StringP("rate-limit", "r", "0", "per-conn rate limit bytes/sec, supports K/M/G suffix (0=unlimited)")
	f.StringP("limit", "l", "", "alias for --rate-limit")
	f.StringP("ip-rate", "", "0", "total byte/sec limit per client IP, supports K/M/G suffix (0=unlimited)")
	f.StringP("port-rate", "", "0", "total byte/sec limit per listen port, supports K/M/G suffix (0=unlimited)")
	f.StringP("traffic-url", "", "", "traffic report callback URL")
	f.StringP("traffic-mode", "", "normal", "traffic report mode: normal|fast")
	durationSecondsFlag(f, "traffic-interval", 5*time.Second, "fast traffic report interval (bare values are seconds)")
	f.BoolP("fast-global", "", false, "use one global batch reporter for fast traffic mode")
	f.StringP("lb-method", "", "roundrobin", "load balance: roundrobin|leastconn|leasttime|hash|weight|batch")
	f.StringP("lb-retrytime", "", "5s", "load-balance health-check interval; bare numbers are milliseconds")
	f.StringP("lb-timeout", "", "", "load-balance health-check timeout; bare numbers are milliseconds (default: --timeout)")
	f.VarP(&durationValue{5 * time.Second, time.Second}, "check-parent-interval", "I", "check parent health every interval seconds, 0 disables checks")
	f.BoolP("lb-onlyha", "", false, "only use high-availability failover mode")
	f.StringP("encrypt-key", "e", "", "local AES key")
	f.BoolP("compress", "c", false, "compress local side")
	f.BoolP("c", "", false, "alias for --compress")
	f.String("local-encrypt", "", "local-side AES encrypt key (-z on non-TCPS streams)")
	f.String("parent-encrypt", "", "parent-side AES encrypt key (-Z on non-TCPS streams)")
	f.Bool("local-compress", false, "compress local side (-m on non-TCPS streams)")
	f.Bool("parent-compress", false, "compress parent side (-M on non-TCPS streams)")
	f.BoolP("C", "", false, "alias for --parent-compress")
	f.StringP("kcp-key", "", defaultKCPKey, "KCP key")
	addKCPTuningFlags(f)
	f.StringP("local-ws-method", "a", transport.DefaultWSMethod, "local WebSocket cipher method")
	f.StringP("local-ws-password", "d", transport.DefaultWSPassword, "local WebSocket cipher password")
	f.StringP("parent-ws-method", "A", transport.DefaultWSMethod, "parent WebSocket cipher method")
	f.String("parent-ws-password", transport.DefaultWSPassword, "parent WebSocket cipher password")
	addTCPSFlags(f, true)
	f.Bool("local-tls-single", false, "use server-only certificate authentication on TLS-based listeners")
	f.StringP("ip-allow", "", "", "IP allow-list file")
	f.StringP("ip-deny", "", "", "IP deny-list file")
	f.BoolP("lock-port", "", false, "always use parent port instead of mirroring local listen port")
	f.BoolP("bind-listen", "", false, "bind outbound connection to the listener IP when possible")
	f.StringArrayP("bind-ip", "", nil, "bind outbound IP rule ip:listen_port or ip:* (repeatable)")
	durationSecondsFlag(f, "bind-refresh", 5*time.Second, "local interface refresh interval (bare values are seconds)")
	f.StringP("jumper", "J", "", jumperHelp)
	f.BoolP("daemon", "D", false, "run as daemon")
	f.BoolP("forever", "f", false, "auto-restart")
	f.StringP("log-file", "L", "", "log file")
	f.StringP("log", "", "", "log file path (alias for --log-file)")
	f.BoolP("debug", "", false, "debug logging")
	f.BoolP("warn", "", false, "only log warnings and errors")
	f.BoolP("nolog", "", false, "disable logging output")
}

// Only the four shorthands change meaning. Explicit long options always keep
// their own value, including when both encryption layers are requested.
func tcpCarrierFlags(flags, inherited *pflag.FlagSet, localTCPS, parentTCPS bool) *pflag.FlagSet {
	short := make(map[string]string)
	if !localTCPS {
		short["local-tcps-method"], short["local-compress"] = "", "m"
		short["local-tcps-password"], short["local-encrypt"] = "", "z"
	}
	if !parentTCPS {
		short["parent-tcps-method"], short["parent-compress"] = "", "M"
		short["parent-tcps-password"], short["parent-encrypt"] = "", "Z"
	}
	parser := pflag.NewFlagSet("tcp", pflag.ContinueOnError)
	flags.VisitAll(func(flag *pflag.Flag) {
		copy := *flag
		if s, ok := short[flag.Name]; ok {
			copy.Shorthand = s
		}
		parser.AddFlag(&copy)
	})
	if inherited != nil {
		inherited.VisitAll(func(flag *pflag.Flag) {
			if parser.Lookup(flag.Name) != nil {
				return
			}
			copy := *flag
			if copy.Shorthand != "" && parser.ShorthandLookup(copy.Shorthand) != nil {
				copy.Shorthand = ""
			}
			parser.AddFlag(&copy)
		})
	}
	return parser
}

var errTCPFlagSyntax = errors.New("tcp expects options only. Use --local-compress or --parent-compress for compression, --local-encrypt or --parent-encrypt for a stream key, and the explicit TCPS method and password options for TCPS")

type tcpFlagValue struct {
	name, value  string
	carrierShort bool
}

func looksLikeTCPOption(f *pflag.FlagSet, arg string) bool {
	if name, ok := strings.CutPrefix(arg, "--"); ok {
		name, _, _ = strings.Cut(name, "=")
		return name == "" || f.Lookup(name) != nil
	}
	return len(arg) > 1 && arg[0] == '-' && f.ShorthandLookup(arg[1:2]) != nil
}

func tcpFlagValues(parser *pflag.FlagSet, args []string) ([]tcpFlagValue, error) {
	var values []tcpFlagValue
	for len(args) > 0 {
		arg := args[0]
		args = args[1:]
		if arg == "--" && len(args) == 0 {
			break
		}
		if len(arg) < 2 || arg[0] != '-' || arg == "--" {
			return nil, errTCPFlagSyntax
		}
		// Let pflag split a shorthand group. An empty positional marker tells
		// us whether its final flag needs the next word, before it can eat -z.
		before := len(values)
		err := parser.ParseAll([]string{arg, ""}, func(f *pflag.Flag, v string) error {
			short := arg[1] != '-' && strings.ContainsAny(f.Shorthand, "mMzZ")
			values = append(values, tcpFlagValue{f.Name, v, short})
			return nil
		})
		if err != nil || len(values) == before {
			return nil, errTCPFlagSyntax
		}
		last := &values[len(values)-1]
		if parser.NArg() == 0 {
			if len(args) == 0 || (last.carrierShort && looksLikeTCPOption(parser, args[0])) {
				return nil, fmt.Errorf("--%s needs a value. Use --%s=value for a value resembling an option", last.name, last.name)
			}
			last.value, args = args[0], args[1:]
		} else if last.carrierShort && last.value == "=" && !strings.HasSuffix(arg, "==") {
			// pflag v1.0.5 reads an empty short assignment (-z=) as "=".
			last.value = ""
		}
	}
	return values, nil
}

func parseTCPFlags(cmd *cobra.Command, args []string) error {
	f := cmd.Flags()
	inherited := cmd.InheritedFlags()
	var selected []tcpFlagValue
	matched := false
	var syntaxErr error
	// A carrier may follow its flags. Check the four possible arities without
	// calling Value.Set, which would append repeatable flags on every pass.
	for _, localTCPS := range []bool{false, true} {
		for _, parentTCPS := range []bool{false, true} {
			values, err := tcpFlagValues(tcpCarrierFlags(f, inherited, localTCPS, parentTCPS), args)
			if err != nil {
				if syntaxErr == nil {
					syntaxErr = err
				} else if syntaxErr.Error() != err.Error() {
					syntaxErr = errTCPFlagSyntax
				}
				continue
			}
			local, parent := mustStr(f, "local-type"), mustStr(f, "parent-type")
			for _, v := range values {
				switch v.name {
				case "local-type":
					local = v.value
				case "parent-type":
					parent = v.value
				}
			}
			if (local == "tcps") != localTCPS || (parent == "tcps") != parentTCPS {
				continue
			}
			if matched {
				return errTCPFlagSyntax
			}
			selected, matched = values, true
		}
	}
	if !matched {
		if syntaxErr != nil {
			return syntaxErr
		}
		return errTCPFlagSyntax
	}
	for _, v := range selected {
		if v.carrierShort && v.value == "" {
			return fmt.Errorf("--%s requires a nonempty value", v.name)
		}
		target := f
		if target.Lookup(v.name) == nil && inherited.Lookup(v.name) != nil {
			target = inherited
		}
		if err := target.Set(v.name, v.value); err != nil {
			return fmt.Errorf("invalid value for --%s", v.name)
		}
	}
	if mustBool(f, "help") {
		return pflag.ErrHelp
	}
	if err := validateTCPSFlags(cmd, nil); err != nil {
		return err
	}
	// Validate before listening. In particular, -MZkey is a single TCPS
	// method argument even if a later option replaces the effective method.
	for _, v := range selected {
		side, isMethod := strings.CutSuffix(v.name, "-tcps-method")
		if !isMethod || mustStr(f, side+"-type") != "tcps" {
			continue
		}
		if !v.carrierShort && v.value != mustStr(f, v.name) {
			continue
		}
		if !transport.ValidStreamCipherMethod(v.value) {
			return fmt.Errorf("--%s requires a supported TCPS cipher method", v.name)
		}
	}
	if mustStr(f, "parent-type") == "udp" && (mustStr(f, "parent-encrypt") != "" || mustBoolAlias(f, "parent-compress", "C")) {
		return errors.New("--parent-encrypt and --parent-compress require a stream parent. Choose a stream transport for -T")
	}
	return nil
}

var tcpCmd = &cobra.Command{
	Use:                "tcp",
	Short:              "TCP port forwarding proxy",
	DisableFlagParsing: true,
	SilenceUsage:       true,
	Args:               parseTCPFlags,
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
		timeout := mustDuration(f, "timeout")
		lbRetryTime, err := mustDurationMillis(f, "lb-retrytime", 5*time.Second)
		if err != nil {
			return err
		}
		lbDisableHealthCheck := false
		if f.Changed("check-parent-interval") {
			if interval := mustDuration(f, "check-parent-interval"); interval == 0 {
				lbDisableHealthCheck = true
			} else if !f.Changed("lb-retrytime") {
				lbRetryTime = interval
			}
		}
		lbTimeout, err := mustDurationMillis(f, "lb-timeout", timeout)
		if err != nil {
			return err
		}
		cfg := svctcp.Config{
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
			ParentAddrs:          mustStringSlice(f, "parent"),
			ParentType:           mustStr(f, "parent-type"),
			ParentTLSSingle:      mustBool(f, "parent-tls-single"),
			Timeout:              timeout,
			MaxConns:             mustInt64(f, "max-conns"),
			MaxConnsRate:         mustInt64(f, "max-conns-rate"),
			RateLimit:            rateLimit,
			IPRate:               ipRate,
			PortRate:             portRate,
			TrafficURL:           mustStr(f, "traffic-url"),
			TrafficMode:          mustStr(f, "traffic-mode"),
			TrafficInterval:      mustDuration(f, "traffic-interval"),
			FastGlobal:           mustBool(f, "fast-global"),
			LBMethod:             mustStr(f, "lb-method"),
			LBTimeout:            lbTimeout,
			LBRetryTime:          lbRetryTime,
			LBOnlyHA:             mustBool(f, "lb-onlyha"),
			LBDisableHealthCheck: lbDisableHealthCheck,
			EncryptKey:           mustStr(f, "encrypt-key"),
			Compress:             mustBoolAlias(f, "compress", "c"),
			LocalEncryptKey:      mustStr(f, "local-encrypt"),
			ParentEncryptKey:     mustStr(f, "parent-encrypt"),
			LocalCompress:        mustBool(f, "local-compress"),
			ParentCompress:       mustBoolAlias(f, "parent-compress", "C"),
			KCPKey:               mustStr(f, "kcp-key"),
			KCPConfig:            mustKCPConfig(f),
			IPAllowFile:          mustStr(f, "ip-allow"),
			IPDenyFile:           mustStr(f, "ip-deny"),
			LockPort:             mustBool(f, "lock-port"),
			BindListen:           mustBool(f, "bind-listen"),
			BindIPs:              mustStringSlice(f, "bind-ip"),
			BindRefresh:          mustDuration(f, "bind-refresh"),
			Jumper:               mustStr(f, "jumper"),
		}
		svc, err := svctcp.New(cfg)
		if err != nil {
			return err
		}
		return runService(cmd.Context(), svc)
	},
}
