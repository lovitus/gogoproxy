package cmd

import (
	"time"

	"github.com/spf13/cobra"
	svctun2 "goproxy/services/tunnel2"
	"goproxy/utils"
)

func init() {
	rootCmd.AddCommand(tbridgeCmd)
	f := tbridgeCmd.Flags()
	f.Bool("local-tls-single", false, "use server-only certificate authentication on TLS-based listeners")
	f.StringP("local", "p", ":33080", "tbridge listen address")
	f.StringP("local-type", "t", "tls", "local protocol: tcp|tls|kcp")
	f.StringP("cert", "C", "proxy.crt", "TLS cert")
	f.StringP("key", "K", "proxy.key", "TLS key")
	addTLSCAFlag(f)
	durationMillisFlag(f, "timeout", 10*time.Second, "timeout")
	f.StringP("encrypt-key", "e", "", "AES key")
	f.BoolP("compress", "c", false, "compress")
	f.BoolP("c", "", false, "alias for --compress")
	f.StringP("kcp-key", "", defaultKCPKey, "KCP key")
	addKCPTuningFlags(f)
	f.StringP("ip-allow", "", "", "IP allow file")
	f.StringP("ip-deny", "", "", "IP deny file")
	f.StringArrayP("client-keys", "", nil, "allowed tunnel key source (repeatable)")
	f.BoolP("p2p", "", false, "enable P2P mode when available")
	f.BoolP("daemon", "D", false, "daemon")
	f.BoolP("forever", "f", false, "auto-restart")
	f.StringP("log-file", "L", "", "log file")
	f.StringP("log", "", "", "log file path (alias for --log-file)")
	f.BoolP("debug", "", false, "debug")
	f.BoolP("warn", "", false, "only log warnings and errors")
	f.BoolP("nolog", "", false, "disable logging output")
}

var tbridgeCmd = &cobra.Command{
	Use:   "tbridge",
	Short: "NAT traversal bridge (multi-connection)",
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
		cfg := svctun2.BridgeConfig{
			ListenAddr:     mustStr(f, "local"),
			LocalType:      mustStr(f, "local-type"),
			LocalTLSSingle: mustBool(f, "local-tls-single"),
			CertFile:       mustStr(f, "cert"),
			KeyFile:        mustStr(f, "key"),
			CertBytes:      certBytes,
			KeyBytes:       keyBytes,
			CABytes:        caBytes,
			Timeout:        mustDuration(f, "timeout"),
			EncryptKey:     mustStr(f, "encrypt-key"),
			Compress:       mustBoolAlias(f, "compress", "c"),
			KCPKey:         mustStr(f, "kcp-key"),
			KCPConfig:      mustKCPConfig(f),
			IPAllowFile:    mustStr(f, "ip-allow"),
			IPDenyFile:     mustStr(f, "ip-deny"),
			ClientKeys:     mustStringSlice(f, "client-keys"),
			P2P:            mustBool(f, "p2p"),
		}
		svc, err := svctun2.NewBridge(cfg)
		if err != nil {
			return err
		}
		return runService(cmd.Context(), svc)
	},
}

func init() {
	rootCmd.AddCommand(tserverCmd)
	f := tserverCmd.Flags()
	parent := f.StringP("parent", "P", "", "tbridge host:port (:port uses IPv4 loopback)")
	f.StringVar(parent, "bridge", "", "alias for --parent")
	f.StringP("parent-type", "T", "tls", "parent protocol: tcp|tls|kcp")
	f.StringP("cert", "C", "proxy.crt", "TLS cert")
	f.StringP("key", "K", "proxy.key", "TLS key")
	addTLSCAFlag(f)
	f.StringArrayP("route", "r", nil, "route: listenAddr@targetAddr (repeatable)")
	f.StringArrayP("http-host", "", nil, "override HTTP Host header: host[:port]@listen_port (repeatable)")
	f.StringP("server-id", "", "", "fixed mapping ID (random if empty)")
	f.StringP("key-name", "k", "default", "key to match client")
	f.StringP("k", "", "", "alias for --key-name")
	f.BoolP("udp", "u", false, "UDP mode")
	f.BoolP("p2p", "", false, "prefer P2P routes and fall back to bridge relay")
	f.VarP(&durationValue{10 * time.Second, time.Millisecond}, "timeout", "t", "timeout (bare values are milliseconds)")
	f.StringP("encrypt-key", "e", "", "AES key")
	f.BoolP("compress", "c", false, "compress")
	f.BoolP("c", "", false, "alias for --compress")
	f.StringP("kcp-key", "", defaultKCPKey, "KCP key")
	addKCPTuningFlags(f)
	f.StringP("jumper", "J", "", jumperHelp)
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

var tserverCmd = &cobra.Command{
	Use:   "tserver",
	Short: "NAT traversal server (multi-connection)",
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
		cfg := svctun2.ServerConfig{
			BridgeAddr:  mustStr(f, "parent"),
			ParentType:  mustStr(f, "parent-type"),
			CertFile:    mustStr(f, "cert"),
			KeyFile:     mustStr(f, "key"),
			CertBytes:   certBytes,
			KeyBytes:    keyBytes,
			CABytes:     caBytes,
			Key:         mustStrAlias(f, "key-name", "k"),
			ServerID:    mustStr(f, "server-id"),
			Rules:       mustStringSlice(f, "route"),
			HTTPHosts:   mustStringSlice(f, "http-host"),
			IsUDP:       mustBool(f, "udp"),
			P2P:         mustBool(f, "p2p"),
			Timeout:     mustDuration(f, "timeout"),
			EncryptKey:  mustStr(f, "encrypt-key"),
			Compress:    mustBoolAlias(f, "compress", "c"),
			KCPKey:      mustStr(f, "kcp-key"),
			KCPConfig:   mustKCPConfig(f),
			Jumper:      mustStr(f, "jumper"),
			IPAllowFile: mustStr(f, "ip-allow"),
			IPDenyFile:  mustStr(f, "ip-deny"),
		}
		svc, err := svctun2.NewServer(cfg)
		if err != nil {
			return err
		}
		return runService(cmd.Context(), svc)
	},
}

func init() {
	rootCmd.AddCommand(tclientCmd)
	f := tclientCmd.Flags()
	parent := f.StringP("parent", "P", "", "tbridge host:port (:port uses IPv4 loopback)")
	f.StringVar(parent, "bridge", "", "alias for --parent")
	f.StringP("parent-type", "T", "tls", "parent protocol: tcp|tls|kcp")
	f.StringP("cert", "C", "proxy.crt", "TLS cert")
	f.StringP("key", "K", "proxy.key", "TLS key")
	addTLSCAFlag(f)
	f.StringP("key-name", "k", "default", "key to match server")
	f.StringP("k", "", "", "alias for --key-name")
	f.BoolP("udp", "u", false, "UDP mode")
	f.BoolP("p2p", "", false, "enable P2P mode when available")
	f.VarP(&durationValue{10 * time.Second, time.Millisecond}, "timeout", "t", "timeout (bare values are milliseconds)")
	f.StringP("encrypt-key", "e", "", "AES key")
	f.BoolP("compress", "c", false, "compress")
	f.BoolP("c", "", false, "alias for --compress")
	f.StringP("kcp-key", "", defaultKCPKey, "KCP key")
	addKCPTuningFlags(f)
	f.StringP("jumper", "J", "", jumperHelp)
	f.BoolP("daemon", "D", false, "daemon")
	f.BoolP("forever", "f", false, "auto-restart")
	f.StringP("log-file", "L", "", "log file")
	f.StringP("log", "", "", "log file path (alias for --log-file)")
	f.BoolP("debug", "", false, "debug")
	f.BoolP("warn", "", false, "only log warnings and errors")
	f.BoolP("nolog", "", false, "disable logging output")
}

var tclientCmd = &cobra.Command{
	Use:   "tclient",
	Short: "NAT traversal client (multi-connection)",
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
		cfg := svctun2.ClientConfig{
			BridgeAddr: mustStr(f, "parent"),
			ParentType: mustStr(f, "parent-type"),
			CertFile:   mustStr(f, "cert"),
			KeyFile:    mustStr(f, "key"),
			CertBytes:  certBytes,
			KeyBytes:   keyBytes,
			CABytes:    caBytes,
			Key:        mustStrAlias(f, "key-name", "k"),
			IsUDP:      mustBool(f, "udp"),
			P2P:        mustBool(f, "p2p"),
			Timeout:    mustDuration(f, "timeout"),
			EncryptKey: mustStr(f, "encrypt-key"),
			Compress:   mustBoolAlias(f, "compress", "c"),
			KCPKey:     mustStr(f, "kcp-key"),
			KCPConfig:  mustKCPConfig(f),
			Jumper:     mustStr(f, "jumper"),
		}
		svc, err := svctun2.NewClient(cfg)
		if err != nil {
			return err
		}
		return runService(cmd.Context(), svc)
	},
}
