package cmd

import (
	"time"

	"github.com/spf13/cobra"
	svctun "goproxy/services/tunnel"
	"goproxy/utils"
)

func init() {
	rootCmd.AddCommand(bridgeCmd)
	f := bridgeCmd.Flags()
	addTunnelCipherFlags(f, "local")
	f.Bool("local-tls-single", false, "use server-only certificate authentication on TLS-based listeners")
	f.StringP("local", "p", ":33080", "bridge listen address")
	f.StringP("local-type", "t", "tls", "local protocol: tcp|tcps|tls|kcp|ws|wss")
	f.StringP("cert", "C", "proxy.crt", "TLS cert")
	f.StringP("key", "K", "proxy.key", "TLS key")
	addTLSCAFlag(f)
	f.VarP(&durationValue{10 * time.Second, time.Millisecond}, "timeout", "i", "timeout (bare values are milliseconds)")
	f.StringP("encrypt-key", "e", "", "AES key")
	f.BoolP("compress", "c", false, "compress")
	f.BoolP("c", "", false, "alias for --compress")
	f.StringP("kcp-key", "", defaultKCPKey, "KCP key")
	addKCPTuningFlags(f)
	f.StringP("ip-allow", "", "", "IP allow file")
	f.StringP("ip-deny", "", "", "IP deny file")
	f.StringArrayP("client-keys", "", nil, "allowed tunnel key source (repeatable)")
	f.BoolP("p2p", "", false, "enable P2P mode when available")
	f.String("p2p-port", "", "UDP discovery port on the bridge (defaults to the bridge port)")
	f.BoolP("daemon", "D", false, "daemon")
	f.BoolP("forever", "f", false, "auto-restart")
	f.StringP("log-file", "L", "", "log file")
	f.StringP("log", "", "", "log file path (alias for --log-file)")
	f.BoolP("debug", "", false, "debug")
	f.BoolP("warn", "", false, "only log warnings and errors")
	f.BoolP("nolog", "", false, "disable logging output")
}

var bridgeCmd = &cobra.Command{
	Use:   "bridge",
	Short: "NAT traversal bridge (multiplexing)",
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
		cfg := svctun.BridgeConfig{
			ListenAddr:     mustStr(f, "local"),
			LocalType:      mustStr(f, "local-type"),
			LocalTLSSingle: mustBool(f, "local-tls-single"),
			LocalWS:        tunnelWSCipherFlags(f, "local"),
			LocalTCPS:      tunnelTCPSCipherFlags(f),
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
			P2PPort:        mustStr(f, "p2p-port"),
		}
		svc, err := svctun.NewBridge(cfg)
		if err != nil {
			return err
		}
		return runService(cmd.Context(), svc)
	},
}

func init() {
	rootCmd.AddCommand(serverCmd)
	f := serverCmd.Flags()
	addTunnelCipherFlags(f, "parent")
	f.StringP("bridge", "P", "", "bridge host:port (:port uses IPv4 loopback)")
	f.String("parent", "", "bridge address (alias for --bridge)")
	f.IntP("session-count", "n", 10, "number of multiplexed connections to the bridge")
	f.StringP("parent-type", "T", "tls", "parent protocol: tcp|tcps|tls|kcp|ws|wss")
	f.StringP("cert", "C", "proxy.crt", "TLS cert")
	f.StringP("key", "K", "proxy.key", "TLS key")
	addTLSCAFlag(f)
	f.StringArrayP("route", "r", nil, "route rules: listenAddr@targetAddr (repeatable)")
	f.StringArrayP("http-host", "", nil, "override HTTP Host header: host[:port]@listen_port (repeatable)")
	f.StringP("server-id", "", "", "fixed ProxyAdmin mapping ID for traffic accounting (automatic IDs can isolate concurrent P2P targets)")
	f.StringP("key-name", "k", "default", "client key name")
	f.StringP("k", "", "", "alias for --key-name")
	f.BoolP("udp", "u", false, "use UDP as the default protocol for routes without a protocol prefix")
	f.BoolP("p2p", "", false, "prefer P2P routes and fall back to bridge relay")
	f.String("p2p-port", "", "UDP discovery port on the bridge (defaults to the bridge port)")
	f.Int("p2p-retry", 0, "number of additional direct connection attempts before bridge relay")
	f.String("p2p-key-file", "", "file containing the shared 16-byte AES key for direct streams (default derives from --kcp-key)")
	f.VarP(&durationValue{10 * time.Second, time.Millisecond}, "timeout", "i", "timeout (bare values are milliseconds)")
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

var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "NAT traversal server (multiplexing)",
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
		cfg := svctun.ServerConfig{
			BridgeAddr:   mustStrAlias(f, "bridge", "parent"),
			ParentType:   mustStr(f, "parent-type"),
			ParentWS:     tunnelWSCipherFlags(f, "parent"),
			ParentTCPS:   tunnelTCPSCipherFlags(f),
			CertFile:     mustStr(f, "cert"),
			KeyFile:      mustStr(f, "key"),
			CertBytes:    certBytes,
			KeyBytes:     keyBytes,
			CABytes:      caBytes,
			Key:          mustStrAlias(f, "key-name", "k"),
			ServerID:     mustStr(f, "server-id"),
			SessionCount: mustInt(f, "session-count"),
			Rules:        mustStringSlice(f, "route"),
			HTTPHosts:    mustStringSlice(f, "http-host"),
			DefaultUDP:   mustBool(f, "udp"),
			P2P:          mustBool(f, "p2p"),
			P2PPort:      mustStr(f, "p2p-port"),
			P2PKeyFile:   mustStr(f, "p2p-key-file"),
			P2PRetry:     mustInt(f, "p2p-retry"),
			Timeout:      mustDuration(f, "timeout"),
			EncryptKey:   mustStr(f, "encrypt-key"),
			Compress:     mustBoolAlias(f, "compress", "c"),
			KCPKey:       mustStr(f, "kcp-key"),
			KCPConfig:    mustKCPConfig(f),
			Jumper:       mustStr(f, "jumper"),
			IPAllowFile:  mustStr(f, "ip-allow"),
			IPDenyFile:   mustStr(f, "ip-deny"),
		}
		svc, err := svctun.NewServer(cfg)
		if err != nil {
			return err
		}
		return runService(cmd.Context(), svc)
	},
}

func init() {
	rootCmd.AddCommand(clientCmd)
	f := clientCmd.Flags()
	addTunnelCipherFlags(f, "parent")
	f.StringP("bridge", "P", "", "bridge host:port (:port uses IPv4 loopback)")
	f.String("parent", "", "bridge address (alias for --bridge)")
	f.IntP("session-count", "n", 10, "bridge registrations; across registrations direct stream reuse requires a peer that identifies its streams")
	f.StringP("parent-type", "T", "tls", "parent protocol: tcp|tcps|tls|kcp|ws|wss")
	f.StringP("cert", "C", "proxy.crt", "TLS cert")
	f.StringP("key", "K", "proxy.key", "TLS key")
	addTLSCAFlag(f)
	f.StringP("key-name", "k", "default", "key to match server")
	f.StringP("k", "", "", "alias for --key-name")
	f.BoolP("p2p", "", false, "enable P2P mode when available")
	f.String("p2p-port", "", "UDP discovery port on the bridge (defaults to the bridge port)")
	f.String("p2p-key-file", "", "file containing the shared 16-byte AES key for direct streams (default derives from --kcp-key)")
	f.VarP(&durationValue{10 * time.Second, time.Millisecond}, "timeout", "i", "timeout (bare values are milliseconds)")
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

var clientCmd = &cobra.Command{
	Use:   "client",
	Short: "NAT traversal client (multiplexing)",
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
		cfg := svctun.ClientConfig{
			BridgeAddr:   mustStrAlias(f, "bridge", "parent"),
			ParentType:   mustStr(f, "parent-type"),
			ParentWS:     tunnelWSCipherFlags(f, "parent"),
			ParentTCPS:   tunnelTCPSCipherFlags(f),
			CertFile:     mustStr(f, "cert"),
			KeyFile:      mustStr(f, "key"),
			CertBytes:    certBytes,
			KeyBytes:     keyBytes,
			CABytes:      caBytes,
			Key:          mustStrAlias(f, "key-name", "k"),
			SessionCount: mustInt(f, "session-count"),
			Timeout:      mustDuration(f, "timeout"),
			EncryptKey:   mustStr(f, "encrypt-key"),
			Compress:     mustBoolAlias(f, "compress", "c"),
			KCPKey:       mustStr(f, "kcp-key"),
			KCPConfig:    mustKCPConfig(f),
			Jumper:       mustStr(f, "jumper"),
			P2P:          mustBool(f, "p2p"),
			P2PPort:      mustStr(f, "p2p-port"),
			P2PKeyFile:   mustStr(f, "p2p-key-file"),
		}
		svc, err := svctun.NewClient(cfg)
		if err != nil {
			return err
		}
		return runService(cmd.Context(), svc)
	},
}
