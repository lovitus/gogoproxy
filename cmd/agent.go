package cmd

import (
	"github.com/spf13/cobra"

	"goproxy/agent"
	"goproxy/utils"
)

func init() {
	rootCmd.AddCommand(agentCmd)
	f := agentCmd.Flags()
	f.StringP("key", "k", "", "cluster shared key")
	f.StringP("cluster", "c", "", "ProxyAdmin cluster host:port (remote connections require a TLS front end or a tunnel to loopback), or an explicit HTTP(S) JSON control URL")
	f.StringP("id", "i", "", "agent unique id")
	f.StringP("jumper", "u", "", "cluster proxy: http://, https://, socks5://, socks5s://, ss:// (requires --id); localhost through an authenticated jumper means its IPv4 loopback, use [::1] for IPv6")
	f.Duration("interval", 0, "override the service synchronization and heartbeat intervals")
	f.BoolP("daemon", "D", false, "daemon mode")
	f.BoolP("forever", "f", false, "auto-restart on crash")
	f.StringP("log-file", "L", "", "log file")
	f.StringP("log", "", "", "log file path (alias for --log-file)")
	f.BoolP("debug", "", false, "debug")
	f.BoolP("warn", "", false, "only log warnings and errors")
	f.BoolP("nolog", "", false, "disable logging output")
}

var agentCmd = &cobra.Command{
	Use:   "agent",
	Short: "Manage local proxy services from a cluster controller",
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
		svc, err := agent.New(agent.Config{
			Key:      mustStr(f, "key"),
			Cluster:  mustStr(f, "cluster"),
			ID:       mustStr(f, "id"),
			Jumper:   mustStr(f, "jumper"),
			Interval: mustDuration(f, "interval"),
		})
		if err != nil {
			return err
		}
		ctx, stop := serviceContext(cmd.Context())
		defer stop()
		stopDiag, err := startDiagnostics(ctx)
		if err != nil {
			return err
		}
		defer stopDiag()
		if err := notifyDaemonReady(); err != nil {
			return err
		}
		return svc.Run(ctx)
	},
}
