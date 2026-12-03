package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"
	"goproxy/utils"
)

var Version = "1.0.0"

var rootCmd = &cobra.Command{
	Use:   "proxy",
	Short: "Open-source proxy toolkit",
	Long: `proxy - open-source proxy toolkit implementation.
Supports HTTP, SOCKS5, TCP, UDP, SPS, DNS, tunnel, and reverse HTTP proxy modes.`,
	Version: Version,
}

func Execute() {
	if os.Getenv(utils.AgentReadyEnv) == "1" {
		rootCmd.SetOut(os.Stderr)
	}
	args, err := expandConfigFileArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	rootCmd.SetArgs(args)
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func notifyAgentReady() error {
	if os.Getenv(utils.AgentReadyEnv) == "1" {
		_, err := os.Stdout.Write([]byte{utils.AgentReadyByte})
		return err
	}
	return nil
}

func serviceContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
}

func runService(parent context.Context, svc interface {
	Start(context.Context) error
	Stop()
}) error {
	ctx, stop := serviceContext(parent)
	defer stop()
	defer svc.Stop()
	if err := svc.Start(ctx); err != nil {
		return err
	}
	if err := notifyAgentReady(); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}
