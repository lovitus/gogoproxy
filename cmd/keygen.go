package cmd

import (
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func init() {
	rootCmd.AddCommand(keygenCmd)
	f := keygenCmd.Flags()
	f.StringP("cert", "C", "proxy", "cert/key filename prefix (new output files must be absent)")
	f.BoolP("sign", "s", false, "sign a child cert (-C ca -c child, or --ca ca -C child)")
	f.StringP("ca", "", "proxy", "CA cert/key prefix (for --sign mode)")
	f.StringP("child", "c", "", "child cert/key filename prefix for --sign mode; compatible with -C ca -c child")
	f.StringP("common-name", "n", "", "certificate DNS name or IP (default: random .invalid name)")
}

var keygenCmd = &cobra.Command{
	Use:   "keygen",
	Short: "Generate TLS certificate and key",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		opts, err := resolveKeygenOptions(cmd.Flags())
		if err != nil {
			return err
		}
		commonName, err := resolveCertificateCommonName(opts.commonName)
		if err != nil {
			return err
		}
		if opts.sign {
			return signCertificate(opts.ca, opts.certName, commonName)
		}
		return generateSelfSignedCertificate(opts.certName, commonName)
	},
}

type keygenOptions struct {
	certName   string
	ca         string
	commonName string
	sign       bool
}

func resolveKeygenOptions(f *pflag.FlagSet) (keygenOptions, error) {
	opts := keygenOptions{
		certName:   mustStr(f, "cert"),
		ca:         mustStr(f, "ca"),
		commonName: mustStr(f, "common-name"),
		sign:       mustBool(f, "sign"),
	}
	if !opts.sign {
		if f.Changed("child") {
			return keygenOptions{}, fmt.Errorf("--child requires --sign")
		}
		if f.Changed("ca") {
			return keygenOptions{}, fmt.Errorf("--ca requires --sign")
		}
		if opts.certName == "" {
			return keygenOptions{}, fmt.Errorf("--cert must not be empty")
		}
		return opts, nil
	}
	if child := mustStr(f, "child"); child != "" {
		if !f.Changed("ca") {
			opts.ca = opts.certName
		}
		opts.certName = child
	} else if !f.Changed("ca") {
		return keygenOptions{}, fmt.Errorf("--child is required with --sign unless --ca is explicitly set")
	}
	if opts.ca == "" {
		return keygenOptions{}, fmt.Errorf("--ca required with --sign")
	}
	if opts.certName == "" {
		return keygenOptions{}, fmt.Errorf("child certificate name must not be empty")
	}
	if samePathPrefix(opts.ca, opts.certName) {
		return keygenOptions{}, fmt.Errorf("CA and child certificate prefixes must be different")
	}
	return opts, nil
}

func samePathPrefix(a, b string) bool {
	absA, errA := filepath.Abs(filepath.Clean(a))
	absB, errB := filepath.Abs(filepath.Clean(b))
	if errA == nil && errB == nil {
		return absA == absB
	}
	return filepath.Clean(a) == filepath.Clean(b)
}
