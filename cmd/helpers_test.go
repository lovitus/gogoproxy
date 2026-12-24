package cmd

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/spf13/pflag"
)

func TestDurationSecondsFlagAcceptsDocumentedBareSeconds(t *testing.T) {
	flags := pflag.NewFlagSet("duration-seconds", pflag.ContinueOnError)
	durationSecondsFlag(flags, "dns-ttl", 0, "")
	if err := flags.Parse([]string{"--dns-ttl", "300"}); err != nil {
		t.Fatal(err)
	}
	got, err := flags.GetDuration("dns-ttl")
	if err != nil {
		t.Fatal(err)
	}
	if got != 5*time.Minute {
		t.Fatalf("dns-ttl = %v, want 5m", got)
	}
}

func TestDurationSecondsFlagAcceptsExplicitUnits(t *testing.T) {
	flags := pflag.NewFlagSet("duration-seconds", pflag.ContinueOnError)
	durationSecondsFlag(flags, "interval", time.Second, "")
	if err := flags.Parse([]string{"--interval=250ms"}); err != nil {
		t.Fatal(err)
	}
	got, err := flags.GetDuration("interval")
	if err != nil {
		t.Fatal(err)
	}
	if got != 250*time.Millisecond {
		t.Fatalf("interval = %v, want 250ms", got)
	}
}

func TestDurationSecondsFlagRejectsNegativeValues(t *testing.T) {
	flags := pflag.NewFlagSet("duration-seconds", pflag.ContinueOnError)
	durationSecondsFlag(flags, "interval", 0, "")
	if err := flags.Parse([]string{"--interval", "-1"}); err == nil {
		t.Fatal("expected negative duration to fail")
	}
}

func TestMustCertBytesDecodesBase64CLIValues(t *testing.T) {
	flags := pflag.NewFlagSet("cert", pflag.ContinueOnError)
	flags.String("cert", "", "")
	flags.String("key", "", "")
	cert := []byte("certificate PEM")
	key := []byte("private key PEM")
	if err := flags.Set("cert", "base64://"+base64.StdEncoding.EncodeToString(cert)); err != nil {
		t.Fatal(err)
	}
	if err := flags.Set("key", "base64://"+base64.StdEncoding.EncodeToString(key)); err != nil {
		t.Fatal(err)
	}
	gotCert, gotKey, err := mustCertBytes(flags)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotCert, cert) || !reflect.DeepEqual(gotKey, key) {
		t.Fatalf("decoded cert/key = %q/%q", gotCert, gotKey)
	}
}

func TestMustCertBytesRejectsMalformedBase64(t *testing.T) {
	flags := pflag.NewFlagSet("cert", pflag.ContinueOnError)
	flags.String("cert", "base64://not-valid!", "")
	flags.String("key", "plain.key", "")
	if _, _, err := mustCertBytes(flags); err == nil {
		t.Fatal("expected malformed base64 certificate error")
	}
}

func TestMustCABytesFileAndBase64(t *testing.T) {
	caData := []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n")
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caFile, caData, 0o600); err != nil {
		t.Fatal(err)
	}

	flags := pflag.NewFlagSet("ca", pflag.ContinueOnError)
	addTLSCAFlag(flags)
	if got, err := mustCABytes(flags); err != nil || got != nil {
		t.Fatalf("empty --ca = %q, err=%v", got, err)
	}
	if err := flags.Set("ca", caFile); err != nil {
		t.Fatal(err)
	}
	if got, err := mustCABytes(flags); err != nil || !reflect.DeepEqual(got, caData) {
		t.Fatalf("file --ca = %q, err=%v", got, err)
	}
	if err := flags.Set("ca", "base64://"+base64.StdEncoding.EncodeToString(caData)); err != nil {
		t.Fatal(err)
	}
	if got, err := mustCABytes(flags); err != nil || !reflect.DeepEqual(got, caData) {
		t.Fatalf("base64 --ca = %q, err=%v", got, err)
	}
	if err := flags.Set("ca", filepath.Join(t.TempDir(), "missing.crt")); err != nil {
		t.Fatal(err)
	}
	if _, err := mustCABytes(flags); err == nil {
		t.Fatal("expected missing CA file error")
	}
	if err := flags.Set("ca", "base64://not-valid!"); err != nil {
		t.Fatal(err)
	}
	if _, err := mustCABytes(flags); err == nil {
		t.Fatal("expected malformed base64 CA error")
	}
}

func TestUDPPortFlagEmptyZeroFixedAndInvalid(t *testing.T) {
	for _, tc := range []struct {
		name        string
		args        []string
		wantPort    int
		wantFixed   bool
		wantEnabled bool
		wantErr     bool
	}{
		{name: "unset", args: nil, wantPort: 0, wantFixed: false, wantEnabled: false},
		{name: "empty disables", args: []string{"--udp-port="}, wantPort: 0, wantFixed: false, wantEnabled: false},
		{name: "udp with empty udp-port", args: []string{"--udp", "--udp-port="}, wantPort: 0, wantFixed: false, wantEnabled: true},
		{name: "zero enables random shared", args: []string{"--udp-port=0"}, wantPort: 0, wantFixed: true, wantEnabled: true},
		{name: "fixed port", args: []string{"--udp-port", "12345"}, wantPort: 12345, wantFixed: true, wantEnabled: true},
		{name: "negative rejected", args: []string{"--udp-port=-1"}, wantErr: true},
		{name: "too large rejected", args: []string{"--udp-port=70000"}, wantErr: true},
		{name: "non-numeric rejected", args: []string{"--udp-port=abc"}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := pflag.NewFlagSet("udp-port", pflag.ContinueOnError)
			fs.Bool("udp", false, "")
			addUDPPortFlag(fs)
			err := fs.Parse(tc.args)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Parse(%v) succeeded unexpectedly", tc.args)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse(%v): %v", tc.args, err)
			}
			port, fixed := mustUDPPort(fs)
			enabled := mustBool(fs, "udp") || fixed
			if port != tc.wantPort || fixed != tc.wantFixed || enabled != tc.wantEnabled {
				t.Fatalf("got port=%d fixed=%v enabled=%v, want %d %v %v",
					port, fixed, enabled, tc.wantPort, tc.wantFixed, tc.wantEnabled)
			}
		})
	}
}
