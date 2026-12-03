package cmd

import (
	"encoding/base64"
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
