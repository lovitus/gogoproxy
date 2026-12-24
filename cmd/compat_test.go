package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func TestExpandConfigFileArgs(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "nested.conf")
	if err := os.WriteFile(nested, []byte("--warn\n--only 'allow list.txt'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	main := filepath.Join(dir, "proxy.conf")
	content := "http\n-p :8080,:8081 # listen ports\n@nested.conf\n--log \"proxy log.txt\"\n"
	if err := os.WriteFile(main, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := expandConfigFileArgs([]string{"@" + main, "--debug"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"http", "-p", ":8080,:8081", "--warn", "--only", "allow list.txt", "--log", "proxy log.txt", "--debug"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expanded args = %#v, want %#v", got, want)
	}
}

func TestExpandConfigFileArgsRejectsRecursion(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.conf")
	b := filepath.Join(dir, "b.conf")
	if err := os.WriteFile(a, []byte("@b.conf\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("@a.conf\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := expandConfigFileArgs([]string{"@" + a}); err == nil {
		t.Fatal("expected recursive config file reference error")
	}
}

func TestExpandConfigFileArgsRejectsExcessiveIncludeDepth(t *testing.T) {
	dir := t.TempDir()
	paths := make([]string, maxConfigIncludeDepth+1)
	for i := range paths {
		paths[i] = filepath.Join(dir, fmt.Sprintf("%d.conf", i))
	}
	for i := range paths {
		content := "http\n"
		if i+1 < len(paths) {
			content = "@" + filepath.Base(paths[i+1]) + "\n"
		}
		if err := os.WriteFile(paths[i], []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := expandConfigFileArgs([]string{"@" + paths[0]}); err == nil {
		t.Fatal("expected excessive config include depth error")
	}
}

func TestExpandConfigFileArgsPreservesURLFragmentAndBOM(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "proxy.conf")
	content := "\ufeffsps\r\n-P http://user:pass@127.0.0.1:8080#3 # weighted parent\r\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := expandConfigFileArgs([]string{"@" + path})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"sps", "-P", "http://user:pass@127.0.0.1:8080#3"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("expanded args = %#v, want %#v", got, want)
	}
}

func TestConfigFileLiteralPathsAndQuotedArguments(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "proxy.conf")
	for _, tc := range []struct {
		line string
		want []string
	}{
		{`--log "C:\Program Files\GoProxy\proxy.log"`, []string{"--log", `C:\Program Files\GoProxy\proxy.log`}},
		{`--only \\storage\proxy\allowed`, []string{"--only", `\\storage\proxy\allowed`}},
		{`--stop="\\storage\proxy rules\stop"`, []string{`--stop=\\storage\proxy rules\stop`}},
		{`--log logs/proxy\ log --only ''`, []string{"--log", "logs/proxy log", "--only", ""}},
		{`-P http://example.test:80#3 # comment`, []string{"-P", "http://example.test:80#3"}},
	} {
		if err := os.WriteFile(path, []byte(tc.line+"\r\n"), 0600); err != nil {
			t.Fatal(err)
		}
		got, err := expandConfigFileArgs([]string{"@" + path})
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("line %q expanded to %#v, error %v", tc.line, got, err)
		}
	}
}

func TestRepeatedConfigIncludesShareArgumentBudget(t *testing.T) {
	const limit = 65536
	dir := t.TempDir()
	path := filepath.Join(dir, "options")
	if err := os.WriteFile(path, []byte(strings.Repeat("--warn\n", limit/2)), 0600); err != nil {
		t.Fatal(err)
	}
	include := "@" + path
	if got, err := expandConfigFileArgs([]string{include, include}); err != nil || len(got) != limit {
		t.Fatalf("exact expansion limit: %d arguments, %v", len(got), err)
	}
	if got, err := expandConfigFileArgs([]string{include, "--debug", include}); err == nil || got != nil {
		t.Fatalf("excessive expansion returned %d arguments, %v", len(got), err)
	}
}

func TestConfigIncludeByteBudget(t *testing.T) {
	dir := t.TempDir()
	part := filepath.Join(dir, "comments")
	comment := "#" + strings.Repeat("x", 1022) + "\n"
	if err := os.WriteFile(part, []byte(strings.Repeat(comment, 1024)), 0600); err != nil {
		t.Fatal(err)
	}
	tail := filepath.Join(dir, "tail")
	args := []string{"http"}
	for range 16 {
		args = append(args, "@"+part)
	}
	args = append(args, "@"+tail)
	for _, tc := range []struct {
		name string
		tail string
		ok   bool
	}{{"empty-at-limit", "", true}, {"one-byte-over", "\n", false}} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(tail, []byte(tc.tail), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := expandConfigFileArgs(args)
			if tc.ok && (err != nil || !reflect.DeepEqual(got, []string{"http"})) ||
				!tc.ok && (err == nil || got != nil) {
				t.Fatalf("expanded to %v, error %v", got, err)
			}
		})
	}
}

func TestCommaSensitiveFlagsPreserveSingleArgument(t *testing.T) {
	for _, command := range []*cobra.Command{httpCmd, socksCmd, spsCmd, tcpCmd, udpCmd} {
		flag := command.Flags().Lookup("bind-ip")
		if flag == nil || flag.Value.Type() != "stringArray" {
			t.Fatalf("%s --bind-ip type = %v, want stringArray", command.Name(), flag)
		}
	}
	for _, command := range []*cobra.Command{bridgeCmd, tbridgeCmd} {
		flag := command.Flags().Lookup("client-keys")
		if flag == nil || flag.Value.Type() != "stringArray" {
			t.Fatalf("%s --client-keys type = %v, want stringArray", command.Name(), flag)
		}
	}

	fs := pflag.NewFlagSet("preserve", pflag.ContinueOnError)
	fs.StringArray("bind-ip", nil, "")
	value := "pppoe??,192.168.?.*:7777"
	if err := fs.Set("bind-ip", value); err != nil {
		t.Fatal(err)
	}
	if got := mustStringSlice(fs, "bind-ip"); !reflect.DeepEqual(got, []string{value}) {
		t.Fatalf("bind-ip = %#v, want one preserved value", got)
	}
}

func TestRepeatOnlyFlagsDoNotSplitCommas(t *testing.T) {
	checks := []struct {
		command *cobra.Command
		flags   []string
	}{
		{httpCmd, []string{"parent", "auth"}},
		{socksCmd, []string{"parent", "auth"}},
		{spsCmd, []string{"parent", "auth"}},
		{tcpCmd, []string{"parent"}},
		{udpCmd, []string{"parent"}},
		{dnsCmd, []string{"parent"}},
		{serverCmd, []string{"route", "http-host"}},
		{tserverCmd, []string{"route", "http-host"}},
		{rhttpCmd, []string{"backend", "rewrite"}},
	}
	for _, check := range checks {
		for _, name := range check.flags {
			flag := check.command.Flags().Lookup(name)
			if flag == nil || flag.Value.Type() != "stringArray" {
				t.Fatalf("%s --%s type = %v, want stringArray", check.command.Name(), name, flag)
			}
		}
	}

	fs := pflag.NewFlagSet("parent", pflag.ContinueOnError)
	fs.StringArray("parent", nil, "")
	value := "http://user:pa,ss@example.com:8080/path?a=b,c=d#3"
	if err := fs.Set("parent", value); err != nil {
		t.Fatal(err)
	}
	if got := mustStringSlice(fs, "parent"); !reflect.DeepEqual(got, []string{value}) {
		t.Fatalf("parent = %#v, want one preserved URL", got)
	}
}

func TestParseDurationMillis(t *testing.T) {
	cases := map[string]time.Duration{
		"":      3 * time.Second,
		"1500":  1500 * time.Millisecond,
		"250ms": 250 * time.Millisecond,
		"2s":    2 * time.Second,
	}
	for in, want := range cases {
		got, err := parseDurationMillis(in, 3*time.Second)
		if err != nil {
			t.Fatalf("parseDurationMillis(%q): %v", in, err)
		}
		if got != want {
			t.Fatalf("parseDurationMillis(%q) = %v, want %v", in, got, want)
		}
	}
	if _, err := parseDurationMillis("-1", time.Second); err == nil {
		t.Fatal("expected negative duration error")
	}
}

func TestCLIServiceTimeoutUnits(t *testing.T) {
	for _, cmd := range []*cobra.Command{httpCmd, socksCmd, spsCmd, tcpCmd, udpCmd, dnsCmd, rhttpCmd, bridgeCmd, serverCmd, clientCmd, tbridgeCmd, tserverCmd, tclientCmd} {
		t.Run(cmd.Name(), func(t *testing.T) {
			f := cmd.Flags().Lookup("timeout")
			original := f.Value.String()
			defer f.Value.Set(original)
			for _, tc := range []struct {
				input string
				want  time.Duration
			}{
				{"1500", 1500 * time.Millisecond}, {"2s", 2 * time.Second}, {"0", 0},
			} {
				if err := f.Value.Set(tc.input); err != nil || mustDuration(cmd.Flags(), "timeout") != tc.want {
					t.Fatalf("--timeout=%s gave %s, err %v", tc.input, f.Value, err)
				}
			}
			for _, bad := range []string{"-1", "9223372036855"} {
				if err := f.Value.Set(bad); err == nil {
					t.Fatalf("accepted timeout %q", bad)
				}
			}
		})
	}
}

func TestLogPathAliasWins(t *testing.T) {
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	fs.String("log-file", "old.log", "")
	fs.String("log", "", "")
	if got := logPath(fs); got != "old.log" {
		t.Fatalf("default log path = %q", got)
	}
	if err := fs.Set("log", "new.log"); err != nil {
		t.Fatal(err)
	}
	if got := logPath(fs); got != "new.log" {
		t.Fatalf("alias log path = %q", got)
	}
}

func TestKCPConfigFlags(t *testing.T) {
	fs := pflag.NewFlagSet("kcp", pflag.ContinueOnError)
	fs.String("kcp-key", "secret", "")
	addKCPTuningFlags(fs)
	for _, set := range [][2]string{
		{"kcp-method", "salsa20"},
		{"kcp-mode", "manual"},
		{"kcp-mtu", "1200"},
		{"nodelay", "1"},
		{"interval", "20"},
		{"resend", "2"},
		{"nc", "1"},
	} {
		if err := fs.Set(set[0], set[1]); err != nil {
			t.Fatal(err)
		}
	}
	cfg := mustKCPConfig(fs)
	if cfg.Key != "secret" || cfg.Crypt != "salsa20" || cfg.Mode != "manual" || cfg.MTU != 1200 {
		t.Fatalf("unexpected KCP config: %#v", cfg)
	}
	if cfg.NoDelay != 1 || cfg.Interval != 20 || cfg.Resend != 2 || cfg.NoCongestion != 1 {
		t.Fatalf("unexpected manual KCP timing: %#v", cfg)
	}
}

func TestRateLimitShortAlias(t *testing.T) {
	fs := pflag.NewFlagSet("rate", pflag.ContinueOnError)
	fs.String("rate-limit", "1K", "")
	fs.StringP("limit", "l", "", "")
	got, err := mustByteRateAlias(fs, "rate-limit", "limit")
	if err != nil {
		t.Fatal(err)
	}
	if got != 1024 {
		t.Fatalf("default rate = %d", got)
	}
	if err := fs.Set("limit", "2K"); err != nil {
		t.Fatal(err)
	}
	got, err = mustByteRateAlias(fs, "rate-limit", "limit")
	if err != nil {
		t.Fatal(err)
	}
	if got != 2048 {
		t.Fatalf("alias rate = %d", got)
	}
}

func TestBoolOrChangedCompanionFlag(t *testing.T) {
	fs := pflag.NewFlagSet("udp", pflag.ContinueOnError)
	fs.Bool("udp", false, "")
	fs.Int("udp-port", 0, "")
	if got := mustBoolOrChanged(fs, "udp", "udp-port"); got {
		t.Fatal("default companion flag should not enable udp")
	}
	if err := fs.Set("udp-port", "0"); err != nil {
		t.Fatal(err)
	}
	if got := mustBoolOrChanged(fs, "udp", "udp-port"); !got {
		t.Fatal("explicit companion flag should enable udp")
	}
}

func TestDocumentedSSHShorthands(t *testing.T) {
	tests := []struct {
		cmd   string
		flags *pflag.FlagSet
		want  map[string]string
	}{
		{
			cmd:   "http",
			flags: httpCmd.Flags(),
			want:  map[string]string{"u": "ssh-user", "A": "ssh-pass", "S": "ssh-key"},
		},
		{
			cmd:   "socks",
			flags: socksCmd.Flags(),
			want:  map[string]string{"u": "ssh-user", "D": "ssh-pass", "S": "ssh-key"},
		},
	}
	for _, tc := range tests {
		for shorthand, name := range tc.want {
			flag := tc.flags.ShorthandLookup(shorthand)
			if flag == nil {
				t.Fatalf("%s missing shorthand -%s", tc.cmd, shorthand)
			}
			if flag.Name != name {
				t.Fatalf("%s shorthand -%s = %s, want %s", tc.cmd, shorthand, flag.Name, name)
			}
		}
	}
}

func TestSPSHelpFlagDoesNotStealSSMethodShorthand(t *testing.T) {
	flags := spsCmd.Flags()
	if flags.Lookup("help") == nil {
		t.Fatal("sps missing explicit --help flag")
	}
	flag := flags.ShorthandLookup("h")
	if flag == nil {
		t.Fatal("sps missing shorthand -h")
	}
	if flag.Name != "ss-method" {
		t.Fatalf("sps shorthand -h = %s, want ss-method", flag.Name)
	}
}

func TestCompatFlagsRegistered(t *testing.T) {
	kcpFlags := []string{"kcp-method", "kcp-mode", "kcp-mtu", "kcp-sndwnd", "kcp-rcvwnd", "kcp-ds", "kcp-ps", "kcp-dscp", "kcp-nocomp", "kcp-acknodelay", "kcp-nodelay", "kcp-interval", "kcp-resend", "kcp-nc", "kcp-sockbuf", "kcp-keepalive", "nodelay", "interval", "resend", "nc"}
	tests := []struct {
		name  string
		flags *pflag.FlagSet
		want  []string
	}{
		{name: "http", flags: httpCmd.Flags(), want: append([]string{"log", "warn", "nolog", "limit", "gateway", "lb-retrytime", "lb-timeout", "lb-hashtarget", "lb-onlyha", "bind-refresh"}, kcpFlags...)},
		{name: "socks", flags: socksCmd.Flags(), want: append([]string{"log", "warn", "nolog", "limit", "lb-retrytime", "lb-timeout", "lb-hashtarget", "lb-onlyha", "bind-refresh"}, kcpFlags...)},
		{name: "sps", flags: spsCmd.Flags(), want: append([]string{"log", "warn", "nolog", "limit", "luminati", "udp", "udp-port", "lb-retrytime", "lb-timeout", "lb-hashtarget", "lb-onlyha", "bind-refresh"}, kcpFlags...)},
		{name: "tcp", flags: tcpCmd.Flags(), want: append([]string{"log", "warn", "nolog", "limit", "lb-retrytime", "lb-timeout", "lb-onlyha", "bind-refresh"}, kcpFlags...)},
		{name: "udp", flags: udpCmd.Flags(), want: append([]string{"log", "warn", "nolog", "limit", "bind-refresh"}, kcpFlags...)},
		{name: "dns", flags: dnsCmd.Flags(), want: append([]string{"log", "warn", "nolog"}, kcpFlags...)},
		{name: "rhttp", flags: rhttpCmd.Flags(), want: []string{"log", "warn", "nolog", "lb-method", "lb-retrytime", "lb-timeout", "lb-hashtarget", "lb-onlyha"}},
	}
	for _, tc := range tests {
		for _, name := range tc.want {
			if tc.flags.Lookup(name) == nil {
				t.Fatalf("%s missing flag %s", tc.name, name)
			}
		}
	}
}

func TestLoadBalanceHelpListsEveryDocumentedMethod(t *testing.T) {
	for _, command := range []*cobra.Command{httpCmd, socksCmd, spsCmd, tcpCmd, rhttpCmd} {
		flag := command.Flags().Lookup("lb-method")
		if flag == nil {
			t.Fatalf("%s is missing --lb-method", command.Name())
		}
		usage := flag.Usage
		for _, method := range []string{"roundrobin", "leastconn", "leasttime", "hash", "weight"} {
			if !strings.Contains(usage, method) {
				t.Errorf("%s --lb-method help %q does not list %q", command.Name(), usage, method)
			}
		}
	}
}

func TestDocumentedDefaults(t *testing.T) {
	kcpCommands := []*cobra.Command{
		httpCmd, socksCmd, spsCmd, tcpCmd, udpCmd, dnsCmd,
		bridgeCmd, serverCmd, clientCmd, tbridgeCmd, tserverCmd, tclientCmd,
	}
	for _, command := range kcpCommands {
		got, err := command.Flags().GetString("kcp-key")
		if err != nil {
			t.Fatalf("%s --kcp-key: %v", command.Name(), err)
		}
		if got != defaultKCPKey {
			t.Fatalf("%s --kcp-key default = %q, want %q", command.Name(), got, defaultKCPKey)
		}
	}

	for _, command := range []*cobra.Command{httpCmd, socksCmd, spsCmd} {
		maxRate, err := command.Flags().GetInt64("max-conns-rate")
		if err != nil || maxRate != 20 {
			t.Fatalf("%s --max-conns-rate default = %d, err=%v", command.Name(), maxRate, err)
		}
		if got := mustDuration(command.Flags(), "auth-cache"); got != 0 {
			t.Fatalf("%s --auth-cache default = %v", command.Name(), got)
		}
		if got := mustDuration(command.Flags(), "traffic-interval"); got != 5*time.Second {
			t.Fatalf("%s --traffic-interval default = %v", command.Name(), got)
		}
		if got := mustDuration(command.Flags(), "control-sleep"); got != 30*time.Second {
			t.Fatalf("%s --control-sleep default = %v", command.Name(), got)
		}
	}

	for _, command := range []*cobra.Command{httpCmd, socksCmd} {
		mode, err := command.Flags().GetString("intelligent")
		if err != nil || mode != "parent" {
			t.Fatalf("%s --intelligent default = %q, err=%v", command.Name(), mode, err)
		}
	}
	defaultMode, err := dnsCmd.Flags().GetString("default")
	if err != nil || defaultMode != "proxy" {
		t.Fatalf("dns --default = %q, err=%v", defaultMode, err)
	}
	wantQueries := []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}
	queries, err := dnsCmd.Flags().GetStringSlice("query")
	if err != nil || !reflect.DeepEqual(queries, wantQueries) {
		t.Fatalf("dns --query = %#v, err=%v", queries, err)
	}
}

func TestCommandsRejectUndocumentedPositionalArguments(t *testing.T) {
	commands := []*cobra.Command{
		agentCmd, bridgeCmd, clientCmd, dnsCmd, httpCmd, keygenCmd, p2pCmd,
		rhttpCmd, serverCmd, socksCmd, spsCmd, tbridgeCmd, tclientCmd, tcpCmd,
		toolsCmd, toolsPortCmd, toolsIPCmd, toolsNATTypeCmd, toolsS5UDPCmd, tserverCmd, tunCmd,
		udpCmd, updateCmd,
	}
	for _, command := range commands {
		if command.Args == nil {
			t.Fatalf("%s has no positional argument validator", command.CommandPath())
		}
		if err := command.Args(command, []string{"unexpected"}); err == nil {
			t.Fatalf("%s accepted an undocumented positional argument", command.CommandPath())
		}
	}
}

func TestDocumentedJumperSchemesShownInHelp(t *testing.T) {
	for _, command := range []*cobra.Command{httpCmd, socksCmd, spsCmd, tcpCmd, serverCmd, clientCmd} {
		flag := command.Flags().Lookup("jumper")
		if flag == nil {
			t.Fatalf("%s missing --jumper", command.Name())
		}
		if !strings.Contains(flag.Usage, "ss://") {
			t.Fatalf("%s --jumper help omits ss://: %q", command.Name(), flag.Usage)
		}
	}
}

func TestV152AdditiveCompatibilityFlags(t *testing.T) {
	// --ca on all 12 TLS-capable commands
	for _, command := range []*cobra.Command{
		httpCmd, tcpCmd, udpCmd, bridgeCmd, serverCmd, clientCmd,
		tbridgeCmd, tserverCmd, tclientCmd, socksCmd, spsCmd, dnsCmd,
	} {
		if command.Flags().Lookup("ca") == nil {
			t.Fatalf("%s missing --ca flag", command.Name())
		}
	}
	if tcpCmd.Flags().Lookup("parent-tls-single") == nil {
		t.Fatal("tcp missing --parent-tls-single")
	}
	if rhttpCmd.Flags().Lookup("conf") == nil {
		t.Fatal("rhttp missing --conf alias")
	}
	if keygenCmd.Flags().Lookup("cn") == nil || keygenCmd.Flags().Lookup("days") == nil || keygenCmd.Flags().ShorthandLookup("d") == nil {
		t.Fatal("keygen missing --cn or -d/--days")
	}
	for _, command := range []*cobra.Command{httpCmd, socksCmd, spsCmd} {
		if command.Flags().Lookup("hosts") == nil {
			t.Fatalf("%s missing --hosts flag", command.Name())
		}
	}
	for _, command := range []*cobra.Command{bridgeCmd, serverCmd, clientCmd} {
		for _, name := range []string{"ws-method", "ws-password", "tcps-method", "tcps-password"} {
			if command.Flags().Lookup(name) == nil {
				t.Fatalf("%s missing --%s flag", command.Name(), name)
			}
		}
		if got := mustStr(command.Flags(), "tcps-password"); got != defaultTunnelTCPSPassword {
			t.Fatalf("%s --tcps-password default = %q, want %q", command.Name(), got, defaultTunnelTCPSPassword)
		}
	}
	if tserverCmd.Flags().Lookup("server-id") == nil {
		t.Fatal("tserver missing --server-id")
	}
	if udpCmd.Flags().Lookup("gc-interval") == nil || udpCmd.Flags().ShorthandLookup("i") == nil {
		t.Fatal("udp missing -i/--gc-interval")
	}
	if got := mustDuration(udpCmd.Flags(), "gc-interval"); got != 60*time.Second {
		t.Fatalf("udp --gc-interval default = %v, want 60s", got)
	}
	if p2pCmd.Flags().Lookup("kcp-method") == nil {
		t.Fatal("p2p missing KCP tuning flags")
	}
	usage := httpCmd.Flags().Lookup("kcp-method").Usage
	for _, method := range []string{"aes", "aes-128", "aes-192", "salsa20", "blowfish", "twofish", "cast5", "3des", "tea", "xtea", "xor", "sm4", "none"} {
		if !strings.Contains(usage, method) {
			t.Errorf("--kcp-method usage %q missing method %q", usage, method)
		}
	}

	// Root persistent diagnostic flags
	for _, name := range []string{"trace", "pprof", "debugger", "debug-dir"} {
		if rootCmd.PersistentFlags().Lookup(name) == nil {
			t.Fatalf("root missing persistent --%s flag", name)
		}
	}
	// HTTP & SPS header tuning and Proxy-Host control
	for _, command := range []*cobra.Command{httpCmd, spsCmd} {
		for _, name := range []string{"http-header-buffer", "http-header-timeout", "disable-proxy-host"} {
			if command.Flags().Lookup(name) == nil {
				t.Fatalf("%s missing --%s flag", command.Name(), name)
			}
		}
	}
	// SOCKS & SPS UDP cache and key rule flags
	for _, command := range []*cobra.Command{socksCmd, spsCmd} {
		for _, name := range []string{"udp-port-cache", "udp-key-rule"} {
			if command.Flags().Lookup(name) == nil {
				t.Fatalf("%s missing --%s flag", command.Name(), name)
			}
		}
	}
	if spsCmd.Flags().Lookup("ssudp-addr") == nil {
		t.Fatal("sps missing --ssudp-addr")
	}
	// -I / --check-parent-interval on http, tcp, udp
	for _, command := range []*cobra.Command{httpCmd, tcpCmd, udpCmd} {
		if command.Flags().Lookup("check-parent-interval") == nil {
			t.Fatalf("%s missing --check-parent-interval", command.Name())
		}
		if sh := command.Flags().ShorthandLookup("I"); sh == nil || sh.Name != "check-parent-interval" {
			t.Fatalf("%s shorthand -I = %v, want check-parent-interval", command.Name(), sh)
		}
	}
	// SSH host-key verification flags on http, socks, sps
	for _, command := range []*cobra.Command{httpCmd, socksCmd, spsCmd} {
		for _, name := range []string{"ssh-known-hosts", "ssh-host-key-sha256"} {
			if command.Flags().Lookup(name) == nil {
				t.Fatalf("%s missing --%s flag", command.Name(), name)
			}
		}
	}
	// tools s5udp flags
	for _, command := range []*cobra.Command{toolsCmd, toolsS5UDPCmd} {
		for _, name := range []string{"s5addr", "s5dns", "s5domain"} {
			if command.Flags().Lookup(name) == nil {
				t.Fatalf("%s missing --%s flag", command.CommandPath(), name)
			}
		}
	}
	// batch LB method documented in --lb-method usage
	for _, command := range []*cobra.Command{httpCmd, socksCmd, spsCmd, tcpCmd, rhttpCmd} {
		flag := command.Flags().Lookup("lb-method")
		if flag == nil || !strings.Contains(flag.Usage, "batch") {
			t.Fatalf("%s --lb-method usage %v does not list batch", command.Name(), flag)
		}
	}
	// Tunnel timeout shorthands: -i on bridge/server/client, -t on udp/tserver/tclient
	for _, command := range []*cobra.Command{bridgeCmd, serverCmd, clientCmd} {
		if sh := command.Flags().ShorthandLookup("i"); sh == nil || sh.Name != "timeout" {
			t.Fatalf("%s shorthand -i = %v, want timeout", command.Name(), sh)
		}
	}
	for _, command := range []*cobra.Command{udpCmd, tserverCmd, tclientCmd} {
		if sh := command.Flags().ShorthandLookup("t"); sh == nil || sh.Name != "timeout" {
			t.Fatalf("%s shorthand -t = %v, want timeout", command.Name(), sh)
		}
	}
	// tcp WS cipher shorthands (-a, -d, -A; -D stays --daemon)
	for short, want := range map[string]string{
		"a": "local-ws-method",
		"d": "local-ws-password",
		"A": "parent-ws-method",
	} {
		if sh := tcpCmd.Flags().ShorthandLookup(short); sh == nil || sh.Name != want {
			t.Fatalf("tcp shorthand -%s = %v, want %s", short, sh, want)
		}
	}
	// -f / --forever on tun, agent, p2p
	for _, command := range []*cobra.Command{tunCmd, agentCmd, p2pCmd} {
		if command.Flags().Lookup("forever") == nil {
			t.Fatalf("%s missing --forever", command.Name())
		}
		if sh := command.Flags().ShorthandLookup("f"); sh == nil || sh.Name != "forever" {
			t.Fatalf("%s shorthand -f = %v, want forever", command.Name(), sh)
		}
	}
}
