package cmd

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"goproxy/transport"
	"goproxy/utils"
)

const defaultKCPKey = "secrect"
const defaultTunnelTCPSPassword = "snail007's_goproxy"
const jumperHelp = "proxy for tcp, tls, ws, wss, h2 or h2c parents (http://, https://, socks5://, socks5s://, ss://)"
const udpJumperHelp = jumperHelp + ". UDP forwarding requires a SOCKS5 UDP relay or Shadowsocks UDP."
const localBindIPsHelp = "additional local IP for TCP proxy-loop detection, e.g. a public NAT address (repeatable)"

func addOutboundDNSFlags(f *pflag.FlagSet) {
	f.StringSliceP("dns-address", "q", nil, "custom DNS server address(es) for outbound dialing")
	f.VarP(&durationValue{5 * time.Minute, time.Second}, "dns-ttl", "e", "custom DNS cache TTL in seconds")
	f.String("dns-interface", "", "network interface used for custom DNS queries")
}

func addProxyStreamFlags(f *pflag.FlagSet) {
	f.String("encrypt-key", "", "fallback local-side AES key")
	f.BoolP("compress", "c", false, "compress (local side, alias for -m)")
	local := f.StringP("local-key", "z", "", "local-side AES key")
	f.StringVar(local, "local-encrypt", "", "alias for --local-key")
	parent := f.StringP("parent-key", "Z", "", "parent-side AES key")
	f.StringVar(parent, "parent-encrypt", "", "alias for --parent-key")
	f.BoolP("local-compress", "m", false, "compress local side")
	f.BoolP("parent-compress", "M", false, "compress parent side")
}

func addWSCipherFlags(f *pflag.FlagSet, sides ...string) {
	for _, side := range sides {
		f.String(side+"-ws-method", transport.DefaultWSMethod, side+" WebSocket cipher method")
		f.String(side+"-ws-password", transport.DefaultWSPassword, side+" WebSocket cipher password")
	}
}

func addTunnelCipherFlags(f *pflag.FlagSet, side string) {
	addWSCipherFlags(f, side)
	f.String("ws-method", transport.DefaultWSMethod, "WebSocket cipher method")
	f.String("ws-password", transport.DefaultWSPassword, "WebSocket cipher password")
	f.String("tcps-method", transport.DefaultWSMethod, "TCPS cipher method")
	f.String("tcps-password", defaultTunnelTCPSPassword, "TCPS cipher password")
}

func tunnelWSCipherFlags(f *pflag.FlagSet, side string) utils.WSCipherConfig {
	cfg := wsCipherFlags(f, side)
	if f.Lookup("ws-method") != nil && f.Changed("ws-method") {
		cfg.Method = mustStr(f, "ws-method")
	}
	if f.Lookup("ws-password") != nil && f.Changed("ws-password") {
		cfg.Password = mustStr(f, "ws-password")
	}
	return cfg
}

func tunnelTCPSCipherFlags(f *pflag.FlagSet) utils.StreamCipherConfig {
	return utils.StreamCipherConfig{
		Method:   mustStr(f, "tcps-method"),
		Password: mustStr(f, "tcps-password"),
	}
}

func addTLSCAFlag(f *pflag.FlagSet) {
	f.StringP("ca", "", "", "TLS CA certificate file (supports base64://)")
}

type udpPortValue struct {
	raw     string
	port    int
	enabled bool
}

func (v *udpPortValue) Set(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		v.raw = ""
		v.port = 0
		v.enabled = false
		return nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("invalid --udp-port %q: expected empty, 0, or 1..65535", raw)
	}
	v.raw = raw
	v.port = n
	v.enabled = true
	return nil
}

func (v *udpPortValue) String() string { return v.raw }
func (v *udpPortValue) Type() string   { return "string" }

func addUDPPortFlag(f *pflag.FlagSet) {
	f.Var(&udpPortValue{}, "udp-port", "set a shared SOCKS5 UDP relay port (empty disables, 0 picks one at startup, 1..65535 fixes the port). Concurrent clients on one IP can declare distinct source ports in UDP ASSOCIATE")
}

func mustUDPPort(f *pflag.FlagSet) (int, bool) {
	flag := f.Lookup("udp-port")
	if flag == nil {
		return 0, false
	}
	if v, ok := flag.Value.(*udpPortValue); ok {
		return v.port, v.enabled
	}
	return mustInt(f, "udp-port"), f.Changed("udp-port")
}

func addTCPSFlags(f *pflag.FlagSet, tcpForward bool) {
	localMethod, parentMethod, localPassword, parentPassword := "", "", "w", "W"
	if tcpForward {
		localMethod, parentMethod, localPassword, parentPassword = "m", "M", "z", "Z"
	}
	f.StringP("local-tcps-method", localMethod, transport.DefaultWSMethod, "local TCPS cipher method")
	f.StringP("parent-tcps-method", parentMethod, transport.DefaultWSMethod, "parent TCPS cipher method")
	f.StringP("local-tcps-password", localPassword, transport.DefaultWSPassword, "local TCPS cipher password")
	f.StringP("parent-tcps-password", parentPassword, transport.DefaultWSPassword, "parent TCPS cipher password")
}

func tcpsCipherFlags(f *pflag.FlagSet, side string) utils.StreamCipherConfig {
	return utils.StreamCipherConfig{
		Method: mustStr(f, side+"-tcps-method"), Password: mustStr(f, side+"-tcps-password"),
	}
}

func validateTCPSFlags(cmd *cobra.Command, _ []string) error {
	for _, name := range []string{"local-tcps-method", "local-tcps-password", "parent-tcps-method", "parent-tcps-password"} {
		if cmd.Flags().Changed(name) && mustStr(cmd.Flags(), name) == "" {
			return fmt.Errorf("--%s requires a nonempty value", name)
		}
	}
	return nil
}

func wsCipherFlags(f *pflag.FlagSet, side string) utils.WSCipherConfig {
	return utils.WSCipherConfig{
		Method: mustStr(f, side+"-ws-method"), Password: mustStr(f, side+"-ws-password"),
	}
}

func mustStr(f *pflag.FlagSet, name string) string {
	v, _ := f.GetString(name)
	return v
}

func mustBool(f *pflag.FlagSet, name string) bool {
	v, _ := f.GetBool(name)
	return v
}

func mustInt64(f *pflag.FlagSet, name string) int64 {
	v, _ := f.GetInt64(name)
	return v
}

func mustByteRate(f *pflag.FlagSet, name string) (int64, error) {
	v, err := f.GetString(name)
	if err != nil {
		return 0, err
	}
	return utils.ParseByteRate(v)
}

func mustByteRateAlias(f *pflag.FlagSet, name, alias string) (int64, error) {
	if f.Lookup(alias) != nil && f.Changed(alias) {
		v, err := f.GetString(alias)
		if err != nil {
			return 0, err
		}
		return utils.ParseByteRate(v)
	}
	return mustByteRate(f, name)
}

func mustDuration(f *pflag.FlagSet, name string) time.Duration {
	v, _ := f.GetDuration(name)
	return v
}

type durationValue struct {
	value time.Duration
	unit  time.Duration
}

func (d *durationValue) Set(raw string) error {
	value, err := parseDurationUnit(raw, d.unit)
	if err != nil {
		return err
	}
	d.value = value
	return nil
}

func (d *durationValue) String() string { return d.value.String() }
func (d *durationValue) Type() string   { return "duration" }

// durationSecondsFlag accepts documented bare second values while retaining
// standard Go duration forms such as 500ms and 2m.
func durationSecondsFlag(f *pflag.FlagSet, name string, value time.Duration, usage string) {
	f.Var(&durationValue{value, time.Second}, name, usage)
}

func durationMillisFlag(f *pflag.FlagSet, name string, value time.Duration, usage string) {
	f.Var(&durationValue{value, time.Millisecond}, name, usage+" (bare values are milliseconds)")
}

func parseDurationUnit(raw string, unit time.Duration) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if n < 0 || n > math.MaxInt64/int64(unit) {
			return 0, fmt.Errorf("duration out of range: %s", raw)
		}
		return time.Duration(n) * unit, nil
	}
	duration, err := time.ParseDuration(raw)
	if err != nil {
		return 0, err
	}
	if duration < 0 {
		return 0, fmt.Errorf("duration must be non-negative: %s", raw)
	}
	return duration, nil
}

func parseDurationMillis(raw string, fallback time.Duration) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fallback, nil
	}
	return parseDurationUnit(raw, time.Millisecond)
}

func mustDurationMillis(f *pflag.FlagSet, name string, fallback time.Duration) (time.Duration, error) {
	if f.Lookup(name) == nil {
		return fallback, nil
	}
	raw, err := f.GetString(name)
	if err != nil {
		return 0, err
	}
	return parseDurationMillis(raw, fallback)
}

func mustStringSlice(f *pflag.FlagSet, name string) []string {
	if flag := f.Lookup(name); flag != nil && flag.Value.Type() == "stringArray" {
		v, _ := f.GetStringArray(name)
		return v
	}
	v, _ := f.GetStringSlice(name)
	return v
}

func mustExpandedAddrs(f *pflag.FlagSet, name string) ([]string, error) {
	v, _ := f.GetStringSlice(name)
	return utils.ExpandAddrSpecs(v)
}

func mustCertBytes(f *pflag.FlagSet) (certBytes, keyBytes []byte, err error) {
	cert, _ := f.GetString("cert")
	key, _ := f.GetString("key")
	var ok bool
	certBytes, ok, err = utils.DecodeBase64Value(cert)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		certBytes = nil
	}
	keyBytes, ok, err = utils.DecodeBase64Value(key)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		keyBytes = nil
	}
	return certBytes, keyBytes, nil
}

func mustCABytes(f *pflag.FlagSet) ([]byte, error) {
	if f.Lookup("ca") == nil {
		return nil, nil
	}
	raw, err := f.GetString("ca")
	if err != nil {
		return nil, err
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	data, ok, err := utils.DecodeBase64Value(raw)
	if err != nil {
		return nil, err
	}
	if ok {
		return data, nil
	}
	data, err = utils.ReadFileLimit(raw, 4<<20)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate %q: %w", raw, err)
	}
	return data, nil
}

func mustInt(f *pflag.FlagSet, name string) int {
	v, _ := f.GetInt(name)
	return v
}

func optionalStr(f *pflag.FlagSet, name string) string {
	if f.Lookup(name) == nil {
		return ""
	}
	v, _ := f.GetString(name)
	return v
}

func optionalBool(f *pflag.FlagSet, name string) bool {
	if f.Lookup(name) == nil {
		return false
	}
	v, _ := f.GetBool(name)
	return v
}

func mustStrAlias(f *pflag.FlagSet, name, alias string) string {
	if f.Lookup(alias) != nil && f.Changed(alias) {
		return mustStr(f, alias)
	}
	return mustStr(f, name)
}

func mustBoolAlias(f *pflag.FlagSet, name, alias string) bool {
	if f.Lookup(alias) != nil && f.Changed(alias) {
		return mustBool(f, alias)
	}
	return mustBool(f, name)
}

func mustBoolOrChanged(f *pflag.FlagSet, name string, changedNames ...string) bool {
	if mustBool(f, name) {
		return true
	}
	for _, changedName := range changedNames {
		if f.Lookup(changedName) != nil && f.Changed(changedName) {
			return true
		}
	}
	return false
}

func logPath(f *pflag.FlagSet) string {
	if v := optionalStr(f, "log"); v != "" {
		return v
	}
	return optionalStr(f, "log-file")
}

func setupLogging(f *pflag.FlagSet) {
	utils.SetupLoggingFull(logPath(f), optionalBool(f, "trace") || rootTrace, optionalBool(f, "debug"), optionalBool(f, "warn"), optionalBool(f, "nolog"))
}

func addKCPTuningFlags(f *pflag.FlagSet) {
	cfg := transport.DefaultKCPConfig("default")
	f.StringP("kcp-method", "", cfg.Crypt, "KCP crypt method: aes|aes-128|aes-192|salsa20|blowfish|twofish|cast5|3des|tea|xtea|xor|sm4|none")
	f.StringP("kcp-mode", "", cfg.Mode, "KCP profile: fast3|fast2|fast|normal|manual")
	f.IntP("kcp-mtu", "", cfg.MTU, "KCP maximum transmission unit")
	f.IntP("kcp-sndwnd", "", cfg.SndWnd, "KCP send window size")
	f.IntP("kcp-rcvwnd", "", cfg.RcvWnd, "KCP receive window size")
	f.IntP("kcp-ds", "", cfg.DataShard, "KCP reed-solomon data shards")
	f.IntP("kcp-ps", "", cfg.ParityShard, "KCP reed-solomon parity shards")
	f.IntP("kcp-dscp", "", cfg.DSCP, "KCP DSCP value")
	f.BoolP("kcp-nocomp", "", cfg.NoComp, "KCP compatibility flag; kcp-go v5 has no packet compression layer")
	f.BoolP("kcp-acknodelay", "", cfg.AckNodelay, "KCP flush ACKs immediately")
	f.IntP("kcp-nodelay", "", cfg.NoDelay, "KCP nodelay parameter")
	f.IntP("kcp-interval", "", cfg.Interval, "KCP update interval in milliseconds")
	f.IntP("kcp-resend", "", cfg.Resend, "KCP fast resend parameter")
	f.IntP("kcp-nc", "", cfg.NoCongestion, "KCP no congestion parameter")
	f.IntP("kcp-sockbuf", "", cfg.SockBuf, "KCP UDP socket buffer size")
	f.IntP("kcp-keepalive", "", cfg.KeepAlive, "KCP compatibility keepalive value")
	f.IntP("nodelay", "", cfg.NoDelay, "alias for --kcp-nodelay")
	// HTTP and SOCKS own --interval for their domain reachability checks.
	if f.Lookup("interval") == nil {
		f.IntP("interval", "", cfg.Interval, "alias for --kcp-interval")
	}
	f.IntP("resend", "", cfg.Resend, "alias for --kcp-resend")
	f.IntP("nc", "", cfg.NoCongestion, "alias for --kcp-nc")
}

func mustKCPConfig(f *pflag.FlagSet) *transport.KCPConfig {
	if f.Lookup("kcp-key") == nil {
		return nil
	}
	cfg := transport.DefaultKCPConfig(mustStr(f, "kcp-key"))
	if f.Lookup("kcp-method") == nil {
		return &cfg
	}
	cfg.Crypt = mustStr(f, "kcp-method")
	cfg.Mode = mustStr(f, "kcp-mode")
	cfg.MTU = mustInt(f, "kcp-mtu")
	cfg.SndWnd = mustInt(f, "kcp-sndwnd")
	cfg.RcvWnd = mustInt(f, "kcp-rcvwnd")
	cfg.DataShard = mustInt(f, "kcp-ds")
	cfg.ParityShard = mustInt(f, "kcp-ps")
	cfg.DSCP = mustInt(f, "kcp-dscp")
	cfg.NoComp = mustBool(f, "kcp-nocomp")
	cfg.AckNodelay = mustBool(f, "kcp-acknodelay")
	cfg.NoDelay = mustInt(f, "kcp-nodelay")
	cfg.Interval = mustInt(f, "kcp-interval")
	cfg.Resend = mustInt(f, "kcp-resend")
	cfg.NoCongestion = mustInt(f, "kcp-nc")
	if f.Changed("nodelay") {
		cfg.NoDelay = mustInt(f, "nodelay")
	}
	if f.Changed("interval") && f.Lookup("interval").Value.Type() == "int" {
		cfg.Interval = mustInt(f, "interval")
	}
	if f.Changed("resend") {
		cfg.Resend = mustInt(f, "resend")
	}
	if f.Changed("nc") {
		cfg.NoCongestion = mustInt(f, "nc")
	}
	cfg.SockBuf = mustInt(f, "kcp-sockbuf")
	cfg.KeepAlive = mustInt(f, "kcp-keepalive")
	return &cfg
}
