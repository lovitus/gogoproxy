//go:build with_gvisor

package tun

import (
	"testing"

	sing_tun "github.com/sagernet/sing-tun"
)

func TestReleaseBuildIncludesGVisor(t *testing.T) {
	if !sing_tun.WithGVisor {
		t.Fatal("release build tag did not include gVisor")
	}
}
