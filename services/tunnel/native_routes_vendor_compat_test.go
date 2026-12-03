//go:build vendor_compat

package tunnel

import "testing"

// This models the unextended v15.2 peer's anonymous stream handoff across
// silent targets. The peer sends no stream-claim acknowledgement.
func TestNativeRoutesReuseOneDiscoveryWithSilentOrigin(t *testing.T) {
	testNativeRoutesWithSilentOrigins(t, true)
}
