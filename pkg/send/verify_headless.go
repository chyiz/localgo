//go:build headless

package send

import (
	"fmt"

	"github.com/bethropolis/localgo/pkg/discovery"
	"github.com/bethropolis/localgo/pkg/model"
)

// VerifyDeviceFingerprint fails closed in headless builds whenever a cached peer's
// fingerprint changes, because no interactive terminal confirmation is available.
func VerifyDeviceFingerprint(peerCache *discovery.PeerCache, targetDevice *model.Device) error {
	if targetDevice == nil || targetDevice.Fingerprint == "" {
		return nil
	}
	for _, cached := range peerCache.GetPeers() {
		if cached.Alias == targetDevice.Alias && cached.Fingerprint != targetDevice.Fingerprint {
			return fmt.Errorf("security verification failed: fingerprint for %q changed and no interactive terminal is available to confirm", targetDevice.Alias)
		}
	}
	return nil
}
