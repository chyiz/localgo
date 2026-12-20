//go:build headless

package handlers

import (
	"time"

	"github.com/bethropolis/localgo/pkg/model"
)

// promptTimeout bounds how long an accept prompt waits for input.
// Expiry (or any prompt failure) fails closed: the transfer is rejected.
const promptTimeout = 30 * time.Second

func (h *ReceiveHandler) promptUserForAcceptance(_ model.DeviceInfo, _ map[string]model.FileDto) bool {
	h.logger.Warn("Rejecting transfer: interactive prompt unavailable in headless build")
	return false
}

func (h *ReceiveHandler) promptForClipboard(_, _, _ string) bool {
	h.logger.Warn("Rejecting clipboard transfer: interactive prompt unavailable in headless build")
	return false
}
