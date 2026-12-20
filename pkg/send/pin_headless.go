//go:build headless

package send

import "github.com/bethropolis/localgo/pkg/cli"

// PromptForPIN exposes the PIN prompt helper to other commands (always fails closed in headless builds).
func PromptForPIN(reason string) (string, bool) {
	return promptForPIN(reason)
}

func promptForPIN(reason string) (string, bool) {
	if cli.JSONMode() {
		cli.EmitEvent(cli.IPCEvent{Type: cli.EventPINRequired, Data: reason})
	}
	return "", false
}
