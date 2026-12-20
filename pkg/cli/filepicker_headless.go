//go:build headless

package cli

import "fmt"

// LaunchFilePicker is unavailable in headless builds.
func LaunchFilePicker() (string, error) {
	return "", fmt.Errorf("interactive file picker unavailable in headless build")
}
