//go:build headless

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/bethropolis/localgo/pkg/model"
)

// OutputFormat represents the output format type.
type OutputFormat string

const (
	FormatJSON  OutputFormat = "json"
	FormatTable OutputFormat = "table"
	FormatQuiet OutputFormat = "quiet"
)

// OutputWriter handles different output formats without interactive TUI dependencies.
type OutputWriter struct {
	format OutputFormat
	writer *tabwriter.Writer
}

// NewOutputWriter creates a new output writer.
func NewOutputWriter(format OutputFormat) *OutputWriter {
	return &OutputWriter{
		format: format,
		writer: tabwriter.NewWriter(os.Stdout, 0, 8, 2, ' ', 0),
	}
}

// WriteDevices outputs a list of devices in the specified format.
func (ow *OutputWriter) WriteDevices(devices []*model.Device, method string) error {
	switch ow.format {
	case FormatJSON:
		return ow.writeDevicesJSON(devices)
	case FormatQuiet:
		return ow.writeDevicesQuiet(devices)
	default:
		return ow.writeDevicesTable(devices, method)
	}
}

// WriteDeviceInfo outputs device information.
func (ow *OutputWriter) WriteDeviceInfo(info DeviceInfo) error {
	switch ow.format {
	case FormatJSON:
		return ow.writeJSON(info)
	default:
		return ow.writeDeviceInfoTable(info)
	}
}

// WriteMessage outputs a simple message.
func (ow *OutputWriter) WriteMessage(message string) {
	if ow.format != FormatQuiet {
		fmt.Println(message)
	}
}

// WriteError outputs an error message.
func (ow *OutputWriter) WriteError(err error) {
	fmt.Fprintf(os.Stderr, "%s Error: %v\n", IconCross, err)
}

// WriteProgress outputs progress information.
func (ow *OutputWriter) WriteProgress(message string) {
	if ow.format != FormatQuiet {
		fmt.Printf("%s %s\n", IconSpinner, message)
	}
}

// WriteSuccess outputs a success message.
func (ow *OutputWriter) WriteSuccess(message string) {
	if ow.format != FormatQuiet {
		fmt.Printf("%s %s\n", IconCheck, message)
	}
}

// WriteWarning outputs a warning message.
func (ow *OutputWriter) WriteWarning(message string) {
	if ow.format != FormatQuiet {
		fmt.Printf("%s %s\n", IconWarning, message)
	}
}

// Flush flushes the output writer.
func (ow *OutputWriter) Flush() error {
	if ow.writer != nil {
		return ow.writer.Flush()
	}
	return nil
}

func shortFingerprint(fp string) string {
	if len(fp) > 16 {
		return fp[:16]
	}
	return fp
}

func (ow *OutputWriter) writeDevicesJSON(devices []*model.Device) error {
	return ow.writeJSON(map[string]interface{}{
		"devices":   devices,
		"count":     len(devices),
		"timestamp": time.Now().Format(time.RFC3339),
	})
}

func (ow *OutputWriter) writeDevicesTable(devices []*model.Device, method string) error {
	if len(devices) == 0 {
		fmt.Printf("No devices found via %s\n", method)
		return nil
	}
	fmt.Printf("Found %d device(s) via %s:\n\n", len(devices), method)
	fmt.Fprintf(ow.writer, "ALIAS\tIP ADDRESS\tPROTOCOL\tPORT\tDEVICE TYPE\tFINGERPRINT\n")
	fmt.Fprintf(ow.writer, "-----\t----------\t--------\t----\t-----------\t-----------\n")
	for _, device := range devices {
		fmt.Fprintf(ow.writer, "%s\t%s\t%s\t%d\t%s\t%s...\n",
			TruncateString(Sanitize(device.Alias), 20),
			device.IP,
			strings.ToUpper(string(device.Protocol)),
			device.Port,
			string(device.DeviceType),
			shortFingerprint(device.Fingerprint),
		)
	}
	return ow.writer.Flush()
}

func (ow *OutputWriter) writeDevicesQuiet(devices []*model.Device) error {
	for _, device := range devices {
		fmt.Printf("%s\t%s\t%s\t%d\t%s\n",
			Sanitize(device.Alias),
			device.IP,
			device.Protocol,
			device.Port,
			shortFingerprint(device.Fingerprint)+"...")
	}
	return nil
}

// DeviceInfo represents device information for output.
type DeviceInfo struct {
	Alias         string `json:"alias"`
	Version       string `json:"version"`
	DeviceModel   string `json:"deviceModel"`
	DeviceType    string `json:"deviceType"`
	Fingerprint   string `json:"fingerprint"`
	Port          int    `json:"port"`
	Protocol      string `json:"protocol"`
	DownloadDir   string `json:"downloadDir"`
	HasPin        bool   `json:"hasPin"`
	MulticastAddr string `json:"multicastAddr"`
}

func (ow *OutputWriter) writeDeviceInfoTable(info DeviceInfo) error {
	pinState := "Disabled"
	if info.HasPin {
		pinState = "Enabled"
	}
	fmt.Printf("%s  LocalGo Device Information\n", IconDevice)
	fmt.Printf("Alias: %s\nProtocol: LocalSend v%s\nDevice Model: %s\nDevice Type: %s\nPort: %d\nTransport: %s\nDownload Dir: %s\nPIN Protection: %s\nMulticast: %s\nFingerprint: %s\n",
		info.Alias, info.Version, info.DeviceModel, info.DeviceType, info.Port,
		strings.ToUpper(info.Protocol), info.DownloadDir, pinState, info.MulticastAddr, info.Fingerprint)
	return nil
}

func (ow *OutputWriter) writeJSON(data interface{}) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(data)
}

// PickDevice is unavailable in headless builds and returns nil.
func PickDevice(_ []*model.Device, _ bool) *model.Device {
	return nil
}
