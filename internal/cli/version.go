package cli

import (
	"encoding/json"
	"fmt"
	"runtime"

	"github.com/spf13/cobra"
)

var version = "v0.6.0"

type versionJSON struct {
	Version    int    `json:"version"`
	CliVersion string `json:"cli_version"`
	GoVersion  string `json:"go_version"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "print version",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := rejectTrustDeviceFlag(cmd); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if isJSONFlag(cmd) {
				if err := json.NewEncoder(out).Encode(versionJSON{
					Version:    1,
					CliVersion: version,
					GoVersion:  runtime.Version(),
					OS:         runtime.GOOS,
					Arch:       runtime.GOARCH,
				}); err != nil {
					return fmt.Errorf("version: %w", err)
				}
				return nil
			}
			if _, err := fmt.Fprintf(out, "rdcli %s\n", version); err != nil {
				return fmt.Errorf("version: %w", err)
			}
			return nil
		},
	}
}
