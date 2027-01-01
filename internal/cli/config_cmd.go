package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"reflect"
	"runtime"
	"strconv"

	"github.com/4nkitd/rustdesk-cli/internal/config"

	"github.com/spf13/cobra"
)

func newConfigCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "inspect the configuration file",
	}

	pathCmd := &cobra.Command{
		Use:   "path",
		Short: "print the configuration file path",
		Args:  exactArgs(0, "usage: rdcli config path"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) != 0 {
				return usageErrorf("usage: rdcli config path")
			}
			if err := rejectTrustDeviceFlag(cmd); err != nil {
				return err
			}
			if _, err := fmt.Fprintln(cmd.OutOrStdout(), config.Path()); err != nil {
				return fmt.Errorf("config path: %w", err)
			}
			return nil
		},
	}

	checkCmd := &cobra.Command{
		Use:   "check",
		Short: "report config path, mode, and owner without printing file contents",
		Args:  exactArgs(0, "usage: rdcli config check"),
		RunE:  runConfigCheck,
	}

	cmd.AddCommand(pathCmd, checkCmd)
	return cmd
}

type configCheckResult struct {
	Path    string `json:"path"`
	Exists  bool   `json:"exists"`
	Type    string `json:"type"`
	Mode    string `json:"mode"`
	Owner   string `json:"owner"`
	OwnerOK *bool  `json:"owner_ok,omitempty"`
	Status  string `json:"status"`
}

func inspectConfig() (configCheckResult, error) {
	path := config.Path()
	result := configCheckResult{Path: path, Type: "missing", Mode: "-", Owner: "-", Status: "missing (not created yet)"}
	info, statErr := os.Lstat(path)
	if statErr != nil {
		if !os.IsNotExist(statErr) {
			result.Type = "unreadable"
			result.Status = "unreadable"
			return result, statErr
		}
		return result, nil
	}
	result.Exists = true
	result.Mode = fmt.Sprintf("%04o", info.Mode().Perm())
	result.Owner, result.OwnerOK = describeOwner(info)
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		result.Type = "symlink"
		result.Status = "symlink rejected"
	case !info.Mode().IsRegular():
		result.Type = "non-regular"
		result.Status = "non-regular file rejected"
	case runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0:
		result.Type = "regular"
		result.Status = fmt.Sprintf("permissions too open; run: chmod 600 %s", path)
	case info.Size() > config.MaxConfigBytes:
		result.Type = "regular"
		result.Status = fmt.Sprintf("larger than %d bytes", config.MaxConfigBytes)
	default:
		result.Type = "regular"
		result.Status = "ok"
	}
	return result, nil
}

func runConfigCheck(cmd *cobra.Command, args []string) error {
	if len(args) != 0 {
		return usageErrorf("usage: rdcli config check")
	}
	if err := rejectTrustDeviceFlag(cmd); err != nil {
		return err
	}
	result, err := inspectConfig()
	if err != nil {
		if writeErr := writeConfigCheck(cmd, result); writeErr != nil {
			return writeErr
		}
		return fmt.Errorf("config check: %w", err)
	}
	return writeConfigCheck(cmd, result)
}

func writeConfigCheck(cmd *cobra.Command, result configCheckResult) error {
	out := cmd.OutOrStdout()
	if isJSONFlag(cmd) {
		return json.NewEncoder(out).Encode(result)
	}
	lines := []string{
		fmt.Sprintf("path: %s", result.Path),
		fmt.Sprintf("exists: %t", result.Exists),
		fmt.Sprintf("type: %s", result.Type),
		fmt.Sprintf("mode: %s", result.Mode),
		fmt.Sprintf("owner: %s", result.Owner),
		fmt.Sprintf("status: %s", result.Status),
	}
	for _, line := range lines {
		if _, err := fmt.Fprintln(out, line); err != nil {
			return fmt.Errorf("config check: %w", err)
		}
	}
	return nil
}

func describeOwner(info os.FileInfo) (string, *bool) {
	uid, ok := fileOwnerID(info)
	if !ok {
		return "unavailable on this platform", nil
	}
	current := ""
	if u, err := user.Current(); err == nil {
		current = u.Uid
	}
	same := current != "" && current == strconv.FormatUint(uid, 10)
	ownerOK := same
	if current == "" {
		return fmt.Sprintf("uid %d (current user unavailable)", uid), nil
	}
	if same {
		return fmt.Sprintf("current user (uid %d)", uid), &ownerOK
	}
	return fmt.Sprintf("different user (uid %d)", uid), &ownerOK
}

func fileOwnerID(info os.FileInfo) (uint64, bool) {
	value := reflect.ValueOf(info.Sys())
	for value.IsValid() && (value.Kind() == reflect.Pointer || value.Kind() == reflect.Interface) {
		if value.IsNil() {
			return 0, false
		}
		value = value.Elem()
	}
	if !value.IsValid() || value.Kind() != reflect.Struct {
		return 0, false
	}
	field := value.FieldByName("Uid")
	if !field.IsValid() {
		return 0, false
	}
	switch field.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return field.Uint(), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if field.Int() < 0 {
			return 0, false
		}
		return uint64(field.Int()), true
	default:
		return 0, false
	}
}
