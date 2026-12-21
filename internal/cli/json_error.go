package cli

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/spf13/cobra"
)

type errorJSON struct {
	Version int    `json:"version"`
	Success bool   `json:"success"`
	Error   string `json:"error"`
}

// SilentExitError ends the process with Code without writing to stderr. It is
// used when a command already reported its result on stdout, such as an
// offline ping.
type SilentExitError struct {
	Code int
}

func (e *SilentExitError) Error() string { return fmt.Sprintf("exit status %d", e.Code) }

func (e *SilentExitError) ExitCode() int { return e.Code }

func (e *SilentExitError) Silent() bool { return true }

func isSilentExit(err error) bool {
	var silent interface{ Silent() bool }
	return errors.As(err, &silent) && silent.Silent()
}

// emitJSONError writes the shared structured failure object when --json is
// active and returns err unchanged so the exit-code and stderr contract stays
// intact. Silent exits already produced their stdout result.
func emitJSONError(cmd *cobra.Command, err error) error {
	if err == nil || !isJSONFlag(cmd) || isSilentExit(err) {
		return err
	}
	if writeErr := json.NewEncoder(cmd.OutOrStdout()).Encode(errorJSON{
		Version: 1,
		Success: false,
		Error:   err.Error(),
	}); writeErr != nil {
		return fmt.Errorf("%w (writing JSON error: %v)", err, writeErr)
	}
	return err
}
