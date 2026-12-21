package cli

import (
	"context"
	"os"
	"os/signal"
	"syscall"
)

// Only commands that honor cancellation wrap their context with signals;
// intercepting them globally would stop the default termination of commands
// that do not check a context.
func signalContext(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}
