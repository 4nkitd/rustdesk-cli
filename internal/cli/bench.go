package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

type benchJSON struct {
	Version      int       `json:"version"`
	ID           string    `json:"id"`
	Transport    string    `json:"transport"`
	Secured      bool      `json:"secured"`
	ConnectMS    float64   `json:"connect_ms"`
	Samples      int       `json:"samples"`
	RTTMinMS     float64   `json:"rtt_min_ms"`
	RTTP50MS     float64   `json:"rtt_p50_ms"`
	RTTP95MS     float64   `json:"rtt_p95_ms"`
	RTTMaxMS     float64   `json:"rtt_max_ms"`
	RTTSamplesMS []float64 `json:"rtt_samples_ms"`
}

const benchHelp = `Measure one peer connection and round-trip latency using the RustDesk protocol.
The command opens one authenticated default diagnostic session, records
connect_ms for dialing, the secure handshake, and login, then sends the
requested TestDelay keepalive round trips (default 5, range 1-50) and reports
the minimum, p50, p95, and maximum round-trip time in milliseconds rounded to
one decimal place. Percentiles use nearest-rank order statistics.

The benchmark is read-only apart from TestDelay keepalives and the default
diagnostic login, which may briefly start desktop capture on the peer like
doctor. It opens no shell, terminal, file transfer, tunnel, clipboard, or
screenshot request. --timeout bounds the whole benchmark, including every
sample. Results are observations of one moment, not guarantees about the peer
or network.`

func newBenchCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "bench [<ref>]",
		Short: "measure connection and round-trip latency to one peer",
		Long:  benchHelp,
		Args:  maxNArgs(1, "usage: rdcli bench <ref> [--samples N]"),
		RunE:  runBench,
	}
	cmd.Flags().Int("samples", hbb.DefaultBenchSamples, "number of TestDelay round trips (1-50)")
	return cmd
}

func runBench(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	defer func() {
		err = finishAudit(cmd, started, AuditEvent{Action: "bench", PeerID: peerID, Server: getServerFlag(cmd)}, err)
	}()
	defer func() { err = emitJSONError(cmd, err) }()
	samples, err := cmd.Flags().GetInt("samples")
	if err != nil {
		return usageErrorf("invalid --samples: %v", err)
	}
	if samples < 1 || samples > hbb.MaxBenchSamples {
		return usageErrorf("--samples must be between 1 and %d", hbb.MaxBenchSamples)
	}
	peerID, password, remaining, err := resolveTarget(cmd, args)
	if err != nil {
		return err
	}
	if len(remaining) != 0 {
		return usageErrorf("unexpected arguments: %v", remaining)
	}
	opts, err := dialOptsChecked(cmd, peerID, password, pb.ConnType_DEFAULT_CONN)
	if err != nil {
		return err
	}
	server := getServerFlag(cmd)
	if err := beginAudit(cmd, AuditEvent{Action: "bench", PeerID: peerID, Server: server}); err != nil {
		return err
	}
	result, err := hbb.Bench(opts, samples)
	if err != nil {
		return err
	}
	return writeBench(cmd, peerID, result)
}

func writeBench(cmd *cobra.Command, peerID string, result hbb.BenchResult) error {
	out := cmd.OutOrStdout()
	id := hbb.PrintableText(peerID)
	if isJSONFlag(cmd) {
		samples := result.RTTSamplesMS
		if samples == nil {
			samples = []float64{}
		}
		payload := benchJSON{
			Version: 1, ID: id, Transport: result.Transport, Secured: result.Secured,
			ConnectMS: result.ConnectMS, Samples: result.Samples,
			RTTMinMS: result.RTTMinMS, RTTP50MS: result.RTTP50MS,
			RTTP95MS: result.RTTP95MS, RTTMaxMS: result.RTTMaxMS,
			RTTSamplesMS: samples,
		}
		if err := json.NewEncoder(out).Encode(payload); err != nil {
			return fmt.Errorf("bench: %w", err)
		}
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "version: 1\n")
	fmt.Fprintf(&b, "id: %s\n", id)
	fmt.Fprintf(&b, "transport: %s\n", result.Transport)
	fmt.Fprintf(&b, "secured: %t\n", result.Secured)
	fmt.Fprintf(&b, "connect_ms: %.1f\n", result.ConnectMS)
	fmt.Fprintf(&b, "samples: %d\n", result.Samples)
	fmt.Fprintf(&b, "rtt_min_ms: %.1f\n", result.RTTMinMS)
	fmt.Fprintf(&b, "rtt_p50_ms: %.1f\n", result.RTTP50MS)
	fmt.Fprintf(&b, "rtt_p95_ms: %.1f\n", result.RTTP95MS)
	fmt.Fprintf(&b, "rtt_max_ms: %.1f\n", result.RTTMaxMS)
	parts := make([]string, len(result.RTTSamplesMS))
	for i, value := range result.RTTSamplesMS {
		parts[i] = fmt.Sprintf("%.1f", value)
	}
	fmt.Fprintf(&b, "rtt_samples_ms: %s\n", strings.Join(parts, ", "))
	if _, err := io.WriteString(out, b.String()); err != nil {
		return fmt.Errorf("bench: %w", err)
	}
	return nil
}
