package hbb

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

const (
	DefaultBenchSamples = 5
	MaxBenchSamples     = 50
)

type BenchResult struct {
	Version      int       `json:"version"`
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

func Bench(opts DialOpts, samples int) (BenchResult, error) {
	return benchWithConnector(opts, samples, Connect)
}

func benchWithConnector(opts DialOpts, samples int, connect func(DialOpts) (*Conn, error)) (BenchResult, error) {
	if samples < 1 || samples > MaxBenchSamples {
		return BenchResult{}, fmt.Errorf("bench: samples must be between 1 and %d", MaxBenchSamples)
	}
	if os.Getenv("RDC_DEBUG") != "" {
		return BenchResult{}, errors.New("bench: RDC_DEBUG must be unset")
	}
	opts.ConnType = pb.ConnType_DEFAULT_CONN
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	base := opts.Context
	if base == nil {
		base = context.Background()
	}
	ctx, cancel := context.WithTimeout(base, timeout)
	defer cancel()
	opts.Context = ctx
	opts.Timeout = timeout
	if err := ctx.Err(); err != nil {
		return BenchResult{}, benchWrap(opts, "connect", err)
	}
	deadline, _ := ctx.Deadline()

	start := time.Now()
	c, err := connect(opts)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		}
		return BenchResult{}, benchWrap(opts, "connect", err)
	}
	if c == nil {
		return BenchResult{}, errors.New("bench: connect: no connection")
	}
	defer c.Close()
	if c.sc == nil {
		return BenchResult{}, errors.New("bench: connect: connection missing secure transport")
	}
	c.opts = opts
	c.watchContext()

	result := BenchResult{Version: 1, Samples: samples, Transport: "relay"}
	if c.Direct() {
		result.Transport = "direct"
	}
	result.Secured = c.sc.IsSecured()

	if err := c.sc.SetDeadline(deadline); err != nil {
		return BenchResult{}, benchWrap(opts, "login", err)
	}
	diag := unknownDiagnostics()
	if err := c.diagnosticLogin(&diag, opts); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		}
		return BenchResult{}, benchWrap(opts, "login", err)
	}
	result.ConnectMS = roundBenchMS(time.Since(start))

	durations := make([]time.Duration, 0, samples)
	var lastStamp int64
	for i := 0; i < samples; i++ {
		label := fmt.Sprintf("sample %d", i+1)
		if err := ctx.Err(); err != nil {
			return BenchResult{}, benchWrap(opts, label, err)
		}
		if err := c.sc.SetDeadline(deadline); err != nil {
			return BenchResult{}, benchWrap(opts, label, err)
		}
		stamp := time.Now().UnixNano()
		if stamp <= lastStamp {
			stamp = lastStamp + 1
		}
		lastStamp = stamp
		elapsed, err := benchRoundTrip(c, stamp)
		if err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				err = ctxErr
			}
			return BenchResult{}, benchWrap(opts, label, err)
		}
		durations = append(durations, elapsed)
	}

	sorted := append([]time.Duration(nil), durations...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	percentile := func(p float64) time.Duration {
		idx := int(math.Ceil(p*float64(len(sorted)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sorted) {
			idx = len(sorted) - 1
		}
		return sorted[idx]
	}
	result.RTTMinMS = roundBenchMS(sorted[0])
	result.RTTP50MS = roundBenchMS(percentile(0.50))
	result.RTTP95MS = roundBenchMS(percentile(0.95))
	result.RTTMaxMS = roundBenchMS(sorted[len(sorted)-1])
	result.RTTSamplesMS = make([]float64, len(durations))
	for i, d := range durations {
		result.RTTSamplesMS[i] = roundBenchMS(d)
	}
	return result, nil
}

func benchRoundTrip(c *Conn, stamp int64) (time.Duration, error) {
	start := time.Now()
	if err := c.Send(&pb.Message{Union: &pb.Message_TestDelay{TestDelay: &pb.TestDelay{
		Time: stamp, FromClient: true,
	}}}); err != nil {
		return 0, err
	}
	for {
		msg, err := c.Recv()
		if err != nil {
			return 0, err
		}
		if td := msg.GetTestDelay(); td != nil {
			if !td.GetFromClient() {
				if err := c.Send(msg); err != nil {
					return 0, err
				}
				continue
			}
			if td.GetTime() == stamp {
				return time.Since(start), nil
			}
			continue
		}
		if misc := msg.GetMisc(); misc != nil {
			if reason, ok := misc.GetUnion().(*pb.Misc_CloseReason); ok {
				text := c.PeerText(reason.CloseReason)
				if text == "" {
					return 0, errors.New("peer closed connection")
				}
				return 0, fmt.Errorf("peer closed connection: %s", text)
			}
		}
	}
}

func benchWrap(opts DialOpts, op string, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("bench: %s: %w", op, context.DeadlineExceeded)
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("bench: %s: %w", op, context.Canceled)
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return fmt.Errorf("bench: %s: %w", op, context.DeadlineExceeded)
	}
	text := strings.TrimSpace(sanitizePeerText(err.Error(), opts.Password, opts.Token, opts.Key, opts.OTP))
	if text == "" {
		text = "failed"
	}
	return fmt.Errorf("bench: %s: %s", op, text)
}

func roundBenchMS(d time.Duration) float64 {
	return math.Round(float64(d)/float64(time.Millisecond)*10) / 10
}
