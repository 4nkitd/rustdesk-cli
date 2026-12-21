package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/4nkitd/rustdesk-cli/internal/hbb"

	"github.com/spf13/cobra"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

const (
	defaultTunnelBind           = "127.0.0.1"
	defaultTunnelMaxConnections = 128
)

func newTunnelCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tunnel [<ref>]",
		Short: "TCP tunnel",
		Args:  maxNArgs(1, "usage: rdcli tunnel <id> -L lport:rhost:rport [--once]"),
		RunE:  runTunnel,
	}
	cmd.Flags().Bool("once", false, "single stream mode")
	cmd.Flags().StringArrayP("listen", "L", nil, "local to remote port forwarding spec lport:rhost:rport (repeatable in listener mode)")
	cmd.Flags().String("to", "", "remote host:port to forward to in --once mode")
	cmd.Flags().String("bind", defaultTunnelBind, "local IP address to bind in listener mode")
	cmd.Flags().Int("max-connections", defaultTunnelMaxConnections, "maximum concurrent connections in listener mode")
	return cmd
}

type forwardSpec struct {
	localPort int
	host      string
	port      int32
}

// Spec errors are usage errors: README documents exit 2 for bad arguments and
// exit 1 for runtime, auth and network failures.
func parseForwardSpec(s string) (forwardSpec, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return forwardSpec{}, usageErrorf("invalid -L spec %q, want lport:rhost:rport", s)
	}
	lport, err := strconv.Atoi(parts[0])
	if err != nil || lport < 0 || lport > 65535 {
		return forwardSpec{}, usageErrorf("invalid local port %q", parts[0])
	}
	host := strings.TrimSpace(parts[1])
	if host == "" {
		return forwardSpec{}, usageErrorf("invalid -L spec %q: remote host must not be empty", s)
	}
	rport, err := strconv.Atoi(parts[2])
	if err != nil || rport < 1 || rport > 65535 {
		return forwardSpec{}, usageErrorf("invalid remote port %q", parts[2])
	}
	return forwardSpec{localPort: lport, host: host, port: int32(rport)}, nil
}

func parseForwardTarget(s string) (forwardSpec, error) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return forwardSpec{}, usageErrorf("invalid --to %q, want host:port: %v", s, err)
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return forwardSpec{}, usageErrorf("invalid --to %q: remote host must not be empty", s)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return forwardSpec{}, usageErrorf("invalid --to port %q in %q", portStr, s)
	}
	return forwardSpec{host: host, port: int32(port)}, nil
}

type tunnelConfig struct {
	once           bool
	specs          []forwardSpec
	bindIP         string
	maxConnections int
}

func tunnelConfigFromFlags(cmd *cobra.Command) (tunnelConfig, error) {
	once, _ := cmd.Flags().GetBool("once")
	listenSpecs, _ := cmd.Flags().GetStringArray("listen")
	to, _ := cmd.Flags().GetString("to")
	bind, _ := cmd.Flags().GetString("bind")
	maxConnections, _ := cmd.Flags().GetInt("max-connections")
	return parseTunnelConfig(
		once,
		listenSpecs,
		to,
		cmd.Flags().Changed("to"),
		bind,
		cmd.Flags().Changed("bind"),
		maxConnections,
	)
}

func parseTunnelConfig(once bool, listenSpecs []string, to string, toSet bool, bind string, bindSet bool, maxConnections int) (tunnelConfig, error) {
	if maxConnections < 1 {
		return tunnelConfig{}, usageErrorf("--max-connections must be at least 1")
	}
	if once {
		if bindSet {
			return tunnelConfig{}, usageErrorf("--bind is only valid in listener mode and cannot be used with --once")
		}
		if toSet && len(listenSpecs) > 0 {
			return tunnelConfig{}, usageErrorf("use exactly one of --to or -L with --once")
		}
		if !toSet && len(listenSpecs) == 0 {
			return tunnelConfig{}, usageErrorf("--once requires --to host:port or -L lport:rhost:rport")
		}
		if len(listenSpecs) > 1 {
			return tunnelConfig{}, usageErrorf("--once accepts a single -L spec")
		}
		var spec forwardSpec
		var err error
		if toSet {
			spec, err = parseForwardTarget(to)
		} else {
			spec, err = parseForwardSpec(listenSpecs[0])
		}
		if err != nil {
			return tunnelConfig{}, err
		}
		return tunnelConfig{
			once:           true,
			specs:          []forwardSpec{spec},
			bindIP:         defaultTunnelBind,
			maxConnections: maxConnections,
		}, nil
	}
	if toSet {
		return tunnelConfig{}, usageErrorf("--to requires --once; use -L in listener mode")
	}
	if len(listenSpecs) == 0 {
		return tunnelConfig{}, usageErrorf("missing -L lport:rhost:rport")
	}

	ip := net.ParseIP(strings.TrimSpace(bind))
	if ip == nil {
		return tunnelConfig{}, usageErrorf("invalid --bind address %q: want an IP address", bind)
	}
	bindIP := ip.String()

	specs := make([]forwardSpec, 0, len(listenSpecs))
	seen := make(map[string]bool, len(listenSpecs))
	for _, raw := range listenSpecs {
		spec, err := parseForwardSpec(raw)
		if err != nil {
			return tunnelConfig{}, err
		}
		addr := net.JoinHostPort(bindIP, strconv.Itoa(spec.localPort))
		if seen[addr] {
			return tunnelConfig{}, usageErrorf("duplicate local bind address %s", addr)
		}
		seen[addr] = true
		specs = append(specs, spec)
	}
	return tunnelConfig{
		once:           false,
		specs:          specs,
		bindIP:         bindIP,
		maxConnections: maxConnections,
	}, nil
}

// forwardBanner reports the address actually bound. spec.localPort may be 0,
// which the kernel resolves to an ephemeral port the user would otherwise have
// no way to discover.
func forwardBanner(addr net.Addr, spec forwardSpec) string {
	return fmt.Sprintf("listening on %s, forwarding to %s:%d\n", addr, spec.host, spec.port)
}

func runTunnel(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	var peerID string
	startLogged := false
	defer func() {
		event := AuditEvent{Action: "tunnel_finish", PeerID: peerID, Server: getServerFlag(cmd)}
		if !startLogged {
			event.Action = "tunnel_start"
		}
		err = finishAudit(cmd, started, event, err)
	}()
	peerID, password, remArgs, err := resolveTarget(cmd, args)
	if err != nil {
		return err
	}
	if len(remArgs) > 0 {
		return usageErrorf("unexpected arguments: %v", remArgs)
	}
	if err := enforcePolicyOperation(cmd, "tunnel"); err != nil {
		return err
	}
	cfg, err := tunnelConfigFromFlags(cmd)
	if err != nil {
		return err
	}
	ctx, stop := signalContext(cmd.Context())
	defer stop()
	opts, err := dialOptsChecked(cmd, peerID, password, pb.ConnType_PORT_FORWARD)
	if err != nil {
		return err
	}
	opts.Context = ctx
	if err := beginAudit(cmd, AuditEvent{Action: "tunnel_start", PeerID: peerID, Server: getServerFlag(cmd)}); err != nil {
		return err
	}
	startLogged = true

	if cfg.once {
		return runTunnelOnce(ctx, opts, cfg.specs[0])
	}
	if warning := tunnelBindWarning(cfg.bindIP); warning != "" {
		fmt.Fprint(cmd.ErrOrStderr(), warning)
	}
	return runTunnelListeners(ctx, opts, cfg.bindIP, cfg.maxConnections, cfg.specs)
}

func tunnelBindWarning(bindIP string) string {
	ip := net.ParseIP(bindIP)
	if ip != nil && !ip.IsLoopback() {
		return fmt.Sprintf("warning: --bind %s exposes forwarded services to other hosts\n", bindIP)
	}
	return ""
}

func newTunnelConn(opts hbb.DialOpts, spec forwardSpec) (*hbb.Tunnel, error) {
	return hbb.NewTunnel(opts, spec.host, spec.port)
}

func runTunnelOnce(ctx context.Context, opts hbb.DialOpts, spec forwardSpec) error {
	stdio, err := newTunnelStdio(os.Stdin, os.Stdout)
	if err != nil {
		return err
	}
	defer stdio.Close()
	t, err := newTunnelConn(opts, spec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "tunnel: %v\n", err)
		return err
	}
	defer t.Close()
	stop := context.AfterFunc(ctx, func() {
		t.Close()
		stdio.Close()
	})
	defer stop()
	err = t.Pipe(stdio)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func runTunnelListener(ctx context.Context, opts hbb.DialOpts, spec forwardSpec) error {
	return runTunnelListeners(ctx, opts, defaultTunnelBind, defaultTunnelMaxConnections, []forwardSpec{spec})
}

func runTunnelListeners(ctx context.Context, opts hbb.DialOpts, bindIP string, maxConnections int, specs []forwardSpec) error {
	services := make([]tunnelListener, 0, len(specs))
	for _, spec := range specs {
		addr := net.JoinHostPort(bindIP, strconv.Itoa(spec.localPort))
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			for _, service := range services {
				service.listener.Close()
			}
			return fmt.Errorf("bind %s: %w", addr, err)
		}
		services = append(services, tunnelListener{
			listener: ln,
			handle: func(ctx context.Context, conn net.Conn) error {
				return handleTunnelConn(ctx, opts, spec, conn)
			},
		})
	}
	defer func() {
		for _, service := range services {
			service.listener.Close()
		}
	}()
	for i, service := range services {
		fmt.Fprint(os.Stderr, forwardBanner(service.listener.Addr(), specs[i]))
	}
	return serveTunnelListeners(ctx, services, maxConnections, os.Stderr)
}

type tunnelListener struct {
	listener net.Listener
	handle   func(context.Context, net.Conn) error
}

func serveTunnelListeners(parent context.Context, services []tunnelListener, maxConnections int, logw io.Writer) error {
	if maxConnections < 1 {
		return fmt.Errorf("max connections must be at least 1")
	}
	if logw == nil {
		logw = io.Discard
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()

	var logMu sync.Mutex
	logf := func(format string, args ...any) {
		logMu.Lock()
		defer logMu.Unlock()
		fmt.Fprintf(logw, format, args...)
	}

	stopClose := context.AfterFunc(ctx, func() {
		for _, service := range services {
			service.listener.Close()
		}
	})
	defer stopClose()

	sem := make(chan struct{}, maxConnections)
	errCh := make(chan error, len(services))
	var acceptWG, connWG sync.WaitGroup

	for _, service := range services {
		acceptWG.Add(1)
		go func(service tunnelListener) {
			defer acceptWG.Done()
			for {
				conn, err := service.listener.Accept()
				if err != nil {
					if ctx.Err() == nil {
						errCh <- fmt.Errorf("accept %s: %w", service.listener.Addr(), err)
						cancel()
					}
					return
				}
				select {
				case sem <- struct{}{}:
				default:
					logf("tunnel: max connections (%d) reached; rejecting %s\n", maxConnections, conn.RemoteAddr())
					conn.Close()
					continue
				}
				connWG.Add(1)
				go func(conn net.Conn) {
					defer connWG.Done()
					defer func() { <-sem }()
					defer conn.Close()
					stop := context.AfterFunc(ctx, func() { conn.Close() })
					defer stop()
					if err := service.handle(ctx, conn); err != nil && ctx.Err() == nil {
						logf("tunnel: %v\n", err)
					}
				}(conn)
			}
		}(service)
	}

	acceptWG.Wait()
	connWG.Wait()
	close(errCh)
	for err := range errCh {
		return err
	}
	if parent.Err() != nil {
		return parent.Err()
	}
	return nil
}

func handleTunnelConn(ctx context.Context, opts hbb.DialOpts, spec forwardSpec, conn net.Conn) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	type dialResult struct {
		tunnel *hbb.Tunnel
		err    error
	}
	result := make(chan dialResult, 1)
	go func() {
		t, err := newTunnelConn(opts, spec)
		result <- dialResult{tunnel: t, err: err}
	}()

	var t *hbb.Tunnel
	select {
	case r := <-result:
		if r.err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return r.err
		}
		t = r.tunnel
	case <-ctx.Done():
		go func() {
			r := <-result
			if r.tunnel != nil {
				r.tunnel.Close()
			}
		}()
		return ctx.Err()
	}
	defer t.Close()

	stop := context.AfterFunc(ctx, func() {
		t.Close()
		conn.Close()
	})
	defer stop()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	err := t.Pipe(conn)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
