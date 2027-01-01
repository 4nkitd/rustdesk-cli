package cli

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
	"github.com/spf13/cobra"
)

type sessionRequest struct {
	Action, Handle, Peer, Server, Job, Command string
	Timeout                                    time.Duration
}

type sessionReply struct {
	Version int             `json:"version"`
	Success bool            `json:"success"`
	Error   string          `json:"error,omitempty"`
	Handle  string          `json:"session,omitempty"`
	State   string          `json:"state,omitempty"`
	Job     string          `json:"job,omitempty"`
	Result  *execHostResult `json:"result,omitempty"`
	Items   []sessionReply  `json:"items,omitempty"`
}

func newSessionCmd() *cobra.Command {
	group := &cobra.Command{Use: "session", Short: "own a live terminal locally; use -c with the exact peer ID"}
	open := &cobra.Command{Use: "open", Short: "hold one authenticated connection in the foreground until closed", Args: cobra.NoArgs, RunE: openSession}
	open.Flags().Duration("idle-timeout", 5*time.Minute, "expire after inactivity (1s to 1h)")
	group.AddCommand(open, sessionCommand("list", "list active owners for this peer"), sessionCommand("use SESSION -- COMMAND", "run one command on the live terminal"), sessionCommand("close SESSION", "close an idle terminal and discard its local history"))
	return group
}

func newJobCmd() *cobra.Command {
	group := &cobra.Command{Use: "job", Short: "manage bounded jobs in a foreground session owner (-c exact ID)"}
	group.AddCommand(sessionCommand("start SESSION -- COMMAND", "run a command in the owner and return a job ID"), sessionCommand("list SESSION", "list retained jobs"), sessionCommand("status SESSION JOB", "inspect job state and completion"), sessionCommand("logs SESSION JOB", "read bounded merged output"), sessionCommand("cancel SESSION JOB", "interrupt waiting and retire the terminal; remote termination is not guaranteed"))
	return group
}

func sessionCommand(use, short string) *cobra.Command {
	cmd := &cobra.Command{Use: use, Short: short, RunE: runSessionClient}
	if cmd.Name() == "use" || cmd.Name() == "start" {
		cmd.Flags().Duration("command-timeout", oneShotCommandTimeout, "maximum command duration (up to 24h)")
	}
	return cmd
}

func sessionTarget(cmd *cobra.Command) (string, string, error) {
	peer, _ := cmd.Flags().GetString("connect")
	server := getServerFlag(cmd)
	if peer == "" || validateExecPeerID(peer) != nil || isYesFlag(cmd) {
		return "", "", usageErrorf("sessions require -c with an exact peer ID and verified transport")
	}
	cfg, err := config.Load()
	if err != nil {
		return "", "", err
	}
	id, _, err := ResolveRef(cfg, peer)
	if err != nil || id != peer {
		return "", "", usageErrorf("session requires the exact peer ID")
	}
	if err := enforcePolicyTarget(cmd, cfg, id, server); err != nil {
		return "", "", err
	}
	if err := enforcePolicyOperation(cmd, "exec"); err != nil {
		return "", "", err
	}
	return peer, server, nil
}

var localEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func localID() string { var id [16]byte; rand.Read(id[:]); return localEncoding.EncodeToString(id[:]) }
func validLocalID(id string) bool {
	b, err := localEncoding.DecodeString(id)
	return len(b) == 16 && err == nil && localEncoding.EncodeToString(b) == id
}

func openSession(cmd *cobra.Command, _ []string) (err error) {
	started := time.Now()
	ev := AuditEvent{Action: "session.open"}
	announced := false
	defer func() {
		err = finishAudit(cmd, started, ev, err)
		if !announced {
			err = emitJSONError(cmd, err)
		}
	}()
	idle, _ := cmd.Flags().GetDuration("idle-timeout")
	if idle < time.Second || idle > time.Hour {
		return usageErrorf("--idle-timeout must be between 1s and 1h")
	}
	peer, server, err := sessionTarget(cmd)
	if err != nil {
		return err
	}
	ev.PeerID = peer
	ev.Server = server
	dir, err := sessionDirectory()
	if err != nil {
		return err
	}
	id, pw, _, err := resolveTarget(cmd, nil)
	if err != nil {
		return err
	}
	if id != peer {
		return errors.New("peer changed during session setup")
	}
	opts, err := dialOptsChecked(cmd, id, pw, pb.ConnType_TERMINAL)
	if err != nil {
		return err
	}
	if opts.Yes {
		return usageErrorf("sessions require verified transport; allow_insecure does not apply to them")
	}
	if server != opts.Server {
		return errors.New("server changed during session setup")
	}
	ctx, stop := signalContext(cmd.Context())
	defer stop()
	opts.Context = ctx
	if err = beginAudit(cmd, ev); err != nil {
		return err
	}
	ts, err := hbb.OpenTerminal(opts, 30, 160)
	if err != nil {
		return err
	}
	defer ts.Close()
	handle := localID()
	ln, err := net.Listen("unix", filepath.Join(dir, handle))
	if err != nil {
		return err
	}
	defer ln.Close()
	owner := newOwner(cmd, peer, server, handle, ts, ts.Platform())
	if err = printSession(cmd, sessionReply{Version: 1, Success: true, Handle: handle, State: "open"}); err != nil {
		return err
	}
	announced = true
	return owner.serve(ctx, ln, idle)
}

func runSessionClient(cmd *cobra.Command, args []string) (err error) {
	started := time.Now()
	action := cmd.Parent().Name() + "." + cmd.Name()
	ev := AuditEvent{Action: action}
	printed := false
	defer func() {
		err = finishAudit(cmd, started, ev, err)
		if !printed {
			err = emitJSONError(cmd, err)
		}
	}()
	for _, name := range []string{"password", "password-stdin", "password-file", "otp", "trust-device", "key", "token", "relay"} {
		if cmd.Flags().Changed(name) {
			return usageErrorf("--%s applies only to session open", name)
		}
	}
	peer, server, err := sessionTarget(cmd)
	if err != nil {
		return err
	}
	ev.PeerID = peer
	ev.Server = server
	q := sessionRequest{Peer: peer, Server: server, Action: action}
	if action != "session.list" {
		if len(args) == 0 || !validLocalID(args[0]) {
			return usageErrorf("supply the session ID from session open")
		}
		q.Handle, args = args[0], args[1:]
	}
	switch action {
	case "session.use", "job.start":
		q.Command = strings.Join(args, " ")
		q.Timeout, _ = cmd.Flags().GetDuration("command-timeout")
		if err := q.validCommand(); err != nil {
			return err
		}
	case "job.status", "job.logs", "job.cancel":
		if len(args) != 1 || !validLocalID(args[0]) {
			return usageErrorf("supply exactly one job ID")
		}
		q.Job = args[0]
	default:
		if len(args) != 0 {
			return usageErrorf("unexpected arguments")
		}
	}
	dir, err := sessionDirectory()
	if err != nil {
		return err
	}
	if err = beginAudit(cmd, ev); err != nil {
		return err
	}
	ctx, stop := signalContext(cmd.Context())
	defer stop()
	var reply sessionReply
	if action == "session.list" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		reply = sessionReply{Version: 1, Success: true, State: "sessions"}
		for _, entry := range entries {
			if !validLocalID(entry.Name()) {
				continue
			}
			q.Handle = entry.Name()
			r, e := sessionCall(ctx, dir, q)
			if e == nil && r.Success {
				reply.Items = append(reply.Items, r)
			}
		}
	} else {
		reply, err = sessionCall(ctx, dir, q)
		if err != nil {
			return err
		}
	}
	printed = true
	if err := printSession(cmd, reply); err != nil {
		return err
	}
	if !reply.Success {
		if reply.Error != "" {
			return errors.New(reply.Error)
		}
		if r := reply.Result; r != nil {
			if r.FailureKind == "remote_exit" && r.ExitCode != nil && *r.ExitCode != 0 {
				return &CommandExitError{Code: *r.ExitCode}
			}
			if r.Error != "" {
				return errors.New(r.Error)
			}
		}
		return errors.New("session command failed; check result before retrying")
	}
	return nil
}

func (q sessionRequest) validCommand() error {
	if strings.TrimSpace(q.Command) == "" || len(q.Command) > 64<<10 || strings.ContainsRune(q.Command, 0) || q.Timeout <= 0 || q.Timeout > 24*time.Hour {
		return usageErrorf("supply a command up to 64 KiB and a positive timeout up to 24h")
	}
	return nil
}

func sessionCall(ctx context.Context, dir string, q sessionRequest) (sessionReply, error) {
	var r sessionReply
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "unix", filepath.Join(dir, q.Handle))
	if err != nil {
		return r, errors.New("unknown, stale or inaccessible local session")
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	wait := 5 * time.Second
	if q.Action == "session.use" {
		wait += q.Timeout
	}
	c.SetDeadline(time.Now().Add(wait))
	if err := json.NewEncoder(c).Encode(q); err != nil {
		return r, errors.New("local request interrupted; outcome unknown")
	}
	if err := json.NewDecoder(io.LimitReader(c, 8<<20)).Decode(&r); err != nil || r.Version != 1 || r.Handle != q.Handle {
		return r, errors.New("session reply lost or invalid; outcome unknown, do not retry automatically")
	}
	return r, nil
}

func printSession(cmd *cobra.Command, r sessionReply) error {
	out := cmd.OutOrStdout()
	if isJSONFlag(cmd) {
		return json.NewEncoder(out).Encode(r)
	}
	if r.State == "sessions" || r.State == "jobs" {
		for _, item := range r.Items {
			if err := printSession(cmd, item); err != nil {
				return err
			}
		}
		return nil
	}
	if r.Result != nil && (cmd.Name() == "use" || cmd.Name() == "logs") {
		_, err := io.WriteString(out, r.Result.Output)
		return err
	}
	if r.Error != "" {
		return nil
	}
	id := r.Handle
	if r.Job != "" {
		id = r.Job
	}
	_, err := fmt.Fprintln(out, id, r.State)
	return err
}
