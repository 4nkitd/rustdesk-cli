package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/spf13/cobra"
)

const retainedJobs = 16

type liveJob struct {
	id     string
	done   chan struct{}
	cancel context.CancelFunc
	buffer boundedOutputWriter
	result *execHostResult
	mu     sync.Mutex
}

func (j *liveJob) Write(b []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.buffer.Write(b)
}

func (j *liveJob) snapshot(output bool) sessionReply {
	j.mu.Lock()
	defer j.mu.Unlock()
	r := sessionReply{Success: true, State: "running", Job: j.id}
	if j.result != nil {
		result := *j.result
		if !output {
			result.Output = ""
		}
		r.Result = &result
		switch {
		case result.Success:
			r.State = "succeeded"
		case result.Completion == "unknown":
			r.State = "unknown"
		default:
			r.State = "failed"
		}
	} else if output {
		r.Result = &execHostResult{Output: j.buffer.String(), Completion: "pending", Merged: true}
	}
	return r
}

type sessionOwner struct {
	cmd                            *cobra.Command
	peer, server, handle, platform string
	terminal                       io.ReadWriteCloser
	mu                             sync.Mutex
	last                           time.Time
	active                         *liveJob
	jobs                           []*liveJob
	reader                         *io.PipeWriter
	retired, closing               bool
	stop                           chan struct{}
}

func newOwner(cmd *cobra.Command, peer, server, handle string, ts io.ReadWriteCloser, platform string) *sessionOwner {
	return &sessionOwner{cmd: cmd, peer: peer, server: server, handle: handle, terminal: ts, platform: platform, last: time.Now(), stop: make(chan struct{})}
}

// Keep draining heartbeats while idle. A command only sees bytes from its
// own live connection and still has to match a fresh completion nonce.
func (s *sessionOwner) pump() {
	buf := make([]byte, 8192)
	for {
		n, err := s.terminal.Read(buf)
		s.mu.Lock()
		sink := s.reader
		if err != nil {
			s.retired = true
		}
		s.mu.Unlock()
		if sink != nil {
			if n > 0 {
				_, _ = sink.Write(buf[:n])
			}
			if err != nil {
				sink.CloseWithError(err)
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *sessionOwner) authorize() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	check := func(p *policy) error {
		if p == nil {
			return nil
		}
		if err := p.checkOperation("exec"); err != nil {
			return err
		}
		if err := p.checkServer(s.server); err != nil {
			return err
		}
		return p.checkPeer(cfg, s.peer)
	}
	p, err := loadPolicy(s.cmd)
	if err != nil {
		return err
	}
	if err := check(p); err != nil {
		return err
	}
	if path := getPolicyPath(s.cmd); path != "" {
		current, err := readPolicyFile(path)
		if err != nil {
			return err
		}
		return check(current)
	}
	return nil
}

func (s *sessionOwner) serve(ctx context.Context, ln net.Listener, idle time.Duration) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); s.pump() }()
	defer func() {
		cancel()
		ln.Close()
		s.mu.Lock()
		s.closing = true
		j := s.active
		s.mu.Unlock()
		s.terminal.Close()
		if j != nil {
			<-j.done
		}
		wg.Wait()
	}()
	go func() {
		ticker := time.NewTicker(min(idle/4, time.Second))
		defer ticker.Stop()
		defer ln.Close()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.stop:
				return
			case <-ticker.C:
				s.mu.Lock()
				expired := s.active == nil && time.Since(s.last) >= idle
				if expired {
					s.closing = true
				}
				s.mu.Unlock()
				if expired {
					return
				}
			}
		}
	}()
	slots := make(chan struct{}, 16)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			defer conn.Close()
			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			var q sessionRequest
			if json.NewDecoder(io.LimitReader(conn, 512<<10)).Decode(&q) != nil {
				return
			}
			conn.SetReadDeadline(time.Time{})
			reqCtx, stop := context.WithCancel(ctx)
			defer stop()
			if q.Action == "session.use" {
				go func() { var b [1]byte; conn.Read(b[:]); stop() }()
			}
			r := s.request(ctx, reqCtx, q, idle)
			r.Handle = s.handle
			r.Version = 1
			conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			_ = json.NewEncoder(conn).Encode(r)
			if q.Action == "session.close" && r.Success {
				close(s.stop)
			}
		}()
	}
}

func (s *sessionOwner) request(owner, caller context.Context, q sessionRequest, idle time.Duration) sessionReply {
	fail := func(msg string) sessionReply { return sessionReply{Error: msg} }
	if q.Handle != s.handle || q.Peer != s.peer || q.Server != s.server {
		return fail("session identity mismatch")
	}
	if err := s.authorize(); err != nil {
		return fail("owner policy or configuration refused request")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing || owner.Err() != nil || s.active == nil && time.Since(s.last) >= idle {
		return fail("session closed or expired")
	}
	r := sessionReply{Success: true, State: "open"}
	if q.Action == "session.list" {
		if s.retired {
			r.State = "retired"
		} else if s.active != nil {
			r.State = "busy"
		}
		return r
	}
	s.last = time.Now()
	switch q.Action {
	case "session.close":
		if s.active != nil {
			return fail("busy: cancel or finish the active job first")
		}
		s.closing = true
		r.State = "closed"
	case "job.list":
		r.State = "jobs"
		for _, j := range s.jobs {
			r.Items = append(r.Items, j.snapshot(false))
		}
	case "job.logs", "job.status", "job.cancel":
		for _, j := range s.jobs {
			if j.id == q.Job {
				if q.Action == "job.cancel" && j == s.active {
					j.cancel()
					r.Job = j.id
					r.State = "cancellation_requested"
					return r
				}
				return j.snapshot(q.Action == "job.logs")
			}
		}
		return fail("unknown or expired job")
	case "session.use", "job.start":
		if s.retired {
			return fail("retired terminal; no automatic reconnect")
		}
		if s.active != nil {
			return fail("session busy; use a separate owner for concurrent jobs")
		}
		if q.validCommand() != nil || caller.Err() != nil {
			return fail("invalid or cancelled request")
		}
		ev := AuditEvent{Action: "session.run", PeerID: s.peer, Server: s.server}
		if err := beginAudit(s.cmd, ev); err != nil {
			return fail("owner audit unavailable")
		}
		parent := owner
		if q.Action == "session.use" {
			parent = caller
		}
		ctx, cancel := context.WithTimeout(parent, q.Timeout)
		job := &liveJob{id: localID(), cancel: cancel, done: make(chan struct{}), buffer: boundedOutputWriter{limit: maxExecOutputBytes}}
		src, sink := io.Pipe()
		s.active = job
		s.reader = sink
		if q.Action == "job.start" {
			if len(s.jobs) == retainedJobs {
				s.jobs = s.jobs[1:]
			}
			s.jobs = append(s.jobs, job)
		}
		go s.run(ctx, job, src, ev, q.Command)
		if q.Action == "job.start" {
			return job.snapshot(false)
		}
		s.mu.Unlock()
		<-job.done
		s.mu.Lock()
		r = job.snapshot(true)
		r.Success = r.Result.Success
		r.Job = ""
	default:
		return fail("unsupported session request")
	}
	return r
}

func (s *sessionOwner) run(ctx context.Context, j *liveJob, src *io.PipeReader, ev AuditEvent, command string) {
	start := time.Now()
	stop := context.AfterFunc(ctx, func() { src.CloseWithError(ctx.Err()); s.terminal.Close() })
	err := ctx.Err()
	if err == nil {
		err = executeTerminal(struct {
			io.Reader
			io.Writer
		}{src, s.terminal}, s.platform, j, command, shCommandOptions{})
	}
	stopped := stop()
	src.Close()
	var exit *CommandExitError
	if ctx.Err() != nil && err != nil && !errors.As(err, &exit) {
		err = ctx.Err()
	}
	result := commandResult(s.peer, start, &j.buffer, true, err)
	retire := !stopped || result.Completion == "unknown"
	j.cancel()
	ev.ExitCode = result.ExitCode
	if err != nil {
		ev.Outcome = "failure"
		ev.Error = result.FailureKind
	} else {
		ev.Outcome = "success"
	}
	ev.DurationMS = result.DurationMs
	if writeAuditEvent(s.cmd, ev) != nil {
		result.Success = false
		result.FailureKind = "audit"
		result.Error = "completion audit failed"
		retire = true
	}
	if retire {
		s.terminal.Close()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retired = s.retired || retire
	s.active = nil
	s.reader = nil
	s.last = time.Now()
	j.mu.Lock()
	j.result = &result
	j.mu.Unlock()
	close(j.done)
}
