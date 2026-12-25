package cli

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

func TestOwnerJobs(t *testing.T) {
	for _, outcome := range []string{"cancel", "disconnect", "timeout"} {
		t.Run(outcome, func(t *testing.T) {
			cmd := newContractRoot(t)
			policy := filepath.Join(t.TempDir(), "policy.json")
			if err := os.WriteFile(policy, []byte(`{"version":1,"allow_exec":true}`), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("RDC_POLICY", policy)
			client, peer := net.Pipe()
			defer peer.Close()
			defer client.Close()
			peer.SetDeadline(time.Now().Add(4 * time.Second))
			s := newOwner(cmd, "fixture", "server", localID(), client, "Linux")
			go s.pump()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			q := sessionRequest{Action: "job.start", Handle: s.handle, Server: "server", Command: "printf fixture", Timeout: 3 * time.Second}
			if outcome == "timeout" {
				q.Timeout = 600 * time.Millisecond
			}
			call := func() sessionReply { return s.request(ctx, ctx, q, time.Second) }
			if call().Success {
				t.Fatal("missing identity accepted")
			}
			q.Peer = "fixture"
			q.Server = "other"
			if call().Success {
				t.Fatal("retargeted")
			}
			q.Server = "server"
			start := call()
			if !start.Success {
				t.Fatal(start)
			}
			q.Job = start.Job
			buf := make([]byte, 4096)
			n, err := peer.Read(buf)
			if err != nil {
				t.Fatal(err)
			}
			token := regexp.MustCompile(`rdcli-[0-9a-f]{48}`).Find(buf[:n])
			if token == nil {
				t.Fatal("no token")
			}
			if _, err := peer.Write([]byte("\x1e" + string(token) + ":start\x1fstarted")); err != nil {
				t.Fatal(err)
			}
			q.Action = "job.logs"
			for {
				r := call()
				if r.Result != nil && r.Result.Output == "started" {
					break
				}
				if r.State != "running" || ctx.Err() != nil {
					t.Fatal("no output during job")
				}
				time.Sleep(time.Millisecond)
			}
			q.Action = "job.start"
			if call().Success {
				t.Fatal("concurrent use accepted")
			}
			q.Action = "job.status"
			for range 2 {
				if r := call(); r.State != "running" {
					t.Fatal(r)
				}
			}
			s.mu.Lock()
			done := s.active.done
			s.mu.Unlock()
			switch outcome {
			case "cancel":
				q.Action = "job.cancel"
				if r := call(); r.State != "cancellation_requested" {
					t.Fatal(r)
				}
			case "disconnect":
				peer.Close()
			}
			select {
			case <-done:
			case <-ctx.Done():
				t.Fatal("job stuck")
			}
			q.Action = "job.status"
			r := call()
			if r.State != "unknown" || r.Result.ExitCode != nil {
				t.Fatal(r)
			}
			q.Action = "job.start"
			if call().Success {
				t.Fatal("retired connection reused")
			}
			q.Action = "job.logs"
			if err := os.WriteFile(policy, []byte(`{"version":1,"read_only":true}`), 0600); err != nil {
				t.Fatal(err)
			}
			if call().Success {
				t.Fatal("owner ignored updated policy")
			}
		})
	}
}

func TestOwnerExpiryAndSocket(t *testing.T) {
	cmd := newContractRoot(t)
	dir, err := sessionDirectory()
	if err != nil {
		t.Fatal(err)
	}
	id := localID()
	ln, err := net.Listen("unix", filepath.Join(dir, id))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, peer := net.Pipe()
	defer peer.Close()
	s := newOwner(cmd, "fixture", "server", id, client, "Linux")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.serve(ctx, ln, 300*time.Millisecond) }()
	q := sessionRequest{Action: "session.list", Handle: id, Peer: "fixture", Server: "server"}
	if r, err := sessionCall(ctx, dir, q); err != nil || r.State != "open" {
		t.Fatalf("%+v %v", r, err)
	}
	if err := <-done; err != nil || ctx.Err() != nil {
		t.Fatalf("expiry: %v %v", err, ctx.Err())
	}
	if _, err := sessionCall(ctx, dir, q); err == nil {
		t.Fatal("stale session accepted")
	}
}
