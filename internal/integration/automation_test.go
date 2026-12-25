package integration

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"testing"
	"time"

	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func terminalFixture(windows bool, count int) func(*hbb.SecureConn) error {
	return func(sc *hbb.SecureConn) error {
		m := &pb.Message{}
		if err := readProto(sc, m); err != nil {
			return err
		}
		if m.GetTerminalAction().GetOpen() == nil {
			return errors.New("expected one open")
		}
		send := func(r *pb.TerminalResponse) error {
			return writeProto(sc, &pb.Message{Union: &pb.Message_TerminalResponse{TerminalResponse: r}})
		}
		data := func(text string) error {
			return send(&pb.TerminalResponse{Union: &pb.TerminalResponse_Data{Data: &pb.TerminalData{TerminalId: 42, Data: []byte(text)}}})
		}
		if err := send(&pb.TerminalResponse{Union: &pb.TerminalResponse_Opened{Opened: &pb.TerminalOpened{Success: true, TerminalId: 42}}}); err != nil {
			return err
		}
		for range count {
			if err := readProto(sc, m); err != nil {
				return err
			}
			in := m.GetTerminalAction().GetData()
			if in.GetTerminalId() != 42 {
				return errors.New("terminal identity lost")
			}
			if windows {
				tag := regexp.MustCompile(`rd[0-9a-f]{24}:`).Find(in.Data)
				if tag == nil {
					return errors.New("missing PowerShell bootstrap")
				}
				if err := data(fmt.Sprintf("profile warning\r\n%s\r\n\x1b[0m%sready!\r\n", in.Data, tag)); err != nil {
					return err
				}
				if err := readProto(sc, m); err != nil {
					return err
				}
				if m.GetTerminalAction().GetData().GetTerminalId() != 42 {
					return errors.New("no payload")
				}
				if err := data(fmt.Sprintf("echo\r\n%s0:Zml4dHVyZQ==!\r\n%sexit:1:23!\r\nPS> ", tag, tag)); err != nil {
					return err
				}
			} else {
				token := regexp.MustCompile(`rdcli-[0-9a-f]{48}`).Find(in.Data)
				if token == nil {
					return errors.New("missing completion token")
				}
				if err := data(fmt.Sprintf("\x1e%s:start\x1ffixture\x1e%s:exit:0\x1f", token, token)); err != nil {
					return err
				}
			}
		}
		if err := readProto(sc, m); err != nil {
			return err
		}
		if m.GetTerminalAction().GetClose().GetTerminalId() != 42 {
			return errors.New("unexpected replay or missing close")
		}
		return nil
	}
}

func TestAutomationCLI(t *testing.T) {
	h := buildCLI(t)
	for _, fleet := range []bool{false, true} {
		f := platformFixture(t, "Windows", "1.5.5", pb.ConnType_TERMINAL, "", terminalFixture(true, 1))
		args := []string{"sh", fixtureID, "--json", "--", "exit 23"}
		want := 23
		if fleet {
			args = []string{"exec", "--target", fixtureID, "--json", "--", "exit 23"}
			want = 1
		}
		result := f.run(t, h, args...)
		result.requireCode(t, want)
		type host struct {
			Output, Completion string
			Code               int `json:"exit_code"`
			Merged             bool
		}
		var obj struct {
			host
			Results []host
		}
		requireJSON(t, result.stdout, &obj)
		r := obj.host
		if fleet {
			if len(obj.Results) != 1 {
				t.Fatal(result.stdout)
			}
			r = obj.Results[0]
		}
		if r.Code != 23 || r.Completion != "confirmed" || !r.Merged || r.Output != "fixture" {
			t.Fatal(result.stdout)
		}
	}
	f := newPeerFixture(t, pb.ConnType_TERMINAL, "", terminalFixture(false, 1))
	start := time.Now()
	f.run(t, h, "sh", fixtureID, "--", "printf fixture").requireCode(t, 0)
	cold := time.Since(start)
	f = newPeerFixture(t, pb.ConnType_TERMINAL, "", terminalFixture(false, 3))
	home := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	cmd := h.command(ctx, home, append(f.args, "-c", fixtureID, "--json", "session", "open")...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		cmd.Wait()
		t.Fatalf("owner: %v %s", err, stderr.String())
	}
	var opened struct{ Session string }
	requireJSON(t, line, &opened)
	id := opened.Session
	call := func(args ...string) commandResult {
		return h.runHome(t, home, append([]string{"--server", f.rendezvous.addr, "-c", fixtureID, "--json"}, args...)...)
	}
	list := call("session", "list")
	list.requireCode(t, 0)
	if !bytes.Contains([]byte(list.stdout), []byte(id)) {
		t.Fatal(list.stdout)
	}
	start = time.Now()
	for range 2 {
		r := call("session", "use", id, "--", "printf fixture")
		r.requireCode(t, 0)
		if !bytes.Contains([]byte(r.stdout), []byte(`"output":"fixture"`)) {
			t.Fatal(r.stdout)
		}
	}
	t.Logf("encrypted loopback, including CLI startup: cold %v reused mean %v", cold, time.Since(start)/2)
	started := call("job", "start", id, "--", "printf fixture")
	started.requireCode(t, 0)
	var job struct{ Job string }
	requireJSON(t, started.stdout, &job)
	for range 2 {
		call("job", "status", id, job.Job).requireCode(t, 0)
	}
	logs := call("job", "logs", id, job.Job)
	logs.requireCode(t, 0)
	if !bytes.Contains([]byte(logs.stdout), []byte(`"output":"fixture"`)) {
		t.Fatal(logs.stdout)
	}
	call("session", "close", id).requireCode(t, 0)
	if err := cmd.Wait(); err != nil {
		t.Fatalf("%v %s", err, stderr.String())
	}
	call("session", "use", id, "--", "printf fixture").requireCode(t, 1)
	f.rendezvous.check(t)
	f.peer.check(t)
}
