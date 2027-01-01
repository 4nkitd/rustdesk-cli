package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/4nkitd/rustdesk-cli/internal/config"
	"github.com/4nkitd/rustdesk-cli/internal/hbb"
	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

func runBenchCLI(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	root := NewRootCmd()
	var out, errOut bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SilenceUsage = true
	root.SilenceErrors = true
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), errOut.String(), err
}

func benchTestHash(password, salt, challenge string) []byte {
	first := sha256.Sum256([]byte(password + salt))
	h := sha256.New()
	h.Write(first[:])
	h.Write([]byte(challenge))
	return h.Sum(nil)
}

func benchTestWrite(sc *hbb.SecureConn, msg *pb.Message) error {
	data, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = sc.Write(data)
	return err
}

func benchTestRead(sc *hbb.SecureConn) (*pb.Message, error) {
	raw, err := sc.ReadMessage()
	if err != nil {
		return nil, err
	}
	msg := &pb.Message{}
	if err := proto.Unmarshal(raw, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

func benchTestLogin(sc *hbb.SecureConn, password string) error {
	raw, err := sc.ReadMessage()
	if err != nil {
		return err
	}
	preamble := &pb.Message{}
	if err := proto.Unmarshal(raw, preamble); err != nil {
		return err
	}
	if preamble.GetUnion() != nil {
		return errors.New("unexpected handshake preamble")
	}
	if err := benchTestWrite(sc, &pb.Message{Union: &pb.Message_Hash{Hash: &pb.Hash{Salt: "salt", Challenge: "challenge"}}}); err != nil {
		return err
	}
	msg, err := benchTestRead(sc)
	if err != nil {
		return err
	}
	lr := msg.GetLoginRequest()
	if lr == nil {
		return errors.New("expected login request")
	}
	if password == "" {
		if len(lr.GetPassword()) != 0 {
			return errors.New("unexpected password hash")
		}
	} else if string(lr.GetPassword()) != string(benchTestHash(password, "salt", "challenge")) {
		return errors.New("wrong password hash")
	}
	return benchTestWrite(sc, &pb.Message{Union: &pb.Message_LoginResponse{LoginResponse: &pb.LoginResponse{
		Union: &pb.LoginResponse_PeerInfo{PeerInfo: &pb.PeerInfo{Version: "1.4.1", Platform: "Linux", Hostname: "mock-host"}},
	}}})
}

func startBenchTestPeer(t *testing.T, password string, handler func(*hbb.SecureConn) error) (string, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	done := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		sc := hbb.NewSecureConn(conn)
		if err := benchTestLogin(sc, password); err != nil {
			done <- err
			return
		}
		if handler != nil {
			if err := handler(sc); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	return ln.Addr().String(), done
}

func waitBenchTestPeer(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("mock peer did not finish")
	}
}

func startBenchTestDialCounter(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var dials atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			conn.Close()
		}
	}()
	return ln.Addr().String(), &dials
}

func benchEchoHandler(samples int) func(*hbb.SecureConn) error {
	return func(sc *hbb.SecureConn) error {
		stamps := make(map[int64]bool, samples)
		for i := 0; i < samples; i++ {
			msg, err := benchTestRead(sc)
			if err != nil {
				return err
			}
			td := msg.GetTestDelay()
			if td == nil || !td.GetFromClient() {
				return fmt.Errorf("unexpected message after login: %T", msg.GetUnion())
			}
			if stamps[td.GetTime()] {
				return errors.New("duplicate TestDelay timestamp")
			}
			stamps[td.GetTime()] = true
			if err := benchTestWrite(sc, msg); err != nil {
				return err
			}
		}
		if _, err := benchTestRead(sc); err == nil {
			return errors.New("connection stayed open after benchmark")
		}
		return nil
	}
}

func TestBenchSuccessJSONDefaultSamples(t *testing.T) {
	setupExecTestEnv(t)
	t.Setenv("RDC_DEBUG", "")
	const password = "synthetic-bench-password-7q"
	addr, peerDone := startBenchTestPeer(t, password, benchEchoHandler(hbb.DefaultBenchSamples))
	saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
		addr: {Name: "bench-peer", Password: password, AllowInsecure: true},
	}})
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	out, stderr, err := runBenchCLI(t, "bench", addr, "--json", "--timeout", "2s", "--audit-log", auditPath)
	if err != nil {
		t.Fatalf("bench failed: %v (stdout=%q stderr=%q)", err, out, stderr)
	}
	waitBenchTestPeer(t, peerDone)
	if stderr != "" {
		t.Fatalf("stderr = %q", stderr)
	}
	if strings.Contains(out, password) {
		t.Fatalf("output exposed configured password: %q", out)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		t.Fatalf("invalid JSON %q: %v", out, err)
	}
	wantKeys := []string{"version", "id", "transport", "secured", "connect_ms", "samples", "rtt_min_ms", "rtt_p50_ms", "rtt_p95_ms", "rtt_max_ms", "rtt_samples_ms"}
	if len(raw) != len(wantKeys) {
		t.Fatalf("JSON keys = %v", raw)
	}
	for _, key := range wantKeys {
		if _, ok := raw[key]; !ok {
			t.Fatalf("JSON missing %q: %v", key, raw)
		}
	}
	if raw["version"] != float64(1) || raw["id"] != addr || raw["transport"] != "direct" || raw["secured"] != false {
		t.Fatalf("unexpected JSON header: %v", raw)
	}
	if raw["samples"] != float64(hbb.DefaultBenchSamples) {
		t.Fatalf("samples = %v, want %d", raw["samples"], hbb.DefaultBenchSamples)
	}
	samples, ok := raw["rtt_samples_ms"].([]any)
	if !ok || len(samples) != hbb.DefaultBenchSamples {
		t.Fatalf("rtt_samples_ms = %v", raw["rtt_samples_ms"])
	}
	connectMS, ok := raw["connect_ms"].(float64)
	if !ok || connectMS < 0 {
		t.Fatalf("connect_ms = %v", raw["connect_ms"])
	}
	values := make([]float64, 0, len(wantKeys))
	for _, key := range []string{"rtt_min_ms", "rtt_p50_ms", "rtt_p95_ms", "rtt_max_ms"} {
		value, ok := raw[key].(float64)
		if !ok || value < 0 {
			t.Fatalf("%s = %v", key, raw[key])
		}
		values = append(values, value)
	}
	if values[0] > values[1] || values[1] > values[2] || values[2] > values[3] {
		t.Fatalf("unordered latency summary: %v", values)
	}
	events := readAuditEvents(t, auditPath)
	if len(events) != 2 || events[0]["action"] != "bench" || events[0]["outcome"] != "started" || events[1]["action"] != "bench" || events[1]["outcome"] != "success" {
		t.Fatalf("audit events = %v", events)
	}
	if events[0]["peer_id"] != addr || events[0]["server"] == "" || events[1]["peer_id"] != addr {
		t.Fatalf("audit events missing peer/server: %v", events)
	}
}

func TestBenchPlainOutputAndSamplesFlag(t *testing.T) {
	setupExecTestEnv(t)
	t.Setenv("RDC_DEBUG", "")
	const password = "synthetic-plain-password-8r"
	const sampleCount = 3
	addr, peerDone := startBenchTestPeer(t, password, benchEchoHandler(sampleCount))
	saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
		addr: {Password: password, AllowInsecure: true},
	}})
	out, stderr, err := runBenchCLI(t, "-c", addr, "bench", "--samples", "3", "--timeout", "2s")
	if err != nil {
		t.Fatalf("bench failed: %v (stdout=%q stderr=%q)", err, out, stderr)
	}
	waitBenchTestPeer(t, peerDone)
	if stderr != "" {
		t.Fatalf("stderr = %q", stderr)
	}
	if strings.Contains(out, password) {
		t.Fatalf("output exposed configured password: %q", out)
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	wantKeys := []string{"version", "id", "transport", "secured", "connect_ms", "samples", "rtt_min_ms", "rtt_p50_ms", "rtt_p95_ms", "rtt_max_ms", "rtt_samples_ms"}
	if len(lines) != len(wantKeys) {
		t.Fatalf("plain output = %q", out)
	}
	values := map[string]string{}
	for i, line := range lines {
		key, value, ok := strings.Cut(line, ": ")
		if !ok || key != wantKeys[i] {
			t.Fatalf("line %d = %q, want key %q", i, line, wantKeys[i])
		}
		values[key] = value
	}
	if values["version"] != "1" || values["id"] != addr || values["transport"] != "direct" || values["secured"] != "false" || values["samples"] != "3" {
		t.Fatalf("plain fields = %v", values)
	}
	decimal := regexp.MustCompile(`^\d+\.\d$`)
	for _, key := range []string{"connect_ms", "rtt_min_ms", "rtt_p50_ms", "rtt_p95_ms", "rtt_max_ms"} {
		if !decimal.MatchString(values[key]) {
			t.Fatalf("%s = %q, want one decimal place", key, values[key])
		}
	}
	parts := strings.Split(values["rtt_samples_ms"], ", ")
	if len(parts) != sampleCount {
		t.Fatalf("rtt_samples_ms = %q", values["rtt_samples_ms"])
	}
	for _, part := range parts {
		if !decimal.MatchString(part) {
			t.Fatalf("sample %q is not one decimal place", part)
		}
	}
}

func TestBenchInvalidSamplesUsage(t *testing.T) {
	setupExecTestEnv(t)
	t.Setenv("RDC_DEBUG", "")
	addr, dials := startBenchTestDialCounter(t)
	for _, value := range []string{"0", "51", "-1"} {
		t.Run(value, func(t *testing.T) {
			out, _, err := runBenchCLI(t, "bench", addr, "--samples", value, "--json", "--timeout", "1s")
			var usage *UsageError
			if !errors.As(err, &usage) {
				t.Fatalf("error = %T %v, want usage error", err, err)
			}
			var obj map[string]any
			if jsonErr := json.Unmarshal([]byte(out), &obj); jsonErr != nil {
				t.Fatalf("error JSON = %q: %v", out, jsonErr)
			}
			if obj["version"] != float64(1) || obj["success"] != false || !strings.Contains(fmt.Sprint(obj["error"]), "--samples") {
				t.Fatalf("error JSON = %v", obj)
			}
		})
	}
	time.Sleep(50 * time.Millisecond)
	if dials.Load() != 0 {
		t.Fatalf("invalid samples dialed %d times", dials.Load())
	}
}

func TestBenchPolicyDenialAndReadOnly(t *testing.T) {
	t.Run("denied peer", func(t *testing.T) {
		setupExecTestEnv(t)
		t.Setenv("RDC_DEBUG", "")
		const password = "synthetic-policy-password-9s"
		addr, dials := startBenchTestDialCounter(t)
		saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
			addr: {Password: password, AllowInsecure: true},
		}})
		policy := writePolicyFile(t, `{"version":1,"allowed_peers":["123456789"]}`)
		auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
		out, _, err := runBenchCLI(t, "bench", addr, "--json", "--timeout", "1s", "--policy", policy, "--audit-log", auditPath)
		if err == nil || !isPolicyError(err) {
			t.Fatalf("error = %T %v, want policy denial", err, err)
		}
		var usage *UsageError
		if errors.As(err, &usage) {
			t.Fatalf("policy denial must be a runtime error: %v", err)
		}
		var obj map[string]any
		if jsonErr := json.Unmarshal([]byte(out), &obj); jsonErr != nil || obj["success"] != false || !strings.Contains(fmt.Sprint(obj["error"]), "not allowed by policy") {
			t.Fatalf("error JSON = %q, %v", out, jsonErr)
		}
		if strings.Contains(out, password) {
			t.Fatalf("policy error exposed password: %q", out)
		}
		time.Sleep(50 * time.Millisecond)
		if dials.Load() != 0 {
			t.Fatalf("policy-denied benchmark dialed %d times", dials.Load())
		}
		events := readAuditEvents(t, auditPath)
		if len(events) != 1 || events[0]["action"] != "bench" || events[0]["outcome"] != "denied" || events[0]["peer_id"] != addr {
			t.Fatalf("audit events = %v", events)
		}
	})

	t.Run("read_only remains allowed", func(t *testing.T) {
		setupExecTestEnv(t)
		t.Setenv("RDC_DEBUG", "")
		const password = "synthetic-readonly-password-1a"
		addr, peerDone := startBenchTestPeer(t, password, benchEchoHandler(1))
		saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
			addr: {Password: password, AllowInsecure: true},
		}})
		policy := writePolicyFile(t, fmt.Sprintf(`{"version":1,"read_only":true,"allow_insecure":true,"allowed_peers":[%q]}`, addr))
		out, _, err := runBenchCLI(t, "bench", addr, "--samples", "1", "--json", "--timeout", "2s", "--policy", policy)
		if err != nil {
			t.Fatalf("read_only bench failed: %v (stdout=%q)", err, out)
		}
		waitBenchTestPeer(t, peerDone)
	})
}

func TestBenchInsecureDirectRequirements(t *testing.T) {
	t.Run("refused without consent", func(t *testing.T) {
		setupExecTestEnv(t)
		t.Setenv("RDC_DEBUG", "")
		addr, dials := startBenchTestDialCounter(t)
		saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
			addr: {Password: "synthetic-insecure-password-2b"},
		}})
		out, _, err := runBenchCLI(t, "bench", addr, "--json", "--timeout", "1s")
		if err == nil || !strings.Contains(err.Error(), insecureRefusal) {
			t.Fatalf("error = %v, want insecure direct refusal", err)
		}
		var obj map[string]any
		if jsonErr := json.Unmarshal([]byte(out), &obj); jsonErr != nil || obj["success"] != false || !strings.Contains(fmt.Sprint(obj["error"]), insecureRefusal) {
			t.Fatalf("error JSON = %q, %v", out, jsonErr)
		}
		time.Sleep(50 * time.Millisecond)
		if dials.Load() != 0 {
			t.Fatalf("refused insecure benchmark dialed %d times", dials.Load())
		}
	})

	t.Run("policy denies allow_insecure", func(t *testing.T) {
		setupExecTestEnv(t)
		t.Setenv("RDC_DEBUG", "")
		addr, dials := startBenchTestDialCounter(t)
		saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
			addr: {Password: "synthetic-insecure-password-3c", AllowInsecure: true},
		}})
		policy := writePolicyFile(t, `{"version":1}`)
		out, _, err := runBenchCLI(t, "bench", addr, "--json", "--timeout", "1s", "--policy", policy)
		if err == nil || !isPolicyError(err) || !strings.Contains(err.Error(), "allow_insecure") {
			t.Fatalf("error = %T %v, want allow_insecure policy denial", err, err)
		}
		var obj map[string]any
		if jsonErr := json.Unmarshal([]byte(out), &obj); jsonErr != nil || obj["success"] != false {
			t.Fatalf("error JSON = %q, %v", out, jsonErr)
		}
		time.Sleep(50 * time.Millisecond)
		if dials.Load() != 0 {
			t.Fatalf("policy-denied insecure benchmark dialed %d times", dials.Load())
		}
	})
}

func TestBenchStalledPeerBounded(t *testing.T) {
	setupExecTestEnv(t)
	t.Setenv("RDC_DEBUG", "")
	const password = "synthetic-stalled-password-4d"
	addr, peerDone := startBenchTestPeer(t, password, func(sc *hbb.SecureConn) error {
		msg, err := benchTestRead(sc)
		if err != nil {
			return err
		}
		if msg.GetTestDelay() == nil || !msg.GetTestDelay().GetFromClient() {
			return errors.New("expected TestDelay request")
		}
		start := time.Now()
		if err := sc.SetDeadline(time.Now().Add(1500 * time.Millisecond)); err != nil {
			return err
		}
		if _, err := sc.ReadMessage(); err == nil {
			return errors.New("connection stayed open after timeout")
		} else {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return errors.New("connection stayed open until server deadline")
			}
		}
		if time.Since(start) > time.Second {
			return errors.New("connection close took too long")
		}
		return nil
	})
	saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
		addr: {Password: password, AllowInsecure: true},
	}})
	start := time.Now()
	out, _, err := runBenchCLI(t, "bench", addr, "--samples", "2", "--json", "--timeout", "150ms")
	elapsed := time.Since(start)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %T %v, want bounded timeout", err, err)
	}
	var usage *UsageError
	if errors.As(err, &usage) {
		t.Fatalf("stalled peer must be a runtime failure: %v", err)
	}
	if !strings.Contains(err.Error(), "bench: sample 1") || !strings.Contains(err.Error(), "deadline exceeded") {
		t.Fatalf("error = %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("stalled benchmark took %v", elapsed)
	}
	var obj map[string]any
	if jsonErr := json.Unmarshal([]byte(out), &obj); jsonErr != nil || obj["version"] != float64(1) || obj["success"] != false {
		t.Fatalf("error JSON = %q, %v", out, jsonErr)
	}
	waitBenchTestPeer(t, peerDone)
}

func TestBenchRedactsCredentials(t *testing.T) {
	setupExecTestEnv(t)
	t.Setenv("RDC_DEBUG", "")
	const (
		password = "synthetic-redact-password-5e"
		token    = "synthetic-redact-token-6f"
		otp      = "654321"
	)
	addr, peerDone := startBenchTestPeer(t, password, func(sc *hbb.SecureConn) error {
		msg, err := benchTestRead(sc)
		if err != nil {
			return err
		}
		if msg.GetTestDelay() == nil || !msg.GetTestDelay().GetFromClient() {
			return errors.New("expected TestDelay request")
		}
		reason := strings.Join([]string{password, token, otp}, " / ")
		if err := benchTestWrite(sc, &pb.Message{Union: &pb.Message_Misc{Misc: &pb.Misc{
			Union: &pb.Misc_CloseReason{CloseReason: reason},
		}}}); err != nil {
			return err
		}
		_, _ = benchTestRead(sc)
		return nil
	})
	saveExecTestConfig(t, &config.Config{Peers: map[string]config.Peer{
		addr: {Password: password, AllowInsecure: true},
	}})
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	out, stderr, err := runBenchCLI(t, "bench", addr, "--token", token, "--otp", otp, "--json", "--timeout", "2s", "--audit-log", auditPath)
	if err == nil || !strings.Contains(err.Error(), "peer closed connection") {
		t.Fatalf("error = %T %v, want peer close failure", err, err)
	}
	waitBenchTestPeer(t, peerDone)
	auditData, readErr := os.ReadFile(auditPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	combined := out + stderr + err.Error() + string(auditData)
	for _, secret := range []string{password, token, otp} {
		if strings.Contains(combined, secret) {
			t.Fatalf("benchmark output exposed %q: %s", secret, combined)
		}
	}
	if !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("error did not redact peer text: %v", err)
	}
	var obj map[string]any
	if jsonErr := json.Unmarshal([]byte(out), &obj); jsonErr != nil || obj["version"] != float64(1) || obj["success"] != false {
		t.Fatalf("error JSON = %q, %v", out, jsonErr)
	}
}
