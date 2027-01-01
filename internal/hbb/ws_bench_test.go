package hbb

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	pb "github.com/4nkitd/rustdesk-cli/internal/hbb/proto"
)

// TestRendezvousLatencyComparison is an opt-in benchmark comparing the
// Cloudflare Worker WebSocket rendezvous with the public RustDesk server.
// It only sends read-only requests (online queries and punch requests for a
// nonexistent id) to the public server.
//
//	RDC_BENCH_RENDEZVOUS=1 RDC_BENCH_WORKER=wss://host/ws/id RDC_BENCH_KEY=<base64> \
//	  go test ./internal/hbb -run TestRendezvousLatencyComparison -v -count=1
func TestRendezvousLatencyComparison(t *testing.T) {
	if os.Getenv("RDC_BENCH_RENDEZVOUS") == "" {
		t.Skip("set RDC_BENCH_RENDEZVOUS=1 to run")
	}
	worker := os.Getenv("RDC_BENCH_WORKER")
	if worker == "" {
		worker = "wss://rustdesk-rendezvous.4nkitd.workers.dev/ws/id"
	}
	workerKey := os.Getenv("RDC_BENCH_KEY")
	if workerKey == "" {
		workerKey = "CuZ8ZQjB71VzBNDafztPQoyVdFDTHBazVFaa64hxPdM="
	}
	publicWS := "wss://rs-ny.rustdesk.com/ws/id"
	publicTCP := "rs-ny.rustdesk.com:21116"
	iterations := 15
	if v := os.Getenv("RDC_BENCH_ITER"); v != "" {
		if n, err := fmt.Sscanf(v, "%d", &iterations); err != nil || n != 1 || iterations < 1 {
			t.Fatalf("invalid RDC_BENCH_ITER=%q", v)
		}
	}

	// Warm-up connections so DNS, TLS session caches and the DO are hot.
	for _, srv := range []string{worker, publicWS} {
		if c, err := dialWS(context.Background(), srv, 10*time.Second); err == nil {
			c.Close()
		}
	}
	_, _, _ = QueryOnline(worker, []string{"bench-warm"}, 5*time.Second)
	_, _, _ = QueryOnline(publicWS, []string{"bench-warm"}, 5*time.Second)
	_, _, _ = QueryOnline(publicTCP, []string{"bench-warm"}, 5*time.Second)

	type series struct {
		name string
		d    []time.Duration
		errs int
	}
	seriesMap := map[string]*series{}
	record := func(name string, d time.Duration, ok bool) {
		s := seriesMap[name]
		if s == nil {
			s = &series{name: name}
			seriesMap[name] = s
		}
		if !ok {
			s.errs++
			return
		}
		s.d = append(s.d, d)
	}

	// 1. WebSocket handshake (DNS + TCP + TLS + HTTP upgrade).
	for i := 0; i < iterations; i++ {
		for _, ep := range []struct{ name, srv string }{
			{"worker", worker},
			{"public_ws", publicWS},
		} {
			start := time.Now()
			c, err := dialWS(context.Background(), ep.srv, 10*time.Second)
			elapsed := time.Since(start)
			if err == nil {
				c.Close()
			}
			record("ws_handshake_"+ep.name, elapsed, err == nil)
		}
	}

	// 2. OnlineRequest round trip (full QueryOnline wall time and server RTT).
	for i := 0; i < iterations; i++ {
		for _, ep := range []struct{ name, srv string }{
			{"worker", worker},
			{"public_ws", publicWS},
			{"public_tcp", publicTCP},
		} {
			start := time.Now()
			_, rtt, err := QueryOnline(ep.srv, []string{"bench-peer", "bench-other"}, 5*time.Second)
			elapsed := time.Since(start)
			record("online_wall_"+ep.name, elapsed, err == nil)
			if err == nil {
				record("online_rtt_"+ep.name, rtt, true)
			}
		}
	}

	// 3. PunchHoleRequest for a nonexistent peer (terminal ID_NOT_EXIST).
	missing := "bench-missing-peer"
	for i := 0; i < iterations; i++ {
		for _, ep := range []struct{ name, srv, key string }{
			{"worker", worker, workerKey},
			{"public_ws", publicWS, RS_PUB_KEY},
			{"public_tcp", publicTCP, RS_PUB_KEY},
		} {
			start := time.Now()
			_, err := punchContext(context.Background(), ep.srv, missing, ep.key, "", false, pb.ConnType_TERMINAL, 5*time.Second)
			elapsed := time.Since(start)
			if err != nil && !isExpectedPunchFailure(err) {
				t.Logf("punch %s unexpected error: %v", ep.name, err)
				record("punch_wall_"+ep.name, elapsed, false)
				continue
			}
			record("punch_wall_"+ep.name, elapsed, true)
		}
	}

	// 4. Full direct Connect via the Worker to a local mock peer.
	peerPub, peerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	idBytes := make([]byte, 4)
	_, _ = rand.Read(idBytes)
	peerID := "bench-" + hex.EncodeToString(idBytes)
	peerAddr, done := runMockPeer(t, peerPriv, peerID, "hunter2")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	reg, err := dialWS(ctx, withAddrParam(t, worker, *peerAddr), 5*time.Second)
	if err != nil {
		t.Fatalf("dial registration: %v", err)
	}
	defer reg.Close()
	_ = reg.SetDeadline(time.Now().Add(5 * time.Second))
	if err := reg.writeRendezvous(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPeer{
		RegisterPeer: &pb.RegisterPeer{Id: peerID, Serial: 1},
	}}); err != nil {
		t.Fatal(err)
	}
	msg, err := reg.readRendezvous()
	if err != nil {
		t.Fatal(err)
	}
	if msg.GetRegisterPeerResponse() != nil && msg.GetRegisterPeerResponse().GetRequestPk() {
		uuid := make([]byte, 16)
		_, _ = rand.Read(uuid)
		if err := reg.writeRendezvous(&pb.RendezvousMessage{Union: &pb.RendezvousMessage_RegisterPk{
			RegisterPk: &pb.RegisterPk{Id: peerID, Uuid: uuid, Pk: peerPub},
		}}); err != nil {
			t.Fatal(err)
		}
		rkResp, err := reg.readRendezvous()
		if err != nil {
			t.Fatal(err)
		}
		if rk := rkResp.GetRegisterPkResponse(); rk == nil || rk.GetResult() != pb.RegisterPkResponse_OK {
			t.Fatalf("RegisterPk failed: %v", rkResp)
		}
	}
	_ = reg.SetDeadline(time.Time{})
	for i := 0; i < 5; i++ {
		start := time.Now()
		c, err := Connect(DialOpts{Server: worker, PeerID: peerID, Password: "hunter2", Key: workerKey, ConnType: pb.ConnType_TERMINAL, Timeout: 10 * time.Second})
		elapsed := time.Since(start)
		ok := err == nil && c != nil
		if ok {
			if !c.Direct() {
				ok = false
			}
			c.Close()
		}
		record("connect_wall_worker", elapsed, ok)
	}

	// Local mock TCP rendezvous baseline for the same full direct Connect flow.
	serverPub, serverPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	localRdv := runMockRendezvous(t, serverPriv, peerID, *peerAddr, peerPub)
	localKey := base64.StdEncoding.EncodeToString(serverPub)
	for i := 0; i < 5; i++ {
		start := time.Now()
		c, err := Connect(DialOpts{Server: localRdv, PeerID: peerID, Password: "hunter2", Key: localKey, ConnType: pb.ConnType_TERMINAL, Timeout: 10 * time.Second})
		elapsed := time.Since(start)
		ok := err == nil && c != nil
		if ok {
			c.Close()
		}
		record("connect_wall_local_tcp", elapsed, ok)
	}
	_ = done

	names := make([]string, 0, len(seriesMap))
	for name := range seriesMap {
		names = append(names, name)
	}
	sort.Strings(names)
	t.Logf("rendezvous comparison: worker=%s public_ws=%s public_tcp=%s iterations=%d", worker, publicWS, publicTCP, iterations)
	for _, name := range names {
		s := seriesMap[name]
		if len(s.d) == 0 {
			t.Logf("%-30s n=%-3d errs=%-2d (no successful samples)", name, len(s.d), s.errs)
			continue
		}
		med, p95, min, max := summarize(s.d)
		t.Logf("%-30s n=%-3d errs=%-2d median=%-10s p95=%-10s min=%-10s max=%s", name, len(s.d), s.errs, med.Round(100*time.Microsecond), p95.Round(100*time.Microsecond), min.Round(100*time.Microsecond), max.Round(100*time.Microsecond))
	}
}

func isExpectedPunchFailure(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "id does not exist") ||
		strings.Contains(msg, "offline") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "key mismatch")
}

func summarize(d []time.Duration) (median, p95, min, max time.Duration) {
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	median = s[len(s)/2]
	if len(s)%2 == 0 {
		median = (s[len(s)/2-1] + s[len(s)/2]) / 2
	}
	idx := (95*len(s) + 99) / 100
	if idx < 1 {
		idx = 1
	}
	if idx > len(s) {
		idx = len(s)
	}
	p95 = s[idx-1]
	return median, p95, s[0], s[len(s)-1]
}
