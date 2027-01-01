package config

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestConcurrentLoadAndUpdateDifferentPeers(t *testing.T) {
	t.Setenv("RDC_CONFIG", filepath.Join(t.TempDir(), "config.toml"))
	if err := (&Config{Peers: map[string]Peer{}, Tags: map[string][]string{}}).Save(); err != nil {
		t.Fatal(err)
	}
	const writers = 6
	const rounds = 15
	errCh := make(chan error, writers*rounds+writers+4+4)
	var readersWG, writersWG sync.WaitGroup
	stop := make(chan struct{})
	for r := 0; r < 4; r++ {
		readersWG.Add(1)
		go func() {
			defer readersWG.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				cfg, err := Load()
				if err != nil {
					errCh <- fmt.Errorf("concurrent Load: %w", err)
					return
				}
				for id, peer := range cfg.Peers {
					if (peer.TrustedDeviceToken == "") != (peer.TrustedDeviceScope == "") {
						errCh <- fmt.Errorf("peer %s observed partial credential: %+v", id, peer)
						return
					}
				}
			}
		}()
	}
	for w := 0; w < writers; w++ {
		writersWG.Add(1)
		go func(w int) {
			defer writersWG.Done()
			id := fmt.Sprintf("peer-%d", w)
			for round := 0; round < rounds; round++ {
				token := fmt.Sprintf("enc-%d-%d", w, round)
				scope := fmt.Sprintf("v2|server:%d|scope-%d", w, round)
				if err := Update(func(cfg *Config) error {
					cfg.SetTrustedDevice(id, token, scope)
					return nil
				}); err != nil {
					errCh <- fmt.Errorf("Update %s round %d: %w", id, round, err)
					return
				}
			}
		}(w)
	}
	writersWG.Wait()
	close(stop)
	readersWG.Wait()
	close(errCh)
	for err := range errCh {
		if strings.Contains(err.Error(), "changed while reading") {
			t.Fatalf("spurious load race: %v", err)
		}
		t.Fatal(err)
	}
	final, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for w := 0; w < writers; w++ {
		id := fmt.Sprintf("peer-%d", w)
		wantToken := fmt.Sprintf("enc-%d-%d", w, rounds-1)
		wantScope := fmt.Sprintf("v2|server:%d|scope-%d", w, rounds-1)
		gotToken, gotScope, ok := final.TrustedDevice(id)
		if !ok || gotToken != wantToken || gotScope != wantScope {
			t.Fatalf("%s credential = %q %q %v, want %q %q", id, gotToken, gotScope, ok, wantToken, wantScope)
		}
	}
}
