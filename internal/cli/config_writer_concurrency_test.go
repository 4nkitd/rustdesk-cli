package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/4nkitd/rustdesk-cli/internal/config"
)

func execRootQuiet(args ...string) error {
	root := NewRootCmd()
	root.SilenceErrors = true
	root.SilenceUsage = true
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	return root.Execute()
}

func TestConfigWritersPreserveConcurrentTrustedDeviceUpdate(t *testing.T) {
	type writerCase struct {
		name   string
		seed   func() error
		mutate func(round int) error
		check  func(cfg *config.Config, round int) error
	}
	peerArgs := func(rest ...string) []string { return append([]string{"connect", "123456789"}, rest...) }
	cases := []writerCase{
		{
			name: "connect",
			mutate: func(round int) error {
				return execRootQuiet(peerArgs("--password", fmt.Sprintf("pw-%d", round))...)
			},
			check: func(cfg *config.Config, round int) error {
				if got, want := cfg.Peers["123456789"].Password, fmt.Sprintf("pw-%d", round); got != want {
					return fmt.Errorf("password = %q, want %q", got, want)
				}
				return nil
			},
		},
		{
			name: "disconnect",
			seed: func() error {
				return config.Update(func(cfg *config.Config) error {
					cfg.SetPeersPassword("123456789", "seed-pw")
					return nil
				})
			},
			mutate: func(int) error { return execRootQuiet("disconnect", "123456789") },
			check: func(cfg *config.Config, _ int) error {
				if got := cfg.Peers["123456789"].Password; got != "" {
					return fmt.Errorf("password = %q, want cleared", got)
				}
				return nil
			},
		},
		{
			name: "auth set",
			mutate: func(round int) error {
				return execRootQuiet("auth", "set", fmt.Sprintf("token-%d", round))
			},
			check: func(cfg *config.Config, round int) error {
				if got, want := cfg.AccessToken, fmt.Sprintf("token-%d", round); got != want {
					return fmt.Errorf("access token = %q, want %q", got, want)
				}
				return nil
			},
		},
		{
			name: "auth logout",
			seed: func() error {
				return config.Update(func(cfg *config.Config) error {
					cfg.SetAccessToken("seed-token")
					return nil
				})
			},
			mutate: func(int) error { return execRootQuiet("auth", "logout") },
			check: func(cfg *config.Config, _ int) error {
				if cfg.AccessToken != "" {
					return fmt.Errorf("access token = %q, want cleared", cfg.AccessToken)
				}
				return nil
			},
		},
		{
			name: "tag add",
			mutate: func(round int) error {
				return execRootQuiet("tag", "add", "123456789", fmt.Sprintf("tag-%d", round))
			},
			check: func(cfg *config.Config, round int) error {
				want := fmt.Sprintf("tag-%d", round)
				for _, tag := range cfg.TagsFor("123456789") {
					if tag == want {
						return nil
					}
				}
				return fmt.Errorf("tags = %v, missing %q", cfg.TagsFor("123456789"), want)
			},
		},
		{
			name: "tag rm",
			seed: func() error {
				return config.Update(func(cfg *config.Config) error {
					cfg.AddTag("123456789", "remove-me")
					return nil
				})
			},
			mutate: func(int) error { return execRootQuiet("tag", "rm", "123456789", "remove-me") },
			check: func(cfg *config.Config, _ int) error {
				for _, tag := range cfg.TagsFor("123456789") {
					if tag == "remove-me" {
						return errors.New("tag was not removed")
					}
				}
				return nil
			},
		},
	}
	peersDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(peersDir, "123456789.toml"), []byte("password = [48, 48, 65]\n[info]\nusername = \"user\"\nplatform = \"Linux\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases = append(cases, writerCase{
		name: "import-gui",
		mutate: func(round int) error {
			return execRootQuiet("import-gui", "--source", peersDir, "--force")
		},
		check: func(cfg *config.Config, _ int) error {
			if got, want := cfg.Peers["123456789"].Password, "00A"; got != want {
				return fmt.Errorf("imported password = %q, want %q", got, want)
			}
			return nil
		},
	})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupExecTestEnv(t)
			saveExecTestConfig(t, &config.Config{
				Server: "srv.example",
				Peers:  map[string]config.Peer{"123456789": {Name: "home", Password: "initial"}},
				Tags:   map[string][]string{},
			})
			for round := 0; round < 6; round++ {
				if tc.seed != nil {
					if err := tc.seed(); err != nil {
						t.Fatal(err)
					}
				}
				token := fmt.Sprintf("00concurrent-%d", round)
				scope := fmt.Sprintf("v2|srv.example:21116|round%d", round)
				start := make(chan struct{})
				errs := make(chan error, 2)
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					<-start
					errs <- config.Update(func(fresh *config.Config) error {
						fresh.SetTrustedDevice("concurrent-peer", token, scope)
						return nil
					})
				}()
				go func(round int) {
					defer wg.Done()
					<-start
					errs <- tc.mutate(round)
				}(round)
				close(start)
				wg.Wait()
				close(errs)
				for err := range errs {
					if err != nil {
						t.Fatalf("round %d writer failed: %v", round, err)
					}
				}
				loaded, err := config.Load()
				if err != nil {
					t.Fatal(err)
				}
				got, gotScope, ok := loaded.TrustedDevice("concurrent-peer")
				if !ok || got != token || gotScope != scope {
					t.Fatalf("round %d clobbered trusted-device credential: %q %q %v", round, got, gotScope, ok)
				}
				if err := tc.check(loaded, round); err != nil {
					t.Fatalf("round %d: %v", round, err)
				}
			}
		})
	}
}
