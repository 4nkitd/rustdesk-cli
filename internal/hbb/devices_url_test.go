package hbb

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/4nkitd/rustdesk-cli/internal/config"
)

func TestValidateAPIServerURL(t *testing.T) {
	valid := []string{
		"https://api.example.com",
		"https://api.example.com/base/",
		"http://localhost:21114",
		"http://LOCALHOST:21114",
		"http://127.0.0.1:21114",
		"http://[::1]:21114",
		"https://127.0.0.1:21114",
	}
	for _, raw := range valid {
		if _, err := validateAPIServerURL(raw); err != nil {
			t.Errorf("validateAPIServerURL(%q) = %v, want nil", raw, err)
		}
	}
	invalid := []string{
		"",
		"not a url",
		"https://",
		"https:api.example.com",
		"https:///path",
		"ftp://api.example.com",
		"http://api.example.com",
		"http://192.0.2.1:21114",
		"http://localhost.evil.example",
		"https://user:pass-canary@api.example.com",
		"https://api.example.com/?token=canary",
		"https://api.example.com/#frag",
		"https://api.example.com/?",
		"https://api.example.com/#",
	}
	for _, raw := range invalid {
		_, err := validateAPIServerURL(raw)
		if err == nil {
			t.Errorf("validateAPIServerURL(%q) accepted unsafe URL", raw)
			continue
		}
		for _, canary := range []string{"pass-canary", "token=canary"} {
			if strings.Contains(err.Error(), canary) {
				t.Errorf("validateAPIServerURL(%q) error leaked %q: %v", raw, canary, err)
			}
		}
	}
}

type countingTransport struct {
	next  http.RoundTripper
	calls atomic.Int32
}

func (c *countingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return c.next.RoundTrip(req)
}

func TestAPIRequestsDoNotFollowRedirects(t *testing.T) {
	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	}))
	defer target.Close()

	var redirectHits atomic.Int32
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	if _, err := apiLogin(redirector.URL, "alice", "password-canary"); err == nil {
		t.Fatal("apiLogin followed a redirect")
	}
	if _, err := apiGetAB(redirector.URL, "token-canary"); err == nil {
		t.Fatal("apiGetAB followed a redirect")
	}
	src := &apiSource{base: redirector.URL, token: "token-canary", entries: map[string]*apiEntry{"1": {ID: "1"}}}
	if err := src.pushAB("1", []string{"prod"}); err == nil {
		t.Fatal("pushAB followed a redirect")
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("redirect target received %d request(s), want 0", got)
	}
	if got := redirectHits.Load(); got != 3 {
		t.Fatalf("redirecting server received %d request(s), want 3", got)
	}
}

func TestAPISourceRejectsNonLoopbackHTTPBeforeRequest(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{}`)
	}))
	defer srv.Close()
	parsed, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	nonLoopback := "http://192.0.2.1:" + parsed.Port()

	transport := &countingTransport{next: http.DefaultTransport}
	oldClient := apiClient
	apiClient = &http.Client{Transport: transport}
	defer func() { apiClient = oldClient }()

	cfg := &config.Config{APIServer: nonLoopback, APIUsername: "alice", APIPassword: "secret-canary"}
	if _, err := APISource(cfg); err == nil {
		t.Fatal("APISource accepted non-loopback http API server")
	}
	if got := transport.calls.Load(); got != 0 {
		t.Fatalf("non-loopback http API server made %d request(s), want 0", got)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("httptest server received %d request(s), want 0", got)
	}
}

func TestAPISourceAllowsLoopbackHTTP(t *testing.T) {
	var hits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"access_token":"tok"}`)
	})
	mux.HandleFunc("/api/ab", func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[{"id":"1","name":"loopback","tags":["x"]}]`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	src, err := APISource(&config.Config{APIServer: srv.URL, APIUsername: "u", APIPassword: "p"})
	if err != nil {
		t.Fatalf("APISource loopback failed: %v", err)
	}
	devs, err := src.List()
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(devs) != 1 || devs[0].ID != "1" {
		t.Fatalf("devices = %+v", devs)
	}
	if hits.Load() != 2 {
		t.Fatalf("httptest server hits = %d, want 2", hits.Load())
	}
}
