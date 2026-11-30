package hbb

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/4nkitd/rustdesk-cli/internal/config"
)

// endlessBody streams forever so an unbounded reader would buffer until the
// client timeout or OOM, whichever comes first.
type endlessBody struct{ served int64 }

func (e *endlessBody) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'A'
	}
	e.served += int64(len(p))
	return len(p), nil
}

func newFloodServer(t *testing.T, path string) (*httptest.Server, *endlessBody) {
	t.Helper()
	body := &endlessBody{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		buf := make([]byte, 32<<10)
		for written := 0; written < (maxAPIResponseBytes + (4 << 20)); written += len(buf) {
			if _, err := body.Read(buf); err != nil {
				return
			}
			if _, err := w.Write(buf); err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	return srv, body
}

func TestAPILoginRejectsOversizedBody(t *testing.T) {
	srv, _ := newFloodServer(t, "/api/login")
	_, err := apiLogin(srv.URL, "user", "pw")
	if err == nil {
		t.Fatal("expected an error for an oversized login response")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected a size-limit error, got %v", err)
	}
}

func TestAPIGetABRejectsOversizedBody(t *testing.T) {
	srv, _ := newFloodServer(t, "/api/ab")
	_, err := apiGetAB(srv.URL, "token")
	if err == nil {
		t.Fatal("expected an error for an oversized address book response")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected a size-limit error, got %v", err)
	}
}

func TestAPISourceSucceedsWithinLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/login":
			fmt.Fprint(w, `{"access_token":"tok"}`)
		case "/api/ab":
			fmt.Fprint(w, `[{"id":"991122334","name":"lab","platform":"Linux","tags":["a","b"]}]`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	src, err := APISource(&config.Config{APIServer: srv.URL, APIUsername: "u", APIPassword: "p"})
	if err != nil {
		t.Fatalf("APISource: %v", err)
	}
	devs, err := src.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(devs) != 1 || devs[0].ID != "991122334" || devs[0].Name != "lab" {
		t.Fatalf("unexpected devices: %+v", devs)
	}
	if got := src.Tags("991122334"); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("tags = %v, want [a b]", got)
	}
}

// APISource indexes entries by value; a loop variable captured by address would
// make every id map to the last entry.
func TestAPISourceIndexesEachEntrySeparately(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/login":
			fmt.Fprint(w, `{"access_token":"tok"}`)
		case "/api/ab":
			fmt.Fprint(w, `[{"id":"111","name":"one","tags":["x"]},{"id":"222","name":"two","tags":["y"]}]`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	src, err := APISource(&config.Config{APIServer: srv.URL, APIUsername: "u", APIPassword: "p"})
	if err != nil {
		t.Fatalf("APISource: %v", err)
	}
	if got := src.Tags("111"); len(got) != 1 || got[0] != "x" {
		t.Errorf("tags(111) = %v, want [x]", got)
	}
	if got := src.Tags("222"); len(got) != 1 || got[0] != "y" {
		t.Errorf("tags(222) = %v, want [y]", got)
	}
}
