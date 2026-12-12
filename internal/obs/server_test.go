package obs

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// A server with no timeouts lets one slow client hold a connection, and
// its goroutine, for as long as it likes.
func TestMetricsServerBoundsEveryPhaseOfARequest(t *testing.T) {
	srv := MetricsServer("127.0.0.1:0", prometheus.NewRegistry())
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Errorf("timeouts: header %v, read %v, write %v, idle %v; all four must be set",
			srv.ReadHeaderTimeout, srv.ReadTimeout, srv.WriteTimeout, srv.IdleTimeout)
	}
	if srv.Addr != "127.0.0.1:0" {
		t.Errorf("Addr = %q", srv.Addr)
	}
}

// /metrics is the only path. Nothing else, pprof included, shares the
// listener.
func TestMetricsServerServesOnlyMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	New(reg)
	ts := httptest.NewServer(MetricsServer("", reg).Handler)
	defer ts.Close()
	for path, want := range map[string]int{
		"/metrics":      http.StatusOK,
		"/":             http.StatusNotFound,
		"/debug/pprof/": http.StatusNotFound,
		"/debug/vars":   http.StatusNotFound,
	} {
		resp, err := http.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET %s = %d, want %d", path, resp.StatusCode, want)
		}
		if path == "/metrics" && !strings.Contains(string(body), "signalman_") {
			t.Errorf("/metrics does not serve the registry")
		}
	}
}

func TestLoopbackAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:9464":  true,
		"[::1]:9464":      true,
		"localhost:9464":  true,
		":9464":           false,
		"0.0.0.0:9464":    false,
		"[::]:9464":       false,
		"172.17.0.1:9464": false,
		"9464":            false,
	} {
		if got := LoopbackAddr(addr); got != want {
			t.Errorf("LoopbackAddr(%q) = %v, want %v", addr, got, want)
		}
	}
}
