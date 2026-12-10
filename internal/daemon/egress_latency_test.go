package daemon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSlowEgressFallback(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer slow.Close()
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer fast.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	ok := DefaultEgressProbeWithClient(ctx, fast.Client(), []string{slow.URL, fast.URL})
	t.Log(time.Since(start))
	if !ok {
		t.Fatal("healthy fallback missed before deadline")
	}
}

func TestConnectivityClientOwnership(t *testing.T) {
	c := &http.Client{Timeout: time.Second}
	ProbeConnectivityWithClients(context.Background(), c, c, nil, nil)
	if c.Timeout != time.Second {
		t.Fatal("caller timeout overwritten")
	}
}
