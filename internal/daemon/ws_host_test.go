package daemon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/stuinxo/dex/internal/state"
)

func TestWebSocketProbeKeepsHostSeparateFromSNI(t *testing.T) {
	for _, proto := range []string{"vless-ws", "vmess-ws"} {
		t.Run(proto, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host != "http.example.test:8443" || r.TLS.ServerName != "tls.example.test" {
					w.WriteHeader(http.StatusMisdirectedRequest)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer srv.Close()
			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			port, err := strconv.Atoi(u.Port())
			if err != nil {
				t.Fatal(err)
			}
			result := ProbeNodeHealth(context.Background(), state.OutboundNode{ID: "ws", Protocol: proto, Address: u.Hostname(), Port: port, TLSSNI: "tls.example.test", WSHost: "http.example.test:8443", Path: "/ws"}, time.Second, true)
			if !result.Healthy || result.StatusCode != http.StatusNoContent {
				t.Fatalf("Host and SNI did not reach separate virtual hosts: %+v", result)
			}
		})
	}
}
