package render

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stuinxo/dex/internal/state"
)

func TestWebSocketHostRoundTripAndRender(t *testing.T) {
	for _, proto := range []string{"vless-ws", "vmess-ws"} {
		t.Run(proto, func(t *testing.T) {
			n := state.OutboundNode{Protocol: proto, Address: "192.0.2.1", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", TLSSNI: "tls.example.test", WSHost: "http.example.test:8443", Path: "/ws"}
			parsed, err := ParseNodeURI(BuildNodeURI(n))
			if err != nil {
				t.Fatal(err)
			}
			if parsed.WSHost != n.WSHost || parsed.TLSSNI != n.TLSSNI {
				t.Fatalf("Host/SNI changed: %+v", parsed)
			}
			for _, node := range []state.OutboundNode{n, parsed} {
				stream := buildClientOutbound("test", node, 255)["streamSettings"].(map[string]any)
				headers := stream["wsSettings"].(map[string]any)["headers"].(map[string]string)
				if headers["Host"] != n.WSHost || stream["tlsSettings"].(map[string]any)["serverName"] != n.TLSSNI {
					t.Fatalf("Host/SNI rendered incorrectly: %v", stream)
				}
			}
			n.WSHost = ""
			stream := buildClientOutbound("test", n, 255)["streamSettings"].(map[string]any)
			if stream["wsSettings"].(map[string]any)["headers"].(map[string]string)["Host"] != n.TLSSNI {
				t.Fatal("legacy Host fallback changed")
			}
		})
	}
}

func TestParseRejectsUnsupportedTransportWithoutSilentConversion(t *testing.T) {
	for _, query := range []string{"security=none&type=ws", "security=reality&type=ws&pbk=test", "security=reality&type=tcp&pbk=test&flow=other"} {
		if _, err := ParseNodeURI("vless://11111111-1111-4111-8111-111111111111@node.example.test:443?" + query); err == nil {
			t.Fatalf("accepted %s", query)
		}
	}
	for _, tc := range []struct {
		name, network string
		tls, port     any
		omitTLS       bool
		wantError     bool
	}{
		{"tcp-tls", "tcp", "tls", 443, false, true},
		{"ws-plain", "ws", "", 443, false, true},
		{"tls-type", "ws", true, 443, false, true},
		{"fractional-port", "ws", "tls", 443.5, false, true},
		{"bad-port", "ws", "tls", "bad", false, true},
		{"zero-port", "ws", "tls", 0, false, true},
		{"legacy-ws", "ws", nil, 443, true, false},
		{"legacy-tcp", "tcp", nil, "443", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := map[string]any{"add": "node.example.test", "id": "11111111-1111-4111-8111-111111111111", "net": tc.network, "port": tc.port}
			if !tc.omitTLS {
				m["tls"] = tc.tls
			}
			b, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ParseNodeURI("vmess://" + base64.StdEncoding.EncodeToString(b))
			if (err != nil) != tc.wantError {
				t.Fatalf("error=%v, wantError=%v", err, tc.wantError)
			}
		})
	}
}
