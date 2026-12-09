package render

import (
	"github.com/stuinxo/dex/internal/state"
	"reflect"
	"testing"
)

func TestXHTTPSingleConnectionKeepsLegacyDefault(t *testing.T) {
	n := state.OutboundNode{Protocol: "vless-xhttp", Address: "192.0.2.1", Port: 443, TLSSNI: "node.example.test", UUID: "11111111-1111-4111-8111-111111111111", Path: "/test"}
	legacy := buildClientOutbound("test", n, 255)
	legacyStream := legacy["streamSettings"].(map[string]any)
	oldXHTTP := legacyStream["xhttpSettings"].(map[string]any)
	if _, ok := oldXHTTP["xmux"]; ok {
		t.Fatal("existing nodes must retain core defaults")
	}
	n.XHTTPSingleConnection = true
	tuned := buildClientOutbound("test", n, 255)
	stream := tuned["streamSettings"].(map[string]any)
	xhttp := stream["xhttpSettings"].(map[string]any)
	want := map[string]any{"maxConnections": 1, "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000"}
	if !reflect.DeepEqual(xhttp["xmux"], want) {
		t.Fatalf("connection or rotation bounds changed: %v", xhttp["xmux"])
	}
	delete(xhttp, "xmux")
	if !reflect.DeepEqual(tuned, legacy) {
		t.Fatal("tuning changed protocol, authentication, TLS, path or bypass mark")
	}
}
