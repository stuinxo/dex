package cli

import (
	"bytes"
	"github.com/stuinxo/dex/internal/state"
	"strings"
	"testing"
)

func TestNodeTransportOptionsPersistAndClearOnProtocolChange(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		var out, stderr bytes.Buffer
		if code := Run(append([]string{"--state-dir", dir}, args...), strings.NewReader(""), &out, &stderr); code != 0 {
			t.Fatalf("%v: code=%d %s", args, code, stderr.String())
		}
	}
	read := func() state.OutboundNode {
		t.Helper()
		s, err := state.NewStore(dir).Load()
		if err != nil {
			t.Fatal(err)
		}
		return s.Client.Nodes[0]
	}
	run("init", "--role", "client")
	run("node", "add", "--id", "test", "--from-uri", "vless://11111111-1111-4111-8111-111111111111@node.example.test:443?type=ws&security=tls&sni=tls.example.test&host=http.example.test&path=%2Fws")
	if n := read(); n.WSHost != "http.example.test" || n.TLSSNI != "tls.example.test" {
		t.Fatalf("URI Host/SNI lost: %+v", n)
	}
	run("node", "edit", "test", "--ws-host", "other.example.test:8443")
	if read().WSHost != "other.example.test:8443" {
		t.Fatal("edit Host lost")
	}
	run("node", "edit", "test", "--proto", "vless-xhttp", "--xhttp-single-connection")
	if n := read(); n.WSHost != "" || !n.XHTTPSingleConnection {
		t.Fatal("protocol transition left stale Host or lost pool preference")
	}
	run("node", "edit", "test", "--xhttp-single-connection=false")
	if read().XHTTPSingleConnection {
		t.Fatal("pool flag could not be disabled")
	}
	run("node", "edit", "test", "--xhttp-single-connection")
	run("node", "edit", "test", "--proto", "vless-ws")
	if read().XHTTPSingleConnection {
		t.Fatal("protocol transition left stale pool preference")
	}
	run("node", "add", "--id", "pool", "--proto", "vless-xhttp", "--address", "192.0.2.2", "--uuid", "11111111-1111-4111-8111-111111111111", "--xhttp-single-connection")
	s, err := state.NewStore(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if !s.Client.Nodes[1].XHTTPSingleConnection {
		t.Fatal("add pool flag lost")
	}
}
