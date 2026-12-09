package state

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestXHTTPSingleConnectionPersistsAndValidates(t *testing.T) {
	n := OutboundNode{ID: "test", Protocol: "vless-xhttp", Address: "node.example.test", Port: 443, UUID: "11111111-1111-4111-8111-111111111111"}
	legacy, err := json.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(legacy), "xhttp_single_connection") {
		t.Fatal("default changes legacy node JSON")
	}
	n.XHTTPSingleConnection = true
	s := NewDefaultState(RoleClient)
	s.Client.Nodes = []OutboundNode{n}
	s.Client.ActiveNodeID = n.ID
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	store := NewStore(t.TempDir())
	if err := store.Save(s); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	clone, err := loaded.Clone()
	if err != nil {
		t.Fatal(err)
	}
	if !clone.Client.Nodes[0].XHTTPSingleConnection {
		t.Fatal("pool preference lost across save/load/clone")
	}
	clone.Client.Nodes[0].Protocol = "vless-ws"
	if err := clone.Validate(); err == nil || !strings.Contains(err.Error(), "xhttp_single_connection") {
		t.Fatalf("non-XHTTP option was not rejected: %v", err)
	}
}
