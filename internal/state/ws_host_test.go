package state

import "testing"

func TestWebSocketHostValidationAndPersistence(t *testing.T) {
	for _, tc := range []struct {
		host  string
		valid bool
	}{
		{"cdn.example.test", true}, {"cdn.example.test:8443", true}, {"[2001:db8::1]:443", true},
		{"cdn.example.test:0", false}, {"cdn.example.test:65536", false}, {"cdn.example.test:bad", false}, {"cdn.example.test\r\nInjected: yes", false},
	} {
		t.Run(tc.host, func(t *testing.T) {
			s := NewDefaultState(RoleClient)
			s.Client.Nodes = []OutboundNode{{ID: "ws", Protocol: "vless-ws", Address: "192.0.2.1", Port: 443, UUID: "11111111-1111-4111-8111-111111111111", WSHost: tc.host}}
			s.Client.ActiveNodeID = "ws"
			if err := s.Validate(); (err == nil) != tc.valid {
				t.Fatalf("validation=%v, want valid=%v", err, tc.valid)
			}
			if !tc.valid {
				return
			}
			store := NewStore(t.TempDir())
			if err := store.Save(s); err != nil {
				t.Fatal(err)
			}
			loaded, err := store.Load()
			if err != nil {
				t.Fatal(err)
			}
			cloned, err := loaded.Clone()
			if err != nil {
				t.Fatal(err)
			}
			if cloned.Client.Nodes[0].WSHost != tc.host {
				t.Fatal("Host lost across save/load/clone")
			}
			cloned.Client.Nodes[0].Protocol = "vless-xhttp"
			if err := cloned.Validate(); err == nil {
				t.Fatal("non-WebSocket Host accepted")
			}
		})
	}
}
