package state

import (
	"reflect"
	"strings"
	"testing"
)

func TestRelaySourceCIDRValidation(t *testing.T) {
	s := NewDefaultState(RoleRelay)
	s.Relay.Forwards = []ForwardRule{{ID: "nft-rule", Engine: "nft", ListenPort: 20000, TargetHost: "backend.example", TargetPort: 443, Proto: "tcp"}}
	for _, cidrs := range [][]string{nil, {"192.0.2.1/24", "2001:db8::/32"}} {
		s.Relay.Forwards[0].SourceCIDRs = cidrs
		if err := s.Validate(); err != nil {
			t.Fatalf("valid source CIDRs rejected: %v", err)
		}
	}
	for _, cidr := range []string{"192.0.2.1", "192.0.2.1/33", "2001:db8::/129", ""} {
		s.Relay.Forwards[0].SourceCIDRs = []string{cidr}
		if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "source_cidrs") {
			t.Errorf("invalid CIDR %q: %v", cidr, err)
		}
	}
	s.Relay.Forwards[0].Engine = "haproxy"
	s.Relay.Forwards[0].SourceCIDRs = []string{"192.0.2.0/24"}
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "requires the nft engine") {
		t.Fatalf("source ACL silently accepted on unsupported engine: %v", err)
	}
}

func TestBuildRproxyCClientTemplate(t *testing.T) {
	const shared = "11111111-1111-4111-8111-111111111111"
	const dedicated = "22222222-2222-4222-8222-222222222222"
	const standard = "33333333-3333-4333-8333-333333333333"
	s := NewDefaultState(RoleRelay)
	s.Cert.Domain = "cert.example"
	s.RproxyS = RproxySConfig{
		Enabled: true, Domain: "edge.example", ListenPort: 24443, UUIDs: []string{shared, dedicated}, InUUIDs: []string{standard},
		Mappings: []RproxyServerMapping{
			{Port: 20001, Proto: "tcp,udp"},
			{Port: 20002, Proto: "udp", UUID: dedicated},
		},
	}
	template, err := BuildRproxyCClientTemplate(s, RproxyClientTemplateOptions{})
	want := RproxyCConfig{
		Enabled: true, TunnelAddress: "edge.example", TunnelPort: 24443, TunnelUUID: shared,
		Security: "tls", ServerName: "cert.example",
		Mappings: []RproxyClientMapping{{ExtPort: 20001, IntPort: 20001, IntIP: "127.0.0.1", Proto: "tcp,udp"}},
	}
	if err != nil || !reflect.DeepEqual(template, want) {
		t.Fatal("unexpected shared client template")
	}
	client := NewDefaultState(RoleClient)
	client.Client.RproxyC = template
	if err := client.Validate(); err != nil {
		t.Fatal("generated client configuration did not validate")
	}

	s.RproxyS.Security = "none"
	template, err = BuildRproxyCClientTemplate(s, RproxyClientTemplateOptions{TunnelAddress: "[2001:db8::5]", TunnelUUID: dedicated})
	want.TunnelAddress = "2001:db8::5"
	want.TunnelUUID = dedicated
	want.Security = "none"
	want.ServerName = ""
	want.Mappings = []RproxyClientMapping{{ExtPort: 20002, IntPort: 20002, IntIP: "127.0.0.1", Proto: "udp"}}
	if err != nil || !reflect.DeepEqual(template, want) {
		t.Fatal("unexpected dedicated client template")
	}
	template.Mappings[0].IntPort = 22
	if s.RproxyS.Mappings[1].Port != 20002 {
		t.Fatal("generated template modified server settings")
	}

	for _, opts := range []RproxyClientTemplateOptions{{TunnelUUID: standard}, {TunnelAddress: "127.0.0.1"}} {
		if _, err := BuildRproxyCClientTemplate(s, opts); err == nil {
			t.Fatal("invalid template options were accepted")
		}
	}
	s.RproxyS.Enabled = false
	if _, err := BuildRproxyCClientTemplate(s, RproxyClientTemplateOptions{}); err == nil {
		t.Fatal("exported a disabled tunnel")
	}
}
