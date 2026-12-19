package render

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/stuinxo/dex/internal/state"
)

func TestNFTRelayLocalDNATAndSourceCIDRs(t *testing.T) {
	s := state.NewDefaultState(state.RoleRelay)
	s.System.EnableIPv6 = true
	s.Relay.Forwards = []state.ForwardRule{
		{ID: "offline", Engine: "nft", ListenPort: 20000, TargetHost: "offline.example", TargetPort: 443, Proto: "tcp"},
		{ID: "local", Engine: "nft", ListenPort: 20001, TargetHost: "dual.example", TargetPort: 443, Proto: "tcp,udp",
			SourceCIDRs: []string{"192.0.2.123/24", "192.0.2.128/25", "192.0.2.0/24", "2001:db8:1::3/64"}},
		{ID: "open", Engine: "nft", ListenPort: 20002, TargetHost: "198.51.100.5", TargetPort: 8443, Proto: "tcp"},
		{ID: "mismatch", Engine: "nft", ListenPort: 20003, TargetHost: "198.51.100.5", TargetPort: 443, Proto: "tcp",
			SourceCIDRs: []string{"2001:db8:2::/64"}},
	}
	var warnings []string
	opts := RenderOptions{
		ResolvedHostIPs: map[string][]netip.Addr{
			"dual.example": {netip.MustParseAddr("198.51.100.4"), netip.MustParseAddr("2001:db8::5")},
		},
		Warn: func(message string) { warnings = append(warnings, message) },
	}
	raw, _, needed, _, err := RenderNFTables(s, opts)
	if err != nil || !needed {
		t.Fatalf("render relay: needed=%v err=%v", needed, err)
	}
	nft := string(raw)
	for _, line := range []string{
		"meta nfproto ipv4 fib daddr type local ip saddr { 192.0.2.0/24 } tcp dport 20001 dnat ip to 198.51.100.4:443",
		"meta nfproto ipv6 fib daddr type local ip6 saddr { 2001:db8:1::/64 } udp dport 20001 dnat ip6 to [2001:db8::5]:443",
		"meta nfproto ipv4 fib daddr type local tcp dport 20002 dnat ip to 198.51.100.5:8443",
	} {
		if strings.Count(nft, line) != 2 {
			t.Errorf("expected matching prerouting and output rules for %q", line)
		}
	}
	for _, line := range strings.Split(nft, "\n") {
		if strings.Contains(line, " masquerade") && !strings.Contains(line, "ct status dnat ") {
			t.Errorf("unrestricted masquerade: %s", line)
		}
	}
	if strings.Contains(nft, "dport 20000") || strings.Contains(nft, "dport 20003") {
		t.Fatal("unusable forwards were emitted")
	}
	if len(warnings) != 2 || !strings.Contains(warnings[0], "offline") || !strings.Contains(warnings[1], "source CIDR families") {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	s.Relay.Forwards = s.Relay.Forwards[:1]
	if _, _, _, _, err := RenderNFTables(s, opts); err == nil || !strings.Contains(err.Error(), "no nft relay rules") {
		t.Fatalf("all unresolved forwards should fail: %v", err)
	}
	s.Relay.Forwards[0].SourceCIDRs = []string{"invalid"}
	if _, _, _, _, err := RenderNFTables(s, opts); err == nil || !strings.Contains(err.Error(), "invalid source CIDR") {
		t.Fatalf("invalid ACL should fail before resolution: %v", err)
	}
}

func TestRelayHAProxyHealthAndDNS(t *testing.T) {
	s := state.NewDefaultState(state.RoleRelay)
	s.Relay.Forwards = []state.ForwardRule{
		{ID: "dns", Engine: "haproxy", ListenPort: 20000, TargetHost: "backend.example", TargetPort: 443, Proto: "tcp"},
		{ID: "ip", Engine: "haproxy", ListenPort: 20001, TargetHost: "2001:db8::5", TargetPort: 8443, Proto: "tcp"},
	}
	raw, needed, err := RenderHAProxy(s)
	if err != nil || !needed {
		t.Fatalf("render HAProxy: needed=%v err=%v", needed, err)
	}
	check := " check inter 5s fall 3 rise 2 on-marked-down shutdown-sessions"
	for _, want := range []string{
		"  option tcpka\n", "  option clitcpka\n", "  option srvtcpka\n",
		"resolvers dex_dns\n  parse-resolv-conf",
		"server srv1 backend.example:443" + check + " resolvers dex_dns init-addr libc,none\n",
		"server srv1 [2001:db8::5]:8443" + check + "\n",
	} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestRelayXrayDokodemoSocketOptions(t *testing.T) {
	s := state.NewDefaultState(state.RoleRelay)
	s.Relay.Forwards = []state.ForwardRule{
		{ID: "socket", Engine: "xray", ListenPort: 20000, TargetHost: "198.51.100.5", TargetPort: 443, Proto: "tcp,udp"},
	}
	raw, needed, err := RenderXray(s, RenderOptions{})
	if err != nil || !needed {
		t.Fatalf("render Xray: needed=%v err=%v", needed, err)
	}
	var config struct {
		Inbounds []struct {
			Tag, Protocol  string
			StreamSettings struct {
				Sockopt struct {
					TCPFastOpen, TCPNoDelay                bool
					TCPKeepAliveInterval, TCPKeepAliveIdle int
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	for _, inbound := range config.Inbounds {
		if inbound.Tag == "fwd-socket" {
			options := inbound.StreamSettings.Sockopt
			if inbound.Protocol != "dokodemo-door" || !options.TCPFastOpen || !options.TCPNoDelay ||
				options.TCPKeepAliveInterval != 15 || options.TCPKeepAliveIdle != 60 {
				t.Fatalf("incorrect relay socket options: %+v", options)
			}
			return
		}
	}
	t.Fatal("missing relay inbound")
}

func TestBuildFWDURISelectsReachableTCPMapping(t *testing.T) {
	s := state.NewDefaultState(state.RoleClient)
	s.Cert.Domain = "fwd.example"
	s.System.LANAddrCIDR = "192.168.2.10/24"
	const uuid = "11111111-1111-4111-8111-111111111111"
	s.Client.FWD0 = state.FWD0Config{Enabled: true, Port: 9800, UUIDs: []string{uuid}}
	s.Client.FWD1 = state.FWD1Config{Enabled: true, Port: 9801, UUIDs: []string{uuid}}
	s.Client.RproxyC = state.RproxyCConfig{
		Enabled: true, TunnelAddress: "2001:db8::10",
		Mappings: []state.RproxyClientMapping{
			{ExtPort: 20001, Proto: "udp", IntIP: "127.0.0.1", IntPort: 9800},
			{ExtPort: 20002, Proto: "tcp", IntIP: "192.168.2.11", IntPort: 9800},
			{ExtPort: 20002, Proto: "tcp,udp", IntIP: "127.0.0.1", IntPort: 9800},
			{ExtPort: 20005, Proto: "tcp", IntIP: "::1", IntPort: 9800},
			{ExtPort: 20003, Proto: "tcp,udp", IntIP: "192.168.2.10", IntPort: 9800},
			{ExtPort: 20004, Proto: "tcp", IntIP: "127.0.0.1", IntPort: 9801},
		},
	}
	for _, tc := range []struct{ kind, authority string }{
		{"fwd0", "@[2001:db8::10]:20003?"},
		{"fwd1", "@fwd.example:9801?"},
	} {
		uri := BuildFWDURI(s, tc.kind, "")
		if !strings.Contains(uri, tc.authority) || !strings.Contains(uri, "sni=fwd.example") {
			t.Errorf("%s generated an unexpected endpoint or SNI", tc.kind)
		}
	}
	s.Client.RproxyC.Mappings = s.Client.RproxyC.Mappings[:4]
	if uri := BuildFWDURI(s, "fwd0", ""); !strings.Contains(uri, "@fwd.example:9800?") {
		t.Error("FWD0 published a UDP, non-local, shadowed, or disabled IPv6 mapping")
	}
	s.System.EnableIPv6 = true
	if uri := BuildFWDURI(s, "fwd0", ""); !strings.Contains(uri, "@[2001:db8::10]:20005?") {
		t.Error("FWD0 ignored an IPv6 loopback mapping when IPv6 was enabled")
	}
	s.Client.FWD0.Enabled = false
	s.Client.FWD1.Enabled = false
	if BuildFWDURI(s, "fwd0", uuid) != "" || BuildFWDURI(s, "fwd1", uuid) != "" {
		t.Fatal("disabled FWD produced a share URI")
	}
}
