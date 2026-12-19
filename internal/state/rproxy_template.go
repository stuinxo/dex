package state

import (
	"errors"
	"net/netip"
	"strings"
)

type RproxyClientTemplateOptions struct {
	TunnelAddress string
	TunnelUUID    string
}

// BuildRproxyCClientTemplate returns a client template for one RproxyS tunnel identity.
func BuildRproxyCClientTemplate(s *State, opts RproxyClientTemplateOptions) (RproxyCConfig, error) {
	if s == nil || !s.RproxyS.Enabled {
		return RproxyCConfig{}, errors.New("rproxys is disabled")
	}
	server := s.RproxyS
	address := strings.TrimSpace(opts.TunnelAddress)
	if address == "" {
		for _, candidate := range []string{server.Domain, s.Cert.Domain, s.Server.Domain} {
			if address = strings.TrimSpace(candidate); address != "" {
				break
			}
		}
	}
	address = strings.Trim(address, "[]")
	ip, _ := netip.ParseAddr(address)
	if !IsValidAddress(address) || (ip.IsValid() && IsRestrictedPeerIP(ip.Unmap())) {
		return RproxyCConfig{}, errors.New("rproxys requires a valid external tunnel address")
	}
	if server.ListenPort < 1 || server.ListenPort > 65535 {
		return RproxyCConfig{}, errors.New("rproxys has an invalid tunnel port")
	}

	uuid := strings.TrimSpace(opts.TunnelUUID)
	if uuid == "" && len(server.UUIDs) > 0 {
		uuid = server.UUIDs[0]
	}
	found := false
	for _, candidate := range server.UUIDs {
		if strings.EqualFold(candidate, uuid) {
			uuid = candidate
			found = true
			break
		}
	}
	if !found || !uuidRe.MatchString(uuid) {
		return RproxyCConfig{}, errors.New("rproxys requires a configured tunnel UUID")
	}

	security := server.Security
	if security == "" {
		security = "tls"
	}
	template := RproxyCConfig{
		Enabled:       true,
		TunnelAddress: address,
		TunnelPort:    server.ListenPort,
		TunnelUUID:    uuid,
		Security:      security,
	}
	switch security {
	case "tls":
		template.ServerName = strings.TrimSpace(s.Cert.Domain)
		if template.ServerName == "" {
			template.ServerName = strings.TrimSpace(server.Domain)
		}
		if template.ServerName == "" {
			template.ServerName = address
		}
		if !IsValidAddress(template.ServerName) {
			return RproxyCConfig{}, errors.New("rproxys requires a valid TLS server name")
		}
	case "none":
	default:
		return RproxyCConfig{}, errors.New("rproxys has an invalid security setting")
	}
	dedicated := false
	for _, m := range server.Mappings {
		if strings.EqualFold(strings.TrimSpace(m.UUID), uuid) {
			dedicated = true
			break
		}
	}
	for _, m := range server.Mappings {
		owner := strings.TrimSpace(m.UUID)
		// A dedicated identity attaches to its own portal. Shared mappings attach to the shared portal.
		if (dedicated && !strings.EqualFold(owner, uuid)) || (!dedicated && owner != "") {
			continue
		}
		if m.Port < 1 || m.Port > 65535 || !isValidNetProto(m.Proto) {
			return RproxyCConfig{}, errors.New("rproxys has an invalid mapping")
		}
		template.Mappings = append(template.Mappings, RproxyClientMapping{
			ExtPort: m.Port, Proto: m.Proto, IntIP: "127.0.0.1", IntPort: m.Port,
		})
	}
	return template, nil
}
