//go:build !with_zxsec_slim

package include

import (
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport/mdns"
	"github.com/sagernet/sing-box/protocol/bridge"
	"github.com/sagernet/sing-box/protocol/naive"
	"github.com/sagernet/sing-box/protocol/ssh"
	"github.com/sagernet/sing-box/protocol/tor"
	"github.com/sagernet/sing-box/service/api"
	originca "github.com/sagernet/sing-box/service/origin_ca"
	"github.com/sagernet/sing-box/service/resolved"
	"github.com/sagernet/sing-box/service/ssmapi"
)

func registerExtraInbounds(registry *inbound.Registry) {
	naive.RegisterInbound(registry)
}

func registerExtraOutbounds(registry *outbound.Registry) {
	bridge.RegisterOutbound(registry)
	tor.RegisterOutbound(registry)
	ssh.RegisterOutbound(registry)
}

func registerExtraDNSTransports(registry *dns.TransportRegistry) {
	mdns.RegisterTransport(registry)
	resolved.RegisterTransport(registry)
}

func registerExtraServices(registry *service.Registry) {
	api.RegisterService(registry)
	resolved.RegisterService(registry)
	ssmapi.RegisterService(registry)
}

func registerExtraCertificateProviders(registry *certificate.Registry) {
	originca.RegisterCertificateProvider(registry)
}
