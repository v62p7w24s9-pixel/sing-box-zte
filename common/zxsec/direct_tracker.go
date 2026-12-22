// SPDX-License-Identifier: MIT
package zxsec

import (
	"context"
	"net"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-tun"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.ConnectionTracker = (*directFlowTracker)(nil)

type directFlowTracker struct {
	mgr *directOffloadManager
}

// NewDirectFlowTracker returns an adapter.ConnectionTracker that records
// eligible public direct real-IP destinations for nftables dynamic flowtable offload.
func NewDirectFlowTracker() adapter.ConnectionTracker {
	return &directFlowTracker{mgr: defaultDirectOffload}
}

func (t *directFlowTracker) RoutedConnection(_ context.Context, conn net.Conn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	t.observe(&metadata, matchedRule, matchOutbound)
	return conn
}

func (t *directFlowTracker) RoutedPacketConnection(_ context.Context, conn N.PacketConn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	t.observe(&metadata, matchedRule, matchOutbound)
	return conn
}

func (t *directFlowTracker) RoutedFlow(_ context.Context, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) tun.FlowTracker {
	t.observe(&metadata, matchedRule, matchOutbound)
	return nil
}

func isUnboundStandardDirectTag(tag string) bool {
	return tag == "" || strings.EqualFold(tag, "direct") || strings.EqualFold(tag, "prism-direct")
}

func (t *directFlowTracker) observe(metadata *adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) {
	if t == nil || t.mgr == nil || directOffloadDisabledByEnv() {
		return
	}
	if metadata == nil || matchOutbound == nil || matchOutbound.Type() != C.TypeDirect || !isUnboundStandardDirectTag(matchOutbound.Tag()) {
		return
	}
	if metadata.FakeIP || metadata.RouteOriginalDestination.IsValid() || !metadata.Destination.Addr.IsValid() {
		return
	}
	ruleDesc := metadata.RouteRule
	if ruleDesc == "" && matchedRule != nil {
		ruleDesc = matchedRule.String()
	}
	t.mgr.record(
		metadata.InboundType,
		metadata.FakeIP,
		len(metadata.OutboundChain),
		ruleDesc,
		metadata.Destination.Addr,
	)
}
