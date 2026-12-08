//go:build with_zxsec_slim

// SPDX-License-Identifier: MIT
package include

import (
	"context"
	"strings"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

func TestZXSecSlimRegistryCoverage(t *testing.T) {
	ctx := Context(context.Background())

	inReg := service.FromContext[interface{ CreateOptions(string) (any, bool) }](ctx)
	_ = inReg

	inbounds := InboundRegistry()
	for _, mustIn := range []string{
		C.TypeTun,
		C.TypeRedirect,
		C.TypeTProxy,
		C.TypeMixed,
		C.TypeSOCKS,
		C.TypeHTTP,
		C.TypeDirect,
		C.TypeVLESS,
		C.TypeVMess,
		C.TypeHysteria2,
		C.TypeTUIC,
	} {
		if _, ok := inbounds.CreateOptions(mustIn); !ok {
			t.Fatalf("slim InboundRegistry missing required router inbound %q", mustIn)
		}
	}

	outbounds := OutboundRegistry()
	for _, mustOut := range []string{
		C.TypeDirect,
		C.TypeBlock,
		C.TypeSelector,
		C.TypeURLTest,
		C.TypeVLESS,
		C.TypeVMess,
		C.TypeHysteria2,
		C.TypeTUIC,
		C.TypeAnyTLS,
		C.TypeShadowTLS,
		C.TypeSOCKS,
		C.TypeHTTP,
	} {
		if _, ok := outbounds.CreateOptions(mustOut); !ok {
			t.Fatalf("slim OutboundRegistry missing required router outbound %q", mustOut)
		}
	}

	// Verify trimmed bloat outbound returns clean stub error instead of silently crashing
	_, err := outbounds.CreateOutbound(ctx, nil, log.NewNOPFactory().NewLogger("test"), "ssh-test", C.TypeSSH, &option.SSHOutboundOptions{})
	if err == nil || !strings.Contains(err.Error(), "excluded in slim router build") {
		t.Fatalf("expected slim stub error for excluded module, got: %v", err)
	}
}
