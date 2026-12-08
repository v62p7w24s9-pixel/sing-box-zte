// SPDX-License-Identifier: MIT
package zxsec

import (
	"bytes"
	"encoding/base64"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	ss "github.com/sagernet/sing-shadowsocks2"
	_ "github.com/sagernet/sing-shadowsocks2/shadowaead"
	_ "github.com/sagernet/sing-shadowsocks2/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"

	"zte/zx279133sec"
)

func TestZXSecMethodWrapperLifecycle(t *testing.T) {
	be := installMockBackend(t)
	dest := M.SocksaddrFrom(netip.MustParseAddr("127.0.0.1"), 8443)
	payload := []byte("zxsec-aead-stream-verify")

	// 1. Classic AEAD: aes-128-gcm
	k1 := "zxsec-unit-secret"
	raw1, err := ss.CreateMethod(t.Context(), "aes-128-gcm", ss.MethodOptions{
		Password: k1,
	})
	if err != nil {
		t.Fatalf("CreateMethod aes-128-gcm: %v", err)
	}
	wrapped1 := zx279133sec.WrapSSMethod("aes-128-gcm", k1, time.Now, raw1)
	if _, ok := wrapped1.(*zxsecSSMethod); !ok {
		t.Fatalf("expected *zxsecSSMethod, got %T", wrapped1)
	}
	c1, s1 := net.Pipe()
	conn1 := wrapped1.DialEarlyConn(c1, dest)
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		_, _ = io.Copy(io.Discard, s1)
	}()
	if _, err := conn1.Write(payload); err != nil {
		t.Fatalf("conn1 write: %v", err)
	}
	if currentZXSecStats().ActiveSessions == 0 || currentZXSecStats().AllocAESGCM == 0 {
		t.Fatalf("expected hardware AEAD allocation for aes-128-gcm, got %+v", currentZXSecStats())
	}
	_ = conn1.Close()
	_ = s1.Close()
	<-done1
	if currentZXSecStats().ActiveSessions != 0 || be.active.Load() != 0 {
		t.Fatalf("aes-128-gcm session leak: active=%d backend=%d", currentZXSecStats().ActiveSessions, be.active.Load())
	}

	// 2. 2022-blake3-aes-128-gcm
	k2 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 16))
	raw2, err := ss.CreateMethod(t.Context(), "2022-blake3-aes-128-gcm", ss.MethodOptions{
		Password: k2,
	})
	if err != nil {
		t.Fatalf("CreateMethod 2022-blake3-aes-128-gcm: %v", err)
	}
	wrapped2 := zx279133sec.WrapSSMethod("2022-blake3-aes-128-gcm", k2, time.Now, raw2)
	if _, ok := wrapped2.(*zxsecSSMethod); !ok {
		t.Fatalf("expected *zxsecSSMethod for 2022, got %T", wrapped2)
	}
	c2, s2 := net.Pipe()
	conn2 := wrapped2.DialEarlyConn(c2, dest)
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		_, _ = io.Copy(io.Discard, s2)
	}()
	if _, err := conn2.Write(payload); err != nil {
		t.Fatalf("conn2 write: %v", err)
	}
	if currentZXSecStats().ActiveSessions == 0 {
		t.Fatalf("expected hardware AEAD allocation for 2022-blake3-aes-128-gcm")
	}
	_ = conn2.Close()
	_ = s2.Close()
	<-done2
	if currentZXSecStats().ActiveSessions != 0 || be.active.Load() != 0 {
		t.Fatalf("2022-blake3-aes-128-gcm session leak: active=%d backend=%d", currentZXSecStats().ActiveSessions, be.active.Load())
	}
}
