//go:build with_utls

// SPDX-License-Identifier: MIT
package zxsec

import (
	"bytes"
	gotls "crypto/tls"
	"io"
	"net"
	"testing"

	utls "github.com/metacubex/utls"

	"zte/zx279133sec"
)

func TestZXSecUTLSUpgradeAndAESPriority(t *testing.T) {
	be := installMockBackend(t)
	cert := generateTestTLSCert(t)
	roots := testCertPool(t, cert)

	cRaw, sRaw := net.Pipe()
	sTLS := gotls.Server(sRaw, &gotls.Config{
		Certificates: []gotls.Certificate{cert},
		MinVersion:   gotls.VersionTLS13,
	})
	uConn := utls.UClient(cRaw, &utls.Config{
		ServerName: "example.com",
		RootCAs:    roots,
	}, utls.HelloChrome_Auto)

	errCh := make(chan error, 1)
	go func() { errCh <- sTLS.Handshake() }()
	if err := uConn.Handshake(); err != nil {
		t.Fatalf("uTLS client handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake: %v", err)
	}

	if uConn.ConnectionState().CipherSuite != gotls.TLS_AES_128_GCM_SHA256 &&
		uConn.ConnectionState().CipherSuite != gotls.TLS_AES_256_GCM_SHA384 {
		t.Fatalf("expected uTLS to negotiate AES-GCM when ZXSEC AES priority is active, got 0x%04x", uConn.ConnectionState().CipherSuite)
	}

	zx279133sec.UpgradeTLSConn(uConn)
	zx279133sec.UpgradeTLSConn(sTLS)

	if currentZXSecTLSStats().UpgradeOKGCM != 2 {
		t.Fatalf("expected 2 GCM upgrades (uTLS + server), got %+v", currentZXSecTLSStats())
	}

	msg := bytes.Repeat([]byte("utls-chrome-zxsec-hardware-gcm-frame!"), 16)
	go func() {
		_, _ = uConn.Write(msg)
	}()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(sTLS, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("uTLS payload mismatch: err=%v", err)
	}

	_ = cRaw.Close()
	_ = sRaw.Close()
	_ = uConn.Close()
	_ = sTLS.Close()
	if currentZXSecStats().ActiveSessions != 0 || be.active.Load() != 0 {
		t.Fatalf("uTLS session leak: active=%d backend=%d", currentZXSecStats().ActiveSessions, be.active.Load())
	}
}
