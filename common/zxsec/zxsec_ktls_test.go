// SPDX-License-Identifier: MIT
package zxsec

import (
	"bytes"
	gotls "crypto/tls"
	"encoding/json"
	"io"
	"net"
	"testing"
	"unsafe"

	"zte/zx279133sec"
)

type mockKTLSHybridConn struct {
	*gotls.Conn
	inner      net.Conn
	kernelTx   bool
	kernelRx   bool
	refreshes  int
}

func (m *mockKTLSHybridConn) Upstream() any {
	return m.Conn
}

func (m *mockKTLSHybridConn) KTLSOffloadState() (tx, rx bool) {
	return m.kernelTx, m.kernelRx
}

func (m *mockKTLSHybridConn) RefreshNetConn() {
	m.inner = m.Conn.NetConn()
	m.refreshes++
}

func (m *mockKTLSHybridConn) Close() error {
	if m.kernelTx && m.inner != nil {
		return m.inner.Close()
	}
	return m.Conn.Close()
}

func TestZXSecKTLSTelemetryCountersAndReset(t *testing.T) {
	_ = installMockBackend(t)

	RecordKTLSUpgrade(true, false)
	RecordKTLSUpgrade(true, true)
	RecordKTLSFallback()

	rawSnap := zx279133sec.GetTelemetrySnapshot()
	js, err := json.Marshal(rawSnap)
	if err != nil {
		t.Fatalf("marshal telemetry: %v", err)
	}
	var decoded struct {
		TLS struct {
			KTLSTXUpgraded  uint64 `json:"ktls_tx_upgraded"`
			KTLSRXUpgraded  uint64 `json:"ktls_rx_upgraded"`
			KTLSFallbackPD1 uint64 `json:"ktls_fallback_pd1"`
		} `json:"tls"`
	}
	if err := json.Unmarshal(js, &decoded); err != nil {
		t.Fatalf("unmarshal telemetry: %v", err)
	}
	if decoded.TLS.KTLSTXUpgraded != 2 || decoded.TLS.KTLSRXUpgraded != 1 || decoded.TLS.KTLSFallbackPD1 != 1 {
		t.Fatalf("unexpected kTLS telemetry counters: %+v", decoded.TLS)
	}

	zx279133sec.ResetAllTelemetry()
	st := currentZXSecTLSStats()
	if st.KTLSTXUpgraded != 0 || st.KTLSRXUpgraded != 0 || st.KTLSFallbackPD1 != 0 {
		t.Fatalf("expected kTLS counters zeroed after reset, got %+v", st)
	}
}

func TestZXSecHybridKTLSTXPlusPD1RXUpgradeAndZeroLeak(t *testing.T) {
	be := installMockBackend(t)
	cert := generateTestTLSCert(t)
	roots := testCertPool(t, cert)

	cRaw, sRaw := net.Pipe()
	serverTLS := gotls.Server(sRaw, &gotls.Config{
		Certificates: []gotls.Certificate{cert},
		MinVersion:   gotls.VersionTLS13,
		MaxVersion:   gotls.VersionTLS13,
	})
	clientTLS := gotls.Client(cRaw, &gotls.Config{
		ServerName: "example.com",
		RootCAs:    roots,
		MinVersion: gotls.VersionTLS13,
		MaxVersion: gotls.VersionTLS13,
	})

	errCh := make(chan error, 1)
	go func() { errCh <- serverTLS.Handshake() }()
	if err := clientTLS.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake: %v", err)
	}

	// Simulate kernelTx=true (PD0), kernelRx=false (userspace -> should upgrade RX ONLY to PD1).
	hybridClient := &mockKTLSHybridConn{
		Conn:     clientTLS,
		inner:    clientTLS.NetConn(),
		kernelTx: true,
		kernelRx: false,
	}
	zx279133sec.UpgradeTLSConn(hybridClient)

	if hybridClient.refreshes != 1 {
		t.Fatalf("expected RefreshNetConn called once, got %d", hybridClient.refreshes)
	}
	if currentZXSecStats().ActiveSessions != 1 || be.active.Load() != 1 {
		t.Fatalf("expected exactly 1 PD1 RX session for PD0 TX + PD1 RX hybrid mode, got active=%d be=%d",
			currentZXSecStats().ActiveSessions, be.active.Load())
	}

	// Verify server -> client RX decryption through PD1 hardware AEAD.
	payload := bytes.Repeat([]byte("pd0-tx-pd1-rx-hybrid-verify-"), 24)
	go func() {
		_, _ = serverTLS.Write(payload)
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(hybridClient, got); err != nil {
		t.Fatalf("hybrid RX read failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("hybrid RX payload mismatch")
	}

	// Simulate post-handshake RX KeyUpdate while kernelRx == false.
	connType, cPtr, ok := resolveTLSConnTarget(hybridClient)
	if !ok {
		t.Fatalf("resolveTLSConnTarget failed on hybridClient")
	}
	off := getTLSHalfOffsets(connType)
	inPtr := unsafe.Add(cPtr, off.inOff)
	inCipherPtr := (*any)(unsafe.Add(inPtr, off.cipherOff))
	secret := *(*[]byte)(unsafe.Add(inPtr, off.secretOff))
	suite := *(*uint16)(unsafe.Add(cPtr, off.suiteOff))
	swGCM, err := newSoftwareAESGCM(deriveTLS13TrafficKey(suite, secret))
	if err != nil {
		t.Fatalf("newSoftwareAESGCM: %v", err)
	}
	*inCipherPtr = unsafeCloneAEADWrapper(t, *inCipherPtr, swGCM)

	if hook, ok := hybridClient.inner.(interface{ OnTLS13RXKeyUpdateLocked() }); !ok {
		t.Fatalf("expected inner conn to implement OnTLS13RXKeyUpdateLocked")
	} else {
		hook.OnTLS13RXKeyUpdateLocked()
	}
	if currentZXSecTLSStats().KeyUpdateReupgrades != 1 {
		t.Fatalf("expected 1 RX KeyUpdate re-upgrade, got %d", currentZXSecTLSStats().KeyUpdateReupgrades)
	}
	if currentZXSecStats().ActiveSessions != 1 || be.active.Load() != 1 {
		t.Fatalf("expected old PD1 RX session replaced with zero leak (1 active), got %d", currentZXSecStats().ActiveSessions)
	}

	// Full PD0 TX+RX wrapper should allocate 0 PD1 sessions.
	fullKTLSServer := &mockKTLSHybridConn{
		Conn:     serverTLS,
		inner:    serverTLS.NetConn(),
		kernelTx: true,
		kernelRx: true,
	}
	zx279133sec.UpgradeTLSConn(fullKTLSServer)
	if currentZXSecStats().ActiveSessions != 1 {
		t.Fatalf("expected 0 extra PD1 sessions for full PD0 TX+RX, got %d", currentZXSecStats().ActiveSessions)
	}

	// Closing hybridClient via c.conn.Close() path (matching ktls_close.go) must deterministically release PD1 RX session.
	_ = hybridClient.Close()
	_ = serverTLS.Close()
	_ = cRaw.Close()
	_ = sRaw.Close()
	if currentZXSecStats().ActiveSessions != 0 || be.active.Load() != 0 {
		t.Fatalf("PD1 session leaked after hybrid kTLS Close(): active=%d backend=%d",
			currentZXSecStats().ActiveSessions, be.active.Load())
	}
}
