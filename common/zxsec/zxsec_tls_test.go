// SPDX-License-Identifier: MIT
package zxsec

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	vless "github.com/sagernet/sing-vmess/vless"

	"zte/zx279133sec"
)

func generateTestTLSCert(t *testing.T) gotls.Certificate {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("cert: %v", err)
	}
	return gotls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func testCertPool(t *testing.T, cert gotls.Certificate) *x509.CertPool {
	t.Helper()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return pool
}

func unsafeCloneAEADWrapper(t *testing.T, wrapper any, swAEAD cipher.AEAD) any {
	t.Helper()
	rv := reflectValueElem(wrapper)
	aeadField, ok := rv.Type().FieldByName("aead")
	if !ok {
		t.Fatalf("missing aead field on %T", wrapper)
	}
	cloned := reflectNew(rv)
	*(*cipher.AEAD)(unsafe.Add(cloned.UnsafePointer(), aeadField.Offset)) = swAEAD
	return cloned.Interface()
}

func TestZXSecStdTLS13UpgradeAndKeyUpdate(t *testing.T) {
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
	go func() {
		errCh <- serverTLS.Handshake()
	}()
	if err := clientTLS.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake: %v", err)
	}

	zx279133sec.UpgradeTLSConn(clientTLS)
	zx279133sec.UpgradeTLSConn(serverTLS)

	if currentZXSecTLSStats().UpgradeOKGCM != 2 {
		t.Fatalf("expected 2 TLS GCM upgrades, got %+v", currentZXSecTLSStats())
	}
	if currentZXSecStats().ActiveSessions != 4 {
		t.Fatalf("expected 4 active sessions, got %d", currentZXSecStats().ActiveSessions)
	}

	payload := bytes.Repeat([]byte("prism-singbox-zxsec-tls13-payload!"), 32)
	go func() {
		_, _ = clientTLS.Write(payload)
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(serverTLS, got); err != nil {
		t.Fatalf("server read after upgrade: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("TLS 1.3 payload mismatch")
	}

	connType, cPtr, ok := resolveTLSConnTarget(clientTLS)
	if !ok {
		t.Fatalf("resolveTLSConnTarget failed")
	}
	_, sPtr, _ := resolveTLSConnTarget(serverTLS)
	off := getTLSHalfOffsets(connType)

	rotateHalfToSoftware := func(connPtr unsafe.Pointer, halfOff uintptr) {
		halfPtr := unsafe.Add(connPtr, halfOff)
		cipherPtr := (*any)(unsafe.Add(halfPtr, off.cipherOff))
		curVal := *cipherPtr
		secret := *(*[]byte)(unsafe.Add(halfPtr, off.secretOff))
		suite := *(*uint16)(unsafe.Add(connPtr, off.suiteOff))
		key := deriveTLS13TrafficKey(suite, secret)
		swGCM, err := newSoftwareAESGCM(key)
		if err != nil {
			t.Fatalf("newSoftwareAESGCM: %v", err)
		}
		*cipherPtr = unsafeCloneAEADWrapper(t, curVal, swGCM)
	}

	rotateHalfToSoftware(cPtr, off.outOff)
	rotateHalfToSoftware(sPtr, off.inOff)

	payload2 := []byte("post-key-update-frame-verified")
	go func() {
		_, _ = clientTLS.Write(payload2)
	}()
	got2 := make([]byte, len(payload2))
	if _, err := io.ReadFull(serverTLS, got2); err != nil {
		t.Fatalf("read after simulated KeyUpdate: %v", err)
	}
	if !bytes.Equal(got2, payload2) {
		t.Fatalf("post-KeyUpdate payload mismatch")
	}
	if currentZXSecTLSStats().KeyUpdateReupgrades < 2 {
		t.Fatalf("expected >=2 KeyUpdate re-upgrades, got %d", currentZXSecTLSStats().KeyUpdateReupgrades)
	}

	_ = cRaw.Close()
	_ = sRaw.Close()
	_ = clientTLS.Close()
	_ = serverTLS.Close()
	if currentZXSecStats().ActiveSessions != 0 || be.active.Load() != 0 {
		t.Fatalf("TLS 1.3 session leak: active=%d backend=%d", currentZXSecStats().ActiveSessions, be.active.Load())
	}
}

func TestZXSecStdTLS12GCMAndCBCUpgrade(t *testing.T) {
	be := installMockBackend(t)
	cert := generateTestTLSCert(t)
	roots := testCertPool(t, cert)

	suites := PreferredTLS12CipherSuites()
	if len(suites) == 0 || suites[0] != gotls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 {
		t.Fatalf("PreferredTLS12CipherSuites did not prioritize AES-128-GCM first")
	}

	// httptest.NewTLSServer generates an RSA certificate, so test RSA GCM & RSA CBC suites
	runTLS12Case := func(suite uint16, expectCBC bool) {
		cRaw, sRaw := net.Pipe()
		sTLS := gotls.Server(sRaw, &gotls.Config{
			Certificates: []gotls.Certificate{cert},
			MinVersion:   gotls.VersionTLS12,
			MaxVersion:   gotls.VersionTLS12,
			CipherSuites: []uint16{suite},
		})
		cTLS := gotls.Client(cRaw, &gotls.Config{
			ServerName:   "example.com",
			RootCAs:      roots,
			MinVersion:   gotls.VersionTLS12,
			MaxVersion:   gotls.VersionTLS12,
			CipherSuites: []uint16{suite},
		})
		errCh := make(chan error, 1)
		go func() { errCh <- sTLS.Handshake() }()
		if err := cTLS.Handshake(); err != nil {
			t.Fatalf("TLS 1.2 client handshake (0x%04x): %v", suite, err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("TLS 1.2 server handshake (0x%04x): %v", suite, err)
		}

		beforeCBC := currentZXSecTLSStats().UpgradeOKCBC
		beforeGCM := currentZXSecTLSStats().UpgradeOKGCM
		zx279133sec.UpgradeTLSConn(cTLS)
		zx279133sec.UpgradeTLSConn(sTLS)

		if expectCBC {
			if currentZXSecTLSStats().UpgradeOKCBC-beforeCBC != 2 {
				t.Fatalf("expected 2 TLS 1.2 CBC upgrades, got %+v", currentZXSecTLSStats())
			}
		} else {
			if currentZXSecTLSStats().UpgradeOKGCM-beforeGCM != 2 {
				t.Fatalf("expected 2 TLS 1.2 GCM upgrades, got %+v", currentZXSecTLSStats())
			}
		}

		msg := []byte("tls12-zxsec-bidirectional-verify")
		go func() { _, _ = cTLS.Write(msg) }()
		out := make([]byte, len(msg))
		if _, err := io.ReadFull(sTLS, out); err != nil || !bytes.Equal(out, msg) {
			t.Fatalf("TLS 1.2 (0x%04x) read mismatch: err=%v", suite, err)
		}
		_ = cRaw.Close()
		_ = sRaw.Close()
		_ = cTLS.Close()
		_ = sTLS.Close()
	}

	runTLS12Case(gotls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, false)
	runTLS12Case(gotls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, true)

	if currentZXSecStats().ActiveSessions != 0 || be.active.Load() != 0 {
		t.Fatalf("TLS 1.2 session leak: active=%d backend=%d", currentZXSecStats().ActiveSessions, be.active.Load())
	}
}

func TestZXSecVisionDirectSpliceEarlyRelease(t *testing.T) {
	be := installMockBackend(t)
	cert := generateTestTLSCert(t)
	roots := testCertPool(t, cert)

	cRaw, sRaw := net.Pipe()
	sTLS := gotls.Server(sRaw, &gotls.Config{
		Certificates: []gotls.Certificate{cert},
		MinVersion:   gotls.VersionTLS13,
	})
	cTLS := gotls.Client(cRaw, &gotls.Config{
		ServerName: "example.com",
		RootCAs:    roots,
		MinVersion: gotls.VersionTLS13,
	})
	errCh := make(chan error, 1)
	go func() { errCh <- sTLS.Handshake() }()
	if err := cTLS.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	defer func() {
		_ = cRaw.Close()
		_ = sRaw.Close()
		_ = sTLS.Close()
		_ = cTLS.Close()
	}()

	zx279133sec.UpgradeTLSConn(cTLS)
	if currentZXSecStats().ActiveSessions != 2 {
		t.Fatalf("expected 2 active sessions on cTLS, got %d", currentZXSecStats().ActiveSessions)
	}

	probeVisionOffsets()
	if !visionOffsetsValid {
		t.Fatalf("visionOffsetsValid is false; sing-vmess/vless.VisionConn layout changed")
	}

	// Construct VisionConn directly (upstream vless.NewVisionConn converts uintptr->unsafe.Pointer which trips -race checkptr)
	d1, d2 := net.Pipe()
	go func() {
		buf := make([]byte, 64)
		n, _ := d2.Read(buf)
		_, _ = d2.Write(buf[:n])
		_ = d2.Close()
	}()
	vc := &vless.VisionConn{Conn: d1}
	// Point VisionConn.netConn to d1 and mark padding finished + directWrite/directRead active
	vcType := reflect.TypeFor[vless.VisionConn]()
	netConnField, ok := vcType.FieldByName("netConn")
	if !ok {
		t.Fatalf("missing netConn field on VisionConn")
	}
	*(*net.Conn)(unsafe.Add(unsafe.Pointer(vc), netConnField.Offset)) = d1
	(*atomic.Bool)(unsafe.Add(unsafe.Pointer(vc), visionDirectWrOff)).Store(true)
	*(*bool)(unsafe.Add(unsafe.Pointer(vc), visionDirectRdOff)) = true

	wrapped := WrapVisionConn(vc, cTLS)
	if _, ok := wrapped.(*zxsecVisionConn); !ok {
		t.Fatalf("WrapVisionConn did not wrap *vless.VisionConn")
	}

	if _, err := wrapped.Write([]byte("raw-splice")); err != nil {
		t.Fatalf("wrapped VisionConn Write: %v", err)
	}
	if currentZXSecStats().ActiveSessions != 1 || currentZXSecTLSStats().VisionDirectTXReleases != 1 {
		t.Fatalf("unexpected state after Vision Write TX release: sessions=%d tls=%+v", currentZXSecStats().ActiveSessions, currentZXSecTLSStats())
	}

	rbuf := make([]byte, 16)
	if _, err := wrapped.Read(rbuf); err != nil {
		t.Fatalf("wrapped VisionConn Read: %v", err)
	}
	_ = d1.Close()
	if currentZXSecStats().ActiveSessions != 0 || be.active.Load() != 0 || currentZXSecTLSStats().VisionDirectRXReleases != 1 {
		t.Fatalf("expected 0 active sessions before cTLS.Close(), got %d", currentZXSecStats().ActiveSessions)
	}
}
