// SPDX-License-Identifier: MIT
package zxsec

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"hash"
	"net"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/sagernet/sing/common/bufio"

	"zte/zx279133sec"
)

type mockClosableAEAD struct {
	cipher.AEAD
	active *atomic.Int64
	closed atomic.Bool
}

func (m *mockClosableAEAD) Close() error {
	if m.closed.CompareAndSwap(false, true) {
		m.active.Add(-1)
	}
	return nil
}

type mockClosableStream struct {
	cipher.Stream
	active *atomic.Int64
	closed atomic.Bool
}

func (m *mockClosableStream) Close() error {
	if m.closed.CompareAndSwap(false, true) {
		m.active.Add(-1)
	}
	return nil
}

type mockClosableCBC struct {
	zx279133sec.CBCMode
	active *atomic.Int64
	closed atomic.Bool
}

func (m *mockClosableCBC) Close() error {
	if m.closed.CompareAndSwap(false, true) {
		m.active.Add(-1)
	}
	return nil
}

type mockClosableHash struct {
	hash.Hash
	active *atomic.Int64
	closed atomic.Bool
}

func (m *mockClosableHash) Close() error {
	if m.closed.CompareAndSwap(false, true) {
		m.active.Add(-1)
	}
	return nil
}

type mockZXSecBackend struct {
	active      atomic.Int64
	forceENOSPC atomic.Bool
}

func newMockZXSecBackend() *mockZXSecBackend {
	return &mockZXSecBackend{}
}

func (b *mockZXSecBackend) Info() zx279133sec.Info {
	mask := (uint64(1) << zx279133sec.AlgAES128GCM) |
		(uint64(1) << zx279133sec.AlgAES192GCM) |
		(uint64(1) << zx279133sec.AlgAES256GCM) |
		(uint64(1) << zx279133sec.AlgAES128CCM) |
		(uint64(1) << zx279133sec.AlgAES128CTR) |
		(uint64(1) << zx279133sec.AlgAES256CTR) |
		(uint64(1) << zx279133sec.AlgAES128CBC) |
		(uint64(1) << zx279133sec.AlgAES256CBC) |
		(uint64(1) << zx279133sec.AlgHMACSHA256)
	return zx279133sec.Info{
		ABIVersion:  zx279133sec.ABIVersion,
		QueueID:     1,
		ArenaSize:   256 * 1024,
		SlotSize:    16 * 1024,
		MaxSessions: 64,
		AlgMask:     mask,
	}
}

func (b *mockZXSecBackend) NewAESGCM(_ uint32, key []byte) (cipher.AEAD, bool, error) {
	if b.forceENOSPC.Load() {
		return nil, false, syscall.ENOSPC
	}
	sw, err := newSoftwareAESGCM(key)
	if err != nil {
		return nil, false, err
	}
	b.active.Add(1)
	return &mockClosableAEAD{AEAD: sw, active: &b.active}, true, nil
}

func (b *mockZXSecBackend) NewAESCCM(key []byte, tagSize int) (cipher.AEAD, bool, error) {
	if b.forceENOSPC.Load() {
		return nil, false, syscall.ENOSPC
	}
	sw, err := zx279133sec.NewSoftwareAESCCM(key, tagSize)
	if err != nil {
		return nil, false, err
	}
	b.active.Add(1)
	return &mockClosableAEAD{AEAD: sw, active: &b.active}, true, nil
}

func (b *mockZXSecBackend) NewAESCTR(_ uint32, key, iv []byte) (cipher.Stream, bool, error) {
	if b.forceENOSPC.Load() {
		return nil, false, syscall.ENOSPC
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, false, err
	}
	b.active.Add(1)
	return &mockClosableStream{Stream: cipher.NewCTR(blk, iv), active: &b.active}, true, nil
}

func (b *mockZXSecBackend) NewAESCBC(_ uint32, key, iv []byte, decrypt bool) (zx279133sec.CBCMode, bool, error) {
	if b.forceENOSPC.Load() {
		return nil, false, syscall.ENOSPC
	}
	var (
		sw  zx279133sec.CBCMode
		err error
	)
	if decrypt {
		sw, err = zx279133sec.NewSoftwareAESCBCDecrypter(key, iv)
	} else {
		sw, err = zx279133sec.NewSoftwareAESCBCEncrypter(key, iv)
	}
	if err != nil {
		return nil, false, err
	}
	b.active.Add(1)
	return &mockClosableCBC{CBCMode: sw, active: &b.active}, true, nil
}

func (b *mockZXSecBackend) NewHMACSHA256(key []byte) (hash.Hash, bool, error) {
	if b.forceENOSPC.Load() {
		return nil, false, syscall.ENOSPC
	}
	b.active.Add(1)
	return &mockClosableHash{Hash: hmac.New(sha256.New, key), active: &b.active}, true, nil
}

func installMockBackend(t *testing.T) *mockZXSecBackend {
	t.Helper()
	t.Setenv("SINGBOX_NO_HW_SEC", "")
	t.Setenv("PRISM_NO_HW_SEC", "")
	t.Setenv("MIHOMO_NO_HW_SEC", "")
	resetZXSecStats()
	be := newMockZXSecBackend()
	initZXSecWithOpener(func() (zxsecBackend, error) {
		return be, nil
	})
	t.Cleanup(func() {
		initZXSecWithOpener(nil)
		resetZXSecStats()
	})
	return be
}

func TestZXSecTrackedPrimitivesAndENOSPC(t *testing.T) {
	be := installMockBackend(t)

	key16 := bytes.Repeat([]byte{0x42}, 16)
	iv16 := bytes.Repeat([]byte{0x24}, 16)
	nonce12 := bytes.Repeat([]byte{0x11}, 12)
	msg := []byte("zte-zx279133-bttl-sec-hardware-offload-test!")

	aead, err := zx279133sec.FastNewAESGCM(key16)
	if err != nil {
		t.Fatalf("FastNewAESGCM: %v", err)
	}
	ct := aead.Seal(nil, nonce12, msg, []byte("aad"))
	pt, err := aead.Open(nil, nonce12, ct, []byte("aad"))
	if err != nil || !bytes.Equal(pt, msg) {
		t.Fatalf("AES-GCM roundtrip mismatch: err=%v", err)
	}

	ccm, err := zx279133sec.FastNewAESCCM(key16, 16)
	if err != nil {
		t.Fatalf("FastNewAESCCM: %v", err)
	}
	ccmCT := ccm.Seal(nil, nonce12, msg, nil)
	ccmPT, err := ccm.Open(nil, nonce12, ccmCT, nil)
	if err != nil || !bytes.Equal(ccmPT, msg) {
		t.Fatalf("AES-CCM roundtrip mismatch: err=%v", err)
	}

	ctrEnc, err := zx279133sec.FastNewAESCTR(key16, iv16)
	if err != nil {
		t.Fatalf("FastNewAESCTR enc: %v", err)
	}
	ctrDec, err := zx279133sec.FastNewAESCTR(key16, iv16)
	if err != nil {
		t.Fatalf("FastNewAESCTR dec: %v", err)
	}
	buf := make([]byte, len(msg))
	ctrEnc.XORKeyStream(buf, msg)
	ctrDec.XORKeyStream(buf, buf)
	if !bytes.Equal(buf, msg) {
		t.Fatalf("AES-CTR roundtrip mismatch")
	}

	block32 := bytes.Repeat([]byte{0x5a}, 32)
	cbcEnc, err := zx279133sec.FastNewAESCBCEncrypter(key16, iv16)
	if err != nil {
		t.Fatalf("FastNewAESCBCEncrypter: %v", err)
	}
	cbcDec, err := zx279133sec.FastNewAESCBCDecrypter(key16, iv16)
	if err != nil {
		t.Fatalf("FastNewAESCBCDecrypter: %v", err)
	}
	cbcBuf := make([]byte, len(block32))
	cbcEnc.CryptBlocks(cbcBuf, block32)
	cbcDec.CryptBlocks(cbcBuf, cbcBuf)
	if !bytes.Equal(cbcBuf, block32) {
		t.Fatalf("AES-CBC roundtrip mismatch")
	}

	hm, err := zx279133sec.FastNewHMACSHA256(key16)
	if err != nil {
		t.Fatalf("FastNewHMACSHA256: %v", err)
	}
	_, _ = hm.Write(msg)
	if len(hm.Sum(nil)) != 32 {
		t.Fatalf("unexpected HMAC digest size")
	}

	st := currentZXSecStats()
	if st.ActiveSessions != 7 || be.active.Load() != 7 {
		t.Fatalf("expected 7 active sessions, got stats=%d backend=%d", st.ActiveSessions, be.active.Load())
	}

	be.forceENOSPC.Store(true)
	swAEAD, err := zx279133sec.FastNewAESGCM(key16)
	if err != nil {
		t.Fatalf("ENOSPC fallback NewAESGCM failed: %v", err)
	}
	swCT := swAEAD.Seal(nil, nonce12, msg, nil)
	swPT, err := swAEAD.Open(nil, nonce12, swCT, nil)
	if err != nil || !bytes.Equal(swPT, msg) {
		t.Fatalf("ENOSPC software fallback roundtrip failed: %v", err)
	}
	be.forceENOSPC.Store(false)
	if currentZXSecStats().ENOSPCFallbacks != 1 {
		t.Fatalf("expected 1 ENOSPC fallback, got %d", currentZXSecStats().ENOSPCFallbacks)
	}

	zx279133sec.CloseAEAD(aead)
	zx279133sec.CloseAEAD(ccm)
	zx279133sec.CloseStream(ctrEnc)
	zx279133sec.CloseStream(ctrDec)
	zx279133sec.CloseBlockMode(cbcEnc)
	zx279133sec.CloseBlockMode(cbcDec)
	zx279133sec.CloseCloser(hm)

	if currentZXSecStats().ActiveSessions != 0 || be.active.Load() != 0 {
		t.Fatalf("session leak after Close: stats=%d backend=%d", currentZXSecStats().ActiveSessions, be.active.Load())
	}
}

type fakeVMessCipherHolder struct {
	cipher cipher.AEAD
}

type fakeVMessStreamConn struct {
	net.Conn
	reader any
	writer any
}

func TestZXSecVMessLazyStreamUpgrade(t *testing.T) {
	be := installMockBackend(t)

	key16 := bytes.Repeat([]byte{0x77}, 16)
	rxGCM, err := newSoftwareAESGCM(key16)
	if err != nil {
		t.Fatalf("rxGCM: %v", err)
	}
	txGCM, err := newSoftwareAESGCM(key16)
	if err != nil {
		t.Fatalf("txGCM: %v", err)
	}

	c1, c2 := net.Pipe()
	defer c2.Close()
	rxHolder := &fakeVMessCipherHolder{cipher: rxGCM}
	txHolder := &fakeVMessCipherHolder{cipher: txGCM}
	vmessRaw := &fakeVMessStreamConn{
		Conn:   c1,
		reader: rxHolder,
		writer: txHolder,
	}
	wrapped := WrapVMessConn(bufio.NewExtendedConn(vmessRaw))

	go func() {
		buf := make([]byte, 32)
		n, _ := c2.Read(buf)
		_, _ = c2.Write(buf[:n])
	}()

	if _, err := wrapped.Write([]byte("vmess-tx")); err != nil {
		t.Fatalf("vmess write: %v", err)
	}
	rb := make([]byte, 16)
	if _, err := wrapped.Read(rb); err != nil {
		t.Fatalf("vmess read: %v", err)
	}

	if _, ok := txHolder.cipher.(*trackedZXSecAEAD); !ok {
		t.Fatalf("expected VMess writer cipher upgraded to *trackedZXSecAEAD, got %T", txHolder.cipher)
	}
	if _, ok := rxHolder.cipher.(*trackedZXSecAEAD); !ok {
		t.Fatalf("expected VMess reader cipher upgraded to *trackedZXSecAEAD, got %T", rxHolder.cipher)
	}
	if currentZXSecStats().ActiveSessions != 2 {
		t.Fatalf("expected 2 active VMess sessions, got %d", currentZXSecStats().ActiveSessions)
	}

	_ = wrapped.Close()
	if currentZXSecStats().ActiveSessions != 0 || be.active.Load() != 0 {
		t.Fatalf("VMess session leak after Close: %d", currentZXSecStats().ActiveSessions)
	}
}

func TestZXSecEnvDisablement(t *testing.T) {
	for _, envKey := range []string{"SINGBOX_NO_HW_SEC", "PRISM_NO_HW_SEC", "MIHOMO_NO_HW_SEC"} {
		t.Run(envKey, func(t *testing.T) {
			t.Setenv("SINGBOX_NO_HW_SEC", "")
			t.Setenv("PRISM_NO_HW_SEC", "")
			t.Setenv("MIHOMO_NO_HW_SEC", "")
			t.Setenv(envKey, "1")

			be := newMockZXSecBackend()
			initZXSecWithOpener(func() (zxsecBackend, error) {
				return be, nil
			})
			if !zx279133sec.DisabledByEnv() {
				t.Fatalf("%s=1 did not report DisabledByEnv()", envKey)
			}
			snap, ok := zx279133sec.GetTelemetrySnapshot().(zxsecFullTelemetry)
			if !ok {
				t.Fatalf("unexpected telemetry snapshot type %T", zx279133sec.GetTelemetrySnapshot())
			}
			if snap.Enabled || !snap.DisabledByEnv {
				t.Fatalf("expected Enabled=false DisabledByEnv=true, got %+v", snap)
			}
		})
	}
}

func TestZXSecAdaptiveMemoryTuning(t *testing.T) {
	meminfo := "MemTotal:         248512 kB\nMemFree:           81200 kB\n"
	if got := parseProcMemTotalKiB(meminfo); got != 248512 {
		t.Fatalf("parseProcMemTotalKiB got %d, want 248512", got)
	}

	cases := []struct {
		name      string
		memKiB    uint64
		cfgGC     bool
		cfgLim    bool
		envGC     string
		envLim    string
		envDis    string
		wantSetGC bool
		wantGC    int
		wantSetM  bool
		wantMiB   int64
	}{
		{"128M-router", 120 * 1024, false, false, "", "", "", true, 40, true, 24},
		{"256M-F7005MV3", 242 * 1024, false, false, "", "", "", true, 50, true, 36},
		{"512M-G7615V2", 496 * 1024, false, false, "", "", "", true, 50, true, 56},
		{"1G-G7715V5", 990 * 1024, false, false, "", "", "", true, 65, true, 96},
		{"4G-desktop-noop", 4096 * 1024, false, false, "", "", "", false, 0, false, 0},
		{"respect-env-gomemlimit", 242 * 1024, false, false, "", "40MiB", "", true, 50, false, 0},
		{"respect-config-gc", 496 * 1024, true, false, "", "", "", false, 0, true, 56},
		{"disabled-by-env", 242 * 1024, false, false, "", "", "1", false, 0, false, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := ComputeAutoMemTune(tc.memKiB, tc.cfgGC, tc.cfgLim, tc.envGC, tc.envLim, tc.envDis)
			if d.SetGC != tc.wantSetGC || d.GCPercent != tc.wantGC {
				t.Fatalf("GC mismatch: got (%v, %d), want (%v, %d)", d.SetGC, d.GCPercent, tc.wantSetGC, tc.wantGC)
			}
			gotMiB := d.MemLimitBytes / (1024 * 1024)
			if d.SetMemLimit != tc.wantSetM || gotMiB != tc.wantMiB {
				t.Fatalf("MemLimit mismatch: got (%v, %dMiB), want (%v, %dMiB)", d.SetMemLimit, gotMiB, tc.wantSetM, tc.wantMiB)
			}
		})
	}
}

func TestZXSecVMessDelayedWriterAndEmptyWrite(t *testing.T) {
	be := installMockBackend(t)

	key16 := bytes.Repeat([]byte{0x66}, 16)
	txGCM, err := newSoftwareAESGCM(key16)
	if err != nil {
		t.Fatalf("txGCM: %v", err)
	}

	c1, c2 := net.Pipe()
	defer c2.Close()
	// Start with writer == nil (simulating early wrapper before handshake write)
	vmessRaw := &fakeVMessStreamConn{
		Conn:   c1,
		writer: nil,
	}
	wrapped := WrapVMessConn(bufio.NewExtendedConn(vmessRaw))

	go func() {
		buf := make([]byte, 64)
		for {
			if _, rErr := c2.Read(buf); rErr != nil {
				return
			}
		}
	}()

	// 1. Empty write & pre-handshake write while writer is still nil must NOT permanently latch txChecked
	if _, err := wrapped.Write(nil); err != nil {
		t.Fatalf("empty write: %v", err)
	}
	if _, err := wrapped.Write([]byte("pre")); err != nil {
		t.Fatalf("pre write: %v", err)
	}

	// 2. Now sing-vmess initializes writer AEAD on real payload
	txHolder := &fakeVMessCipherHolder{cipher: txGCM}
	vmessRaw.writer = txHolder
	if _, err := wrapped.Write([]byte("post-handshake-payload")); err != nil {
		t.Fatalf("post write: %v", err)
	}

	if _, ok := txHolder.cipher.(*trackedZXSecAEAD); !ok {
		t.Fatalf("BUG-R1-03 regression: delayed VMess writer failed to upgrade, got %T", txHolder.cipher)
	}
	if currentZXSecStats().ActiveSessions != 1 {
		t.Fatalf("expected 1 active session, got %d", currentZXSecStats().ActiveSessions)
	}
	_ = wrapped.Close()
	if currentZXSecStats().ActiveSessions != 0 || be.active.Load() != 0 {
		t.Fatalf("session leak after Close: stats=%d backend=%d", currentZXSecStats().ActiveSessions, be.active.Load())
	}
}

