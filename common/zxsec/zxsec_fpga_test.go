// SPDX-License-Identifier: MIT
package zxsec

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	shadowsocks "github.com/sagernet/sing-shadowsocks2"
	_ "github.com/sagernet/sing-shadowsocks2/shadowaead"
	_ "github.com/sagernet/sing-shadowsocks2/shadowaead_2022"
	M "github.com/sagernet/sing/common/metadata"

	"zte/zx279133sec"
)

type sbSimFPGATransport struct {
	mu      sync.Mutex
	staging [8]uint32
	slots   [512]struct {
		valid bool
		alg   uint8
		key   [32]byte
	}
	frames uint32
}

func (*sbSimFPGATransport) Iface() string   { return "fpga0" }
func (*sbSimFPGATransport) SrcMAC() [6]byte { return [6]byte{2, 0, 0, 0, 0, 2} }
func (*sbSimFPGATransport) DstMAC() [6]byte { return [6]byte{2, 0xa7, 0xe5, 0, 0, 1} }
func (*sbSimFPGATransport) Close() error    { return nil }

func (m *sbSimFPGATransport) CtrlRead(addr uint16) (uint32, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch addr {
	case zx279133sec.FPGARegMagicVer:
		return zx279133sec.FPGAMagicVerM4, nil
	case zx279133sec.FPGARegRxDataCount:
		return m.frames, nil
	case zx279133sec.FPGARegCryptoCap:
		return 0x00030007, nil
	default:
		return 0, nil
	}
}

func (m *sbSimFPGATransport) CtrlWrite(addr uint16, val uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if addr >= zx279133sec.FPGARegKeyDataBase && addr < zx279133sec.FPGARegKeyDataBase+32 && (addr&3) == 0 {
		m.staging[(addr-zx279133sec.FPGARegKeyDataBase)/4] = val
		return nil
	}
	if addr == zx279133sec.FPGARegKeyMeta && (val&0x80000000) != 0 {
		slot := val & 0x1ff
		m.slots[slot].valid = (val & (1 << 12)) != 0
		m.slots[slot].alg = uint8((val >> 9) & 0x7)
		if m.slots[slot].valid {
			for i := 0; i < 8; i++ {
				binary.BigEndian.PutUint32(m.slots[slot].key[i*4:], m.staging[i])
			}
		} else {
			clear(m.slots[slot].key[:])
		}
	}
	return nil
}

func (m *sbSimFPGATransport) ExchangeBatchWindow(txFrames [][]byte, rxBufs [][]byte) ([]int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	outLens := make([]int, len(txFrames))
	for f, tx := range txFrames {
		m.frames++
		rx := rxBufs[f][:len(tx)]
		copy(rx, tx)
		rx[19] |= 0x80
		jobs := int(tx[18])
		off := zx279133sec.FPGABatchHeaderLen
		for j := 0; j < jobs; j++ {
			kid := binary.BigEndian.Uint16(tx[off : off+2])
			op := tx[off+2]
			dec := (op & 0x80) != 0
			alg := op & 0x0f
			aadLen := int(binary.BigEndian.Uint16(tx[off+4 : off+6]))
			dLen := int(binary.BigEndian.Uint16(tx[off+6 : off+8]))
			nonce := tx[off+8 : off+20]
			aad := tx[off+24 : off+24+aadLen]
			dPos := off + 24 + aadLen
			tPos := dPos + dLen
			pad := (-(aadLen + dLen)) & 7

			if kid >= 512 || !m.slots[kid].valid || m.slots[kid].alg != alg {
				rx[off+3] = 0x02
			} else {
				var aead interface {
					Seal(dst, nonce, plaintext, additionalData []byte) []byte
					Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
				}
				switch alg {
				case zx279133sec.FPGAAlgAES128GCM:
					aead, _ = newSoftwareAESGCM(m.slots[kid].key[:16])
				case zx279133sec.FPGAAlgAES256GCM:
					aead, _ = newSoftwareAESGCM(m.slots[kid].key[:32])
				case zx279133sec.FPGAAlgChaCha20Poly1305:
					aead, _ = zx279133sec.NewSoftwareChaCha20Poly1305(m.slots[kid].key[:32])
				}
				if !dec {
					ct := aead.Seal(nil, nonce, tx[dPos:dPos+dLen], aad)
					rx[off+3] = 0
					copy(rx[dPos:dPos+dLen], ct[:dLen])
					copy(rx[tPos:tPos+16], ct[dLen:])
				} else {
					full := make([]byte, dLen+16)
					copy(full, tx[dPos:dPos+dLen])
					copy(full[dLen:], tx[tPos:tPos+16])
					pt, err := aead.Open(nil, nonce, full, aad)
					if err != nil {
						rx[off+3] = 1
						clear(rx[dPos : tPos+16])
					} else {
						rx[off+3] = 0
						copy(rx[dPos:dPos+dLen], pt)
					}
				}
			}
			off += zx279133sec.FPGAJobHeaderLen + aadLen + dLen + zx279133sec.FPGATagLen + pad
		}
		outLens[f] = len(tx)
	}
	return outLens, nil
}

func makeSBTestCert(t *testing.T) gotls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "fpga.local"},
		DNSNames:     []string{"fpga.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return gotls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestZXSecFPGAModeBSingBoxTLSAndSS2022(t *testing.T) {
	t.Setenv(zx279133sec.EnvPrismFPGAOffload, "all")
	sim := &sbSimFPGATransport{}
	cleanFPGA := zx279133sec.SetFPGATransportForTest(sim)
	defer cleanFPGA()

	resetZXSecStats()
	initZXSecWithOpener(func() (zxsecBackend, error) {
		return nil, errors.New("mock sec offline")
	})
	defer func() {
		initZXSecWithOpener(nil)
		resetZXSecStats()
	}()

	cert := makeSBTestCert(t)
	cRaw, sRaw := net.Pipe()
	sTLS := gotls.Server(sRaw, &gotls.Config{
		Certificates: []gotls.Certificate{cert},
		MinVersion:   gotls.VersionTLS12,
		MaxVersion:   gotls.VersionTLS12,
		CipherSuites: []uint16{gotls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256},
	})
	cTLS := gotls.Client(cRaw, &gotls.Config{
		ServerName:         "fpga.local",
		InsecureSkipVerify: true,
		MinVersion:         gotls.VersionTLS12,
		MaxVersion:         gotls.VersionTLS12,
		CipherSuites:       []uint16{gotls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256},
	})
	errCh := make(chan error, 1)
	go func() { errCh <- sTLS.Handshake() }()
	if err := cTLS.Handshake(); err != nil {
		t.Fatalf("client handshake: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server handshake: %v", err)
	}
	zx279133sec.UpgradeTLSConn(cTLS)
	zx279133sec.UpgradeTLSConn(sTLS)

	msg := bytes.Repeat([]byte("SingBox-Artix7-FPGA-TLS!"), 32)
	done := make(chan error, 1)
	go func() {
		buf := make([]byte, len(msg))
		if _, rErr := io.ReadFull(sTLS, buf); rErr != nil {
			done <- rErr
			return
		}
		_, wErr := sTLS.Write(buf)
		done <- wErr
	}()
	if _, err := cTLS.Write(msg); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(msg))
	if _, err := io.ReadFull(cTLS, echo); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	_ = cTLS.Close()
	_ = sTLS.Close()

	// SS & SS-2022 ChaCha20-Poly1305 wrap verification
	rawSS, err := shadowsocks.CreateMethod(t.Context(), "chacha20-ietf-poly1305", shadowsocks.MethodOptions{Password: "fpga-sb-pass"})
	if err != nil {
		t.Fatal(err)
	}
	wrappedSS := zx279133sec.WrapSSMethod("chacha20-ietf-poly1305", "fpga-sb-pass", time.Now, shadowsocks.Method(rawSS))
	if wrappedSS == shadowsocks.Method(rawSS) {
		t.Fatalf("expected chacha20-ietf-poly1305 method to be upgraded by WrapSSMethod")
	}

	key32 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x77}, 32))
	raw2022, err := shadowsocks.CreateMethod(t.Context(), "2022-blake3-chacha20-poly1305", shadowsocks.MethodOptions{Password: key32})
	if err != nil {
		t.Fatal(err)
	}
	wrapped2022 := zx279133sec.WrapSSMethod("2022-blake3-chacha20-poly1305", key32, time.Now, raw2022)
	if wrapped2022 == shadowsocks.Method(raw2022) {
		t.Fatalf("expected 2022-blake3-chacha20-poly1305 method to be upgraded by WrapSSMethod")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	dest := M.ParseSocksaddrHostPort("fpga.local", 443)
	payload := bytes.Repeat([]byte("SingBox-SS2022-16KiB!"), 800)
	srvDone := make(chan error, 1)
	go func() {
		pRaw, aErr := ln.Accept()
		if aErr != nil {
			srvDone <- aErr
			return
		}
		defer pRaw.Close()
		_, _ = io.Copy(io.Discard, pRaw)
		srvDone <- nil
	}()
	cDial, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ssConn, err := wrapped2022.DialConn(cDial, dest)
	if err != nil {
		_ = cDial.Close()
		t.Fatal(err)
	}
	if _, err := ssConn.Write(payload); err != nil {
		_ = ssConn.Close()
		t.Fatal(err)
	}
	_ = ssConn.Close()
	<-srvDone

	if got := currentZXSecStats().ActiveSessions; got != 0 {
		t.Fatalf("expected 0 leaked active sessions, got %d", got)
	}
	if currentZXSecTLSStats().UpgradeOKChaCha20 == 0 {
		t.Fatalf("expected UpgradeOKChaCha20 > 0")
	}
	rawJSON, err := json.Marshal(zx279133sec.GetTelemetrySnapshot())
	if err != nil || !bytes.Contains(rawJSON, []byte(`"fpga":`)) {
		t.Fatalf("expected fpga key in /zxsec JSON")
	}
}
