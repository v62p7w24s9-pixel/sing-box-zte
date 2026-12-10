// SPDX-License-Identifier: MIT
package tls

import (
	"bytes"
	"context"
	stdtls "crypto/tls"
	"encoding/json"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/ktls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"zte/zx279133sec"
)

func readKTLSFallbackCounter(t *testing.T) uint64 {
	t.Helper()
	js, err := json.Marshal(zx279133sec.GetTelemetrySnapshot())
	if err != nil {
		t.Fatalf("marshal telemetry: %v", err)
	}
	var snap struct {
		TLS struct {
			KTLSFallbackPD1 uint64 `json:"ktls_fallback_pd1"`
		} `json:"tls"`
	}
	if err := json.Unmarshal(js, &snap); err != nil {
		t.Fatalf("unmarshal telemetry: %v", err)
	}
	return snap.TLS.KTLSFallbackPD1
}

type mockChaChaTLS13Conn struct {
	net.Conn
	closed atomic.Bool
}

func (m *mockChaChaTLS13Conn) HandshakeContext(context.Context) error { return nil }
func (m *mockChaChaTLS13Conn) NetConn() net.Conn                      { return m.Conn }
func (m *mockChaChaTLS13Conn) ConnectionState() stdtls.ConnectionState {
	return stdtls.ConnectionState{
		Version:           stdtls.VersionTLS13,
		HandshakeComplete: true,
		CipherSuite:       stdtls.TLS_CHACHA20_POLY1305_SHA256,
	}
}
func (m *mockChaChaTLS13Conn) Close() error {
	m.closed.Store(true)
	return m.Conn.Close()
}

func TestKTLSClientHandshakeLosslessFallbackMatrix(t *testing.T) {
	if !ktls.IsSupportedTLS13AESGCMSuite(stdtls.VersionTLS13, stdtls.TLS_AES_128_GCM_SHA256) ||
		!ktls.IsSupportedTLS13AESGCMSuite(stdtls.VersionTLS13, stdtls.TLS_AES_256_GCM_SHA384) {
		t.Fatalf("expected TLS 1.3 AES-128/256-GCM to be recognized as PD0 kTLS eligible")
	}
	if ktls.IsSupportedTLS13AESGCMSuite(stdtls.VersionTLS13, stdtls.TLS_CHACHA20_POLY1305_SHA256) ||
		ktls.IsSupportedTLS13AESGCMSuite(stdtls.VersionTLS12, stdtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) {
		t.Fatalf("expected ChaCha20-Poly1305 and TLS 1.2 to trigger lossless fallback")
	}

	cert, err := GenerateKeyPair(nil, nil, time.Now, "localhost")
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}
	zx279133sec.ResetAllTelemetry()

	cases := []struct {
		name      string
		serverCfg *stdtls.Config
	}{
		{
			name: "TLS12_AES_128_GCM_LosslessFallback",
			serverCfg: &stdtls.Config{
				Certificates: []stdtls.Certificate{*cert},
				MinVersion:   stdtls.VersionTLS12,
				MaxVersion:   stdtls.VersionTLS12,
				CipherSuites: []uint16{stdtls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
			},
		},
		{
			name: "TLS13_AES_128_GCM_NonSyscallPipe_LosslessFallback",
			serverCfg: &stdtls.Config{
				Certificates: []stdtls.Certificate{*cert},
				MinVersion:   stdtls.VersionTLS13,
				MaxVersion:   stdtls.VersionTLS13,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			beforeFB := readKTLSFallbackCounter(t)

			baseCfg, err := NewSTDClient(context.Background(), log.NewNOPFactory().Logger(), "localhost", option.OutboundTLSOptions{
				Enabled:    true,
				ServerName: "localhost",
				Insecure:   true,
			})
			if err != nil {
				t.Fatalf("NewSTDClient: %v", err)
			}
			ktlsCfg := &KTLSClientConfig{
				Config:   baseCfg,
				logger:   log.NewNOPFactory().Logger(),
				kernelTx: true,
			}

			cPipe, sPipe := net.Pipe()
			sConn := stdtls.Server(sPipe, tc.serverCfg)
			errCh := make(chan error, 1)
			msg := []byte("lossless-fallback-stream-intact")
			go func() {
				defer sPipe.Close()
				if hErr := sConn.Handshake(); hErr != nil {
					errCh <- hErr
					return
				}
				buf := make([]byte, len(msg))
				if _, rErr := io.ReadFull(sConn, buf); rErr != nil {
					errCh <- rErr
					return
				}
				if !bytes.Equal(buf, msg) {
					errCh <- io.ErrUnexpectedEOF
					return
				}
				_, wErr := sConn.Write(buf)
				errCh <- wErr
			}()

			cConn, err := ClientHandshake(context.Background(), cPipe, ktlsCfg)
			if err != nil {
				_ = cPipe.Close()
				_ = sPipe.Close()
				t.Fatalf("ClientHandshake must fall back without closing connection, got error: %v", err)
			}

			if readKTLSFallbackCounter(t) != beforeFB+1 {
				_ = cPipe.Close()
				t.Fatalf("expected ktls_fallback_pd1 incremented by 1, before=%d now=%d", beforeFB, readKTLSFallbackCounter(t))
			}

			if _, err := cConn.Write(msg); err != nil {
				_ = cPipe.Close()
				t.Fatalf("client write after fallback: %v", err)
			}
			echo := make([]byte, len(msg))
			if _, err := io.ReadFull(cConn, echo); err != nil {
				_ = cPipe.Close()
				t.Fatalf("client read after fallback: %v", err)
			}
			if !bytes.Equal(echo, msg) {
				_ = cPipe.Close()
				t.Fatalf("echo mismatch: got %q want %q", echo, msg)
			}
			if sErr := <-errCh; sErr != nil {
				_ = cPipe.Close()
				t.Fatalf("server goroutine error: %v", sErr)
			}
			_ = cPipe.Close()
			_ = cConn.Close()
		})
	}

	// Explicit TLS 1.3 ChaCha20-Poly1305 lossless fallback assertion (T-02).
	t.Run("TLS13_ChaCha20Poly1305_NeverClosesConn", func(t *testing.T) {
		beforeFB := readKTLSFallbackCounter(t)
		p1, p2 := net.Pipe()
		defer p1.Close()
		defer p2.Close()

		chachaConn := &mockChaChaTLS13Conn{Conn: p1}
		outConn, err := attachOrFallbackKTLS(context.Background(), log.NewNOPFactory().Logger(), chachaConn, true, false)
		if err != nil {
			t.Fatalf("attachOrFallbackKTLS returned unexpected error on ChaCha20: %v", err)
		}
		if outConn != chachaConn || chachaConn.closed.Load() {
			t.Fatalf("expected original ChaCha20 tlsConn returned unclosed")
		}
		if readKTLSFallbackCounter(t) != beforeFB+1 {
			t.Fatalf("expected ktls_fallback_pd1 incremented on ChaCha20 fallback")
		}
	})
}

func TestKTLSHardBlockedOnVisionAndFragment(t *testing.T) {
	nopLogger := log.NewNOPFactory().Logger()

	// 1. VLESS xtls-rprx-vision (DisallowKTLS=true) must strip KernelTx/KernelRx even if explicitly set (T-03).
	visionCfg, err := NewClientWithOptions(ClientOptions{
		Context:        context.Background(),
		Logger:         nopLogger,
		ServerAddress:  "localhost",
		DisallowKTLS:   true,
		KTLSCompatible: false,
		Options: option.OutboundTLSOptions{
			Enabled:    true,
			ServerName: "localhost",
			KernelTx:   true,
			KernelRx:   true,
		},
	})
	if err != nil {
		t.Fatalf("Vision NewClientWithOptions returned error: %v", err)
	}
	if _, isKTLS := visionCfg.(*KTLSClientConfig); isKTLS {
		t.Fatalf("DisallowKTLS (Vision) must NEVER wrap config in *KTLSClientConfig")
	}

	// 2. Fragment / RecordFragment must strip KernelTx/KernelRx (T-03).
	fragCfg, err := NewClientWithOptions(ClientOptions{
		Context:        context.Background(),
		Logger:         nopLogger,
		ServerAddress:  "localhost",
		KTLSCompatible: true,
		Options: option.OutboundTLSOptions{
			Enabled:        true,
			ServerName:     "localhost",
			Fragment:       true,
			RecordFragment: true,
			KernelTx:       true,
		},
	})
	if err != nil {
		t.Fatalf("Fragment NewClientWithOptions returned error: %v", err)
	}
	if _, isKTLS := fragCfg.(*KTLSClientConfig); isKTLS {
		t.Fatalf("Fragment/RecordFragment must NEVER wrap config in *KTLSClientConfig")
	}
}
