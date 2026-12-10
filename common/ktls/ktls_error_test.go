// SPDX-License-Identifier: MIT
package ktls

import (
	"crypto/tls"
	"errors"
	"os"
	"testing"
)

func TestFallbackErrorWrappingAndSuiteCheck(t *testing.T) {
	if WrapFallback(nil) != nil {
		t.Fatalf("expected WrapFallback(nil) == nil")
	}
	wrapped := WrapFallback(os.ErrInvalid)
	if !IsFallbackError(wrapped) {
		t.Fatalf("expected IsFallbackError(wrapped) == true")
	}
	if !errors.Is(wrapped, os.ErrInvalid) {
		t.Fatalf("expected underlying cause preserved in WrapFallback")
	}
	if IsFallbackError(os.ErrClosed) {
		t.Fatalf("expected non-wrapped error not to be classified as fallback")
	}
	if !IsSupportedTLS13AESGCMSuite(tls.VersionTLS13, tls.TLS_AES_128_GCM_SHA256) ||
		!IsSupportedTLS13AESGCMSuite(tls.VersionTLS13, tls.TLS_AES_256_GCM_SHA384) {
		t.Fatalf("TLS 1.3 AES-GCM suites must be supported")
	}
	if IsSupportedTLS13AESGCMSuite(tls.VersionTLS13, tls.TLS_CHACHA20_POLY1305_SHA256) ||
		IsSupportedTLS13AESGCMSuite(tls.VersionTLS12, tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) {
		t.Fatalf("ChaCha20 and TLS 1.2 must not match PD0 kTLS gate")
	}
}
