// SPDX-License-Identifier: MIT
package ktls

import (
	"crypto/tls"
	"errors"
	"fmt"
)

// ErrFallback marks a non-fatal kTLS initialization failure where the handshaked
// userspace tls.Conn has not been corrupted and MUST be returned intact so zxsec
// PD1 or software crypto can seamlessly continue on the existing TCP connection.
var ErrFallback = errors.New("ktls: fallback to userspace TLS")

type fallbackError struct {
	cause error
}

func (e *fallbackError) Error() string {
	if e.cause == nil {
		return ErrFallback.Error()
	}
	return fmt.Sprintf("%s: %v", ErrFallback.Error(), e.cause)
}

func (e *fallbackError) Unwrap() []error {
	if e.cause == nil {
		return []error{ErrFallback}
	}
	return []error{ErrFallback, e.cause}
}

// WrapFallback annotates err as a lossless fallback condition (never close tlsConn).
func WrapFallback(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrFallback) {
		return err
	}
	return &fallbackError{cause: err}
}

// IsFallbackError reports whether err allows seamless fallback to the original tls.Conn.
func IsFallbackError(err error) bool {
	return errors.Is(err, ErrFallback)
}

// IsSupportedTLS13AESGCMSuite reports whether the negotiated TLS connection state
// qualifies for ZX279133 BTTL SEC PD0 Linux kTLS offload (TLS 1.3 AES-128/256-GCM).
func IsSupportedTLS13AESGCMSuite(version, cipherSuite uint16) bool {
	return version == tls.VersionTLS13 &&
		(cipherSuite == tls.TLS_AES_128_GCM_SHA256 || cipherSuite == tls.TLS_AES_256_GCM_SHA384)
}
