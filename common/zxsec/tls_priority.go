// SPDX-License-Identifier: MIT
package zxsec

import (
	"crypto/tls"
	"sync"
)

var (
	tls13PriorityMu      sync.Mutex
	tls13AESPreferredNow bool
)

const tlsSuiteChaCha20Poly1305SHA256 uint16 = 0x1303

func setZXSecTLS13AESPreferred(prefer bool) {
	tls13PriorityMu.Lock()
	defer tls13PriorityMu.Unlock()

	preferred := []uint16{
		tlsSuiteAES128GCMSHA256,
		tlsSuiteAES256GCMSHA384,
		tlsSuiteChaCha20Poly1305SHA256,
	}
	applyStdlibTLS13AESPreferenceLocked(prefer, preferred)
	applyUTLS13AESPreferenceLocked(prefer, preferred)
	tls13AESPreferredNow = prefer
}

func zxsecHardwareAESPreferred() bool {
	if zxsecDisabled.Load() {
		return false
	}
	b := zxsecGetBackend()
	if b == nil {
		return false
	}
	mask := b.Info().AlgMask
	return (mask & ((uint64(1) << 1) | (uint64(1) << 2))) != 0
}

// PreferredTLS12CipherSuites returns a TLS 1.2 cipher suite list prioritizing
// hardware-offloaded ECDHE-AES-128/256-GCM over software ChaCha20-Poly1305 on
// Cortex-A53 SoCs without ARMv8 FEAT_AES.
func PreferredTLS12CipherSuites() []uint16 {
	return []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
		tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	}
}
