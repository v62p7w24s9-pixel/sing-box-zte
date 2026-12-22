//go:build badlinkname

// SPDX-License-Identifier: MIT
package zxsec

import _ "unsafe"

//go:linkname stdlibTLS13NoAES crypto/tls.defaultCipherSuitesTLS13NoAES
var stdlibTLS13NoAES []uint16

//go:linkname stdlibTLSPref crypto/tls.cipherSuitesPreferenceOrder
var stdlibTLSPref []uint16

//go:linkname stdlibTLSPrefNoAES crypto/tls.cipherSuitesPreferenceOrderNoAES
var stdlibTLSPrefNoAES []uint16

var (
	origStdlibTLS13     []uint16
	origStdlibTLSPrefNo []uint16
	origStdlibSaved     bool
)

func applyStdlibTLS13AESPreferenceLocked(prefer bool, preferred []uint16) {
	if !origStdlibSaved {
		origStdlibTLS13 = append([]uint16(nil), stdlibTLS13NoAES...)
		origStdlibTLSPrefNo = append([]uint16(nil), stdlibTLSPrefNoAES...)
		origStdlibSaved = true
	}
	if prefer {
		stdlibTLS13NoAES = append([]uint16(nil), preferred...)
		if len(stdlibTLSPref) > 0 {
			stdlibTLSPrefNoAES = append([]uint16(nil), stdlibTLSPref...)
		}
	} else {
		stdlibTLS13NoAES = append([]uint16(nil), origStdlibTLS13...)
		stdlibTLSPrefNoAES = append([]uint16(nil), origStdlibTLSPrefNo...)
	}
}
