//go:build badlinkname

// SPDX-License-Identifier: MIT
package zxsec

import _ "unsafe"

//go:linkname stdlibTLS13NoAES crypto/tls.defaultCipherSuitesTLS13NoAES
var stdlibTLS13NoAES []uint16

var (
	origStdlibTLS13 []uint16
	origStdlibSaved bool
)

func applyStdlibTLS13AESPreferenceLocked(prefer bool, preferred []uint16) {
	if !origStdlibSaved {
		origStdlibTLS13 = append([]uint16(nil), stdlibTLS13NoAES...)
		origStdlibSaved = true
	}
	if prefer {
		stdlibTLS13NoAES = append([]uint16(nil), preferred...)
	} else {
		stdlibTLS13NoAES = append([]uint16(nil), origStdlibTLS13...)
	}
}
