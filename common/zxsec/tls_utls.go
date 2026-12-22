//go:build with_utls

// SPDX-License-Identifier: MIT
package zxsec

import (
	"reflect"
	"unsafe"

	utls "github.com/metacubex/utls"
)

//go:linkname metacubexUTLS13NoAES github.com/metacubex/utls.defaultCipherSuitesTLS13NoAES
var metacubexUTLS13NoAES []uint16

//go:linkname metacubexUTLSPref github.com/metacubex/utls.cipherSuitesPreferenceOrder
var metacubexUTLSPref []uint16

//go:linkname metacubexUTLSPrefNoAES github.com/metacubex/utls.cipherSuitesPreferenceOrderNoAES
var metacubexUTLSPrefNoAES []uint16

var (
	origMetacubexUTLS13     []uint16
	origMetacubexUTLSPrefNo []uint16
	origUTLSSaved           bool
)

func resolveUTLSConnTarget(cur any) (reflect.Type, unsafe.Pointer, bool) {
	switch v := cur.(type) {
	case *utls.UConn:
		if v == nil || v.Conn == nil {
			return nil, nil, false
		}
		return reflect.TypeOf(v.Conn).Elem(), unsafe.Pointer(v.Conn), true
	case *utls.Conn:
		if v == nil {
			return nil, nil, false
		}
		return reflect.TypeOf(v).Elem(), unsafe.Pointer(v), true
	default:
		return nil, nil, false
	}
}

func applyUTLS13AESPreferenceLocked(prefer bool, preferred []uint16) {
	if !origUTLSSaved {
		origMetacubexUTLS13 = append([]uint16(nil), metacubexUTLS13NoAES...)
		origMetacubexUTLSPrefNo = append([]uint16(nil), metacubexUTLSPrefNoAES...)
		origUTLSSaved = true
	}
	if prefer {
		metacubexUTLS13NoAES = append([]uint16(nil), preferred...)
		if len(metacubexUTLSPref) > 0 {
			metacubexUTLSPrefNoAES = append([]uint16(nil), metacubexUTLSPref...)
		}
	} else {
		metacubexUTLS13NoAES = append([]uint16(nil), origMetacubexUTLS13...)
		metacubexUTLSPrefNoAES = append([]uint16(nil), origMetacubexUTLSPrefNo...)
	}
}
