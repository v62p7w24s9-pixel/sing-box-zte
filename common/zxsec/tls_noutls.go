//go:build !with_utls

// SPDX-License-Identifier: MIT
package zxsec

import (
	"reflect"
	"unsafe"
)

func resolveUTLSConnTarget(_ any) (reflect.Type, unsafe.Pointer, bool) {
	return nil, nil, false
}

func applyUTLS13AESPreferenceLocked(_ bool, _ []uint16) {}
