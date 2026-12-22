//go:build !linux

// SPDX-License-Identifier: MIT
package zxsec

import "syscall"

const directOffloadPlatformSupported = false

func openDefaultNFTTransport() (nftBatchTransport, error) {
	return nil, syscall.EOPNOTSUPP
}

func openDefaultNPUTransport() (npuBatchTransport, error) {
	return nil, syscall.EOPNOTSUPP
}
