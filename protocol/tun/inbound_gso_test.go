// SPDX-License-Identifier: MIT
package tun

import "testing"

func TestShouldEnableLinuxTUNGSO(t *testing.T) {
	cases := []struct {
		stack string
		mtu   uint32
		want  bool
	}{
		// Prism default MTU=1500 & jumbo <=9000 on system / mixed / default stack -> enabled
		{"", 1500, true},
		{"system", 1500, true},
		{"mixed", 1500, true},
		{"system", 9000, true},
		{"mixed", 9000, true},
		// T-04 guard: MTU > 9000 (including omitted default 65535 -> 8 MiB batchLoopLinux) -> blocked!
		{"", 9001, false},
		{"system", 9001, false},
		{"mixed", 9001, false},
		{"", 65535, false},
		{"system", 65535, false},
		{"mixed", 65535, false},
		// Upstream gvisor stack rule preserved (< 49152)
		{"gvisor", 1500, true},
		{"gvisor", 9000, true},
		{"gvisor", 49151, true},
		{"gvisor", 49152, false},
		{"gvisor", 65535, false},
		// Unknown stack
		{"lwip", 1500, false},
	}

	for _, tc := range cases {
		if got := shouldEnableLinuxTUNGSO(tc.stack, tc.mtu); got != tc.want {
			t.Fatalf("shouldEnableLinuxTUNGSO(stack=%q, mtu=%d) = %v, want %v", tc.stack, tc.mtu, got, tc.want)
		}
	}
}
