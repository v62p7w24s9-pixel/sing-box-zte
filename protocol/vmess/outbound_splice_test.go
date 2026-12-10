// SPDX-License-Identifier: MIT
package vmess

import (
	"net"
	"syscall"
	"testing"

	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

type mockEarlyVMessConn struct {
	N.ExtendedConn
	needRead  bool
	needWrite bool
}

func (m *mockEarlyVMessConn) NeedHandshakeForRead() bool  { return m.needRead }
func (m *mockEarlyVMessConn) NeedHandshakeForWrite() bool { return m.needWrite }

type mockSyscallKTLSConn struct {
	net.Conn
	raw syscall.RawConn
}

func (m *mockSyscallKTLSConn) SyscallConnForWrite() syscall.RawConn {
	return m.raw
}

func (m *mockSyscallKTLSConn) SyscallConnForRead() syscall.RawConn {
	return m.raw
}

func (m *mockSyscallKTLSConn) HandleSyscallReadError(err error) ([]byte, error) {
	return nil, err
}

type dummyRawConn struct{}

func (dummyRawConn) Control(func(fd uintptr)) error      { return nil }
func (dummyRawConn) Read(func(fd uintptr) bool) error    { return nil }
func (dummyRawConn) Write(func(fd uintptr) bool) error   { return nil }

func TestVMessZeroSpliceConnHandshakeTransition(t *testing.T) {
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()

	rawKTLS := &mockSyscallKTLSConn{Conn: p1, raw: dummyRawConn{}}
	early := &mockEarlyVMessConn{
		ExtendedConn: bufio.NewExtendedConn(p1),
		needRead:     true,
		needWrite:    true,
	}
	wrapped := &vmessZeroSpliceConn{
		ExtendedConn: early,
		rawConn:      rawKTLS,
	}

	// Before VMess AEAD request/response header exchange completes, splice MUST be blocked.
	if N.SyscallAvailableForWrite(wrapped) || N.SyscallAvailableForRead(wrapped) {
		t.Fatalf("expected splice disabled while VMess handshake is pending")
	}

	// Once VMess header write completes, TX splice into underlying kTLS conn becomes available.
	early.needWrite = false
	if !N.SyscallAvailableForWrite(wrapped) {
		t.Fatalf("expected TX splice enabled after VMess request header sent")
	}
	_, txRaw := N.SyscallConnForWrite(wrapped)
	if txRaw == nil {
		t.Fatalf("expected non-nil SyscallConnForWrite after VMess handshake")
	}

	// Once VMess response header is read, RX splice becomes available.
	early.needRead = false
	if !N.SyscallAvailableForRead(wrapped) {
		t.Fatalf("expected RX splice enabled after VMess response header read")
	}
}
