//go:build linux && go1.25 && badlinkname

package ktls

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"syscall"

	"github.com/sagernet/sing-box/common/badtls"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	"golang.org/x/sys/unix"
)

type Conn struct {
	aTLS.Conn
	ctx             context.Context
	logger          logger.ContextLogger
	conn            net.Conn
	rawConn         *badtls.RawConn
	syscallConn     syscall.Conn
	rawSyscallConn  syscall.RawConn
	readWaitOptions N.ReadWaitOptions
	kernelTx        bool
	kernelRx        bool
	pendingRxSplice bool
	hasPendingInput atomic.Bool
}

func NewConn(ctx context.Context, logger logger.ContextLogger, conn aTLS.Conn, txOffload, rxOffload bool) (aTLS.Conn, error) {
	if !txOffload && !rxOffload {
		return nil, WrapFallback(os.ErrInvalid)
	}
	err := Load()
	if err != nil {
		return nil, WrapFallback(err)
	}
	syscallConn, isSyscallConn := N.CastReader[interface {
		io.Reader
		syscall.Conn
	}](conn.NetConn())
	if !isSyscallConn {
		return nil, WrapFallback(os.ErrInvalid)
	}
	rawSyscallConn, err := syscallConn.SyscallConn()
	if err != nil {
		return nil, WrapFallback(err)
	}
	rawConn, err := badtls.NewRawConn(conn)
	if err != nil {
		return nil, WrapFallback(err)
	}
	if *rawConn.Vers != tls.VersionTLS13 {
		return nil, WrapFallback(os.ErrInvalid)
	}
	// Only drain RawInput when attaching kernel TLS_RX: when rxOffload is false,
	// userspace crypto/tls (upgraded to zxsec PD1) continues owning RawInput/In.Seq.
	if rxOffload {
		support, sErr := KernelSupport()
		if sErr != nil {
			return nil, WrapFallback(sErr)
		}
		if !support.TLS_Version13_RX {
			if !txOffload {
				return nil, WrapFallback(E.New("ktls: kernel does not support TLS 1.3 RX"))
			}
			rxOffload = false
		}
	}
	if rxOffload {
		err = drainPostHandshakeRawInput(rawConn)
		if err != nil {
			return nil, err
		}
	}
	kConn := &Conn{
		Conn:           conn,
		ctx:            ctx,
		logger:         logger,
		conn:           conn.NetConn(),
		rawConn:        rawConn,
		syscallConn:    syscallConn,
		rawSyscallConn: rawSyscallConn,
	}
	if rxOffload && rawConn.Input.Len() > 0 {
		kConn.hasPendingInput.Store(true)
	}
	err = kConn.setupKernel(txOffload, rxOffload)
	if err != nil {
		return nil, err
	}
	if !kConn.kernelRx {
		kConn.hasPendingInput.Store(false)
	}
	return kConn, nil
}

func drainPostHandshakeRawInput(rawConn *badtls.RawConn) error {
	rawConn.In.Lock()
	defer rawConn.In.Unlock()
	for rawConn.RawInput.Len() > 0 {
		err := rawConn.ReadRecord()
		if err != nil {
			return err
		}
		for rawConn.Hand.Len() > 0 {
			err = rawConn.HandlePostHandshakeMessage()
			if err != nil {
				return E.Cause(err, "handle post-handshake messages")
			}
		}
	}
	return nil
}

func (c *Conn) Upstream() any {
	return c.Conn
}

// KTLSOffloadState reports which directions are actively offloaded to kernel SOL_TLS (PD0).
func (c *Conn) KTLSOffloadState() (tx, rx bool) {
	return c.kernelTx, c.kernelRx
}

// RefreshNetConn synchronizes c.conn with c.Conn.NetConn() after zxsec wraps the inner
// TCP socket in hwSessionReleaseConn for hybrid PD0 TX + PD1 RX session lifecycle tracking.
func (c *Conn) RefreshNetConn() {
	c.conn = c.Conn.NetConn()
}

// NeedHandshakeForRead holds off kernel RX splice until any application data buffered
// in userspace during TLS handshake draining has been flushed in-order.
func (c *Conn) NeedHandshakeForRead() bool {
	return c.kernelRx && c.hasPendingInput.Load()
}

func (c *Conn) SyscallConnForRead() syscall.RawConn {
	// Disable kernel RX splice: sing@v0.9.7 common/bufio/splice_linux.go:72
	// unconditionally wraps err with E.Cause(err, "splice read") even after
	// HandleSyscallReadError clears err to nil on a post-handshake TLS 1.3
	// control record (NewSessionTicket / KeyUpdate), triggering a fatal panic.
	// RX continues to run kernel SOL_TLS decryption via WaitReadBuffer() recvmsg.
	return nil
}

func (c *Conn) HandleSyscallReadError(inputErr error) ([]byte, error) {
	c.rawConn.In.Lock()
	defer c.rawConn.In.Unlock()

	if errors.Is(inputErr, unix.EINVAL) || errors.Is(inputErr, unix.EKEYEXPIRED) {
		c.pendingRxSplice = true
		defer func() {
			c.pendingRxSplice = false
		}()
		err := c.readRecord()
		if err != nil {
			return nil, E.Cause(err, "ktls: handle non-application-data record")
		}
		for c.rawConn.Hand.Len() > 0 {
			err = c.handlePostHandshakeMessage()
			if err != nil {
				return nil, E.Cause(err, "ktls: handle post-handshake messages")
			}
		}
		var input bytes.Buffer
		if c.rawConn.Input.Len() > 0 {
			_, err = c.rawConn.Input.WriteTo(&input)
			c.hasPendingInput.Store(c.rawConn.Input.Len() > 0)
			if err != nil {
				return nil, err
			}
		}
		return input.Bytes(), nil
	} else if errors.Is(inputErr, unix.EBADMSG) {
		return nil, c.rawConn.In.SetErrorLocked(c.sendAlert(alertBadRecordMAC))
	} else {
		return nil, E.Cause(inputErr, "ktls: unexpected errno")
	}
}

func (c *Conn) SyscallConnForWrite() syscall.RawConn {
	if !c.kernelTx {
		return nil
	}
	c.logger.DebugContext(c.ctx, "ktls: TX splice requested")
	return c.rawSyscallConn
}
