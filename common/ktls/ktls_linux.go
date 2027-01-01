//go:build linux && go1.25 && badlinkname

package ktls

import (
	"crypto/tls"
	"errors"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/sagernet/sing-box/common/badversion"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/shell"

	"golang.org/x/sys/unix"
)

// mod from https://gitlab.com/go-extension/tls

const (
	TLS_TX               = 1
	TLS_RX               = 2
	TLS_TX_ZEROCOPY_RO   = 3 // TX zerocopy (only sendfile now)
	TLS_RX_EXPECT_NO_PAD = 4 // Attempt opportunistic zero-copy, TLS 1.3 only

	TLS_SET_RECORD_TYPE = 1
	TLS_GET_RECORD_TYPE = 2
)

type Support struct {
	TLS, TLS_RX                     bool
	TLS_Version13, TLS_Version13_RX bool

	TLS_TX_ZEROCOPY  bool
	TLS_RX_NOPADDING bool

	TLS_AES_256_GCM       bool
	TLS_AES_128_CCM       bool
	TLS_CHACHA20_POLY1305 bool
	TLS_SM4               bool
	TLS_ARIA_GCM          bool

	TLS_Version13_KeyUpdate bool
}

// kernelULPTLSReady detects built-in CONFIG_TLS=y as well as loaded tls.ko (T-01).
// In Linux net/tls/tls_proc.c, tls_proc_init() unconditionally creates /proc/net/tls_stat
// regardless of whether CONFIG_TLS is built-in (=y) or modular (=m). We also fall back to
// /sys/module/tls, tcp_available_ulp, and a temporary SOCK_STREAM TCP_ULP="tls" probe so
// chroot/container environments without /proc or /sys never trigger false negatives.
func kernelULPTLSReady() bool {
	if _, err := os.Stat("/proc/net/tls_stat"); err == nil {
		return true
	}
	if _, err := os.Stat("/sys/module/tls"); err == nil {
		return true
	}
	if data, err := os.ReadFile("/proc/sys/net/ipv4/tcp_available_ulp"); err == nil {
		for _, field := range strings.Fields(string(data)) {
			if field == "tls" {
				return true
			}
		}
	}
	for _, domain := range []int{unix.AF_INET, unix.AF_INET6} {
		fd, err := unix.Socket(domain, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			continue
		}
		err = syscall.SetsockoptString(fd, unix.SOL_TCP, unix.TCP_ULP, "tls")
		_ = unix.Close(fd)
		if err == nil || errors.Is(err, unix.ENOTCONN) {
			return true
		}
	}
	return false
}

func setsockoptBytes(rawConn syscall.RawConn, level, opt int, val []byte) error {
	if len(val) == 0 {
		return os.ErrInvalid
	}
	return control.Raw(rawConn, func(fd uintptr) error {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_SETSOCKOPT,
			fd,
			uintptr(level),
			uintptr(opt),
			uintptr(unsafe.Pointer(&val[0])),
			uintptr(len(val)),
			0,
		)
		runtime.KeepAlive(&val[0])
		if errno != 0 {
			return errno
		}
		return nil
	})
}

func isNonFatalHintErrno(err error) bool {
	return errors.Is(err, unix.ENOPROTOOPT) ||
		errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.EINVAL)
}

var KernelSupport = sync.OnceValues(func() (*Support, error) {
	var uname unix.Utsname
	err := unix.Uname(&uname)
	if err != nil {
		return nil, err
	}

	kernelVersion := badversion.Parse(strings.Trim(string(uname.Release[:]), "\x00"))
	var support Support
	switch {
	case kernelVersion.GreaterThanOrEqual(badversion.Version{Major: 6, Minor: 14}):
		support.TLS_Version13_KeyUpdate = true
		fallthrough
	case kernelVersion.GreaterThanOrEqual(badversion.Version{Major: 6, Minor: 1}):
		support.TLS_ARIA_GCM = true
		fallthrough
	case kernelVersion.GreaterThanOrEqual(badversion.Version{Major: 6}):
		support.TLS_Version13_RX = true
		support.TLS_RX_NOPADDING = true
		fallthrough
	case kernelVersion.GreaterThanOrEqual(badversion.Version{Major: 5, Minor: 19}):
		support.TLS_TX_ZEROCOPY = true
		fallthrough
	case kernelVersion.GreaterThanOrEqual(badversion.Version{Major: 5, Minor: 16}):
		support.TLS_SM4 = true
		fallthrough
	case kernelVersion.GreaterThanOrEqual(badversion.Version{Major: 5, Minor: 11}):
		support.TLS_CHACHA20_POLY1305 = true
		fallthrough
	case kernelVersion.GreaterThanOrEqual(badversion.Version{Major: 5, Minor: 2}):
		support.TLS_AES_128_CCM = true
		fallthrough
	case kernelVersion.GreaterThanOrEqual(badversion.Version{Major: 5, Minor: 1}):
		support.TLS_AES_256_GCM = true
		support.TLS_Version13 = true
		fallthrough
	case kernelVersion.GreaterThanOrEqual(badversion.Version{Major: 4, Minor: 17}):
		support.TLS_RX = true
		fallthrough
	case kernelVersion.GreaterThanOrEqual(badversion.Version{Major: 4, Minor: 13}):
		support.TLS = true
	}

	if support.TLS && support.TLS_Version13 && !kernelULPTLSReady() {
		if os.Getuid() == 0 {
			output, modErr := shell.Exec("modprobe", "tls").Read()
			if !kernelULPTLSReady() {
				if modErr != nil {
					return nil, E.Extend(E.Cause(modErr, "modprobe tls"), output)
				}
				return nil, E.New("ktls: kernel TLS ULP unavailable after modprobe")
			}
		} else {
			return nil, E.New("ktls: kernel TLS ULP unavailable")
		}
	}

	return &support, nil
})

func Load() error {
	support, err := KernelSupport()
	if err != nil {
		return E.Cause(err, "ktls: check availability")
	}
	if !support.TLS || !support.TLS_Version13 {
		return E.New("ktls: kernel does not support TLS 1.3")
	}
	return nil
}

func (c *Conn) setupKernel(txOffload, rxOffload bool) error {
	if !txOffload && !rxOffload {
		return WrapFallback(os.ErrInvalid)
	}
	support, err := KernelSupport()
	if err != nil {
		return WrapFallback(E.Cause(err, "check availability"))
	}
	if !support.TLS || !support.TLS_Version13 {
		return WrapFallback(E.New("kernel does not support TLS 1.3"))
	}

	// Lock order MUST strictly follow c.in.Lock() -> c.out.Lock() (matching crypto/tls and zxsec).
	c.rawConn.In.Lock()
	c.rawConn.Out.Lock()
	defer func() {
		c.rawConn.Out.Unlock()
		c.rawConn.In.Unlock()
	}()

	var txCrypto, rxCrypto kernelCrypto
	defer func() {
		if txCrypto != nil {
			txCrypto.Zero()
		}
		if rxCrypto != nil {
			rxCrypto.Zero()
		}
	}()

	if txOffload {
		txCrypto = kernelCipher(support, c.rawConn.Out, *c.rawConn.CipherSuite, false)
		if txCrypto == nil {
			return WrapFallback(E.New("unsupported TX cipher suite"))
		}
	}
	if rxOffload {
		rxCrypto = kernelCipher(support, c.rawConn.In, *c.rawConn.CipherSuite, true)
		if rxCrypto == nil {
			if !txOffload {
				return WrapFallback(E.New("unsupported RX cipher suite"))
			}
			rxOffload = false
		}
	}

	err = control.Raw(c.rawSyscallConn, func(fd uintptr) error {
		ulpErr := syscall.SetsockoptString(int(fd), unix.SOL_TCP, unix.TCP_ULP, "tls")
		if errors.Is(ulpErr, unix.EEXIST) || errors.Is(ulpErr, unix.EBUSY) {
			return nil
		}
		return ulpErr
	})
	if err != nil {
		return WrapFallback(os.NewSyscallError("setsockopt(TCP_ULP)", err))
	}

	if txOffload {
		err = setsockoptBytes(c.rawSyscallConn, unix.SOL_TLS, TLS_TX, txCrypto.Bytes())
		txCrypto.Zero()
		if err != nil {
			// Neither TLS_TX nor TLS_RX has been committed; tls_prots[BASE][BASE]
			// delegates directly to tcp_prot, so userspace tls.Conn remains 100% usable.
			return WrapFallback(os.NewSyscallError("setsockopt(TLS_TX)", err))
		}
		if support.TLS_TX_ZEROCOPY {
			hintErr := control.Raw(c.rawSyscallConn, func(fd uintptr) error {
				return syscall.SetsockoptInt(int(fd), unix.SOL_TLS, TLS_TX_ZEROCOPY_RO, 1)
			})
			if hintErr != nil && !isNonFatalHintErrno(hintErr) {
				c.logger.DebugContext(c.ctx, "ktls: TLS_TX_ZEROCOPY_RO not applied: ", hintErr)
			}
		}
		c.kernelTx = true
		c.logger.DebugContext(c.ctx, "ktls: kernel TLS TX enabled")
	}

	if rxOffload {
		err = setsockoptBytes(c.rawSyscallConn, unix.SOL_TLS, TLS_RX, rxCrypto.Bytes())
		rxCrypto.Zero()
		if err != nil {
			if !c.kernelTx {
				return WrapFallback(os.NewSyscallError("setsockopt(TLS_RX)", err))
			}
			// TLS_TX is already active in kernel PD0; degrade gracefully to PD0 TX + userspace/PD1 RX.
			c.logger.WarnContext(c.ctx, "ktls: TLS_RX attach failed, keeping kernel TX + userspace RX: ", err)
			return nil
		}
		if *c.rawConn.Vers >= tls.VersionTLS13 && support.TLS_RX_NOPADDING {
			hintErr := control.Raw(c.rawSyscallConn, func(fd uintptr) error {
				return syscall.SetsockoptInt(int(fd), unix.SOL_TLS, TLS_RX_EXPECT_NO_PAD, 1)
			})
			if hintErr != nil && !isNonFatalHintErrno(hintErr) {
				c.logger.DebugContext(c.ctx, "ktls: TLS_RX_EXPECT_NO_PAD not applied: ", hintErr)
			}
		}
		c.kernelRx = true
		c.logger.DebugContext(c.ctx, "ktls: kernel TLS RX enabled")
	}
	return nil
}

func (c *Conn) checkKernelTXRekeySupport() (*Support, error) {
	if !c.kernelTx {
		return nil, nil
	}
	support, err := KernelSupport()
	if err != nil {
		return nil, err
	}
	if !support.TLS_Version13_KeyUpdate {
		return nil, errors.New("ktls: kernel does not support rekey")
	}
	return support, nil
}

func (c *Conn) applyResetupTX(support *Support) error {
	if !c.kernelTx || support == nil {
		return nil
	}
	txCrypto := kernelCipher(support, c.rawConn.Out, *c.rawConn.CipherSuite, false)
	if txCrypto == nil {
		return errors.New("ktls: set kernelCipher on unsupported tls session")
	}
	defer txCrypto.Zero()
	return setsockoptBytes(c.rawSyscallConn, unix.SOL_TLS, TLS_TX, txCrypto.Bytes())
}

func (c *Conn) resetupRX() error {
	if !c.kernelRx {
		return nil
	}
	support, err := KernelSupport()
	if err != nil {
		return err
	}
	if !support.TLS_Version13_KeyUpdate {
		return errors.New("ktls: kernel does not support rekey")
	}
	rxCrypto := kernelCipher(support, c.rawConn.In, *c.rawConn.CipherSuite, true)
	if rxCrypto == nil {
		return errors.New("ktls: set kernelCipher on unsupported tls session")
	}
	defer rxCrypto.Zero()
	return setsockoptBytes(c.rawSyscallConn, unix.SOL_TLS, TLS_RX, rxCrypto.Bytes())
}

func (c *Conn) readKernelRecord() (uint8, []byte, error) {
	const ktlsRXBatchSize = 65536
	if c.rawConn.RawInput.Len() < ktlsRXBatchSize {
		c.rawConn.RawInput.Grow(ktlsRXBatchSize - c.rawConn.RawInput.Len())
	}

	data := c.rawConn.RawInput.Bytes()[:ktlsRXBatchSize]

	// cmsg for record type
	buffer := make([]byte, unix.CmsgSpace(1))
	cmsg := (*unix.Cmsghdr)(unsafe.Pointer(&buffer[0]))
	cmsg.SetLen(unix.CmsgLen(1))

	var iov unix.Iovec
	iov.Base = &data[0]
	iov.SetLen(len(data))

	var msg unix.Msghdr
	msg.Control = &buffer[0]
	msg.Controllen = cmsg.Len
	msg.Iov = &iov
	msg.Iovlen = 1

	var n int
	var err error
	er := c.rawSyscallConn.Read(func(fd uintptr) bool {
		n, err = recvmsg(int(fd), &msg, 0)
		c.pendingRxSplice = false
		return err != unix.EAGAIN && err != unix.EWOULDBLOCK
	})
	if er != nil {
		return 0, nil, er
	}
	switch err {
	case nil:
	case syscall.EINVAL, syscall.EAGAIN:
		return 0, nil, c.rawConn.In.SetErrorLocked(c.sendAlert(alertProtocolVersion))
	case syscall.EMSGSIZE:
		return 0, nil, c.rawConn.In.SetErrorLocked(c.sendAlert(alertRecordOverflow))
	case syscall.EBADMSG:
		return 0, nil, c.rawConn.In.SetErrorLocked(c.sendAlert(alertDecryptError))
	default:
		return 0, nil, err
	}

	if n <= 0 {
		return 0, nil, c.rawConn.In.SetErrorLocked(io.EOF)
	}

	if cmsg.Level == unix.SOL_TLS && cmsg.Type == TLS_GET_RECORD_TYPE {
		typ := buffer[unix.CmsgLen(0)]
		return typ, data[:n], nil
	}

	return recordTypeApplicationData, data[:n], nil
}

func (c *Conn) writeKernelRecord(typ uint8, data []byte) (int, error) {
	if typ == recordTypeApplicationData {
		return c.conn.Write(data)
	}

	// cmsg for record type
	buffer := make([]byte, unix.CmsgSpace(1))
	cmsg := (*unix.Cmsghdr)(unsafe.Pointer(&buffer[0]))
	cmsg.SetLen(unix.CmsgLen(1))
	buffer[unix.CmsgLen(0)] = typ
	cmsg.Level = unix.SOL_TLS
	cmsg.Type = TLS_SET_RECORD_TYPE

	var iov unix.Iovec
	if len(data) > 0 {
		iov.Base = &data[0]
		iov.SetLen(len(data))
	}

	var msg unix.Msghdr
	msg.Control = &buffer[0]
	msg.Controllen = cmsg.Len
	msg.Iov = &iov
	msg.Iovlen = 1

	var n int
	var err error
	ew := c.rawSyscallConn.Write(func(fd uintptr) bool {
		n, err = sendmsg(int(fd), &msg, 0)
		return err != unix.EAGAIN && err != unix.EWOULDBLOCK
	})
	if ew != nil {
		return 0, ew
	}
	return n, err
}

//go:linkname recvmsg golang.org/x/sys/unix.recvmsg
func recvmsg(fd int, msg *unix.Msghdr, flags int) (n int, err error)

//go:linkname sendmsg golang.org/x/sys/unix.sendmsg
func sendmsg(fd int, msg *unix.Msghdr, flags int) (n int, err error)
