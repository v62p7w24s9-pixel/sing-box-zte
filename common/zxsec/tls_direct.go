// SPDX-License-Identifier: MIT
package zxsec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/sha512"
	gotls "crypto/tls"
	"encoding/binary"
	"hash"
	"io"
	"net"
	"reflect"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	vless "github.com/sagernet/sing-vmess/vless"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"zte/zx279133sec"
)

const (
	tlsVersion13            uint16 = 0x0304
	tlsSuiteAES128GCMSHA256 uint16 = 0x1301
	tlsSuiteAES256GCMSHA384        uint16 = 0x1302
)

type tlsHalfOffsets struct {
	valid            bool
	connOff          uintptr
	versOff          uintptr
	suiteOff         uintptr
	hsDoneOff        uintptr
	inOff            uintptr
	outOff           uintptr
	muOff            uintptr
	cipherOff        uintptr
	hasTrafficSecret bool
	secretOff        uintptr
}

var (
	tlsOffsetsCache sync.Map // map[reflect.Type]tlsHalfOffsets
	netConnIfaceTyp = reflect.TypeOf((*net.Conn)(nil)).Elem()
	aeadIfaceTyp    = reflect.TypeOf((*cipher.AEAD)(nil)).Elem()
	mutexTyp        = reflect.TypeOf(sync.Mutex{})
	atomicBoolTyp   = reflect.TypeOf(atomic.Bool{})
	byteSliceTyp    = reflect.TypeOf([]byte(nil))
)

type hwSessionReleaseConn struct {
	net.Conn
	sessMu             sync.Mutex
	txHW               any
	rxHW               any
	txReleased         atomic.Bool
	rxReleased         atomic.Bool
	closed             atomic.Bool
	connPtr            unsafe.Pointer
	off                tlsHalfOffsets
	installedInCipher  any
	installedOutCipher any
}

func sameInterface(a, b any) bool {
	return *(*[2]uintptr)(unsafe.Pointer(&a)) == *(*[2]uintptr)(unsafe.Pointer(&b))
}

func (w *hwSessionReleaseConn) Upstream() any {
	return w.Conn
}

func (w *hwSessionReleaseConn) NetConn() net.Conn {
	return w.Conn
}

func (w *hwSessionReleaseConn) ReaderReplaceable() bool {
	return true
}

func (w *hwSessionReleaseConn) WriterReplaceable() bool {
	return true
}

func (w *hwSessionReleaseConn) SyscallConn() (syscall.RawConn, error) {
	if sc, ok := w.Conn.(syscall.Conn); ok {
		return sc.SyscallConn()
	}
	return nil, syscall.EINVAL
}

// OnTLS13RXKeyUpdateLocked re-upgrades the userspace RX AEAD to PD1 immediately
// when ktls.Conn handles a post-handshake KeyUpdate with kernelRx == false.
// Caller MUST already hold c.in.Lock().
func (w *hwSessionReleaseConn) OnTLS13RXKeyUpdateLocked() {
	if !w.closed.Load() && !w.rxReleased.Load() && w.connPtr != nil {
		w.maybeReupgradeIn()
	}
}

func (w *hwSessionReleaseConn) Read(b []byte) (int, error) {
	if !w.closed.Load() && !w.rxReleased.Load() && w.connPtr != nil {
		w.maybeReupgradeIn()
	}
	return w.Conn.Read(b)
}

func (w *hwSessionReleaseConn) Write(b []byte) (int, error) {
	if !w.closed.Load() && !w.txReleased.Load() && w.connPtr != nil {
		w.maybeReupgradeOut()
	}
	return w.Conn.Write(b)
}

func (w *hwSessionReleaseConn) maybeReupgradeIn() {
	inPtr := unsafe.Add(w.connPtr, w.off.inOff)
	inCipherPtr := (*any)(unsafe.Add(inPtr, w.off.cipherOff))
	cur := *inCipherPtr
	if cur == nil || sameInterface(cur, w.installedInCipher) {
		return
	}
	if !zxsecAnyHardwareActive() {
		w.installedInCipher = cur
		return
	}
	vers := *(*uint16)(unsafe.Add(w.connPtr, w.off.versOff))
	suite := *(*uint16)(unsafe.Add(w.connPtr, w.off.suiteOff))
	var secret []byte
	if w.off.hasTrafficSecret {
		secret = *(*[]byte)(unsafe.Add(inPtr, w.off.secretOff))
	}
	newCipher, newHW, _, status := buildUpgradedHalfCipher(cur, vers, suite, secret, true)
	if status != halfStatusOK || newHW == nil {
		if status != halfStatusAlreadyUpgraded {
			zxsecTLSKeyUpdateFailures.Add(1)
			w.sessMu.Lock()
			oldHW := w.rxHW
			w.rxHW = nil
			w.sessMu.Unlock()
			zx279133sec.CloseCloser(oldHW)
		}
		w.installedInCipher = cur
		return
	}
	w.sessMu.Lock()
	if w.closed.Load() || w.rxReleased.Load() {
		w.sessMu.Unlock()
		zx279133sec.CloseCloser(newHW)
		return
	}
	oldHW := w.rxHW
	w.rxHW = newHW
	w.sessMu.Unlock()

	*inCipherPtr = newCipher
	w.installedInCipher = newCipher
	zx279133sec.CloseCloser(oldHW)
	zxsecTLSKeyUpdateReupgrades.Add(1)
}

func (w *hwSessionReleaseConn) maybeReupgradeOut() {
	outPtr := unsafe.Add(w.connPtr, w.off.outOff)
	outCipherPtr := (*any)(unsafe.Add(outPtr, w.off.cipherOff))
	cur := *outCipherPtr
	if cur == nil || sameInterface(cur, w.installedOutCipher) {
		return
	}
	if !zxsecAnyHardwareActive() {
		w.installedOutCipher = cur
		return
	}
	vers := *(*uint16)(unsafe.Add(w.connPtr, w.off.versOff))
	suite := *(*uint16)(unsafe.Add(w.connPtr, w.off.suiteOff))
	var secret []byte
	if w.off.hasTrafficSecret {
		secret = *(*[]byte)(unsafe.Add(outPtr, w.off.secretOff))
	}
	newCipher, newHW, _, status := buildUpgradedHalfCipher(cur, vers, suite, secret, false)
	if status != halfStatusOK || newHW == nil {
		if status != halfStatusAlreadyUpgraded {
			zxsecTLSKeyUpdateFailures.Add(1)
			w.sessMu.Lock()
			oldHW := w.txHW
			w.txHW = nil
			w.sessMu.Unlock()
			zx279133sec.CloseCloser(oldHW)
		}
		w.installedOutCipher = cur
		return
	}
	w.sessMu.Lock()
	if w.closed.Load() || w.txReleased.Load() {
		w.sessMu.Unlock()
		zx279133sec.CloseCloser(newHW)
		return
	}
	oldHW := w.txHW
	w.txHW = newHW
	w.sessMu.Unlock()

	*outCipherPtr = newCipher
	w.installedOutCipher = newCipher
	zx279133sec.CloseCloser(oldHW)
	zxsecTLSKeyUpdateReupgrades.Add(1)
}

func (w *hwSessionReleaseConn) releaseDir(dir zx279133sec.KTLSDir) bool {
	switch dir {
	case 0:
		tx := w.releaseDir(zx279133sec.KTLSTX)
		rx := w.releaseDir(zx279133sec.KTLSRX)
		return tx || rx
	case zx279133sec.KTLSTX:
		if !w.txReleased.CompareAndSwap(false, true) {
			return false
		}
		w.sessMu.Lock()
		hw := w.txHW
		w.txHW = nil
		w.sessMu.Unlock()
		if hw != nil {
			zx279133sec.CloseCloser(hw)
			zxsecTLSVisionDirectTXReleases.Add(1)
			return true
		}
	case zx279133sec.KTLSRX:
		if !w.rxReleased.CompareAndSwap(false, true) {
			return false
		}
		w.sessMu.Lock()
		hw := w.rxHW
		w.rxHW = nil
		w.sessMu.Unlock()
		if hw != nil {
			zx279133sec.CloseCloser(hw)
			zxsecTLSVisionDirectRXReleases.Add(1)
			return true
		}
	}
	return false
}

func (w *hwSessionReleaseConn) Close() error {
	w.closed.Store(true)
	w.txReleased.Store(true)
	w.rxReleased.Store(true)
	var err error
	if w.Conn != nil {
		err = w.Conn.Close()
	}
	w.sessMu.Lock()
	tx, rx := w.txHW, w.rxHW
	w.txHW, w.rxHW = nil, nil
	w.sessMu.Unlock()
	zx279133sec.CloseCloser(tx)
	zx279133sec.CloseCloser(rx)
	return err
}

func releaseZXSecTLSSession(conn net.Conn, dir zx279133sec.KTLSDir) bool {
	cur := conn
	for depth := 0; cur != nil && depth < 8; depth++ {
		if w, ok := cur.(*hwSessionReleaseConn); ok {
			return w.releaseDir(dir)
		}
		if nc, ok := cur.(interface{ NetConn() net.Conn }); ok {
			if next := nc.NetConn(); next != nil && next != cur {
				cur = next
				continue
			}
		}
		if up, ok := cur.(interface{ Upstream() any }); ok {
			if next, ok := up.Upstream().(net.Conn); ok && next != nil && next != cur {
				cur = next
				continue
			}
		}
		if connType, connPtr, ok := resolveTLSConnTarget(cur); ok {
			if off := getTLSHalfOffsets(connType); off.valid {
				next := *(*net.Conn)(unsafe.Add(connPtr, off.connOff))
				runtime.KeepAlive(cur)
				if next != nil && next != cur {
					cur = next
					continue
				}
			}
		}
		break
	}
	return false
}

func getTLSHalfOffsets(t reflect.Type) tlsHalfOffsets {
	if cached, ok := tlsOffsetsCache.Load(t); ok {
		return cached.(tlsHalfOffsets)
	}
	off := probeTLSHalfOffsets(t)
	tlsOffsetsCache.Store(t, off)
	return off
}

func probeTLSHalfOffsets(t reflect.Type) (off tlsHalfOffsets) {
	if t == nil || t.Kind() != reflect.Struct {
		return off
	}
	connField, ok := t.FieldByName("conn")
	if !ok || connField.Type != netConnIfaceTyp {
		return off
	}
	versField, ok := t.FieldByName("vers")
	if !ok || versField.Type.Kind() != reflect.Uint16 {
		return off
	}
	suiteField, ok := t.FieldByName("cipherSuite")
	if !ok || suiteField.Type.Kind() != reflect.Uint16 {
		return off
	}
	hsField, ok := t.FieldByName("isHandshakeComplete")
	if !ok || hsField.Type != atomicBoolTyp {
		return off
	}
	inField, ok := t.FieldByName("in")
	if !ok || inField.Type.Kind() != reflect.Struct {
		return off
	}
	outField, ok := t.FieldByName("out")
	if !ok || outField.Type != inField.Type {
		return off
	}

	hcType := inField.Type
	muField, ok := hcType.FieldByName("Mutex")
	if !ok || muField.Type != mutexTyp {
		return off
	}
	cipherField, ok := hcType.FieldByName("cipher")
	if !ok || cipherField.Type.Kind() != reflect.Interface || cipherField.Type.NumMethod() != 0 {
		return off
	}

	off = tlsHalfOffsets{
		valid:     true,
		connOff:   connField.Offset,
		versOff:   versField.Offset,
		suiteOff:  suiteField.Offset,
		hsDoneOff: hsField.Offset,
		inOff:     inField.Offset,
		outOff:    outField.Offset,
		muOff:     muField.Offset,
		cipherOff: cipherField.Offset,
	}
	if secretField, ok := hcType.FieldByName("trafficSecret"); ok && secretField.Type == byteSliceTyp {
		off.hasTrafficSecret = true
		off.secretOff = secretField.Offset
	}
	return off
}

type ktlsOffloadStateQuery interface {
	KTLSOffloadState() (tx, rx bool)
}

type ktlsNetConnRefresher interface {
	RefreshNetConn()
}

func findKTLSOffloadState(conn net.Conn) (ktlsOffloadStateQuery, bool, bool, bool) {
	var cur any = conn
	for depth := 0; depth < 8 && cur != nil; depth++ {
		if kc, ok := cur.(ktlsOffloadStateQuery); ok {
			tx, rx := kc.KTLSOffloadState()
			return kc, tx, rx, true
		}
		u, ok := cur.(interface{ Upstream() any })
		if !ok {
			break
		}
		next := u.Upstream()
		if next == nil || next == cur {
			break
		}
		cur = next
	}
	return nil, false, false, false
}

func resolveTLSConnTarget(conn net.Conn) (reflect.Type, unsafe.Pointer, bool) {
	var cur any = conn
	for depth := 0; depth < 8 && cur != nil; depth++ {
		if v, ok := cur.(*gotls.Conn); ok {
			if v == nil {
				return nil, nil, false
			}
			return reflect.TypeOf(v).Elem(), unsafe.Pointer(v), true
		}
		if ut, ptr, ok := resolveUTLSConnTarget(cur); ok {
			return ut, ptr, true
		}
		u, ok := cur.(interface{ Upstream() any })
		if !ok {
			break
		}
		next := u.Upstream()
		if next == nil || next == cur {
			break
		}
		cur = next
	}
	return nil, nil, false
}

func upgradeZXSecTLSConn(conn net.Conn) net.Conn {
	if conn == nil {
		return conn
	}
	ktlsWrapper, ktlsTX, ktlsRX, isKTLS := findKTLSOffloadState(conn)
	if isKTLS && ktlsTX && ktlsRX {
		// Both TX and RX are offloaded to kernel SOL_TLS (BTTL SEC PD0);
		// zero PD1 session allocation needed.
		return conn
	}
	upgradeTX := !isKTLS || !ktlsTX
	upgradeRX := !isKTLS || !ktlsRX

	zxsecTLSUpgradeAttempts.Add(1)
	if !zxsecAnyHardwareActive() {
		zxsecTLSSkipDisabled.Add(1)
		return conn
	}

	connType, connPtr, ok := resolveTLSConnTarget(conn)
	if !ok {
		zxsecTLSSkipUnsupportedType.Add(1)
		return conn
	}
	off := getTLSHalfOffsets(connType)
	if !off.valid {
		zxsecTLSSkipUnsupportedType.Add(1)
		return conn
	}

	hsDone := (*atomic.Bool)(unsafe.Add(connPtr, off.hsDoneOff))
	if !hsDone.Load() {
		zxsecTLSSkipHandshakeIncomplete.Add(1)
		return conn
	}

	inPtr := unsafe.Add(connPtr, off.inOff)
	outPtr := unsafe.Add(connPtr, off.outOff)
	inMu := (*sync.Mutex)(unsafe.Add(inPtr, off.muOff))
	outMu := (*sync.Mutex)(unsafe.Add(outPtr, off.muOff))

	// Lock order MUST match crypto/tls (c.in.Lock() before c.out.Lock()) to prevent AB-BA deadlocks.
	inMu.Lock()
	outMu.Lock()
	defer func() {
		outMu.Unlock()
		inMu.Unlock()
		runtime.KeepAlive(conn)
	}()

	innerConnPtr := (*net.Conn)(unsafe.Add(connPtr, off.connOff))
	origNetConn := *innerConnPtr
	if origNetConn == nil {
		zxsecTLSSkipUnsupportedType.Add(1)
		return conn
	}
	if _, already := origNetConn.(*hwSessionReleaseConn); already {
		zxsecTLSSkipAlreadyUpgraded.Add(1)
		return conn
	}

	inCipherPtr := (*any)(unsafe.Add(inPtr, off.cipherOff))
	outCipherPtr := (*any)(unsafe.Add(outPtr, off.cipherOff))
	if (upgradeRX && *inCipherPtr == nil) || (upgradeTX && *outCipherPtr == nil) {
		zxsecTLSSkipHandshakeIncomplete.Add(1)
		return conn
	}

	vers := *(*uint16)(unsafe.Add(connPtr, off.versOff))
	suite := *(*uint16)(unsafe.Add(connPtr, off.suiteOff))

	var inSecret, outSecret []byte
	if off.hasTrafficSecret {
		inSecret = *(*[]byte)(unsafe.Add(inPtr, off.secretOff))
		outSecret = *(*[]byte)(unsafe.Add(outPtr, off.secretOff))
	}

	var (
		newOutCipher any
		txHW         any
		kindOut      halfUpgradeKind
		statusOut    halfUpgradeStatus
		newInCipher  any
		rxHW         any
		kindIn       halfUpgradeKind
		statusIn     halfUpgradeStatus
	)
	if upgradeTX {
		newOutCipher, txHW, kindOut, statusOut = buildUpgradedHalfCipher(*outCipherPtr, vers, suite, outSecret, false)
		if statusOut != halfStatusOK {
			recordHalfUpgradeSkip(statusOut, suite)
			return conn
		}
	}
	if upgradeRX {
		newInCipher, rxHW, kindIn, statusIn = buildUpgradedHalfCipher(*inCipherPtr, vers, suite, inSecret, true)
		if statusIn != halfStatusOK {
			zx279133sec.CloseCloser(txHW)
			recordHalfUpgradeSkip(statusIn, suite)
			return conn
		}
	}

	if upgradeTX {
		*outCipherPtr = newOutCipher
	}
	if upgradeRX {
		*inCipherPtr = newInCipher
	}
	relConn := &hwSessionReleaseConn{
		Conn:               origNetConn,
		txHW:               txHW,
		rxHW:               rxHW,
		connPtr:            connPtr,
		off:                off,
		installedInCipher:  newInCipher,
		installedOutCipher: newOutCipher,
	}
	if !upgradeTX {
		relConn.txReleased.Store(true)
	}
	if !upgradeRX {
		relConn.rxReleased.Store(true)
	}
	*innerConnPtr = relConn
	if isKTLS {
		if refresher, ok := ktlsWrapper.(ktlsNetConnRefresher); ok {
			refresher.RefreshNetConn()
		}
	}
	if kindOut == halfUpgradeCBC || kindIn == halfUpgradeCBC {
		zxsecTLSUpgradeOKCBC.Add(1)
	} else if kindOut == halfUpgradeChaCha20 || kindIn == halfUpgradeChaCha20 {
		zxsecTLSUpgradeOKChaCha20.Add(1)
	} else {
		zxsecTLSUpgradeOKGCM.Add(1)
	}
	return conn
}

func recordHalfUpgradeSkip(status halfUpgradeStatus, suite uint16) {
	switch status {
	case halfStatusAlreadyUpgraded:
		zxsecTLSSkipAlreadyUpgraded.Add(1)
	case halfStatusUnsupportedCipher:
		zxsecTLSSkipNonHWSuite.Add(1)
		recordZXSecNonHWSuite(suite)
	case halfStatusKeyExtractFailed:
		zxsecTLSSkipKeyExtract.Add(1)
	case halfStatusENOSPC:
		zxsecTLSSkipENOSPC.Add(1)
	}
}

type halfUpgradeKind uint8

const (
	halfUpgradeNone halfUpgradeKind = iota
	halfUpgradeGCM
	halfUpgradeCBC
	halfUpgradeChaCha20
)

type halfUpgradeStatus uint8

const (
	halfStatusOK halfUpgradeStatus = iota
	halfStatusAlreadyUpgraded
	halfStatusUnsupportedCipher
	halfStatusKeyExtractFailed
	halfStatusENOSPC
)

func isChaCha20TLSSuite(suite uint16) bool {
	switch suite {
	case 0x1303, 0xcca8, 0xcca9:
		return true
	default:
		return false
	}
}

func isKnownNonHWTLSSuite(suite uint16) bool {
	if isChaCha20TLSSuite(suite) {
		return !zx279133sec.FPGAChaCha20Available()
	}
	switch suite {
	case 0x000a, // TLS_RSA_WITH_3DES_EDE_CBC_SHA
		0xc012, // TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA
		0x0005, // TLS_RSA_WITH_RC4_128_SHA
		0xc007, // TLS_ECDHE_ECDSA_WITH_RC4_128_SHA
		0xc011: // TLS_ECDHE_RSA_WITH_RC4_128_SHA
		return true
	}
	return false
}

func buildUpgradedHalfCipher(hcCipher any, vers uint16, suite uint16, trafficSecret []byte, isRead bool) (any, any, halfUpgradeKind, halfUpgradeStatus) {
	if isKnownNonHWTLSSuite(suite) {
		return nil, nil, halfUpgradeNone, halfStatusUnsupportedCipher
	}

	rv := reflect.ValueOf(hcCipher)
	if !rv.IsValid() || rv.Kind() != reflect.Ptr || rv.IsNil() {
		return nil, nil, halfUpgradeNone, halfStatusUnsupportedCipher
	}
	elem := rv.Elem()
	if elem.Kind() != reflect.Struct {
		return nil, nil, halfUpgradeNone, halfStatusUnsupportedCipher
	}
	elemType := elem.Type()

	// Path 1: AEAD wrapper (TLS 1.3 xorNonceAEAD or TLS 1.2 prefixNonceAEAD)
	if aeadField, ok := elemType.FieldByName("aead"); ok && aeadField.Type == aeadIfaceTyp {
		origAEAD := *(*cipher.AEAD)(unsafe.Add(rv.UnsafePointer(), aeadField.Offset))
		if origAEAD == nil || origAEAD.NonceSize() != 12 || origAEAD.Overhead() != 16 {
			return nil, nil, halfUpgradeNone, halfStatusUnsupportedCipher
		}
		if _, already := origAEAD.(*trackedZXSecAEAD); already {
			return nil, nil, halfUpgradeNone, halfStatusAlreadyUpgraded
		}

		if isChaCha20TLSSuite(suite) {
			key := deriveOrExtractTLSChaCha20Key(origAEAD, vers, suite, trafficSecret)
			if len(key) == 0 {
				return nil, nil, halfUpgradeNone, halfStatusKeyExtractFailed
			}
			hwAEAD, isHW, err := allocTrackedZXSecChaCha20(key)
			clear(key)
			if err != nil || !isHW || hwAEAD == nil {
				if hwAEAD != nil {
					zx279133sec.CloseAEAD(hwAEAD)
				}
				return nil, nil, halfUpgradeNone, halfStatusENOSPC
			}
			cloned := reflect.New(elemType)
			cloned.Elem().Set(elem)
			*(*cipher.AEAD)(unsafe.Add(cloned.UnsafePointer(), aeadField.Offset)) = hwAEAD
			return cloned.Interface(), hwAEAD, halfUpgradeChaCha20, halfStatusOK
		}

		key := deriveOrExtractTLSGCMKey(origAEAD, vers, suite, trafficSecret)
		if len(key) == 0 {
			return nil, nil, halfUpgradeNone, halfStatusKeyExtractFailed
		}

		hwAEAD, isHW, err := allocTrackedZXSecAESGCM(key)
		clear(key)
		if err != nil || !isHW || hwAEAD == nil {
			if hwAEAD != nil {
				zx279133sec.CloseAEAD(hwAEAD)
			}
			return nil, nil, halfUpgradeNone, halfStatusENOSPC
		}

		cloned := reflect.New(elemType)
		cloned.Elem().Set(elem)
		*(*cipher.AEAD)(unsafe.Add(cloned.UnsafePointer(), aeadField.Offset)) = hwAEAD
		return cloned.Interface(), hwAEAD, halfUpgradeGCM, halfStatusOK
	}

	// Path 2: TLS 1.2 AES-CBC (cbcMode: BlockSize + CryptBlocks + SetIV)
	if origCBC, ok := hcCipher.(zx279133sec.CBCMode); ok {
		if _, already := origCBC.(*trackedZXSecCBC); already {
			return nil, nil, halfUpgradeNone, halfStatusAlreadyUpgraded
		}
		if origCBC.BlockSize() != aes.BlockSize {
			return nil, nil, halfUpgradeNone, halfStatusUnsupportedCipher
		}
		key, iv := extractVerifiedAESKeyAndIVFromCBC(origCBC, isRead)
		if len(key) == 0 || len(iv) != aes.BlockSize {
			clear(key)
			return nil, nil, halfUpgradeNone, halfStatusKeyExtractFailed
		}
		hwCBC, isHW, err := allocTrackedZXSecAESCBC(key, iv, isRead)
		clear(key)
		if err != nil || !isHW || hwCBC == nil {
			if hwCBC != nil {
				zx279133sec.CloseCloser(hwCBC)
			}
			return nil, nil, halfUpgradeNone, halfStatusENOSPC
		}
		return hwCBC, hwCBC, halfUpgradeCBC, halfStatusOK
	}

	return nil, nil, halfUpgradeNone, halfStatusUnsupportedCipher
}

func deriveOrExtractTLSGCMKey(origAEAD cipher.AEAD, vers uint16, suite uint16, trafficSecret []byte) []byte {
	if vers == tlsVersion13 && len(trafficSecret) > 0 {
		if key := deriveTLS13TrafficKey(suite, trafficSecret); len(key) > 0 {
			if verifyAESGCMKey(origAEAD, key) {
				return key
			}
			clear(key)
		}
	}
	return extractVerifiedAESKeyFromGCM(origAEAD)
}

func deriveTLS13TrafficKey(suite uint16, secret []byte) []byte {
	var hashFn func() hash.Hash
	var keyLen int
	switch suite {
	case tlsSuiteAES128GCMSHA256:
		hashFn = sha256.New
		keyLen = 16
	case tlsSuiteAES256GCMSHA384:
		hashFn = sha512.New384
		keyLen = 32
	case tlsSuiteChaCha20Poly1305SHA256:
		hashFn = sha256.New
		keyLen = 32
	default:
		return nil
	}
	const label = "tls13 key"
	hkdfLabel := make([]byte, 2+1+len(label)+1)
	hkdfLabel[0] = byte(keyLen >> 8)
	hkdfLabel[1] = byte(keyLen)
	hkdfLabel[2] = byte(len(label))
	copy(hkdfLabel[3:], label)
	hkdfLabel[3+len(label)] = 0

	out := make([]byte, keyLen)
	r := hkdf.Expand(hashFn, secret, hkdfLabel)
	if _, err := io.ReadFull(r, out); err != nil {
		return nil
	}
	return out
}

func extractVerifiedAESKeyFromGCM(origAEAD cipher.AEAD) []byte {
	rv := reflect.ValueOf(origAEAD)
	if !rv.IsValid() {
		return nil
	}
	return findAESKeyInValue(rv, 0, func(cand []byte) bool {
		return verifyAESGCMKey(origAEAD, cand)
	})
}

func extractVerifiedAESKeyAndIVFromCBC(origCBC zx279133sec.CBCMode, isRead bool) ([]byte, []byte) {
	rv := reflect.ValueOf(origCBC)
	if !rv.IsValid() || rv.Kind() != reflect.Ptr || rv.IsNil() {
		return nil, nil
	}
	elem := rv.Elem()
	if elem.Kind() != reflect.Struct {
		return nil, nil
	}
	iv := extractCBCIV(elem, 0)
	if len(iv) != aes.BlockSize {
		return nil, nil
	}

	cloned := reflect.New(elem.Type())
	cloned.Elem().Set(elem)
	detachCBCSliceFields(cloned)
	clonedCBC, ok := cloned.Interface().(zx279133sec.CBCMode)
	if !ok {
		return nil, nil
	}

	key := findAESKeyInValue(rv, 0, func(cand []byte) bool {
		return verifyAESCBCKey(clonedCBC, cand, isRead)
	})
	if len(key) == 0 {
		return nil, nil
	}
	return key, iv
}

func extractCBCIV(v reflect.Value, depth int) []byte {
	if depth > 2 || !v.IsValid() {
		return nil
	}
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Ptr {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil
	}
	t := v.Type()
	if f, ok := t.FieldByName("iv"); ok {
		fv := v.FieldByIndex(f.Index)
		if (fv.Kind() == reflect.Array || fv.Kind() == reflect.Slice) &&
			fv.Type().Elem().Kind() == reflect.Uint8 &&
			fv.Len() == aes.BlockSize {
			out := make([]byte, aes.BlockSize)
			for i := 0; i < aes.BlockSize; i++ {
				out[i] = byte(fv.Index(i).Uint())
			}
			return out
		}
	}
	for i := 0; i < v.NumField(); i++ {
		if iv := extractCBCIV(v.Field(i), depth+1); len(iv) == aes.BlockSize {
			return iv
		}
	}
	return nil
}

func detachCBCSliceFields(clonedPtr reflect.Value) {
	elemType := clonedPtr.Elem().Type()
	base := clonedPtr.UnsafePointer()
	for _, name := range []string{"iv", "tmp"} {
		if f, ok := elemType.FieldByName(name); ok && f.Type == byteSliceTyp {
			orig := *(*[]byte)(unsafe.Add(base, f.Offset))
			if len(orig) > 0 {
				cp := make([]byte, len(orig))
				copy(cp, orig)
				*(*[]byte)(unsafe.Add(base, f.Offset)) = cp
			}
		}
	}
}

func findAESKeyInValue(v reflect.Value, depth int, verify func([]byte) bool) []byte {
	if depth > 6 || !v.IsValid() {
		return nil
	}
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Ptr {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return nil
	}

	if key := tryExtractKeyFromBlockStruct(v, verify); len(key) > 0 {
		return key
	}

	for i := 0; i < v.NumField(); i++ {
		if key := findAESKeyInValue(v.Field(i), depth+1, verify); len(key) > 0 {
			return key
		}
	}
	return nil
}

func tryExtractKeyFromBlockStruct(v reflect.Value, verify func([]byte) bool) []byte {
	t := v.Type()

	// Layout 1 (Go 1.24+ crypto/internal/fips140/aes): struct { rounds int; enc [60]uint32; ... }
	if roundsField, ok := t.FieldByName("rounds"); ok && roundsField.Type.Kind() == reflect.Int {
		if encField, ok := t.FieldByName("enc"); ok &&
			(encField.Type.Kind() == reflect.Array || encField.Type.Kind() == reflect.Slice) &&
			encField.Type.Elem().Kind() == reflect.Uint32 {
			rounds := int(v.FieldByIndex(roundsField.Index).Int())
			keyLen := roundsToKeyLen(rounds)
			if keyLen > 0 {
				if key := testRoundZeroWords(v.FieldByIndex(encField.Index), keyLen, verify); len(key) > 0 {
					return key
				}
			}
		}
	}

	// Layout 2 (Go <=1.23 crypto/aes & gcmAsm): enc []uint32 or ks []uint32
	for _, fieldName := range []string{"enc", "ks"} {
		f, ok := t.FieldByName(fieldName)
		if !ok {
			continue
		}
		fv := v.FieldByIndex(f.Index)
		if (fv.Kind() == reflect.Slice || fv.Kind() == reflect.Array) && fv.Type().Elem().Kind() == reflect.Uint32 {
			keyLen := scheduleWordsToKeyLen(fv.Len())
			if keyLen > 0 {
				if key := testRoundZeroWords(fv, keyLen, verify); len(key) > 0 {
					return key
				}
			}
			for _, candLen := range []int{16, 32, 24} {
				if fv.Len() >= candLen/4 {
					if key := testRoundZeroWords(fv, candLen, verify); len(key) > 0 {
						return key
					}
				}
			}
		}
	}
	return nil
}

func roundsToKeyLen(rounds int) int {
	switch rounds {
	case 10:
		return 16
	case 12:
		return 24
	case 14:
		return 32
	default:
		return 0
	}
}

func scheduleWordsToKeyLen(words int) int {
	switch words {
	case 44:
		return 16
	case 52:
		return 24
	case 60:
		return 32
	default:
		return 0
	}
}

func testRoundZeroWords(wordsVal reflect.Value, keyLen int, verify func([]byte) bool) []byte {
	nk := keyLen / 4
	if wordsVal.Len() < nk {
		return nil
	}

	candLE := make([]byte, keyLen)
	candBE := make([]byte, keyLen)
	for i := 0; i < nk; i++ {
		w := uint32(wordsVal.Index(i).Uint())
		binary.LittleEndian.PutUint32(candLE[i*4:], w)
		binary.BigEndian.PutUint32(candBE[i*4:], w)
	}

	if verify(candLE) {
		clear(candBE)
		return candLE
	}
	clear(candLE)
	if verify(candBE) {
		return candBE
	}
	clear(candBE)
	return nil
}

func verifyAESGCMKey(origAEAD cipher.AEAD, key []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	blk, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	refGCM, err := cipher.NewGCM(blk)
	if err != nil {
		return false
	}
	var zeroNonce [12]byte
	var aad = [5]byte{0x17, 0x03, 0x03, 0x00, 0x10}
	ct := refGCM.Seal(nil, zeroNonce[:], nil, aad[:])
	var plain [16]byte
	_, err = origAEAD.Open(plain[:0], zeroNonce[:], ct, aad[:])
	return err == nil
}

func verifyAESCBCKey(clonedCBC zx279133sec.CBCMode, key []byte, isRead bool) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	blk, err := aes.NewCipher(key)
	if err != nil {
		return false
	}
	var zeroIV [aes.BlockSize]byte
	var in [aes.BlockSize]byte
	for i := range in {
		in[i] = byte(i + 1)
	}
	var refOut, candOut [aes.BlockSize]byte
	if isRead {
		cipher.NewCBCDecrypter(blk, zeroIV[:]).CryptBlocks(refOut[:], in[:])
	} else {
		cipher.NewCBCEncrypter(blk, zeroIV[:]).CryptBlocks(refOut[:], in[:])
	}
	clonedCBC.SetIV(zeroIV[:])
	clonedCBC.CryptBlocks(candOut[:], in[:])
	return refOut == candOut
}

// VLESS XTLS-Vision direct-splice early hardware session release wrapper.
var (
	visionOffsetsOnce   sync.Once
	visionOffsetsValid  bool
	visionDirectWrOff   uintptr
	visionDirectRdOff   uintptr
)

func probeVisionOffsets() {
	visionOffsetsOnce.Do(func() {
		t := reflect.TypeFor[vless.VisionConn]()
		dw, ok1 := t.FieldByName("directWrite")
		dr, ok2 := t.FieldByName("directRead")
		if ok1 && dw.Type == atomicBoolTyp && ok2 && dr.Type.Kind() == reflect.Bool {
			visionDirectWrOff = dw.Offset
			visionDirectRdOff = dr.Offset
			visionOffsetsValid = true
		}
	})
}

type zxsecVisionConn struct {
	*vless.VisionConn
	tlsConn    net.Conn
	txReleased atomic.Bool
	rxReleased atomic.Bool
}

// WrapVisionConn monitors a *vless.VisionConn and immediately releases the outer
// TLS TX/RX hardware SEC session slots when Vision transitions to raw TCP direct splice.
func WrapVisionConn(conn net.Conn, tlsConn net.Conn) net.Conn {
	if conn == nil || tlsConn == nil || zx279133sec.DisabledByEnv() || zxsecDisabled.Load() {
		return conn
	}
	vc, ok := conn.(*vless.VisionConn)
	if !ok || vc == nil {
		return conn
	}
	probeVisionOffsets()
	if !visionOffsetsValid {
		return conn
	}
	return &zxsecVisionConn{
		VisionConn: vc,
		tlsConn:    tlsConn,
	}
}

func (w *zxsecVisionConn) Read(p []byte) (int, error) {
	n, err := w.VisionConn.Read(p)
	if !w.rxReleased.Load() {
		dr := *(*bool)(unsafe.Add(unsafe.Pointer(w.VisionConn), visionDirectRdOff))
		runtime.KeepAlive(w.VisionConn)
		if dr && w.rxReleased.CompareAndSwap(false, true) {
			zx279133sec.ReleaseTLSSession(w.tlsConn, zx279133sec.KTLSRX)
		}
	}
	return n, err
}

func (w *zxsecVisionConn) Write(p []byte) (int, error) {
	n, err := w.VisionConn.Write(p)
	if !w.txReleased.Load() {
		dw := (*atomic.Bool)(unsafe.Add(unsafe.Pointer(w.VisionConn), visionDirectWrOff))
		isDirect := dw.Load()
		runtime.KeepAlive(w.VisionConn)
		if isDirect && w.txReleased.CompareAndSwap(false, true) {
			zx279133sec.ReleaseTLSSession(w.tlsConn, zx279133sec.KTLSTX)
		}
	}
	return n, err
}

func (w *zxsecVisionConn) Close() error {
	w.txReleased.Store(true)
	w.rxReleased.Store(true)
	zx279133sec.ReleaseTLSSession(w.tlsConn, 0)
	return w.VisionConn.Close()
}

func (w *zxsecVisionConn) Upstream() any {
	return w.VisionConn
}

func deriveOrExtractTLSChaCha20Key(origAEAD cipher.AEAD, vers uint16, suite uint16, trafficSecret []byte) []byte {
	if vers == tlsVersion13 && len(trafficSecret) > 0 {
		if key := deriveTLS13TrafficKey(suite, trafficSecret); len(key) == 32 {
			if verifyChaCha20Key(origAEAD, key) {
				return key
			}
			clear(key)
		}
	}
	return extractVerifiedChaCha20Key(origAEAD)
}

func extractVerifiedChaCha20Key(origAEAD cipher.AEAD) []byte {
	rv := reflect.ValueOf(origAEAD)
	if !rv.IsValid() {
		return nil
	}
	return findChaCha20KeyInValue(rv, 0, func(cand []byte) bool {
		return verifyChaCha20Key(origAEAD, cand)
	})
}

func findChaCha20KeyInValue(v reflect.Value, depth int, verify func([]byte) bool) []byte {
	if depth > 6 || !v.IsValid() {
		return nil
	}
	for v.Kind() == reflect.Interface || v.Kind() == reflect.Ptr {
		if v.IsNil() {
			return nil
		}
		v = v.Elem()
	}
	switch v.Kind() {
	case reflect.Array:
		if v.Len() == 32 && v.Type().Elem().Kind() == reflect.Uint8 {
			cand := make([]byte, 32)
			for i := 0; i < 32; i++ {
				cand[i] = byte(v.Index(i).Uint())
			}
			if verify(cand) {
				return cand
			}
			clear(cand)
		} else if v.Len() == 8 && v.Type().Elem().Kind() == reflect.Uint32 {
			if key := testRoundZeroWords(v, 32, verify); len(key) == 32 {
				return key
			}
		}
	case reflect.Slice:
		if v.Len() == 32 && v.Type().Elem().Kind() == reflect.Uint8 {
			cand := make([]byte, 32)
			for i := 0; i < 32; i++ {
				cand[i] = byte(v.Index(i).Uint())
			}
			if verify(cand) {
				return cand
			}
			clear(cand)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if key := findChaCha20KeyInValue(v.Field(i), depth+1, verify); len(key) == 32 {
				return key
			}
		}
	}
	return nil
}

func verifyChaCha20Key(origAEAD cipher.AEAD, key []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	ref, err := chacha20poly1305.New(key)
	if err != nil {
		return false
	}
	var zeroNonce [12]byte
	var aad = [5]byte{0x17, 0x03, 0x03, 0x00, 0x10}
	ct := ref.Seal(nil, zeroNonce[:], nil, aad[:])
	var plain [16]byte
	_, err = origAEAD.Open(plain[:0], zeroNonce[:], ct, aad[:])
	return err == nil
}
