// SPDX-License-Identifier: MIT
package zxsec

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"net"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	shadowsocks "github.com/sagernet/sing-shadowsocks2"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/crypto/chacha20poly1305"

	"zte/zx279133sec"
)

type zxsecTelemetry struct {
	ActiveSessions  int64  `json:"active_sessions"`
	TotalAllocated  uint64 `json:"total_allocated"`
	TotalReleased   uint64 `json:"total_released"`
	ENOSPCFallbacks uint64 `json:"enospc_fallbacks"`
	AllocAESGCM     uint64 `json:"alloc_aes_gcm"`
	AllocAESCCM     uint64 `json:"alloc_aes_ccm"`
	AllocAESCTR     uint64 `json:"alloc_aes_ctr"`
	AllocAESCBC     uint64 `json:"alloc_aes_cbc"`
	AllocHMAC       uint64 `json:"alloc_hmac"`
	AllocChaCha20   uint64 `json:"alloc_chacha20"`
}

type zxsecTLSTelemetry struct {
	UpgradeAttempts         uint64            `json:"upgrade_attempts"`
	UpgradeOKGCM            uint64            `json:"upgrade_ok_gcm"`
	UpgradeOKCBC            uint64            `json:"upgrade_ok_cbc"`
	UpgradeOKChaCha20       uint64            `json:"upgrade_ok_chacha20"`
	KTLSTXUpgraded          uint64            `json:"ktls_tx_upgraded"`
	KTLSRXUpgraded          uint64            `json:"ktls_rx_upgraded"`
	KTLSFallbackPD1         uint64            `json:"ktls_fallback_pd1"`
	SkipDisabled            uint64            `json:"skip_disabled"`
	SkipUnsupportedType     uint64            `json:"skip_unsupported_type"`
	SkipHandshakeIncomplete uint64            `json:"skip_handshake_incomplete"`
	SkipAlreadyUpgraded     uint64            `json:"skip_already_upgraded"`
	SkipNonHWSuite          uint64            `json:"skip_non_hw_suite"`
	SkipKeyExtract          uint64            `json:"skip_key_extract"`
	SkipENOSPC              uint64            `json:"skip_enospc"`
	KeyUpdateReupgrades     uint64            `json:"key_update_reupgrades"`
	KeyUpdateFailures       uint64            `json:"key_update_failures"`
	VisionDirectTXReleases  uint64            `json:"vision_direct_tx_releases"`
	VisionDirectRXReleases  uint64            `json:"vision_direct_rx_releases"`
	NonHWSuites             map[string]uint64 `json:"non_hw_suites,omitempty"`
}

type zxsecDeviceSnapshot struct {
	Path        string   `json:"path"`
	ABIVersion  uint32   `json:"abi_version"`
	QueueID     uint32   `json:"queue_id"`
	QueueMode   string   `json:"queue_mode"`
	ArenaKiB    uint32   `json:"arena_kib"`
	SlotKiB     uint32   `json:"slot_kib"`
	Slots       uint32   `json:"slots"`
	MaxSessions uint32   `json:"max_sessions"`
	MinHWBytes  int      `json:"min_hw_bytes"`
	AlgMaskHex  string   `json:"alg_mask"`
	Algorithms  []string `json:"algorithms"`
}

type zxsecFullTelemetry struct {
	Enabled              bool                          `json:"enabled"`
	DisabledByEnv        bool                          `json:"disabled_by_env"`
	AESPriorityPreferred bool                          `json:"aes_priority_preferred"`
	KTLSAvailable        bool                          `json:"ktls_available"`
	Device               *zxsecDeviceSnapshot          `json:"device,omitempty"`
	Sessions             zxsecTelemetry                `json:"sessions"`
	TLS                  zxsecTLSTelemetry             `json:"tls"`
	DirectOffload        DirectOffloadTelemetry        `json:"direct_offload"`
	Dataplane            zx279133sec.TelemetrySnapshot `json:"dataplane"`
	Memory               zxsecMemoryTelemetry            `json:"memory"`
	FPGA                 zx279133sec.FPGATelemetrySnapshot `json:"fpga"`
}

var (
	zxsecActiveSessions  atomic.Int64
	zxsecTotalAllocated  atomic.Uint64
	zxsecTotalReleased   atomic.Uint64
	zxsecENOSPCFallbacks atomic.Uint64
	zxsecAllocAESGCM     atomic.Uint64
	zxsecAllocAESCCM     atomic.Uint64
	zxsecAllocAESCTR     atomic.Uint64
	zxsecAllocAESCBC     atomic.Uint64
	zxsecAllocHMAC       atomic.Uint64
	zxsecAllocChaCha20   atomic.Uint64

	zxsecTLSUpgradeAttempts         atomic.Uint64
	zxsecTLSUpgradeOKGCM            atomic.Uint64
	zxsecTLSUpgradeOKCBC            atomic.Uint64
	zxsecTLSUpgradeOKChaCha20       atomic.Uint64
	zxsecTLSKTLSTXUpgraded          atomic.Uint64
	zxsecTLSKTLSRXUpgraded          atomic.Uint64
	zxsecTLSKTLSFallbackPD1         atomic.Uint64
	zxsecTLSSkipDisabled            atomic.Uint64
	zxsecTLSSkipUnsupportedType     atomic.Uint64
	zxsecTLSSkipHandshakeIncomplete atomic.Uint64
	zxsecTLSSkipAlreadyUpgraded     atomic.Uint64
	zxsecTLSSkipNonHWSuite          atomic.Uint64
	zxsecTLSSkipKeyExtract          atomic.Uint64
	zxsecTLSSkipENOSPC              atomic.Uint64
	zxsecTLSKeyUpdateReupgrades     atomic.Uint64
	zxsecTLSKeyUpdateFailures       atomic.Uint64
	zxsecTLSVisionDirectTXReleases  atomic.Uint64
	zxsecTLSVisionDirectRXReleases  atomic.Uint64

	zxsecNonHWSuiteMu     sync.Mutex
	zxsecNonHWSuiteCounts map[uint16]uint64
)

// RecordKTLSUpgrade increments telemetry counters when a TLS 1.3 AES-GCM connection
// successfully offloads TX and/or RX to Linux SOL_TLS (BTTL SEC PD0).
func RecordKTLSUpgrade(tx, rx bool) {
	if tx {
		zxsecTLSKTLSTXUpgraded.Add(1)
	}
	if rx {
		zxsecTLSKTLSRXUpgraded.Add(1)
	}
}

// RecordKTLSFallback increments telemetry when a kTLS candidate connection seamlessly
// falls back to userspace TLS + zxsec PD1 (e.g. TLS 1.2, ChaCha20, or ULP unsupported).
func RecordKTLSFallback() {
	zxsecTLSKTLSFallbackPD1.Add(1)
}

func tlsCipherSuiteLabel(suite uint16) string {
	switch suite {
	case 0x1301:
		return "TLS_AES_128_GCM_SHA256"
	case 0x1302:
		return "TLS_AES_256_GCM_SHA384"
	case 0x1303:
		return "TLS_CHACHA20_POLY1305_SHA256"
	case 0xcca8:
		return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
	case 0xcca9:
		return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
	case 0xc02f:
		return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	case 0xc030:
		return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	case 0xc02b:
		return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	case 0xc02c:
		return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
	case 0x009c:
		return "TLS_RSA_WITH_AES_128_GCM_SHA256"
	case 0x009d:
		return "TLS_RSA_WITH_AES_256_GCM_SHA384"
	default:
		return fmt.Sprintf("0x%04x", suite)
	}
}

func recordZXSecNonHWSuite(suite uint16) {
	zxsecNonHWSuiteMu.Lock()
	if zxsecNonHWSuiteCounts == nil {
		zxsecNonHWSuiteCounts = make(map[uint16]uint64, 4)
	}
	zxsecNonHWSuiteCounts[suite]++
	zxsecNonHWSuiteMu.Unlock()
}

func currentZXSecStats() zxsecTelemetry {
	return zxsecTelemetry{
		ActiveSessions:  zxsecActiveSessions.Load(),
		TotalAllocated:  zxsecTotalAllocated.Load(),
		TotalReleased:   zxsecTotalReleased.Load(),
		ENOSPCFallbacks: zxsecENOSPCFallbacks.Load(),
		AllocAESGCM:     zxsecAllocAESGCM.Load(),
		AllocAESCCM:     zxsecAllocAESCCM.Load(),
		AllocAESCTR:     zxsecAllocAESCTR.Load(),
		AllocAESCBC:     zxsecAllocAESCBC.Load(),
		AllocHMAC:       zxsecAllocHMAC.Load(),
		AllocChaCha20:   zxsecAllocChaCha20.Load(),
	}
}

func currentZXSecTLSStats() zxsecTLSTelemetry {
	st := zxsecTLSTelemetry{
		UpgradeAttempts:         zxsecTLSUpgradeAttempts.Load(),
		UpgradeOKGCM:            zxsecTLSUpgradeOKGCM.Load(),
		UpgradeOKCBC:            zxsecTLSUpgradeOKCBC.Load(),
		UpgradeOKChaCha20:       zxsecTLSUpgradeOKChaCha20.Load(),
		KTLSTXUpgraded:          zxsecTLSKTLSTXUpgraded.Load(),
		KTLSRXUpgraded:          zxsecTLSKTLSRXUpgraded.Load(),
		KTLSFallbackPD1:         zxsecTLSKTLSFallbackPD1.Load(),
		SkipDisabled:            zxsecTLSSkipDisabled.Load(),
		SkipUnsupportedType:     zxsecTLSSkipUnsupportedType.Load(),
		SkipHandshakeIncomplete: zxsecTLSSkipHandshakeIncomplete.Load(),
		SkipAlreadyUpgraded:     zxsecTLSSkipAlreadyUpgraded.Load(),
		SkipNonHWSuite:          zxsecTLSSkipNonHWSuite.Load(),
		SkipKeyExtract:          zxsecTLSSkipKeyExtract.Load(),
		SkipENOSPC:              zxsecTLSSkipENOSPC.Load(),
		KeyUpdateReupgrades:     zxsecTLSKeyUpdateReupgrades.Load(),
		KeyUpdateFailures:       zxsecTLSKeyUpdateFailures.Load(),
		VisionDirectTXReleases:  zxsecTLSVisionDirectTXReleases.Load(),
		VisionDirectRXReleases:  zxsecTLSVisionDirectRXReleases.Load(),
	}
	zxsecNonHWSuiteMu.Lock()
	if len(zxsecNonHWSuiteCounts) > 0 {
		st.NonHWSuites = make(map[string]uint64, len(zxsecNonHWSuiteCounts))
		for suite, cnt := range zxsecNonHWSuiteCounts {
			st.NonHWSuites[tlsCipherSuiteLabel(suite)] = cnt
		}
	}
	zxsecNonHWSuiteMu.Unlock()
	return st
}

// resetZXSecCounters zeroes cumulative telemetry counters without touching
// the live ActiveSessions gauge (safe for runtime POST /zxsec/reset).
func resetZXSecCounters() {
	zxsecTotalAllocated.Store(0)
	zxsecTotalReleased.Store(0)
	zxsecENOSPCFallbacks.Store(0)
	zxsecAllocAESGCM.Store(0)
	zxsecAllocAESCCM.Store(0)
	zxsecAllocAESCTR.Store(0)
	zxsecAllocAESCBC.Store(0)
	zxsecAllocHMAC.Store(0)
	zxsecAllocChaCha20.Store(0)

	zxsecTLSUpgradeAttempts.Store(0)
	zxsecTLSUpgradeOKGCM.Store(0)
	zxsecTLSUpgradeOKCBC.Store(0)
	zxsecTLSUpgradeOKChaCha20.Store(0)
	zxsecTLSKTLSTXUpgraded.Store(0)
	zxsecTLSKTLSRXUpgraded.Store(0)
	zxsecTLSKTLSFallbackPD1.Store(0)
	zxsecTLSSkipDisabled.Store(0)
	zxsecTLSSkipUnsupportedType.Store(0)
	zxsecTLSSkipHandshakeIncomplete.Store(0)
	zxsecTLSSkipAlreadyUpgraded.Store(0)
	zxsecTLSSkipNonHWSuite.Store(0)
	zxsecTLSSkipKeyExtract.Store(0)
	zxsecTLSSkipENOSPC.Store(0)
	zxsecTLSKeyUpdateReupgrades.Store(0)
	zxsecTLSKeyUpdateFailures.Store(0)
	zxsecTLSVisionDirectTXReleases.Store(0)
	zxsecTLSVisionDirectRXReleases.Store(0)

	zxsecNonHWSuiteMu.Lock()
	zxsecNonHWSuiteCounts = nil
	zxsecNonHWSuiteMu.Unlock()

	resetZXSecDirectOffloadCounters()
	zx279133sec.ResetTelemetry()
}

// resetZXSecStats resets all counters including ActiveSessions (for unit tests).
func resetZXSecStats() {
	zxsecActiveSessions.Store(0)
	resetZXSecCounters()
}

func buildZXSecFullTelemetry() any {
	backend := zxsecGetBackend()
	disabledEnv := zx279133sec.DisabledByEnv()
	fpgaSnap := zx279133sec.SnapshotFPGATelemetry()
	enabled := (!disabledEnv && !zxsecDisabled.Load() && backend != nil) || fpgaSnap.Available

	snap := zxsecFullTelemetry{
		Enabled:              enabled,
		DisabledByEnv:        disabledEnv,
		AESPriorityPreferred: zxsecHardwareAESPreferred(),
		KTLSAvailable:        zx279133sec.ProbeKTLSAvailable(),
		Sessions:             currentZXSecStats(),
		TLS:                  currentZXSecTLSStats(),
		DirectOffload:        currentZXSecDirectOffloadStats(),
		Dataplane:            zx279133sec.SnapshotTelemetry(),
		Memory:               currentZXSecMemoryStats(),
		FPGA:                 fpgaSnap,
	}
	if backend != nil {
		info := backend.Info()
		queueMode := fmt.Sprintf("PD%d (dedicated)", info.QueueID)
		if info.QueueID == 0 {
			queueMode = "PD0 (1Q-Mux)"
		} else if qids := zx279133sec.DefaultPoolQueueIDs(); len(qids) > 1 {
			var qb strings.Builder
			for idx, qid := range qids {
				if idx > 0 {
					qb.WriteByte('+')
				}
				qb.WriteString(fmt.Sprintf("PD%d", qid))
			}
			qb.WriteString(" (dedicated)")
			queueMode = qb.String()
		}
		var slots uint32
		if info.SlotSize > 0 {
			slots = info.ArenaSize / info.SlotSize
		}
		snap.Device = &zxsecDeviceSnapshot{
			Path:        zx279133sec.DevPath,
			ABIVersion:  info.ABIVersion,
			QueueID:     info.QueueID,
			QueueMode:   queueMode,
			ArenaKiB:    info.ArenaSize / 1024,
			SlotKiB:     info.SlotSize / 1024,
			Slots:       slots,
			MaxSessions: info.MaxSessions,
			MinHWBytes:  zx279133sec.RecommendedMinHWBytes(info.QueueID, 0),
			AlgMaskHex:  fmt.Sprintf("0x%x", info.AlgMask),
			Algorithms:  zx279133sec.SupportedAlgNames(info.AlgMask),
		}
	}
	return snap
}

type trackedZXSecAEAD struct {
	cipher.AEAD
	alg    uint32
	closed atomic.Bool
}

type trackedZXSecStream struct {
	cipher.Stream
	alg    uint32
	closed atomic.Bool
}

type trackedZXSecCBC struct {
	zx279133sec.CBCMode
	alg    uint32
	ivMu   sync.Mutex
	closed atomic.Bool
}

type trackedZXSecHash struct {
	hash.Hash
	alg    uint32
	closed atomic.Bool
}

func zxsecAlgForKey(key []byte) (uint32, error) {
	alg, ok := zx279133sec.AlgForAESGCMKey(len(key))
	if !ok {
		return 0, aes.KeySizeError(len(key))
	}
	return alg, nil
}

func newSoftwareAESGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func isZXSecBusyErr(err error) bool {
	return errors.Is(err, syscall.ENOSPC) || errors.Is(err, syscall.EBUSY)
}

func wrapTrackedHWAEAD(rawAEAD cipher.AEAD, alg uint32, isChaCha bool) *trackedZXSecAEAD {
	t := &trackedZXSecAEAD{
		AEAD: rawAEAD,
		alg:  alg,
	}
	zxsecActiveSessions.Add(1)
	zxsecTotalAllocated.Add(1)
	if isChaCha {
		zxsecAllocChaCha20.Add(1)
	} else {
		zxsecAllocAESGCM.Add(1)
	}
	runtime.SetFinalizer(t, (*trackedZXSecAEAD).finalize)
	return t
}

func allocTrackedZXSecChaCha20(key []byte) (cipher.AEAD, bool, error) {
	soft, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, false, err
	}
	if !zxsecAnyHardwareActive() || !zx279133sec.FPGAChaCha20Available() {
		return soft, false, nil
	}
	rawFPGA, gotFPGA, fErr := zx279133sec.NewFPGAChaCha20Poly1305(key, soft)
	if fErr != nil || !gotFPGA || rawFPGA == nil {
		return soft, false, nil
	}
	return wrapTrackedHWAEAD(rawFPGA, 0xff02, true), true, nil
}

func newTrackedZXSecChaCha20(key []byte) (cipher.AEAD, error) {
	a, _, err := allocTrackedZXSecChaCha20(key)
	return a, err
}

var zxsecAESStripeSeq atomic.Uint64

func allocTrackedZXSecAESGCM(key []byte) (aead cipher.AEAD, isHW bool, err error) {
	alg, err := zxsecAlgForKey(key)
	if err != nil {
		return nil, false, err
	}
	if !zxsecAnyHardwareActive() {
		sw, swErr := newSoftwareAESGCM(key)
		return sw, false, swErr
	}

	canFPGA := (len(key) == 16 || len(key) == 32) && zx279133sec.FPGAAvailable()
	backend := zxsecGetBackend()
	if zx279133sec.DisabledByEnv() || zxsecDisabled.Load() {
		backend = nil
	}

	secQueues := len(zx279133sec.DefaultPoolQueueIDs())
	if secQueues < 1 {
		secQueues = 1
	}
	pairSeq := (zxsecAESStripeSeq.Add(1) - 1) >> 1
	stripeFPGA := canFPGA && (zx279133sec.PreferFPGAForAES() ||
		(backend != nil && (pairSeq%uint64(secQueues+1)) == uint64(secQueues)))
	if stripeFPGA {
		if fpgaRaw, gotFPGA, fErr := zx279133sec.NewFPGAAESGCM(key, nil); fErr == nil && gotFPGA && fpgaRaw != nil {
			return wrapTrackedHWAEAD(fpgaRaw, alg, false), true, nil
		}
	}

	if backend != nil {
		rawAEAD, gotHW, hwErr := backend.NewAESGCM(alg, key)
		if hwErr == nil && gotHW && rawAEAD != nil {
			return wrapTrackedHWAEAD(rawAEAD, alg, false), true, nil
		}
		// Overflow onto Artix-7 FPGA when BTTL SEC is full or unavailable;
		// count ENOSPC fallback only if neither HW engine can host the session.
		if canFPGA {
			if fpgaRaw, gotFPGA, fErr := zx279133sec.NewFPGAAESGCM(key, nil); fErr == nil && gotFPGA && fpgaRaw != nil {
				return wrapTrackedHWAEAD(fpgaRaw, alg, false), true, nil
			}
		}
		if isZXSecBusyErr(hwErr) {
			zxsecENOSPCFallbacks.Add(1)
		}
		if rawAEAD != nil {
			return rawAEAD, false, nil
		}
		sw, swErr := newSoftwareAESGCM(key)
		return sw, false, swErr
	}

	if canFPGA {
		if fpgaRaw, gotFPGA, fErr := zx279133sec.NewFPGAAESGCM(key, nil); fErr == nil && gotFPGA && fpgaRaw != nil {
			return wrapTrackedHWAEAD(fpgaRaw, alg, false), true, nil
		}
	}
	sw, swErr := newSoftwareAESGCM(key)
	return sw, false, swErr
}

func newTrackedZXSecAESGCM(key []byte) (cipher.AEAD, error) {
	aead, _, err := allocTrackedZXSecAESGCM(key)
	return aead, err
}

func allocTrackedZXSecAESCCM(key []byte, tagSize int) (cipher.AEAD, bool, error) {
	if len(key) != 16 {
		return nil, false, aes.KeySizeError(len(key))
	}
	if zx279133sec.DisabledByEnv() || zxsecDisabled.Load() {
		sw, err := zx279133sec.NewSoftwareAESCCM(key, tagSize)
		return sw, false, err
	}
	backend := zxsecGetBackend()
	if backend == nil {
		sw, err := zx279133sec.NewSoftwareAESCCM(key, tagSize)
		return sw, false, err
	}
	rawAEAD, gotHW, hwErr := backend.NewAESCCM(key, tagSize)
	if hwErr != nil || !gotHW || rawAEAD == nil {
		if isZXSecBusyErr(hwErr) {
			zxsecENOSPCFallbacks.Add(1)
		}
		if rawAEAD != nil {
			return rawAEAD, false, nil
		}
		sw, err := zx279133sec.NewSoftwareAESCCM(key, tagSize)
		return sw, false, err
	}
	t := &trackedZXSecAEAD{
		AEAD: rawAEAD,
		alg:  zx279133sec.AlgAES128CCM,
	}
	zxsecActiveSessions.Add(1)
	zxsecTotalAllocated.Add(1)
	zxsecAllocAESCCM.Add(1)
	runtime.SetFinalizer(t, (*trackedZXSecAEAD).finalize)
	return t, true, nil
}

func newTrackedZXSecAESCCM(key []byte, tagSize int) (cipher.AEAD, error) {
	aead, _, err := allocTrackedZXSecAESCCM(key, tagSize)
	return aead, err
}

func allocTrackedZXSecAESCTR(key, iv []byte) (cipher.Stream, bool, error) {
	alg, ok := zx279133sec.AlgForAESCTRKey(len(key))
	if !ok {
		return nil, false, aes.KeySizeError(len(key))
	}
	if len(iv) != aes.BlockSize {
		return nil, false, errors.New("zxsec: aes-ctr IV length must equal block size (16)")
	}
	fallback := func() (cipher.Stream, bool, error) {
		blk, bErr := aes.NewCipher(key)
		if bErr != nil {
			return nil, false, bErr
		}
		return cipher.NewCTR(blk, iv), false, nil
	}
	if zx279133sec.DisabledByEnv() || zxsecDisabled.Load() {
		return fallback()
	}
	backend := zxsecGetBackend()
	if backend == nil {
		return fallback()
	}
	rawStream, gotHW, hwErr := backend.NewAESCTR(alg, key, iv)
	if hwErr != nil || !gotHW || rawStream == nil {
		if isZXSecBusyErr(hwErr) {
			zxsecENOSPCFallbacks.Add(1)
		}
		if rawStream != nil {
			return rawStream, false, nil
		}
		return fallback()
	}
	t := &trackedZXSecStream{
		Stream: rawStream,
		alg:    alg,
	}
	zxsecActiveSessions.Add(1)
	zxsecTotalAllocated.Add(1)
	zxsecAllocAESCTR.Add(1)
	runtime.SetFinalizer(t, (*trackedZXSecStream).finalize)
	return t, true, nil
}

func newTrackedZXSecAESCTR(key, iv []byte) (cipher.Stream, error) {
	s, _, err := allocTrackedZXSecAESCTR(key, iv)
	return s, err
}

func allocTrackedZXSecAESCBC(key, iv []byte, decrypt bool) (zx279133sec.CBCMode, bool, error) {
	alg, ok := zx279133sec.AlgForAESCBCKey(len(key))
	if !ok {
		return nil, false, aes.KeySizeError(len(key))
	}
	if len(iv) != aes.BlockSize {
		return nil, false, errors.New("zxsec: aes-cbc IV length must equal block size (16)")
	}
	fallback := func() (zx279133sec.CBCMode, bool, error) {
		if decrypt {
			sw, swErr := zx279133sec.NewSoftwareAESCBCDecrypter(key, iv)
			return sw, false, swErr
		}
		sw, swErr := zx279133sec.NewSoftwareAESCBCEncrypter(key, iv)
		return sw, false, swErr
	}
	if zx279133sec.DisabledByEnv() || zxsecDisabled.Load() {
		return fallback()
	}
	backend := zxsecGetBackend()
	if backend == nil {
		return fallback()
	}
	rawCBC, gotHW, hwErr := backend.NewAESCBC(alg, key, iv, decrypt)
	if hwErr != nil || !gotHW || rawCBC == nil {
		if isZXSecBusyErr(hwErr) {
			zxsecENOSPCFallbacks.Add(1)
		}
		if rawCBC != nil {
			return rawCBC, false, nil
		}
		return fallback()
	}
	t := &trackedZXSecCBC{
		CBCMode: rawCBC,
		alg:     alg,
	}
	zxsecActiveSessions.Add(1)
	zxsecTotalAllocated.Add(1)
	zxsecAllocAESCBC.Add(1)
	runtime.SetFinalizer(t, (*trackedZXSecCBC).finalize)
	return t, true, nil
}

func newTrackedZXSecAESCBC(key, iv []byte, decrypt bool) (zx279133sec.CBCMode, error) {
	m, _, err := allocTrackedZXSecAESCBC(key, iv, decrypt)
	return m, err
}

func allocTrackedZXSecHMACSHA256(key []byte) (hash.Hash, bool, error) {
	if zx279133sec.DisabledByEnv() || zxsecDisabled.Load() {
		return hmac.New(sha256.New, key), false, nil
	}
	backend := zxsecGetBackend()
	if backend == nil {
		return hmac.New(sha256.New, key), false, nil
	}
	rawH, gotHW, hwErr := backend.NewHMACSHA256(key)
	if hwErr != nil || !gotHW || rawH == nil {
		if isZXSecBusyErr(hwErr) {
			zxsecENOSPCFallbacks.Add(1)
		}
		if rawH != nil {
			return rawH, false, nil
		}
		return hmac.New(sha256.New, key), false, nil
	}
	t := &trackedZXSecHash{
		Hash: rawH,
		alg:  zx279133sec.AlgHMACSHA256,
	}
	zxsecActiveSessions.Add(1)
	zxsecTotalAllocated.Add(1)
	zxsecAllocHMAC.Add(1)
	runtime.SetFinalizer(t, (*trackedZXSecHash).finalize)
	return t, true, nil
}

func newTrackedZXSecHMACSHA256(key []byte) (hash.Hash, error) {
	h, _, err := allocTrackedZXSecHMACSHA256(key)
	return h, err
}

func (t *trackedZXSecAEAD) finalize() {
	_ = t.Close()
}

func (t *trackedZXSecAEAD) UnwrapAEAD() cipher.AEAD {
	if t == nil {
		return nil
	}
	return t.AEAD
}

func (t *trackedZXSecAEAD) Close() error {
	if t == nil || !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(t, nil)
	zxsecActiveSessions.Add(-1)
	zxsecTotalReleased.Add(1)
	zx279133sec.CloseAEAD(t.AEAD)
	return nil
}

func (t *trackedZXSecAEAD) SealArenaBatch(items []zx279133sec.AEADBatchItem) error {
	if t == nil || t.AEAD == nil {
		return zx279133sec.ErrInvalidArg
	}
	return zx279133sec.SealArenaBatch(t.AEAD, items)
}

func (t *trackedZXSecAEAD) OpenArenaBatch(items []zx279133sec.AEADBatchItem) error {
	if t == nil || t.AEAD == nil {
		return zx279133sec.ErrInvalidArg
	}
	return zx279133sec.OpenArenaBatch(t.AEAD, items)
}

func (t *trackedZXSecStream) finalize() {
	_ = t.Close()
}

func (t *trackedZXSecStream) Close() error {
	if t == nil || !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(t, nil)
	zxsecActiveSessions.Add(-1)
	zxsecTotalReleased.Add(1)
	zx279133sec.CloseStream(t.Stream)
	return nil
}

func (t *trackedZXSecCBC) CryptWithIV(dst, src, iv []byte) {
	if st, ok := t.CBCMode.(zx279133sec.StatelessCBC); ok {
		st.CryptWithIV(dst, src, iv)
		return
	}
	t.ivMu.Lock()
	t.CBCMode.SetIV(iv)
	t.CBCMode.CryptBlocks(dst, src)
	t.ivMu.Unlock()
}

func (t *trackedZXSecCBC) finalize() {
	_ = t.Close()
}

func (t *trackedZXSecCBC) Close() error {
	if t == nil || !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(t, nil)
	zxsecActiveSessions.Add(-1)
	zxsecTotalReleased.Add(1)
	zx279133sec.CloseBlockMode(t.CBCMode)
	return nil
}

func (t *trackedZXSecHash) finalize() {
	_ = t.Close()
}

func (t *trackedZXSecHash) Close() error {
	if t == nil || !t.closed.CompareAndSwap(false, true) {
		return nil
	}
	runtime.SetFinalizer(t, nil)
	zxsecActiveSessions.Add(-1)
	zxsecTotalReleased.Add(1)
	zx279133sec.CloseCloser(t.Hash)
	return nil
}

type zxsecConnAEADTracker struct {
	mu     sync.Mutex
	closed bool
	aeads  []cipher.AEAD
}

func (tr *zxsecConnAEADTracker) newAEAD(key []byte) (cipher.AEAD, error) {
	tr.mu.Lock()
	if tr.closed {
		tr.mu.Unlock()
		return newSoftwareAESGCM(key)
	}
	tr.mu.Unlock()

	aead, isHW, err := allocTrackedZXSecAESGCM(key)
	if err != nil || !isHW {
		return aead, err
	}

	tr.mu.Lock()
	if tr.closed {
		tr.mu.Unlock()
		zx279133sec.CloseAEAD(aead)
		return newSoftwareAESGCM(key)
	}
	tr.aeads = append(tr.aeads, aead)
	tr.mu.Unlock()
	return aead, nil
}

func (tr *zxsecConnAEADTracker) newChaCha20AEAD(key []byte) (cipher.AEAD, error) {
	tr.mu.Lock()
	if tr.closed {
		tr.mu.Unlock()
		return chacha20poly1305.New(key)
	}
	tr.mu.Unlock()

	aead, isHW, err := allocTrackedZXSecChaCha20(key)
	if err != nil || !isHW {
		return aead, err
	}

	tr.mu.Lock()
	if tr.closed {
		tr.mu.Unlock()
		zx279133sec.CloseAEAD(aead)
		return chacha20poly1305.New(key)
	}
	tr.aeads = append(tr.aeads, aead)
	tr.mu.Unlock()
	return aead, nil
}

func (tr *zxsecConnAEADTracker) closeAll() {
	if tr == nil {
		return
	}
	tr.mu.Lock()
	if tr.closed {
		tr.mu.Unlock()
		return
	}
	tr.closed = true
	list := tr.aeads
	tr.aeads = nil
	tr.mu.Unlock()

	for _, a := range list {
		zx279133sec.CloseAEAD(a)
	}
}

type zxsecTrackedConn struct {
	N.ExtendedConn
	raw      net.Conn
	tracker  *zxsecConnAEADTracker
	aeads    []cipher.AEAD
	released atomic.Bool
}

func WrapConnWithAEADs(conn net.Conn, aeads ...cipher.AEAD) net.Conn {
	if conn == nil || len(aeads) == 0 {
		return conn
	}
	hasClosable := false
	for _, a := range aeads {
		if a != nil {
			hasClosable = true
			break
		}
	}
	if !hasClosable {
		return conn
	}
	copied := make([]cipher.AEAD, len(aeads))
	copy(copied, aeads)
	return &zxsecTrackedConn{
		ExtendedConn: bufio.NewExtendedConn(conn),
		raw:          conn,
		aeads:        copied,
	}
}

func (c *zxsecTrackedConn) Upstream() any {
	return c.raw
}

func (c *zxsecTrackedConn) NetConn() net.Conn {
	return c.raw
}

func (c *zxsecTrackedConn) ReaderReplaceable() bool {
	return true
}

func (c *zxsecTrackedConn) WriterReplaceable() bool {
	return true
}

func (c *zxsecTrackedConn) NeedHandshakeForRead() bool {
	return N.NeedHandshakeForRead(c.raw)
}

func (c *zxsecTrackedConn) NeedHandshakeForWrite() bool {
	return N.NeedHandshakeForWrite(c.raw)
}

func (c *zxsecTrackedConn) Close() error {
	var err error
	if c.raw != nil {
		err = c.raw.Close()
	}
	if c.released.CompareAndSwap(false, true) {
		if c.tracker != nil {
			c.tracker.closeAll()
		}
		for _, a := range c.aeads {
			zx279133sec.CloseAEAD(a)
		}
		c.aeads = nil
	}
	return err
}

type ssAEADConstructorFunc = func(key []byte) (cipher.AEAD, error)

var _ shadowsocks.Method = (*zxsecSSMethod)(nil)

type zxsecSSMethod struct {
	shadowsocks.Method
	elemType        reflect.Type
	ctorFieldOffset uintptr
	isChaCha        bool
}

var ssCtorType = reflect.TypeOf((ssAEADConstructorFunc)(nil))

func classifySSHardwareCipher(cipherName string) (supported bool, isChaCha bool) {
	switch strings.ToLower(strings.TrimSpace(cipherName)) {
	case "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm":
		return true, false
	case "chacha20-ietf-poly1305", "chacha20-poly1305",
		"2022-blake3-chacha20-poly1305":
		return zx279133sec.FPGAChaCha20Available(), true
	default:
		return false, false
	}
}

func isSupportedSSHardwareCipher(cipherName string) bool {
	ok, _ := classifySSHardwareCipher(cipherName)
	return ok
}

func wrapZXSecSSMethod(cipherName string, _ string, _ func() time.Time, fallback any) any {
	if !zxsecAnyHardwareActive() {
		return fallback
	}
	okCipher, isChaCha := classifySSHardwareCipher(cipherName)
	if !okCipher {
		return fallback
	}
	baseMethod, ok := fallback.(shadowsocks.Method)
	if !ok || baseMethod == nil {
		return fallback
	}

	rv := reflect.ValueOf(baseMethod)
	if rv.Kind() != reflect.Ptr || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return fallback
	}
	elemType := rv.Elem().Type()
	ctorField, found := elemType.FieldByName("constructor")
	if !found || ctorField.Type != ssCtorType {
		return fallback
	}

	return &zxsecSSMethod{
		Method:          baseMethod,
		elemType:        elemType,
		ctorFieldOffset: ctorField.Offset,
		isChaCha:        isChaCha,
	}
}

func (m *zxsecSSMethod) cloneWithTracker(tr *zxsecConnAEADTracker) shadowsocks.Method {
	origVal := reflect.ValueOf(m.Method).Elem()
	clonedPtr := reflect.New(m.elemType)
	clonedPtr.Elem().Set(origVal)
	ctorPtr := (*ssAEADConstructorFunc)(unsafe.Add(clonedPtr.UnsafePointer(), m.ctorFieldOffset))
	if m.isChaCha {
		*ctorPtr = tr.newChaCha20AEAD
	} else {
		*ctorPtr = tr.newAEAD
	}
	if out, ok := clonedPtr.Interface().(shadowsocks.Method); ok {
		return out
	}
	return m.Method
}

func (m *zxsecSSMethod) DialConn(conn net.Conn, destination M.Socksaddr) (net.Conn, error) {
	if !zxsecAnyHardwareActive() {
		return m.Method.DialConn(conn, destination)
	}
	tr := &zxsecConnAEADTracker{}
	cloned := m.cloneWithTracker(tr)
	ssConn, err := cloned.DialConn(conn, destination)
	if err != nil {
		tr.closeAll()
		return nil, err
	}
	return newZXSecSSFastConn(ssConn, tr), nil
}

func (m *zxsecSSMethod) DialEarlyConn(conn net.Conn, destination M.Socksaddr) net.Conn {
	if !zxsecAnyHardwareActive() {
		return m.Method.DialEarlyConn(conn, destination)
	}
	tr := &zxsecConnAEADTracker{}
	cloned := m.cloneWithTracker(tr)
	ssConn := cloned.DialEarlyConn(conn, destination)
	return newZXSecSSFastConn(ssConn, tr)
}

func (m *zxsecSSMethod) DialPacketConn(conn net.Conn) N.NetPacketConn {
	return m.Method.DialPacketConn(conn)
}

// WrapVMessConn lazily upgrades software AES-128-GCM ciphers inside sing-vmess TCP
// stream readers/writers after handshake and releases SEC sessions on Close().
func WrapVMessConn(conn N.ExtendedConn) N.ExtendedConn {
	if conn == nil || !zxsecAnyHardwareActive() {
		return conn
	}
	return &zxsecVMessConn{
		ExtendedConn: conn,
		tracker:      &zxsecConnAEADTracker{},
	}
}

type zxsecVMessConn struct {
	N.ExtendedConn
	tracker   *zxsecConnAEADTracker
	rxMu      sync.Mutex
	txMu      sync.Mutex
	rxChecked atomic.Bool
	txChecked atomic.Bool
	rxTries   uint8
	txTries   uint8
	closed    atomic.Bool
}

func (c *zxsecVMessConn) Upstream() any {
	return c.ExtendedConn
}

func (c *zxsecVMessConn) maybeUpgradeRX() {
	if c.closed.Load() || c.rxChecked.Load() {
		return
	}
	c.rxMu.Lock()
	defer c.rxMu.Unlock()
	if c.closed.Load() || c.rxChecked.Load() {
		return
	}
	c.rxTries++
	if upgradeVMessHalf(c.ExtendedConn, "reader", c.tracker) || c.rxTries >= 4 {
		c.rxChecked.Store(true)
	}
}

func (c *zxsecVMessConn) maybeUpgradeTX() {
	if c.closed.Load() || c.txChecked.Load() {
		return
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if c.closed.Load() || c.txChecked.Load() {
		return
	}
	c.txTries++
	if upgradeVMessHalf(c.ExtendedConn, "writer", c.tracker) || c.txTries >= 4 {
		c.txChecked.Store(true)
	}
}

func (c *zxsecVMessConn) Read(p []byte) (int, error) {
	n, err := c.ExtendedConn.Read(p)
	if n > 0 {
		c.maybeUpgradeRX()
	}
	return n, err
}

func (c *zxsecVMessConn) ReadBuffer(buffer *buf.Buffer) error {
	err := c.ExtendedConn.ReadBuffer(buffer)
	if err == nil && buffer != nil && buffer.Len() > 0 {
		c.maybeUpgradeRX()
	}
	return err
}

func (c *zxsecVMessConn) Write(p []byte) (int, error) {
	n, err := c.ExtendedConn.Write(p)
	if err == nil && n > 0 {
		c.maybeUpgradeTX()
	}
	return n, err
}

func (c *zxsecVMessConn) WriteBuffer(buffer *buf.Buffer) error {
	err := c.ExtendedConn.WriteBuffer(buffer)
	if err == nil {
		c.maybeUpgradeTX()
	}
	return err
}

func (c *zxsecVMessConn) Close() error {
	c.closed.Store(true)
	err := c.ExtendedConn.Close()
	c.tracker.closeAll()
	return err
}

func isSingBufioWrapperType(t reflect.Type) bool {
	if t == nil {
		return false
	}
	return strings.HasPrefix(t.PkgPath(), "github.com/sagernet/sing/common/bufio")
}

func upgradeVMessHalf(root any, fieldName string, tr *zxsecConnAEADTracker) bool {
	if root == nil || tr == nil {
		return false
	}
	cur := root
	for depth := 0; cur != nil && depth < 6; depth++ {
		rv := reflect.ValueOf(cur)
		for rv.Kind() == reflect.Interface || rv.Kind() == reflect.Ptr {
			if rv.IsNil() {
				rv = reflect.Value{}
				break
			}
			rv = rv.Elem()
		}
		if rv.IsValid() && rv.Kind() == reflect.Struct && rv.CanAddr() && !isSingBufioWrapperType(rv.Type()) {
			if f, ok := rv.Type().FieldByName(fieldName); ok {
				fieldPtr := unsafe.Add(rv.Addr().UnsafePointer(), f.Offset)
				fv := reflect.NewAt(f.Type, fieldPtr).Elem()
				if fv.IsValid() && ((fv.Kind() != reflect.Interface && fv.Kind() != reflect.Ptr) || !fv.IsNil()) {
					upgradeNestedAEADCiphers(fv.Interface(), tr, 0)
					return true
				}
				return false
			}
		}
		up, ok := cur.(interface{ Upstream() any })
		if !ok {
			return false
		}
		next := up.Upstream()
		if next == nil || next == cur {
			return false
		}
		cur = next
	}
	return false
}

func upgradeNestedAEADCiphers(cur any, tr *zxsecConnAEADTracker, depth int) {
	if cur == nil || depth > 6 {
		return
	}
	if _, isConn := cur.(net.Conn); isConn && depth > 0 {
		return
	}
	rv := reflect.ValueOf(cur)
	if rv.Kind() == reflect.Ptr && !rv.IsNil() && rv.Elem().Kind() == reflect.Struct {
		elemType := rv.Elem().Type()
		basePtr := rv.UnsafePointer()
		for i := 0; i < elemType.NumField(); i++ {
			cf := elemType.Field(i)
			if cf.Type == aeadIfaceTyp {
				aeadPtr := (*cipher.AEAD)(unsafe.Add(basePtr, cf.Offset))
				orig := *aeadPtr
				if orig != nil && orig.NonceSize() == 12 && orig.Overhead() == 16 {
					if _, already := orig.(*trackedZXSecAEAD); !already {
						if key := extractVerifiedAESKeyFromGCM(orig); len(key) > 0 {
							hwAEAD, err := tr.newAEAD(key)
							clear(key)
							if err == nil && hwAEAD != nil {
								*aeadPtr = hwAEAD
							}
						} else if zx279133sec.FPGAChaCha20Available() {
							if ckey := extractVerifiedChaCha20Key(orig); len(ckey) == 32 {
								hwAEAD, err := tr.newChaCha20AEAD(ckey)
								clear(ckey)
								if err == nil && hwAEAD != nil {
									*aeadPtr = hwAEAD
								}
							}
						}
					}
				}
			} else if cf.Type.Kind() == reflect.Ptr || cf.Type.Kind() == reflect.Interface {
				fv := reflect.NewAt(cf.Type, unsafe.Add(basePtr, cf.Offset)).Elem()
				if fv.IsValid() && !fv.IsNil() {
					if _, isConn := fv.Interface().(net.Conn); !isConn {
						upgradeNestedAEADCiphers(fv.Interface(), tr, depth+1)
					}
				}
			}
		}
	}
	if up, ok := cur.(interface{ Upstream() any }); ok {
		next := up.Upstream()
		if next != nil && next != cur {
			if _, isConn := next.(net.Conn); !isConn {
				upgradeNestedAEADCiphers(next, tr, depth+1)
			}
		}
	}
}
