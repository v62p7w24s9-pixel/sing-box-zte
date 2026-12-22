// SPDX-License-Identifier: MIT
package zxsec

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"github.com/mdlayher/netlink/nltest"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

func TestIsOffloadablePublicUnicastIP(t *testing.T) {
	allow := []string{
		"1.1.1.1",
		"8.8.8.8",
		"17.253.144.10",
		"119.29.29.29",
		"198.17.255.255",
		"198.20.0.1",
		"223.5.5.5",
		"::ffff:223.5.5.5",
		"2400:3200::1",
		"240e:97c:2f:1::1",
		"2606:4700:4700::1111",
	}
	for _, s := range allow {
		ip := netip.MustParseAddr(s)
		if !IsOffloadablePublicUnicastIP(ip) {
			t.Errorf("expected public unicast IP %s to be offloadable", s)
		}
	}

	deny := []string{
		"0.0.0.0",
		"0.1.2.3",
		"10.0.0.1",
		"100.64.0.1",
		"100.127.255.254",
		"127.0.0.1",
		"169.254.1.1",
		"172.16.0.1",
		"172.31.255.254",
		"192.0.0.1",
		"192.0.2.1",
		"192.88.99.1",
		"192.168.1.1",
		"198.18.0.1",      // TUN subnet 198.18.0.0/30
		"198.18.0.55",     // Fake-IPv4
		"198.19.255.254",  // Fake-IPv4 upper half
		"::ffff:198.18.0.8",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"64:ff9b::1.1.1.1",
		"100::1",
		"2001::1",        // Teredo
		"2001:2::1",      // Benchmarking
		"2001:db8::1",    // Documentation
		"fc00::1",        // Fake-IPv6
		"fc00::1234",     // Fake-IPv6
		"fd00::1",        // LAN ULA
		"fdfe:dcba:9876::1", // TUN IPv6 subnet
		"fe80::1",
		"fe80::1%eth0",
		"2400:3200::1%eth0",
		"ff02::1",
	}
	for _, s := range deny {
		ip := netip.MustParseAddr(s)
		if IsOffloadablePublicUnicastIP(ip) {
			t.Errorf("expected non-public/reserved IP %s to be rejected", s)
		}
	}
	if IsOffloadablePublicUnicastIP(netip.Addr{}) {
		t.Fatal("expected invalid zero netip.Addr to be rejected")
	}
}

func TestIsDestinationScopedRouteRule(t *testing.T) {
	allow := []string{
		"",
		"domain=apple.com",
		"domain=passport.baidu.com",
		"domain=sport.sina.com.cn",
		"domain=myuser.example.com",
		"domain_suffix=.cn",
		"rule_set=geosite-cn",
		"ip_cidr=223.5.5.0/24",
		"(domain_suffix=.apple.com || rule_set=geosite-apple)",
	}
	for _, r := range allow {
		if !IsDestinationScopedRouteRule(r) {
			t.Errorf("expected destination-scoped rule %q to be allowed", r)
		}
	}

	deny := []string{
		"clash_mode=direct",
		"port=80",
		"port_range=6881:6889",
		"(domain_suffix=.example.com && port=80)",
		"source_ip_cidr=192.168.1.50/32",
		"source_mac_address=aa:bb:cc:dd:ee:ff",
		"source_port=5353",
		"protocol=bittorrent",
		"protocol=quic",
		"network=udp",
		"inbound=mixed-in",
		"process_name=curl",
		"package_name=com.example.app",
		"user=root",
		"user_id=0",
		"wifi_ssid=HomeWiFi",
		"!(domain_suffix=.google.com)",
		"rule_set_ip_cidr_match_source=true",
	}
	for _, r := range deny {
		if IsDestinationScopedRouteRule(r) {
			t.Errorf("expected non-destination-scoped rule %q to be rejected", r)
		}
	}
}

func TestDirectOffloadLRUDedupRefreshAndEviction(t *testing.T) {
	lru := newDirectOffloadLRU(15 * time.Minute)
	base := time.Unix(1_700_000_000, 0)

	kHot := makeDirectIPKey(netip.MustParseAddr("17.253.144.10"))
	ok, evicted := lru.admit(kHot, base.UnixNano())
	if !ok || evicted {
		t.Fatalf("first admit failed: ok=%v evicted=%v", ok, evicted)
	}
	// Duplicate within 15m TTL must be skipped.
	ok, evicted = lru.admit(kHot, base.Add(14*time.Minute).UnixNano())
	if ok || evicted {
		t.Fatalf("duplicate within 15m should be skipped: ok=%v evicted=%v", ok, evicted)
	}
	// Re-admit after 15m TTL must succeed to refresh kernel 30m timeout.
	ok, evicted = lru.admit(kHot, base.Add(15*time.Minute+time.Second).UnixNano())
	if !ok || evicted {
		t.Fatalf("refresh after 15m should be admitted: ok=%v evicted=%v", ok, evicted)
	}

	// Fill remaining 2047 slots (total 2048).
	for i := 1; i < directOffloadLRUCapacity; i++ {
		ip := netip.AddrFrom4([4]byte{11, byte((i >> 16) & 0xff), byte((i >> 8) & 0xff), byte(i & 0xff)})
		ok, evicted = lru.admit(makeDirectIPKey(ip), base.Add(16*time.Minute).UnixNano())
		if !ok || evicted {
			t.Fatalf("fill slot %d failed: ok=%v evicted=%v", i, ok, evicted)
		}
	}
	if lru.len() != directOffloadLRUCapacity {
		t.Fatalf("expected len=%d, got %d", directOffloadLRUCapacity, lru.len())
	}

	// Touch kHot so slot #1 (11.0.0.1) becomes LRU tail.
	_, _ = lru.admit(kHot, base.Add(17*time.Minute).UnixNano())

	// Entry #2049 must evict 11.0.0.1 while keeping kHot resident.
	kOverflow := makeDirectIPKey(netip.MustParseAddr("223.6.6.6"))
	ok, evicted = lru.admit(kOverflow, base.Add(17*time.Minute).UnixNano())
	if !ok || !evicted || lru.len() != directOffloadLRUCapacity {
		t.Fatalf("overflow admit mismatch: ok=%v evicted=%v len=%d", ok, evicted, lru.len())
	}
	// kHot must still be deduplicated (still in cache!).
	ok, _ = lru.admit(kHot, base.Add(18*time.Minute).UnixNano())
	if ok {
		t.Fatal("expected touched kHot to remain in LRU cache without eviction")
	}
	// Evicted 11.0.0.1 must be treated as a new miss.
	kFirstCold := makeDirectIPKey(netip.AddrFrom4([4]byte{11, 0, 0, 1}))
	ok, evicted = lru.admit(kFirstCold, base.Add(18*time.Minute).UnixNano())
	if !ok || !evicted {
		t.Fatalf("expected evicted 11.0.0.1 to re-insert as miss: ok=%v evicted=%v", ok, evicted)
	}
}

type decodedBatchElem struct {
	ip         netip.Addr
	timeoutMS  uint64
	expiresMS  uint64
	hasTimeout bool
	hasExpires bool
}

type decodedNFTSetBatch struct {
	table string
	set   string
	elems []decodedBatchElem
}

func decodeAndVerifyNFTBatch(t *testing.T, req []netlink.Message) decodedNFTSetBatch {
	t.Helper()
	if len(req) != 3 {
		t.Fatalf("expected 3 netlink messages in batch, got %d", len(req))
	}
	if req[0].Header.Type != nfnlMsgBatchBegin || req[0].Header.Flags != netlink.Request {
		t.Fatalf("bad BATCH_BEGIN header: %+v", req[0].Header)
	}
	if len(req[0].Data) != 4 || binary.BigEndian.Uint16(req[0].Data[2:4]) != nfnlSubsysNFTables {
		t.Fatalf("bad BATCH_BEGIN payload: %x", req[0].Data)
	}
	if req[2].Header.Type != nfnlMsgBatchEnd || req[2].Header.Flags != (netlink.Request|netlink.Acknowledge) {
		t.Fatalf("bad BATCH_END header (must carry single ACK flag): %+v", req[2].Header)
	}

	msg := req[1]
	if msg.Header.Type != nftMsgNewSetElem {
		t.Fatalf("unexpected msg[1] type: 0x%x", msg.Header.Type)
	}
	if msg.Header.Flags != (netlink.Request | netlink.Create) {
		t.Fatalf("msg[1] flags must be Request|Create (no Excl, no duplicate Ack): 0x%x", msg.Header.Flags)
	}
	if len(msg.Data) < 4 || msg.Data[0] != nfprotoInet || msg.Data[1] != nfnlVersion0 {
		t.Fatalf("bad nfgenmsg header: %x", msg.Data)
	}

	var out decodedNFTSetBatch
	ad, err := netlink.NewAttributeDecoder(msg.Data[4:])
	if err != nil {
		t.Fatalf("NewAttributeDecoder: %v", err)
	}
	ad.ByteOrder = binary.BigEndian
	for ad.Next() {
		switch ad.Type() {
		case nftaSetElemListTable:
			out.table = ad.String()
		case nftaSetElemListSet:
			out.set = ad.String()
		case nftaSetElemListElems:
			ad.Nested(func(listAD *netlink.AttributeDecoder) error {
				listAD.ByteOrder = binary.BigEndian
				for listAD.Next() {
					if listAD.Type() != nftaListElem {
						return fmt.Errorf("expected NFTA_LIST_ELEM (1), got %d", listAD.Type())
					}
					var elem decodedBatchElem
					listAD.Nested(func(elemAD *netlink.AttributeDecoder) error {
						elemAD.ByteOrder = binary.BigEndian
						for elemAD.Next() {
							switch elemAD.Type() {
							case nftaSetElemKey:
								elemAD.Nested(func(keyAD *netlink.AttributeDecoder) error {
									keyAD.ByteOrder = binary.BigEndian
									for keyAD.Next() {
										if keyAD.Type() == nftaDataValue {
											ip, ok := netip.AddrFromSlice(keyAD.Bytes())
											if !ok {
												return fmt.Errorf("invalid IP slice len=%d", len(keyAD.Bytes()))
											}
											elem.ip = ip
										}
									}
									return keyAD.Err()
								})
							case nftaSetElemTimeout:
								elem.timeoutMS = elemAD.Uint64()
								elem.hasTimeout = true
							case nftaSetElemExpiration:
								elem.expiresMS = elemAD.Uint64()
								elem.hasExpires = true
							}
						}
						return elemAD.Err()
					})
					out.elems = append(out.elems, elem)
				}
				return listAD.Err()
			})
		}
	}
	if err := ad.Err(); err != nil {
		t.Fatalf("attribute decode error: %v", err)
	}
	return out
}

type nltestBatchTransport struct {
	conn *netlink.Conn
}

func (c *nltestBatchTransport) ExecuteBatch(msgs []netlink.Message) error {
	if _, err := c.conn.SendMessages(msgs); err != nil {
		return err
	}
	_, err := c.conn.Receive()
	return err
}

func (c *nltestBatchTransport) Close() error {
	return c.conn.Close()
}

func TestDirectOffloadNetlinkWorkerAndBackoffRecovery(t *testing.T) {
	var (
		mu       sync.Mutex
		now      = time.Unix(1_700_000_000, 0)
		nextErr  int32 // negative errno (e.g. -int32(syscall.ENOENT)) or 0
		received []decodedNFTSetBatch
	)

	openMock := func() (nftBatchTransport, error) {
		c := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
			parsed := decodeAndVerifyNFTBatch(t, req)
			mu.Lock()
			code := nextErr
			if code == 0 {
				received = append(received, parsed)
			}
			mu.Unlock()

			errBuf := make([]byte, 4+16)
			binary.NativeEndian.PutUint32(errBuf[0:4], uint32(code))
			ackHdr := req[2].Header
			if code < 0 {
				ackHdr = req[1].Header
			}
			binary.NativeEndian.PutUint32(errBuf[4:8], ackHdr.Length)
			binary.NativeEndian.PutUint16(errBuf[8:10], uint16(ackHdr.Type))
			binary.NativeEndian.PutUint16(errBuf[10:12], uint16(ackHdr.Flags))
			binary.NativeEndian.PutUint32(errBuf[12:16], ackHdr.Sequence)
			binary.NativeEndian.PutUint32(errBuf[16:20], ackHdr.PID)

			return []netlink.Message{{
				Header: netlink.Header{
					Type:     netlink.Error,
					Sequence: ackHdr.Sequence,
					PID:      ackHdr.PID,
				},
				Data: errBuf,
			}}, nil
		})
		return &nltestBatchTransport{conn: c}, nil
	}

	mgr := newDirectOffloadManager(true, 15*time.Minute, openMock)
	mgr.nowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	defer func() {
		mgr.stop()
		<-mgr.doneCh
	}()

	// Phase 1: Simulate cold-boot race where `table inet prism` is not loaded yet (-ENOENT).
	mu.Lock()
	nextErr = -int32(syscall.ENOENT)
	mu.Unlock()

	ip4 := netip.MustParseAddr("17.253.144.10")
	ip6 := netip.MustParseAddr("2400:3200::1")
	mgr.record("tproxy", false, 1, "domain_suffix=.apple.com", ip4)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.snapshot().NetlinkErrors >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st := mgr.snapshot(); st.NetlinkErrors != 1 {
		t.Fatalf("expected 1 Netlink ENOENT error, got %+v", st)
	}

	// Phase 2: Advance clock past 2s ENOENT backoff and simulate `table inet prism` ready.
	mu.Lock()
	now = now.Add(3 * time.Second)
	nextErr = 0
	mu.Unlock()

	// Concurrent burst including the previously failed ip4 (must self-heal!) + ip6 + filtered non-public IPs.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			mgr.record("tproxy", false, 1, "domain_suffix=.apple.com", ip4, ip6)
			mgr.record("tun", false, 1, "", netip.MustParseAddr(fmt.Sprintf("223.5.5.%d", id+1)))
			// Filtered calls: Fake-IP, port-scoped rule, selector group, RFC1918
			mgr.record("tproxy", true, 1, "domain_suffix=.apple.com", netip.MustParseAddr("1.2.3.4"))
			mgr.record("tproxy", false, 2, "domain_suffix=.apple.com", netip.MustParseAddr("1.2.3.5"))
			mgr.record("tproxy", false, 1, "port=80", netip.MustParseAddr("1.2.3.6"))
			mgr.record("tproxy", false, 1, "", netip.MustParseAddr("198.18.0.25"), netip.MustParseAddr("192.168.1.1"))
		}(g)
	}
	wg.Wait()

	// Expect 1 (ip4) + 1 (ip6) + 8 (223.5.5.1..8) = 10 unique public elements synced!
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.snapshot().ElementsSynced >= 10 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	st := mgr.snapshot()
	if st.ElementsSynced != 10 {
		t.Fatalf("expected 10 unique synced elements, got %+v", st)
	}

	mu.Lock()
	batches := append([]decodedNFTSetBatch(nil), received...)
	mu.Unlock()

	seenIPs := make(map[netip.Addr]string)
	for _, b := range batches {
		if b.table != "prism" {
			t.Fatalf("unexpected table %q", b.table)
		}
		for _, el := range b.elems {
			if !el.hasTimeout || !el.hasExpires || el.timeoutMS != nftSetElemTimeoutMS || el.expiresMS != nftSetElemTimeoutMS {
				t.Fatalf("element %s missing 30m timeout/expiration refresh attrs: %+v", el.ip, el)
			}
			wantSet := prismNFTDirectSetV4
			if el.ip.Is6() {
				wantSet = prismNFTDirectSetV6
			}
			if b.set != wantSet {
				t.Fatalf("element %s placed in wrong set %q (want %q)", el.ip, b.set, wantSet)
			}
			seenIPs[el.ip] = b.set
		}
	}
	if len(seenIPs) != 10 || seenIPs[ip4] != prismNFTDirectSetV4 || seenIPs[ip6] != prismNFTDirectSetV6 {
		t.Fatalf("unexpected synced IP map: %+v", seenIPs)
	}

	// Phase 3: Simulate set full (-ENFILE) -> verify 15s backoff classification.
	if d := classifyNFTBackoff(syscall.ENFILE); d != directOffloadBackoffFull {
		t.Fatalf("expected 15s backoff for ENFILE, got %v", d)
	}
	if d := classifyNFTBackoff(syscall.ENOENT); d != directOffloadBackoffMissing {
		t.Fatalf("expected 2s backoff for ENOENT, got %v", d)
	}
}

type stubFlowOutbound struct {
	outboundType string
	tag          string
}

func (s *stubFlowOutbound) Type() string                                   { return s.outboundType }
func (s *stubFlowOutbound) Tag() string                                    { return s.tag }
func (s *stubFlowOutbound) Network() []string                              { return []string{"tcp", "udp"} }
func (s *stubFlowOutbound) Dependencies() []string                         { return nil }
func (s *stubFlowOutbound) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (s *stubFlowOutbound) Close() error                                   { return nil }
func (s *stubFlowOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, nil
}
func (s *stubFlowOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, nil
}

type stubFlowRule struct {
	desc string
}

func (r stubFlowRule) Start() error                       { return nil }
func (r stubFlowRule) Close() error                       { return nil }
func (r stubFlowRule) Type() string                       { return "default" }
func (r stubFlowRule) Match(*adapter.InboundContext) bool { return true }
func (r stubFlowRule) Action() adapter.RuleAction         { return nil }
func (r stubFlowRule) String() string                     { return r.desc }

func TestDirectFlowTrackerFiltering(t *testing.T) {
	var (
		mu       sync.Mutex
		received []decodedNFTSetBatch
	)
	openMock := func() (nftBatchTransport, error) {
		c := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
			parsed := decodeAndVerifyNFTBatch(t, req)
			mu.Lock()
			received = append(received, parsed)
			mu.Unlock()
			errBuf := make([]byte, 20)
			ackHdr := req[2].Header
			binary.NativeEndian.PutUint32(errBuf[4:8], ackHdr.Length)
			binary.NativeEndian.PutUint16(errBuf[8:10], uint16(ackHdr.Type))
			binary.NativeEndian.PutUint16(errBuf[10:12], uint16(ackHdr.Flags))
			binary.NativeEndian.PutUint32(errBuf[12:16], ackHdr.Sequence)
			binary.NativeEndian.PutUint32(errBuf[16:20], ackHdr.PID)
			return []netlink.Message{{
				Header: netlink.Header{Type: netlink.Error, Sequence: ackHdr.Sequence, PID: ackHdr.PID},
				Data:   errBuf,
			}}, nil
		})
		return &nltestBatchTransport{conn: c}, nil
	}

	mgr := newDirectOffloadManager(true, 15*time.Minute, openMock)
	defer func() {
		mgr.stop()
		<-mgr.doneCh
	}()

	tracker := &directFlowTracker{mgr: mgr}
	directOB := &stubFlowOutbound{outboundType: C.TypeDirect, tag: "DIRECT"}
	otherOB := &stubFlowOutbound{outboundType: "other", tag: "OTHER"}
	groupOB := &stubFlowOutbound{outboundType: C.TypeSelector, tag: "GROUP"}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	ip1 := netip.MustParseAddr("17.253.144.10")
	_ = tracker.RoutedConnection(context.Background(), c1, adapter.InboundContext{
		InboundType:   C.TypeTProxy,
		Destination:   M.SocksaddrFrom(ip1, 443),
		RouteRule:     "domain_suffix=.cn",
		OutboundChain: []adapter.Outbound{directOB},
	}, nil, directOB)

	ip2 := netip.MustParseAddr("2400:3200::1")
	_ = tracker.RoutedFlow(context.Background(), adapter.InboundContext{
		InboundType:   C.TypeTun,
		Destination:   M.SocksaddrFrom(ip2, 0),
		OutboundChain: []adapter.Outbound{directOB},
	}, stubFlowRule{desc: "rule_set=geoip-cn"}, directOB)

	_ = tracker.RoutedConnection(context.Background(), c1, adapter.InboundContext{
		InboundType:   C.TypeTProxy,
		Destination:   M.SocksaddrFrom(netip.MustParseAddr("1.1.1.1"), 443),
		OutboundChain: []adapter.Outbound{otherOB},
	}, nil, otherOB)

	_ = tracker.RoutedConnection(context.Background(), c1, adapter.InboundContext{
		InboundType:   C.TypeTProxy,
		Destination:   M.SocksaddrFrom(netip.MustParseAddr("8.8.8.8"), 443),
		OutboundChain: []adapter.Outbound{groupOB, directOB},
	}, nil, groupOB)

	_ = tracker.RoutedConnection(context.Background(), c1, adapter.InboundContext{
		InboundType:   C.TypeTProxy,
		FakeIP:        true,
		Destination:   M.SocksaddrFrom(netip.MustParseAddr("17.253.144.11"), 443),
		OutboundChain: []adapter.Outbound{directOB},
	}, nil, directOB)

	_ = tracker.RoutedPacketConnection(context.Background(), nil, adapter.InboundContext{
		InboundType:              C.TypeTun,
		Destination:              M.SocksaddrFrom(netip.MustParseAddr("223.5.5.5"), 53),
		RouteOriginalDestination: M.SocksaddrFrom(netip.MustParseAddr("223.6.6.6"), 53),
		OutboundChain:            []adapter.Outbound{directOB},
	}, nil, directOB)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.snapshot().ElementsSynced >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st := mgr.snapshot(); st.ElementsSynced != 2 {
		t.Fatalf("expected 2 synced elements, got %+v", st)
	}
	mu.Lock()
	defer mu.Unlock()
	seen := make(map[netip.Addr]string)
	for _, b := range received {
		for _, el := range b.elems {
			seen[el.ip] = b.set
		}
	}
	if len(seen) != 2 || seen[ip1] != prismNFTDirectSetV4 || seen[ip2] != prismNFTDirectSetV6 {
		t.Fatalf("unexpected synced sets: %+v", seen)
	}
}

type mockNPUDirectTransport struct {
	mu      sync.Mutex
	failErr error
	closed  bool
	pushed  map[netip.Addr]uint16
}

func (m *mockNPUDirectTransport) PushDirectBatch(addrs []netip.Addr, ttlSec uint16) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failErr != nil {
		return m.failErr
	}
	if m.pushed == nil {
		m.pushed = make(map[netip.Addr]uint16)
	}
	for _, a := range addrs {
		m.pushed[a] = ttlSec
	}
	return nil
}

func (m *mockNPUDirectTransport) Close() error {
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	return nil
}

func TestDirectOffloadDualWriteNPUAndNetlinkDecoupled(t *testing.T) {
	var (
		mu       sync.Mutex
		now      = time.Unix(1_700_100_000, 0)
		nftErr   int32
		received []decodedNFTSetBatch
		mockNPU  = &mockNPUDirectTransport{}
	)

	openNFT := func() (nftBatchTransport, error) {
		c := nltest.Dial(func(req []netlink.Message) ([]netlink.Message, error) {
			parsed := decodeAndVerifyNFTBatch(t, req)
			mu.Lock()
			code := nftErr
			if code == 0 {
				received = append(received, parsed)
			}
			mu.Unlock()
			errBuf := make([]byte, 20)
			binary.NativeEndian.PutUint32(errBuf[0:4], uint32(code))
			ackHdr := req[2].Header
			if code < 0 {
				ackHdr = req[1].Header
			}
			binary.NativeEndian.PutUint32(errBuf[4:8], ackHdr.Length)
			binary.NativeEndian.PutUint16(errBuf[8:10], uint16(ackHdr.Type))
			binary.NativeEndian.PutUint16(errBuf[10:12], uint16(ackHdr.Flags))
			binary.NativeEndian.PutUint32(errBuf[12:16], ackHdr.Sequence)
			binary.NativeEndian.PutUint32(errBuf[16:20], ackHdr.PID)
			return []netlink.Message{{
				Header: netlink.Header{Type: netlink.Error, Sequence: ackHdr.Sequence, PID: ackHdr.PID},
				Data:   errBuf,
			}}, nil
		})
		return &nltestBatchTransport{conn: c}, nil
	}
	openNPU := func() (npuBatchTransport, error) {
		return mockNPU, nil
	}

	mgr := newDualDirectOffloadManager(true, 15*time.Minute, openNFT, openNPU)
	mgr.nowFn = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	defer func() {
		mgr.stop()
		<-mgr.doneCh
	}()

	ip4 := netip.MustParseAddr("119.29.29.29")
	ip6 := netip.MustParseAddr("240e:97c:2f:1::1")

	// Phase 1: NPU returns ENODEV (non-ZTE host or module absent) -> Netlink MUST still succeed!
	mockNPU.mu.Lock()
	mockNPU.failErr = syscall.ENODEV
	mockNPU.mu.Unlock()

	mgr.record("tun", false, 1, "domain_suffix=.qq.com", ip4)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.snapshot().ElementsSynced >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	st := mgr.snapshot()
	if st.ElementsSynced != 1 || st.NPUIoctlErrors != 1 {
		t.Fatalf("expected Netlink=1 despite NPU ENODEV=1, got %+v", st)
	}

	// Phase 2: Advance past 2s NPU backoff, NPU becomes ready, and Netlink temporarily fails (-ENOENT).
	// NPU tun_direct_ht MUST still receive ip6 immediately!
	mu.Lock()
	now = now.Add(3 * time.Second)
	nftErr = -int32(syscall.ENOENT)
	mu.Unlock()
	mockNPU.mu.Lock()
	mockNPU.failErr = nil
	mockNPU.mu.Unlock()

	mgr.record("tun", false, 1, "domain_suffix=.chinatelecom.cn", ip6)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.snapshot().NPUElementsSynced >= 1 && mgr.snapshot().NetlinkErrors >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Phase 3: Advance past 2s Netlink backoff, Netlink recovers -> ip6 self-heals into both channels!
	mu.Lock()
	now = now.Add(3 * time.Second)
	nftErr = 0
	mu.Unlock()

	mgr.record("tun", false, 1, "domain_suffix=.chinatelecom.cn", ip6)
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.snapshot().ElementsSynced >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	mockNPU.mu.Lock()
	ttl6 := mockNPU.pushed[ip6]
	mockNPU.mu.Unlock()
	if ttl6 != npuDirectHTTimeoutSec {
		t.Fatalf("expected NPU tun_direct_ht TTL=%ds for %s, got %d", npuDirectHTTimeoutSec, ip6, ttl6)
	}
}

