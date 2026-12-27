package muxocket

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"go.uber.org/goleak"
)

// ============================================================================
// IEEE 802.3 / ETHERNET II LAYER-2 VIRTUAL SWITCH & SOCKET ADAPTERS
// Wire layout:
//   [DstMAC(6) | SrcMAC(6) | EtherType(2=0x88B5) | PayloadLen(2) | Payload(N) | 0x00 Pad -> >=60B]
// ============================================================================

const (
	ethEtherTypeMuxocket uint16 = 0x88B5 // IEEE 802 Local Experimental EtherType 1
	ethHeaderLen                = 14     // 6B DstMAC + 6B SrcMAC + 2B EtherType
	ethLenFieldSize             = 2      // 2B payload length inside experimental EtherType
	ethMinWireFrame             = 60     // IEEE 802.3 minimum wire frame (64B minus 4B FCS)
	ethStandardMTU              = 1500 - ethLenFieldSize
	ethJumboMTU                 = 9000 - ethLenFieldSize
	ethMaxBufSize               = 9024
)

var ethFramePool = sync.Pool{
	New: func() any {
		b := make([]byte, ethMaxBufSize)
		return &b
	},
}

// ethAddr implements net.Addr for IEEE 802.3 MAC addresses ("ethernet").
type ethAddr struct {
	mac net.HardwareAddr
	str string
}

func newEthAddr(mac net.HardwareAddr) *ethAddr {
	cp := make(net.HardwareAddr, 6)
	copy(cp, mac)
	return &ethAddr{mac: cp, str: cp.String()}
}

func (a *ethAddr) Network() string { return "ethernet" }
func (a *ethAddr) String() string  { return a.str }

func macKey(mac net.HardwareAddr) (k [6]byte) {
	copy(k[:], mac)
	return k
}

// ethSwitch simulates a Layer-2 Ethernet switch forwarding real IEEE 802.3
// Ethernet II wire frames between MAC-addressed ports with optional loss,
// reordering, and wire-level statistics.
type ethSwitch struct {
	mtu           int
	dropMod       atomic.Uint64 // drop every Nth frame if > 0
	reorderMod    atomic.Uint64 // swap consecutive frames every Nth frame if > 0
	blockWhenFull bool

	mu         sync.RWMutex
	ports      map[[6]byte]*ethPort
	addrCache  map[[6]byte]net.Addr
	pendingMu  sync.Mutex
	heldFrame  *[]byte
	heldDst    [6]byte
	frameCount atomic.Uint64
	minWireLen atomic.Int64
	maxWireLen atomic.Int64
	paddedCnt  atomic.Uint64
}

func newEthSwitch(mtu int, blockWhenFull bool) *ethSwitch {
	return &ethSwitch{
		mtu:           mtu,
		blockWhenFull: blockWhenFull,
		ports:         make(map[[6]byte]*ethPort),
		addrCache:     make(map[[6]byte]net.Addr),
	}
}

func (sw *ethSwitch) attach(mac net.HardwareAddr) *ethPort {
	addr := newEthAddr(mac)
	key := macKey(mac)
	p := &ethPort{
		sw:   sw,
		mac:  key,
		addr: addr,
		in:   make(chan *[]byte, 1024),
		die:  make(chan struct{}),
	}
	sw.mu.Lock()
	sw.ports[key] = p
	sw.addrCache[key] = addr
	sw.mu.Unlock()
	return p
}

func (sw *ethSwitch) detach(key [6]byte, p *ethPort) {
	sw.mu.Lock()
	if sw.ports[key] == p {
		delete(sw.ports, key)
	}
	sw.mu.Unlock()
}

func (sw *ethSwitch) lookupAddr(key [6]byte) net.Addr {
	sw.mu.RLock()
	a := sw.addrCache[key]
	sw.mu.RUnlock()
	if a != nil {
		return a
	}
	return newEthAddr(key[:])
}

func (sw *ethSwitch) recordWireStats(wireLen int, padded bool) {
	if padded {
		sw.paddedCnt.Add(1)
	}
	for {
		cur := sw.minWireLen.Load()
		if cur != 0 && int64(wireLen) >= cur {
			break
		}
		if sw.minWireLen.CompareAndSwap(cur, int64(wireLen)) {
			break
		}
	}
	for {
		cur := sw.maxWireLen.Load()
		if int64(wireLen) <= cur {
			break
		}
		if sw.maxWireLen.CompareAndSwap(cur, int64(wireLen)) {
			break
		}
	}
}

func (sw *ethSwitch) deliverFrame(dstKey [6]byte, pBuf *[]byte) {
	sw.mu.RLock()
	dst := sw.ports[dstKey]
	sw.mu.RUnlock()
	if dst == nil || dst.closed.Load() {
		ethFramePool.Put(pBuf)
		return
	}
	if sw.blockWhenFull {
		select {
		case dst.in <- pBuf:
		case <-dst.die:
			ethFramePool.Put(pBuf)
		}
		return
	}
	select {
	case dst.in <- pBuf:
	default:
		ethFramePool.Put(pBuf) // drop on NIC RX ring overflow
	}
}

func (sw *ethSwitch) sendWireFrame(srcKey, dstKey [6]byte, payload []byte) error {
	if len(payload) > sw.mtu {
		return syscall.EMSGSIZE
	}

	seq := sw.frameCount.Add(1)
	if dm := sw.dropMod.Load(); dm > 0 && seq%dm == 0 {
		return nil // simulated L2 frame drop
	}

	pBuf := ethFramePool.Get().(*[]byte)
	wireLen := ethHeaderLen + ethLenFieldSize + len(payload)
	padded := false
	if wireLen < ethMinWireFrame {
		wireLen = ethMinWireFrame
		padded = true
	}
	frame := (*pBuf)[:wireLen]
	copy(frame[0:6], dstKey[:])
	copy(frame[6:12], srcKey[:])
	binary.BigEndian.PutUint16(frame[12:14], ethEtherTypeMuxocket)
	binary.BigEndian.PutUint16(frame[14:16], uint16(len(payload)))
	copy(frame[16:16+len(payload)], payload)
	if padded {
		clear(frame[16+len(payload) : wireLen])
	}
	*pBuf = frame

	sw.recordWireStats(wireLen, padded)

	if rm := sw.reorderMod.Load(); rm > 0 {
		sw.pendingMu.Lock()
		if sw.heldFrame != nil {
			// Deliver current frame BEFORE the previously held frame (out-of-order L2 arrival).
			held := sw.heldFrame
			heldDst := sw.heldDst
			sw.heldFrame = nil
			sw.pendingMu.Unlock()
			sw.deliverFrame(dstKey, pBuf)
			sw.deliverFrame(heldDst, held)
			return nil
		}
		if seq%rm == 0 {
			sw.heldFrame = pBuf
			sw.heldDst = dstKey
			sw.pendingMu.Unlock()
			return nil
		}
		sw.pendingMu.Unlock()
	}

	sw.deliverFrame(dstKey, pBuf)
	return nil
}

func (sw *ethSwitch) flushHeld() {
	sw.pendingMu.Lock()
	held := sw.heldFrame
	heldDst := sw.heldDst
	sw.heldFrame = nil
	sw.pendingMu.Unlock()
	if held != nil {
		sw.deliverFrame(heldDst, held)
	}
}

// ethPort implements net.PacketConn over IEEE 802.3 Ethernet II wire frames.
type ethPort struct {
	sw             *ethSwitch
	mac            [6]byte
	addr           *ethAddr
	in             chan *[]byte
	die            chan struct{}
	readDeadlineNs atomic.Int64
	closed         atomic.Bool
	closeOnce      sync.Once
}

func (p *ethPort) ReadFrom(b []byte) (int, net.Addr, error) {
	if p.closed.Load() {
		return 0, nil, net.ErrClosed
	}

	var timer *time.Timer
	var timerCh <-chan time.Time
	if dlNs := p.readDeadlineNs.Load(); dlNs != 0 {
		d := time.Until(time.Unix(0, dlNs))
		if d <= 0 {
			return 0, nil, os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(d)
		defer timer.Stop()
		timerCh = timer.C
	}

	for {
		var pBuf *[]byte
		select {
		case <-p.die:
			return 0, nil, net.ErrClosed
		case <-timerCh:
			return 0, nil, os.ErrDeadlineExceeded
		case pBuf = <-p.in:
		}

		frame := *pBuf
		if len(frame) < ethMinWireFrame ||
			binary.BigEndian.Uint16(frame[12:14]) != ethEtherTypeMuxocket {
			ethFramePool.Put(pBuf)
			continue
		}
		var dstKey, srcKey [6]byte
		copy(dstKey[:], frame[0:6])
		copy(srcKey[:], frame[6:12])
		if dstKey != p.mac {
			ethFramePool.Put(pBuf)
			continue
		}

		payLen := int(binary.BigEndian.Uint16(frame[14:16]))
		if ethHeaderLen+ethLenFieldSize+payLen > len(frame) {
			ethFramePool.Put(pBuf)
			continue
		}

		n := copy(b, frame[16:16+payLen])
		ethFramePool.Put(pBuf)
		return n, p.sw.lookupAddr(srcKey), nil
	}
}

func (p *ethPort) WriteTo(b []byte, addr net.Addr) (int, error) {
	if p.closed.Load() {
		return 0, net.ErrClosed
	}
	ea, ok := addr.(*ethAddr)
	if !ok {
		return 0, errors.New("ethernet WriteTo requires *ethAddr")
	}
	if err := p.sw.sendWireFrame(p.mac, macKey(ea.mac), b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// HeaderHeadroom implements PacketHeaderHeadroom.
func (p *ethPort) HeaderHeadroom() int { return ethHeaderLen + ethLenFieldSize }

// ReadPacketRaw implements RawPacketReader (zero-memmove L2 frame read + no net.Addr on data path).
func (p *ethPort) ReadPacketRaw(dst []byte) (int, int, error) {
	if p.closed.Load() {
		return 0, 0, net.ErrClosed
	}

	var timer *time.Timer
	var timerCh <-chan time.Time
	if dlNs := p.readDeadlineNs.Load(); dlNs != 0 {
		d := time.Until(time.Unix(0, dlNs))
		if d <= 0 {
			return 0, 0, os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(d)
		defer timer.Stop()
		timerCh = timer.C
	}

	for {
		var pBuf *[]byte
		select {
		case <-p.die:
			return 0, 0, net.ErrClosed
		case <-timerCh:
			return 0, 0, os.ErrDeadlineExceeded
		case pBuf = <-p.in:
		}

		frame := *pBuf
		if len(frame) < ethMinWireFrame ||
			binary.BigEndian.Uint16(frame[12:14]) != ethEtherTypeMuxocket {
			ethFramePool.Put(pBuf)
			continue
		}
		if frame[0] != p.mac[0] || frame[1] != p.mac[1] || frame[2] != p.mac[2] ||
			frame[3] != p.mac[3] || frame[4] != p.mac[4] || frame[5] != p.mac[5] {
			ethFramePool.Put(pBuf)
			continue
		}

		payLen := int(binary.BigEndian.Uint16(frame[14:16]))
		total := ethHeaderLen + ethLenFieldSize + payLen
		if payLen == 0 || total > len(frame) || total > len(dst) {
			ethFramePool.Put(pBuf)
			continue
		}

		copy(dst[:total], frame[:total])
		ethFramePool.Put(pBuf)
		return ethHeaderLen + ethLenFieldSize, payLen, nil
	}
}

// ResolveSourceAddr implements PacketSourceResolver (invoked ONLY on handshakes/resumptions).
func (p *ethPort) ResolveSourceAddr(rawFrame []byte) net.Addr {
	if len(rawFrame) < ethHeaderLen {
		return nil
	}
	var srcKey [6]byte
	copy(srcKey[:], rawFrame[6:12])
	return p.sw.lookupAddr(srcKey)
}

type ethPeerWriter struct {
	port   *ethPort
	dstKey [6]byte
}

func (w *ethPeerWriter) Write(b []byte) (int, error) {
	if w.port.closed.Load() {
		return 0, net.ErrClosed
	}
	if err := w.port.sw.sendWireFrame(w.port.mac, w.dstKey, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

// NewPeerWriter implements PeerWriterFactory for pre-bound zero-alloc L2 TX.
func (p *ethPort) NewPeerWriter(raddr net.Addr) (io.Writer, error) {
	ea, ok := raddr.(*ethAddr)
	if !ok || ea == nil || len(ea.mac) < 6 {
		return nil, errors.New("ethernet NewPeerWriter requires *ethAddr")
	}
	return &ethPeerWriter{port: p, dstKey: macKey(ea.mac)}, nil
}

func (p *ethPort) Close() error {
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		close(p.die)
		p.sw.detach(p.mac, p)
		for {
			select {
			case buf := <-p.in:
				ethFramePool.Put(buf)
			default:
				return
			}
		}
	})
	return nil
}

func (p *ethPort) LocalAddr() net.Addr { return p.addr }
func (p *ethPort) SetDeadline(t time.Time) error {
	return p.SetReadDeadline(t)
}
func (p *ethPort) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		p.readDeadlineNs.Store(0)
	} else {
		p.readDeadlineNs.Store(t.UnixNano())
	}
	return nil
}
func (p *ethPort) SetWriteDeadline(t time.Time) error { return nil }

// ethClientConn adapts a connected L2 Ethernet MAC endpoint to net.Conn for Dial / Resume.
type ethClientConn struct {
	port   *ethPort
	remote *ethAddr
	dstKey [6]byte
}

func (sw *ethSwitch) dialConn(srcMAC, dstMAC net.HardwareAddr) *ethClientConn {
	return &ethClientConn{
		port:   sw.attach(srcMAC),
		remote: newEthAddr(dstMAC),
		dstKey: macKey(dstMAC),
	}
}

func (c *ethClientConn) MaxDatagramSize() int { return c.port.sw.mtu }
func (c *ethClientConn) HeaderHeadroom() int  { return c.port.HeaderHeadroom() }
func (c *ethClientConn) ReadPacketRaw(dst []byte) (int, int, error) {
	return c.port.ReadPacketRaw(dst)
}

func (c *ethClientConn) Read(b []byte) (int, error) {
	n, _, err := c.port.ReadFrom(b)
	return n, err
}

func (c *ethClientConn) Write(b []byte) (int, error) {
	if c.port.closed.Load() {
		return 0, net.ErrClosed
	}
	if err := c.port.sw.sendWireFrame(c.port.mac, c.dstKey, b); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *ethClientConn) Close() error                       { return c.port.Close() }
func (c *ethClientConn) LocalAddr() net.Addr                { return c.port.LocalAddr() }
func (c *ethClientConn) RemoteAddr() net.Addr               { return c.remote }
func (c *ethClientConn) SetDeadline(t time.Time) error      { return c.port.SetDeadline(t) }
func (c *ethClientConn) SetReadDeadline(t time.Time) error  { return c.port.SetReadDeadline(t) }
func (c *ethClientConn) SetWriteDeadline(t time.Time) error { return c.port.SetWriteDeadline(t) }

func makeTestMAC(last byte) net.HardwareAddr {
	return net.HardwareAddr{0x02, 0x00, 0x5E, 0x10, 0x00, last}
}

func createEthernetSessionPair(
	tb testing.TB,
	mtu int,
	cfg *Config,
	blockWhenFull bool,
) (*ethSwitch, *Listener, *Session, *Session, func()) {
	tb.Helper()
	sw := newEthSwitch(mtu, blockWhenFull)
	srvMAC := makeTestMAC(0x01)
	cliMAC := makeTestMAC(0x02)

	srvPort := sw.attach(srvMAC)
	ln, err := ListenPacket(srvPort, mtu, cfg)
	if err != nil {
		_ = srvPort.Close()
		tb.Fatalf("ListenPacket over Ethernet failed: %v", err)
	}

	cliConn := sw.dialConn(cliMAC, srvMAC)
	cli, err := DialConfig(cliConn, cfg)
	if err != nil {
		_ = cliConn.Close()
		_ = ln.Close()
		tb.Fatalf("DialConfig over Ethernet failed: %v", err)
	}

	srv, err := ln.Accept()
	if err != nil {
		_ = cli.Close()
		_ = cliConn.Close()
		_ = ln.Close()
		tb.Fatalf("Accept over Ethernet failed: %v", err)
	}

	cleanup := func() {
		sw.flushHeld()
		_ = cli.Close()
		_ = srv.Close()
		_ = cliConn.Close()
		_ = ln.Close()
	}
	return sw, ln, srv, cli, cleanup
}

// ============================================================================
// 1. ETHERNET LAYER-2 FUNCTIONAL, SECURITY & RESILIENCE TESTS
// ============================================================================

// Verifies bidirectional channel communication directly over IEEE 802.3 Ethernet II
// frames (EtherType 0x88B5), including 60-byte minimum Ethernet frame padding and
// 1514-byte maximum Ethernet frame enforcement.
func TestEthernet_SingleChannel_Echo_And_WireFrameValidation(t *testing.T) {
	defer goleak.VerifyNone(t)

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.RetransmitTimeout = 25 * time.Millisecond

	sw, _, srv, cli, cleanup := createEthernetSessionPair(t, ethStandardMTU, cfg, true)
	defer cleanup()

	chSrv, err := srv.OpenChannel("eth0")
	if err != nil {
		t.Fatal(err)
	}
	chCli, err := cli.OpenChannel("eth0")
	if err != nil {
		t.Fatal(err)
	}

	msg := []byte("hello muxocket v3 over raw IEEE 802.3 Ethernet II!")
	go func() { _, _ = chCli.Write(msg) }()

	got := make([]byte, len(msg))
	if _, err := io.ReadFull(chSrv, got); err != nil {
		t.Fatalf("server ReadFull over Ethernet failed: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("payload mismatch: got %q want %q", got, msg)
	}

	go func() { _, _ = chSrv.Write(got) }()
	echo := make([]byte, len(msg))
	if _, err := io.ReadFull(chCli, echo); err != nil {
		t.Fatalf("client ReadFull echo over Ethernet failed: %v", err)
	}
	if !bytes.Equal(echo, msg) {
		t.Fatalf("echo mismatch: got %q want %q", echo, msg)
	}

	// Also send a tiny 2-byte frame to exercise IEEE 802.3 60-byte minimum wire padding.
	tiny := []byte("ok")
	go func() { _, _ = chCli.Write(tiny) }()
	gotTiny := make([]byte, len(tiny))
	if _, err := io.ReadFull(chSrv, gotTiny); err != nil || !bytes.Equal(gotTiny, tiny) {
		t.Fatalf("tiny frame mismatch: got %q err=%v", gotTiny, err)
	}

	// Verify real IEEE 802.3 wire invariants
	if sw.frameCount.Load() == 0 {
		t.Fatal("expected Ethernet wire frames to be transmitted")
	}
	if minW := sw.minWireLen.Load(); minW < ethMinWireFrame {
		t.Fatalf("Ethernet frame smaller than 60B IEEE 802.3 minimum: %d", minW)
	}
	if maxW := sw.maxWireLen.Load(); maxW > ethHeaderLen+ethLenFieldSize+ethStandardMTU {
		t.Fatalf("Ethernet frame exceeded 1514B standard wire limit: %d", maxW)
	}
	if sw.paddedCnt.Load() == 0 {
		t.Fatal("expected at least one short control/ACK frame to exercise 60B Ethernet padding")
	}
}

// Verifies 512 KiB encrypted bulk transfer over both Standard 1500B Ethernet (CUBIC + AES-128-GCM)
// and 9000B Jumbo Ethernet frames (BBR + ChaCha20-Poly1305).
func TestEthernet_LargeTransfer_Standard1500_And_Jumbo9000(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name   string
		mtu    int
		cc     CongestionAlgorithm
		cipher CipherSuite
	}{
		{"Standard1500_CUBIC_AES128GCM", ethStandardMTU, CongestionCUBIC, CipherAES128GCM},
		{"Jumbo9000_BBR_ChaCha20", ethJumboMTU, CongestionBBR, CipherChaCha20Poly1305},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Reliability = true
			cfg.RetransmitTimeout = 25 * time.Millisecond
			cfg.CongestionControl = tc.cc
			cfg.CipherSuite = tc.cipher

			sw, _, srv, cli, cleanup := createEthernetSessionPair(t, tc.mtu, cfg, true)
			defer cleanup()

			if cli.CipherSuite() != tc.cipher || srv.CipherSuite() != tc.cipher {
				t.Fatalf("cipher mismatch: cli=%v srv=%v want=%v", cli.CipherSuite(), srv.CipherSuite(), tc.cipher)
			}

			chCli, _ := cli.OpenChannel("bulk")
			chSrv, _ := srv.OpenChannel("bulk")

			const payloadSize = 512 * 1024
			data := make([]byte, payloadSize)
			_, _ = rand.Read(data)
			wantHash := sha256.Sum256(data)

			done := make(chan error, 1)
			go func() {
				recv := make([]byte, payloadSize)
				if _, err := io.ReadFull(chSrv, recv); err != nil {
					done <- err
					return
				}
				if gotHash := sha256.Sum256(recv); gotHash != wantHash {
					done <- fmt.Errorf("sha256 mismatch over Ethernet")
					return
				}
				done <- nil
			}()

			if _, err := chCli.Write(data); err != nil {
				t.Fatalf("Write failed: %v", err)
			}

			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("timeout reading 512 KiB over Ethernet")
			}

			maxAllowedWire := int64(ethHeaderLen + ethLenFieldSize + tc.mtu)
			if maxW := sw.maxWireLen.Load(); maxW > maxAllowedWire {
				t.Fatalf("wire frame exceeded Ethernet MTU: got %d max %d", maxW, maxAllowedWire)
			}
			// On Jumbo 9000, verify muXocket actually exploited frames larger than 1514B!
			if tc.mtu == ethJumboMTU && sw.maxWireLen.Load() <= 1514 {
				t.Fatalf("expected Jumbo Ethernet frames > 1514B, max wire frame was %d", sw.maxWireLen.Load())
			}
		})
	}
}

// ethSharedMACConn multiplexes multiple client sessions over a single shared MAC address
// to prove ListenPacket routes strictly by SessionID even at Layer 2.
type ethSharedMACConn struct {
	port   *ethPort
	remote *ethAddr
	in     chan []byte
	die    chan struct{}
	once   sync.Once
}

func (c *ethSharedMACConn) MaxDatagramSize() int { return c.port.sw.mtu }
func (c *ethSharedMACConn) Read(b []byte) (int, error) {
	select {
	case <-c.die:
		return 0, io.ErrClosedPipe
	case pkt := <-c.in:
		return copy(b, pkt), nil
	}
}
func (c *ethSharedMACConn) Write(b []byte) (int, error)       { return c.port.WriteTo(b, c.remote) }
func (c *ethSharedMACConn) Close() error                      { c.once.Do(func() { close(c.die) }); return nil }
func (c *ethSharedMACConn) LocalAddr() net.Addr               { return c.port.LocalAddr() }
func (c *ethSharedMACConn) RemoteAddr() net.Addr              { return c.remote }
func (c *ethSharedMACConn) SetDeadline(t time.Time) error     { return nil }
func (c *ethSharedMACConn) SetReadDeadline(t time.Time) error { return nil }
func (c *ethSharedMACConn) SetWriteDeadline(t time.Time) error { return nil }

// Tests 4 distinct MAC peers AND 2 independent sessions sharing the exact same source MAC
// connected concurrently to a single Ethernet ListenPacket.
func TestEthernet_MultipleMACPeers_And_SameMAC_SessionIDMultiplexing(t *testing.T) {
	defer goleak.VerifyNone(t)

	sw := newEthSwitch(ethStandardMTU, true)
	srvMAC := makeTestMAC(0x01)
	srvPort := sw.attach(srvMAC)

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.RetransmitTimeout = 25 * time.Millisecond

	ln, err := ListenPacket(srvPort, ethStandardMTU, cfg)
	if err != nil {
		_ = srvPort.Close()
		t.Fatal(err)
	}
	defer ln.Close()

	const distinctPeers = 4
	const sharedMACPeers = 2
	totalPeers := distinctPeers + sharedMACPeers

	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		var swg sync.WaitGroup
		for i := 0; i < totalPeers; i++ {
			s, err := ln.Accept()
			if err != nil {
				break
			}
			swg.Add(1)
			go func(sess *Session) {
				defer swg.Done()
				defer sess.Close()
				ch, err := sess.OpenChannel("l2mux")
				if err != nil {
					return
				}
				buf := make([]byte, 256)
				n, err := ch.Read(buf)
				if err != nil {
					return
				}
				_, _ = ch.Write(buf[:n])
				ch.CloseWrite()
				<-ch.Done()
			}(s)
		}
		swg.Wait()
	}()

	var wg sync.WaitGroup

	// 1. 4 distinct MAC peers
	for i := 0; i < distinctPeers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			cc := sw.dialConn(makeTestMAC(byte(0x10+id)), srvMAC)
			defer cc.Close()
			s, err := DialConfig(cc, cfg)
			if err != nil {
				t.Errorf("distinct MAC %d Dial failed: %v", id, err)
				return
			}
			defer s.Close()
			ch, _ := s.OpenChannel("l2mux")
			msg := []byte(fmt.Sprintf("eth-peer-%d", id))
			_, _ = ch.Write(msg)
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(ch, got); err != nil || !bytes.Equal(got, msg) {
				t.Errorf("distinct MAC %d mismatch: got %q err=%v", id, got, err)
			}
			_ = ch.Close()
		}(i)
	}

	// 2. 2 independent sessions sharing the exact same source MAC (02:00:5e:10:00:aa)
	sharedPort := sw.attach(makeTestMAC(0xAA))
	defer sharedPort.Close()

	sc1 := &ethSharedMACConn{port: sharedPort, remote: newEthAddr(srvMAC), in: make(chan []byte, 128), die: make(chan struct{})}
	sc2 := &ethSharedMACConn{port: sharedPort, remote: newEthAddr(srvMAC), in: make(chan []byte, 128), die: make(chan struct{})}
	defer sc1.Close()
	defer sc2.Close()

	var routeMu sync.RWMutex
	routes := make(map[uint64]*ethSharedMACConn)
	var pendingHS atomic.Pointer[ethSharedMACConn]

	demuxDone := make(chan struct{})
	go func() {
		defer close(demuxDone)
		buf := make([]byte, ethStandardMTU)
		for {
			n, _, err := sharedPort.ReadFrom(buf)
			if err != nil {
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			if len(pkt) >= longHeaderLen && isLongHeader(pkt[0]) {
				if tgt := pendingHS.Load(); tgt != nil {
					if pkt[0] == longPktHandshakeResp && len(pkt) >= longHeaderLen+8 {
						sid := binary.BigEndian.Uint64(pkt[longHeaderLen : longHeaderLen+8])
						routeMu.Lock()
						routes[sid] = tgt
						routeMu.Unlock()
					}
					select {
					case tgt.in <- pkt:
					case <-tgt.die:
					}
				}
				continue
			}
			if len(pkt) >= ShortHeaderBaseLen && isShortHeader(pkt[0]) {
				sid := binary.BigEndian.Uint64(pkt[1:9])
				routeMu.RLock()
				tgt := routes[sid]
				routeMu.RUnlock()
				if tgt != nil {
					select {
					case tgt.in <- pkt:
					case <-tgt.die:
					}
				}
			}
		}
	}()

	// Dial both shared-MAC sessions sequentially so handshake responses route cleanly,
	// then transfer data concurrently across both sessions sharing the exact same MAC.
	pendingHS.Store(sc1)
	sA, err := DialConfig(sc1, cfg)
	if err != nil {
		t.Fatalf("shared-MAC session 1 Dial failed: %v", err)
	}
	pendingHS.Store(sc2)
	sB, err := DialConfig(sc2, cfg)
	if err != nil {
		_ = sA.Close()
		t.Fatalf("shared-MAC session 2 Dial failed: %v", err)
	}
	pendingHS.Store(nil)

	for idx, sess := range []*Session{sA, sB} {
		wg.Add(1)
		go func(id int, s *Session) {
			defer wg.Done()
			defer s.Close()
			ch, _ := s.OpenChannel("l2mux")
			msg := []byte(fmt.Sprintf("same-mac-session-%d", id))
			_, _ = ch.Write(msg)
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(ch, got); err != nil || !bytes.Equal(got, msg) {
				t.Errorf("shared-MAC session %d mismatch: got %q err=%v", id, got, err)
			}
			_ = ch.Close()
		}(idx, sess)
	}

	wg.Wait()
	_ = sharedPort.Close()
	<-demuxDone
	<-srvDone
}

// Verifies RFC 9002 SACK + fast retransmit + PTO recovery over a lossy & reordering
// Layer-2 Ethernet switch (~10% packet drop + out-of-order frame swapping).
func TestEthernet_LossAndReordering_ReliableRecovery(t *testing.T) {
	defer goleak.VerifyNone(t)

	sw := newEthSwitch(ethStandardMTU, false)

	srvMAC := makeTestMAC(0x01)
	cliMAC := makeTestMAC(0x02)
	srvPort := sw.attach(srvMAC)

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.RetransmitTimeout = 25 * time.Millisecond
	cfg.MaxRetransmit = 24

	ln, err := ListenPacket(srvPort, ethStandardMTU, cfg)
	if err != nil {
		_ = srvPort.Close()
		t.Fatal(err)
	}
	defer ln.Close()

	cliConn := sw.dialConn(cliMAC, srvMAC)
	defer cliConn.Close()
	cli, err := DialConfig(cliConn, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	chCli, _ := cli.OpenChannel("loss")
	chSrv, _ := srv.OpenChannel("loss")

	// Enable 10% L2 frame loss + out-of-order frame swapping for the data transfer.
	sw.dropMod.Store(10)
	sw.reorderMod.Store(7)

	const payloadSize = 128 * 1024
	payload := make([]byte, payloadSize)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	done := make(chan error, 1)
	go func() {
		recv := make([]byte, payloadSize)
		if _, err := io.ReadFull(chSrv, recv); err != nil {
			done <- err
			return
		}
		if sha256.Sum256(recv) != wantHash {
			done <- errors.New("sha256 mismatch over lossy Ethernet")
			return
		}
		done <- nil
	}()

	if _, err := chCli.Write(payload); err != nil {
		t.Fatalf("Write over lossy Ethernet failed: %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout recovering 128 KiB over lossy/reordering Ethernet")
	}

	if cli.getRecovery().fastRetransmits.Load() == 0 {
		t.Log("note: recovered primarily via PTO rather than 3-packet fast retransmit")
	}
}

// Verifies full Protocol v3 security stack over Layer-2 Ethernet:
//  1. Server static Ed25519 key pinning (Config.PrivateKey + client VerifyPeerKey)
//  2. Stateless MAC-bound HMAC Retry cookies (RetryAlways)
//  3. Spoofed MAC resumption rejected with 45B PKT_RETRY (0.25x anti-amplification)
//  4. Legitimate NIC/MAC migration resumes cleanly with unlinkable SessionID rotation
func TestEthernet_StatelessRetry_KeyPinning_And_MACMigration(t *testing.T) {
	defer goleak.VerifyNone(t)

	srvPub, srvPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, cliPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	sw := newEthSwitch(ethStandardMTU, true)
	srvMAC := makeTestMAC(0x01)
	cliMAC1 := makeTestMAC(0x21)
	cliMAC2 := makeTestMAC(0x22)
	spoofMAC := makeTestMAC(0x99)

	srvCfg := DefaultConfig()
	srvCfg.Reliability = true
	srvCfg.AllowConnectionResumption = true
	srvCfg.ConnectionResumeTimeout = 3 * time.Second
	srvCfg.StatelessRetry = RetryAlways
	srvCfg.PrivateKey = srvPriv
	srvCfg.SessionIDPoolSize = 4
	srvCfg.RetransmitTimeout = 25 * time.Millisecond

	srvPort := sw.attach(srvMAC)
	ln, err := ListenPacket(srvPort, ethStandardMTU, srvCfg)
	if err != nil {
		_ = srvPort.Close()
		t.Fatal(err)
	}
	defer ln.Close()

	srvCh := make(chan *Session, 1)
	go func() {
		if s, err := ln.Accept(); err == nil {
			srvCh <- s
		}
	}()

	cliCfg := DefaultConfig()
	cliCfg.Reliability = true
	cliCfg.AllowConnectionResumption = true
	cliCfg.VerifyPeerKey = func(got ed25519.PublicKey) error {
		if !bytes.Equal(got, srvPub) {
			return ErrPeerKeyRejected
		}
		return nil
	}

	conn1 := sw.dialConn(cliMAC1, srvMAC)
	d := Dialer{Config: cliCfg, PrivateKey: cliPriv}
	cli, err := d.Dial(conn1)
	if err != nil {
		_ = conn1.Close()
		t.Fatalf("Ethernet Dial with RetryAlways + key pinning failed: %v", err)
	}
	defer cli.Close()
	srv := <-srvCh
	defer srv.Close()

	// Wait briefly for server's spare Session IDs to arrive so migration rotates SID.
	time.Sleep(30 * time.Millisecond)
	origSID := cli.ID()

	// Spoofed resumption from an unvalidated MAC (no Retry token) must receive ONLY 45B PKT_RETRY.
	spoofConn := sw.dialConn(spoofMAC, srvMAC)
	defer spoofConn.Close()
	resumeInit, err := BuildInitiatorHandshake(origSID, 1, cliPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = spoofConn.Write(resumeInit)
	_ = spoofConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	reply := make([]byte, 512)
	rn, err := spoofConn.Read(reply)
	if err != nil || rn != longHeaderLen+retryPayloadLen || reply[0] != longPktRetry {
		t.Fatalf("expected 45B PKT_RETRY on changed-MAC resumption, got n=%d type=0x%02x err=%v", rn, reply[0], err)
	}
	if srv.RemoteAddr().String() != cliMAC1.String() {
		t.Fatalf("spoofed MAC hijacked active Ethernet session: got %s want %s", srv.RemoteAddr().String(), cliMAC1.String())
	}

	// Legitimate NIC/MAC migration: dial new Ethernet port on cliMAC2 and Resume().
	conn2 := sw.dialConn(cliMAC2, srvMAC)
	if err := cli.Resume(conn2); err != nil {
		_ = conn2.Close()
		t.Fatalf("Ethernet MAC-migration Resume failed: %v", err)
	}
	if cli.ID() == origSID {
		t.Fatalf("expected unlinkable SessionID rotation across MAC migration, stayed %x", origSID)
	}
	if srv.RemoteAddr().String() != cliMAC2.String() {
		t.Fatalf("server did not migrate to new MAC: got %s want %s", srv.RemoteAddr().String(), cliMAC2.String())
	}

	chCli, _ := cli.OpenChannel("mig")
	chSrv, _ := srv.OpenChannel("mig")
	msg := []byte("migrated-to-new-ethernet-mac")
	go func() { _, _ = chCli.Write(msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(chSrv, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("post-migration Ethernet read failed: got=%q err=%v", got, err)
	}
}

// Verifies dialer.go handles raw IEEE 802.3 46-byte minimum payload zero-padding
// on 45-byte PKT_RETRY packets when no L2 length prefix is stripped by the driver.
type rawPaddedEthConn struct {
	*ethClientConn
}

func (r *rawPaddedEthConn) Read(b []byte) (int, error) {
	n, err := r.ethClientConn.Read(b)
	if err != nil {
		return n, err
	}
	// Emulate a raw NIC / AF_PACKET socket delivering a 46-byte zero-padded Ethernet payload.
	if n < 46 && len(b) >= 46 {
		clear(b[n:46])
		n = 46
	}
	return n, nil
}

func TestEthernet_RawNIC_46ByteMinPad_RetryTolerance(t *testing.T) {
	defer goleak.VerifyNone(t)

	sw := newEthSwitch(ethStandardMTU, true)
	srvMAC := makeTestMAC(0x01)
	cliMAC := makeTestMAC(0x33)

	cfg := DefaultConfig()
	cfg.StatelessRetry = RetryAlways
	srvPort := sw.attach(srvMAC)
	ln, err := ListenPacket(srvPort, ethStandardMTU, cfg)
	if err != nil {
		_ = srvPort.Close()
		t.Fatal(err)
	}
	defer ln.Close()

	srvCh := make(chan *Session, 1)
	go func() {
		if s, err := ln.Accept(); err == nil {
			srvCh <- s
		}
	}()

	paddedConn := &rawPaddedEthConn{ethClientConn: sw.dialConn(cliMAC, srvMAC)}
	defer paddedConn.Close()

	cli, err := DialConfig(paddedConn, cfg)
	if err != nil {
		t.Fatalf("Dial failed on 46-byte IEEE 802.3 padded PKT_RETRY: %v", err)
	}
	srv := <-srvCh
	_ = cli.Close()
	_ = srv.Close()
}

// ============================================================================
// 2. ETHERNET LAYER-2 BENCHMARKS
// ============================================================================

// BenchmarkEthernet_Throughput measures full end-to-end encrypted throughput over
// IEEE 802.3 Ethernet II wire frames across Standard 1500B and Jumbo 9000B MTUs.
func BenchmarkEthernet_Throughput(b *testing.B) {
	cases := []struct {
		name     string
		mtu      int
		reliable bool
		cc       CongestionAlgorithm
		cipher   CipherSuite
	}{
		{"Standard1500_Reliable_CUBIC_AES", ethStandardMTU, true, CongestionCUBIC, CipherAES128GCM},
		{"Standard1500_Reliable_BBR_ChaCha20", ethStandardMTU, true, CongestionBBR, CipherChaCha20Poly1305},
		{"Standard1500_Unreliable_AES", ethStandardMTU, false, CongestionNone, CipherAES128GCM},
		{"Jumbo9000_Reliable_CUBIC_AES", ethJumboMTU, true, CongestionCUBIC, CipherAES128GCM},
	}

	const chunkSize = 64 * 1024
	payload := make([]byte, chunkSize)
	_, _ = rand.Read(payload)

	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			cfg := DefaultConfig()
			cfg.Reliability = tc.reliable
			cfg.CongestionControl = tc.cc
			cfg.CipherSuite = tc.cipher
			cfg.KeepAlive = false
			cfg.RetransmitTimeout = 50 * time.Millisecond

			_, _, srv, cli, cleanup := createEthernetSessionPair(b, tc.mtu, cfg, true)
			defer cleanup()

			chCli, err := cli.OpenChannel("ethb")
			if err != nil {
				b.Fatal(err)
			}
			chSrv, err := srv.OpenChannel("ethb")
			if err != nil {
				b.Fatal(err)
			}

			b.SetBytes(chunkSize)
			b.ReportAllocs()
			b.ResetTimer()

			done := make(chan error, 1)
			go func() {
				recv := make([]byte, chunkSize)
				for i := 0; i < b.N; i++ {
					if _, err := io.ReadFull(chSrv, recv); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}()

			for i := 0; i < b.N; i++ {
				if _, err := chCli.Write(payload); err != nil {
					b.Fatalf("Write error: %v", err)
				}
			}

			if err := <-done; err != nil {
				b.Fatalf("Read error: %v", err)
			}
			b.StopTimer()
			_ = chCli.Close()
			_ = chSrv.Close()
		})
	}
}

// BenchmarkEthernet_MultiChannel measures 8 concurrent multiplexed channels over a
// single 1500-byte Ethernet link.
func BenchmarkEthernet_MultiChannel(b *testing.B) {
	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.KeepAlive = false

	_, _, srv, cli, cleanup := createEthernetSessionPair(b, ethStandardMTU, cfg, true)
	defer cleanup()

	const numChannels = 8
	const chunkSize = 16 * 1024
	buf := make([]byte, chunkSize)
	_, _ = rand.Read(buf)

	var cliChans [numChannels]*Channel
	var srvChans [numChannels]*Channel
	for i := 0; i < numChannels; i++ {
		lbl := fmt.Sprintf("eth%02d", i)
		cliChans[i], _ = cli.OpenChannel(lbl)
		srvChans[i], _ = srv.OpenChannel(lbl)
	}

	b.SetBytes(int64(chunkSize * numChannels))
	b.ReportAllocs()
	b.ResetTimer()

	var wg sync.WaitGroup
	wg.Add(numChannels)
	for i := 0; i < numChannels; i++ {
		go func(c *Channel) {
			defer wg.Done()
			recv := make([]byte, chunkSize)
			for j := 0; j < b.N; j++ {
				if _, err := io.ReadFull(c, recv); err != nil {
					return
				}
			}
		}(srvChans[i])
	}

	for j := 0; j < b.N; j++ {
		for i := 0; i < numChannels; i++ {
			if _, err := cliChans[i].Write(buf); err != nil {
				b.Fatalf("Write error: %v", err)
			}
		}
	}
	wg.Wait()
	b.StopTimer()
}

// BenchmarkEthernet_Latency_PingPong measures round-trip time over Ethernet II
// (including L2 wire encode/decode, 60B padding, Header Protection, and AEAD).
func BenchmarkEthernet_Latency_PingPong(b *testing.B) {
	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.KeepAlive = false

	_, _, srv, cli, cleanup := createEthernetSessionPair(b, ethStandardMTU, cfg, true)
	defer cleanup()

	chCli, _ := cli.OpenChannel("ping")
	chSrv, _ := srv.OpenChannel("ping")

	msg := []byte("ping")
	recv := make([]byte, len(msg))

	go func() {
		echoBuf := make([]byte, len(msg))
		for {
			if _, err := io.ReadFull(chSrv, echoBuf); err != nil {
				return
			}
			if _, err := chSrv.Write(echoBuf); err != nil {
				return
			}
		}
	}()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := chCli.Write(msg); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(chCli, recv); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}

// BenchmarkEthernet_Handshake measures full 1-RTT Protocol v3 handshake cost over L2 Ethernet
// (X25519 + Ed25519 + HKDF + session registration + teardown).
func BenchmarkEthernet_Handshake(b *testing.B) {
	sw := newEthSwitch(ethStandardMTU, true)
	srvMAC := makeTestMAC(0x01)
	cliMAC := makeTestMAC(0x02)

	cfg := DefaultConfig()
	cfg.KeepAlive = false
	cfg.StatelessRetry = RetryNever

	srvPort := sw.attach(srvMAC)
	ln, err := ListenPacket(srvPort, ethStandardMTU, cfg)
	if err != nil {
		_ = srvPort.Close()
		b.Fatal(err)
	}
	defer ln.Close()

	accDone := make(chan struct{})
	go func() {
		defer close(accDone)
		for {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			_ = s.Close()
		}
	}()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		cc := sw.dialConn(cliMAC, srvMAC)
		s, err := DialConfig(cc, cfg)
		if err != nil {
			_ = cc.Close()
			b.Fatal(err)
		}
		_ = s.Close()
		_ = cc.Close()
	}
	b.StopTimer()
	_ = ln.Close()
	<-accDone
}

// ============================================================================
// L2 ZERO-ALLOC FAST-PATH INTERFACE TESTS (RawPacketReader / PacketSourceResolver / PeerWriterFactory)
// ============================================================================

type instrumentedEthPort struct {
	*ethPort
	readFromCalls      atomic.Int64
	readRawCalls       atomic.Int64
	resolveAddrCalls   atomic.Int64
	writeToCalls       atomic.Int64
	newPeerWriterCalls atomic.Int64
	peerWriteCalls     atomic.Int64
}

func (p *instrumentedEthPort) ReadFrom(b []byte) (int, net.Addr, error) {
	p.readFromCalls.Add(1)
	return p.ethPort.ReadFrom(b)
}

func (p *instrumentedEthPort) ReadPacketRaw(dst []byte) (int, int, error) {
	p.readRawCalls.Add(1)
	return p.ethPort.ReadPacketRaw(dst)
}

func (p *instrumentedEthPort) ResolveSourceAddr(rawFrame []byte) net.Addr {
	p.resolveAddrCalls.Add(1)
	return p.ethPort.ResolveSourceAddr(rawFrame)
}

func (p *instrumentedEthPort) WriteTo(b []byte, addr net.Addr) (int, error) {
	p.writeToCalls.Add(1)
	return p.ethPort.WriteTo(b, addr)
}

type countingWriter struct {
	io.Writer
	count *atomic.Int64
}

func (w *countingWriter) Write(b []byte) (int, error) {
	w.count.Add(1)
	return w.Writer.Write(b)
}

func (p *instrumentedEthPort) NewPeerWriter(raddr net.Addr) (io.Writer, error) {
	p.newPeerWriterCalls.Add(1)
	w, err := p.ethPort.NewPeerWriter(raddr)
	if err != nil {
		return nil, err
	}
	return &countingWriter{Writer: w, count: &p.peerWriteCalls}, nil
}

// TestL2FastPath_LazySourceAddr_And_PeerWriter proves that ListenPacket:
//  1. Uses ReadPacketRaw exclusively (ReadFrom == 0).
//  2. Invokes ResolveSourceAddr ONLY for handshake & resumption packets (never for 1-RTT data).
//  3. Binds a PeerWriter once per session/resumption and routes all server TX through it (WriteTo == 0).
func TestL2FastPath_LazySourceAddr_And_PeerWriter(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	sw := newEthSwitch(ethStandardMTU, true)
	srvMAC := makeTestMAC(0x01)
	cliMAC := makeTestMAC(0x02)

	srvPort := &instrumentedEthPort{ethPort: sw.attach(srvMAC)}
	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.KeepAlive = false
	cfg.StatelessRetry = RetryNever
	cfg.AllowConnectionResumption = true

	ln, err := ListenPacket(srvPort, ethStandardMTU, cfg)
	if err != nil {
		_ = srvPort.Close()
		t.Fatalf("ListenPacket failed: %v", err)
	}
	defer ln.Close()

	cliConn1 := sw.dialConn(cliMAC, srvMAC)
	cli, err := DialConfig(cliConn1, cfg)
	if err != nil {
		_ = cliConn1.Close()
		t.Fatalf("DialConfig failed: %v", err)
	}
	defer cli.Close()

	srv, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept failed: %v", err)
	}
	defer srv.Close()

	chCli, err := cli.OpenChannel("l2fast")
	if err != nil {
		t.Fatal(err)
	}
	chSrv, err := srv.OpenChannel("l2fast")
	if err != nil {
		t.Fatal(err)
	}

	// Transfer 64 KiB (dozens of 1-RTT DATA and ACK packets) both ways.
	const totalBytes = 64 * 1024
	payload := make([]byte, totalBytes)
	_, _ = rand.Read(payload)

	done := make(chan error, 1)
	go func() {
		got := make([]byte, totalBytes)
		if _, err := io.ReadFull(chSrv, got); err != nil {
			done <- err
			return
		}
		if !bytes.Equal(got, payload) {
			done <- errors.New("payload mismatch")
			return
		}
		_, err := chSrv.Write(got[:4096])
		done <- err
	}()

	if _, err := chCli.Write(payload); err != nil {
		t.Fatalf("client Write failed: %v", err)
	}
	reply := make([]byte, 4096)
	if _, err := io.ReadFull(chCli, reply); err != nil {
		t.Fatalf("client ReadFull reply failed: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("server transfer failed: %v", err)
	}

	// Verify resumption from the same MAC also triggers lazy ResolveSourceAddr + NewPeerWriter once.
	_ = cliConn1.Close()
	cliConn2 := sw.dialConn(cliMAC, srvMAC)
	defer cliConn2.Close()
	if err := cli.Resume(cliConn2); err != nil {
		t.Fatalf("Resume failed: %v", err)
	}

	msg := []byte("post-resume-l2-fast-path")
	go func() { _, _ = chCli.Write(msg) }()
	gotPost := make([]byte, len(msg))
	if _, err := io.ReadFull(chSrv, gotPost); err != nil {
		t.Fatalf("post-resume ReadFull failed: %v", err)
	}
	if !bytes.Equal(gotPost, msg) {
		t.Fatalf("post-resume mismatch: got %q want %q", gotPost, msg)
	}

	if got := srvPort.readFromCalls.Load(); got != 0 {
		t.Fatalf("expected 0 legacy ReadFrom calls, got %d", got)
	}
	if got := srvPort.readRawCalls.Load(); got < 40 {
		t.Fatalf("expected >=40 ReadPacketRaw calls for 64KiB transfer, got %d", got)
	}
	if got := srvPort.resolveAddrCalls.Load(); got != 2 {
		t.Fatalf("expected ResolveSourceAddr called exactly 2 times (init + resume), got %d", got)
	}
	if got := srvPort.newPeerWriterCalls.Load(); got != 2 {
		t.Fatalf("expected NewPeerWriter called exactly 2 times (init + resume), got %d", got)
	}
	if got := srvPort.writeToCalls.Load(); got != 0 {
		t.Fatalf("expected 0 legacy WriteTo calls (all TX via PeerWriter), got %d", got)
	}
	if got := srvPort.peerWriteCalls.Load(); got < 10 {
		t.Fatalf("expected >=10 PeerWriter.Write calls, got %d", got)
	}
}

type faultyRawL2Conn struct {
	addr    *ethAddr
	results []struct {
		off, length int
		payload     []byte
		err         error
	}
	idx int
}

func (f *faultyRawL2Conn) Read(b []byte) (int, error) { return 0, io.EOF }
func (f *faultyRawL2Conn) ReadPacketRaw(dst []byte) (int, int, error) {
	if f.idx >= len(f.results) {
		return 0, 0, io.EOF
	}
	r := f.results[f.idx]
	f.idx++
	if r.err != nil {
		return 0, 0, r.err
	}
	if r.off >= 0 && r.length > 0 && r.off+r.length <= len(dst) {
		copy(dst[r.off:r.off+r.length], r.payload)
	}
	return r.off, r.length, nil
}
func (f *faultyRawL2Conn) Write(b []byte) (int, error)        { return len(b), nil }
func (f *faultyRawL2Conn) Close() error                       { return nil }
func (f *faultyRawL2Conn) LocalAddr() net.Addr                { return f.addr }
func (f *faultyRawL2Conn) RemoteAddr() net.Addr               { return f.addr }
func (f *faultyRawL2Conn) SetDeadline(_ time.Time) error      { return nil }
func (f *faultyRawL2Conn) SetReadDeadline(_ time.Time) error  { return nil }
func (f *faultyRawL2Conn) SetWriteDeadline(_ time.Time) error { return nil }
func (f *faultyRawL2Conn) MaxDatagramSize() int               { return 1500 }
func (f *faultyRawL2Conn) HeaderHeadroom() int                { return 32 }

// TestL2FastPath_MalformedOffsets_SafeDrop verifies out-of-bounds (offset, length)
// returned by a custom RawPacketReader are safely skipped without panicking or
// corrupting allocator slabs.
func TestL2FastPath_MalformedOffsets_SafeDrop(t *testing.T) {
	validPayload := []byte("valid-after-bad-offsets")
	conn := &faultyRawL2Conn{
		addr: newEthAddr(makeTestMAC(0x55)),
		results: []struct {
			off, length int
			payload     []byte
			err         error
		}{
			{off: -1, length: 10},       // negative offset
			{off: 16, length: 0},        // zero length
			{off: 16, length: -5},       // negative length
			{off: 999999, length: 10},   // off+len > len(dst)
			{off: 32, length: len(validPayload), payload: validPayload},
		},
	}

	dc, ok := wrapTransport(conn).(*datagramConn)
	if !ok {
		t.Fatal("expected *datagramConn for RawPacketReader conn")
	}
	if dc.headroom != 32 {
		t.Fatalf("expected headroom=32 from HeaderHeadroom(), got %d", dc.headroom)
	}

	data, head, err := dc.ReadPacket()
	if err != nil {
		t.Fatalf("ReadPacket failed: %v", err)
	}
	if !bytes.Equal(data, validPayload) {
		t.Fatalf("got %q want %q", data, validPayload)
	}
	if &data[0] != &(*head)[32] {
		t.Fatalf("expected zero-memmove slice at offset 32")
	}
	if err := defaultAllocator.Put(head); err != nil {
		t.Fatalf("Put(head) failed: %v", err)
	}
}
