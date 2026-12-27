//go:build linux

package muxocket

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Real Linux AF_PACKET (SOCK_RAW) Ethernet tests & benchmarks.
// Requires root or CAP_NET_RAW (automatically skipped without privileges):
//
//	sudo $(which go) test -v -run=TestRawEthernet_ .
//	sudo $(which go) test -run='^$' -bench=BenchmarkRawEthernet_ -benchmem .
//
// Set MUXOCKET_ETH_IFACE (default "lo") to target a veth pair or physical NIC.

func htons16(v uint16) uint16 {
	return (v&0x00FF)<<8 | (v&0xFF00)>>8
}

// buildEthBPFFilter builds an 8-instruction classic BPF program that accepts
// only Ethernet II frames whose DstMAC == dstMAC and EtherType == etherType.
// Attached via SO_ATTACH_FILTER, it drops unrelated traffic and loopback TX
// frames destined to other MACs inside the kernel before waking userspace.
func buildEthBPFFilter(dstMAC [6]byte, etherType uint16) [8]unix.SockFilter {
	macHi := binary.BigEndian.Uint32(dstMAC[0:4])
	macLo := uint32(binary.BigEndian.Uint16(dstMAC[4:6]))
	return [8]unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},              // [0] A = frame[0:4]
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 5, K: macHi}, // [1] if != macHi -> [7]
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 4},              // [2] A = frame[4:6]
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 3, K: macLo}, // [3] if != macLo -> [7]
		{Code: unix.BPF_LD | unix.BPF_H | unix.BPF_ABS, K: 12},             // [4] A = EtherType
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: uint32(etherType)}, // [5] if != etherType -> [7]
		{Code: unix.BPF_RET | unix.BPF_K, K: 0x00040000},                   // [6] accept up to 256 KiB
		{Code: unix.BPF_RET | unix.BPF_K, K: 0},                            // [7] drop
	}
}

// ethZeroPad supplies zero-fill bytes for IEEE 802.3 minimum 60-byte frames in
// scatter-gather sendmmsg without copying payload bytes.
var ethZeroPad [ethMinWireFrame]byte

// rawEthPeerWriter is a pre-bound, zero-allocation, zero-copy L2 Ethernet frame
// writer for a single destination MAC over a bound AF_PACKET SOCK_RAW socket.
// Implements both io.Writer (single frame) and BatchPacketWriter (scatter-gather SYS_SENDMMSG).
type rawEthPeerWriter struct {
	sock    *rawEthSocket
	writeFn func(uintptr) bool
	batchFn func(uintptr) bool

	mu    sync.Mutex
	txBuf []byte // single-frame buffer with pre-initialized [0:14] = DstMAC | SrcMAC | EtherType
	frame []byte
	err   error

	// Zero-copy scatter-gather SYS_SENDMMSG state (0 allocs/op, 0 payload copies,
	// up to maxTxBatchSize frames/syscall; uses bound AF_PACKET packet_cached_dev_get fast path).
	hdrs     [maxTxBatchSize][ethHeaderLen + ethLenFieldSize]byte
	iovs     [maxTxBatchSize * 3]unix.Iovec
	msgs     [maxTxBatchSize]mmsghdr
	curMsgs  []mmsghdr
	sent     int
	batchErr error
}

func newRawEthPeerWriter(sock *rawEthSocket, dstMAC [6]byte) *rawEthPeerWriter {
	bufCap := ethHeaderLen + ethLenFieldSize + sock.mtu + 64
	if bufCap < ethMinWireFrame {
		bufCap = ethMinWireFrame
	}
	txBuf := make([]byte, bufCap)
	copy(txBuf[0:6], dstMAC[:])
	copy(txBuf[6:12], sock.mac[:])
	binary.BigEndian.PutUint16(txBuf[12:14], ethEtherTypeMuxocket)

	pw := &rawEthPeerWriter{
		sock:  sock,
		txBuf: txBuf,
	}
	for i := 0; i < maxTxBatchSize; i++ {
		copy(pw.hdrs[i][0:6], dstMAC[:])
		copy(pw.hdrs[i][6:12], sock.mac[:])
		binary.BigEndian.PutUint16(pw.hdrs[i][12:14], ethEtherTypeMuxocket)

		pw.iovs[i*3].Base = &pw.hdrs[i][0]
		pw.iovs[i*3].SetLen(ethHeaderLen + ethLenFieldSize)
		pw.iovs[i*3+2].Base = &ethZeroPad[0]

		// Bound AF_PACKET SOCK_RAW socket uses msg_name == NULL to hit Linux kernel
		// af_packet.c packet_cached_dev_get(po) fast path (skipping sockaddr_ll copy & ifindex lookup).
		pw.msgs[i].hdr.Iov = &pw.iovs[i*3]
	}
	pw.writeFn = pw.doSend
	pw.batchFn = pw.doSendBatch
	return pw
}

func (pw *rawEthPeerWriter) doSend(fd uintptr) bool {
	for {
		_, err := unix.Write(int(fd), pw.frame)
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return false
		}
		pw.err = err
		return true
	}
}

func (pw *rawEthPeerWriter) doSendBatch(fd uintptr) bool {
	for {
		n, err := sendmmsgSyscall(int(fd), pw.curMsgs)
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return false
		}
		pw.sent = n
		pw.batchErr = err
		return true
	}
}

func (pw *rawEthPeerWriter) WritePackets(pkts [][]byte) error {
	if pw.sock.closed.Load() {
		return net.ErrClosed
	}
	if len(pkts) == 0 {
		return nil
	}

	pw.mu.Lock()
	defer pw.mu.Unlock()

	for len(pkts) > 0 {
		batch := len(pkts)
		if batch > maxTxBatchSize {
			batch = maxTxBatchSize
		}
		for i := 0; i < batch; i++ {
			b := pkts[i]
			if len(b) > pw.sock.mtu {
				for j := 0; j < i; j++ {
					pw.iovs[j*3+1].Base = nil
				}
				return syscall.EMSGSIZE
			}
			binary.BigEndian.PutUint16(pw.hdrs[i][14:16], uint16(len(b)))
			base := i * 3
			if len(b) > 0 {
				pw.iovs[base+1].Base = &b[0]
				pw.iovs[base+1].SetLen(len(b))
			} else {
				pw.iovs[base+1].Base = nil
				pw.iovs[base+1].SetLen(0)
			}
			wireLen := ethHeaderLen + ethLenFieldSize + len(b)
			if wireLen < ethMinWireFrame {
				pw.iovs[base+2].SetLen(ethMinWireFrame - wireLen)
				pw.msgs[i].hdr.SetIovlen(3)
			} else {
				pw.msgs[i].hdr.SetIovlen(2)
			}
			pw.msgs[i].len = 0
		}

		rem := pw.msgs[:batch]
		for len(rem) > 0 {
			pw.curMsgs = rem
			pw.sent = 0
			pw.batchErr = nil
			rcErr := pw.sock.rawConn.Write(pw.batchFn)
			sent := pw.sent
			sendErr := pw.batchErr
			pw.curMsgs = nil
			if rcErr != nil {
				for i := 0; i < batch; i++ {
					pw.iovs[i*3+1].Base = nil
				}
				return rcErr
			}
			if sendErr != nil {
				for i := 0; i < batch; i++ {
					pw.iovs[i*3+1].Base = nil
				}
				return sendErr
			}
			if sent <= 0 {
				break
			}
			rem = rem[sent:]
		}
		for i := 0; i < batch; i++ {
			pw.iovs[i*3+1].Base = nil
		}
		pkts = pkts[batch:]
	}
	return nil
}

func (pw *rawEthPeerWriter) Write(b []byte) (int, error) {
	if pw.sock.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(b) > pw.sock.mtu {
		return 0, syscall.EMSGSIZE
	}

	pw.mu.Lock()
	wireLen := ethHeaderLen + ethLenFieldSize + len(b)
	padded := false
	if wireLen < ethMinWireFrame {
		wireLen = ethMinWireFrame
		padded = true
	}
	frame := pw.txBuf[:wireLen]
	binary.BigEndian.PutUint16(frame[14:16], uint16(len(b)))
	copy(frame[16:16+len(b)], b)
	if padded {
		clear(frame[16+len(b) : wireLen])
	}
	pw.frame = frame
	pw.err = nil
	rcErr := pw.sock.rawConn.Write(pw.writeFn)
	sendErr := pw.err
	pw.frame = nil
	pw.mu.Unlock()

	if rcErr != nil {
		return 0, rcErr
	}
	if sendErr != nil {
		return 0, sendErr
	}
	return len(b), nil
}

// rawEthSocket wraps a Linux AF_PACKET SOCK_RAW socket integrated with Go's
// netpoller (non-blocking fd via os.NewFile + SyscallConn) for real Layer-2
// IEEE 802.3 Ethernet II frames carrying EtherType 0x88B5.
//
// Implements RawPacketReader, PacketSourceResolver, PeerWriterFactory, and
// PacketHeaderHeadroom for zero-allocation, zero-memmove RX and TX.
type rawEthSocket struct {
	file    *os.File
	rawConn syscall.RawConn
	ifIndex int
	mtu     int
	mac     [6]byte
	addr    *ethAddr

	// Zero-alloc RX state (pre-bound SyscallConn.Read callbacks for single + recvmmsg batch).
	rxMu       sync.Mutex
	rxDst      []byte
	rxN        int
	rxErr      error
	rxFn       func(uintptr) bool
	rxScratch  []byte // used only by legacy ReadFrom/Read fallback
	rxIovs     [maxRxBatchSize]unix.Iovec
	rxMsgs     [maxRxBatchSize]mmsghdr
	rxCurMsgs  []mmsghdr
	rxBatchN   int
	rxBatchErr error
	rxBatchFn  func(uintptr) bool

	// Legacy WriteTo path (used for stateless PKT_RETRY / non-peer writes).
	txMu      sync.Mutex
	txBuf     []byte
	txFrame   []byte
	txSA      unix.SockaddrLinklayer
	txSAIface unix.Sockaddr
	txErr     error
	txFn      func(uintptr) bool

	closed atomic.Bool
}

func openRawEthSocket(ifaceName string, mac net.HardwareAddr, mtu int) (*rawEthSocket, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, err
	}
	protoBE := htons16(ethEtherTypeMuxocket)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(protoBE))
	if err != nil {
		return nil, err
	}

	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4*1024*1024)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 4*1024*1024)
	// Suppress dev_queue_xmit TX-tap duplicates on loopback/veth/NICs (Linux 4.20+).
	_ = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_IGNORE_OUTGOING, 1)
	// Bypass kernel qdisc lock/queuing layer on AF_PACKET TX (Linux 3.14+).
	_ = unix.SetsockoptInt(fd, unix.SOL_PACKET, unix.PACKET_QDISC_BYPASS, 1)

	localMAC := macKey(mac)
	// Attach classic BPF filter BEFORE bind so non-matching frames never enter the socket queue.
	bpfProg := buildEthBPFFilter(localMAC, ethEtherTypeMuxocket)
	_ = unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
		Len:    uint16(len(bpfProg)),
		Filter: &bpfProg[0],
	})

	bindAddr := &unix.SockaddrLinklayer{
		Protocol: protoBE,
		Ifindex:  iface.Index,
	}
	if err := unix.Bind(fd, bindAddr); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}

	f := os.NewFile(uintptr(fd), "af_packet:"+ifaceName)
	rc, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	bufCap := ethHeaderLen + ethLenFieldSize + mtu + 64
	if bufCap < 2048 {
		bufCap = 2048
	}
	txBuf := make([]byte, bufCap)
	copy(txBuf[6:12], localMAC[:])
	binary.BigEndian.PutUint16(txBuf[12:14], ethEtherTypeMuxocket)

	s := &rawEthSocket{
		file:      f,
		rawConn:   rc,
		ifIndex:   iface.Index,
		mtu:       mtu,
		mac:       localMAC,
		addr:      newEthAddr(mac),
		rxScratch: make([]byte, bufCap),
		txBuf:     txBuf,
		txSA: unix.SockaddrLinklayer{
			Protocol: protoBE,
			Ifindex:  iface.Index,
			Halen:    6,
		},
	}
	s.rxFn = s.doRecv
	for i := range s.rxMsgs {
		s.rxMsgs[i].hdr.Iov = &s.rxIovs[i]
		s.rxMsgs[i].hdr.SetIovlen(1)
	}
	s.rxBatchFn = s.doRecvBatch
	s.txSAIface = &s.txSA
	s.txFn = s.doLegacySend
	return s, nil
}

func (s *rawEthSocket) doRecv(fd uintptr) bool {
	for {
		n, err := unix.Read(int(fd), s.rxDst)
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return false
		}
		s.rxN = n
		s.rxErr = err
		return true
	}
}

func (s *rawEthSocket) doRecvBatch(fd uintptr) bool {
	for {
		n, err := recvmmsgSyscall(int(fd), s.rxCurMsgs)
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return false
		}
		s.rxBatchN = n
		s.rxBatchErr = err
		return true
	}
}

func (s *rawEthSocket) doLegacySend(fd uintptr) bool {
	for {
		err := unix.Sendto(int(fd), s.txFrame, 0, s.txSAIface)
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return false
		}
		s.txErr = err
		return true
	}
}

// HeaderHeadroom implements PacketHeaderHeadroom.
func (s *rawEthSocket) HeaderHeadroom() int {
	return ethHeaderLen + ethLenFieldSize + 48
}

// ReadPacketRaw implements RawPacketReader: reads an Ethernet II frame directly
// into dst via unix.Read (0 allocs, 0 extra copies, 0 memmove) and returns the
// payload slice bounds (offset=16, length=payLen).
func (s *rawEthSocket) ReadPacketRaw(dst []byte) (int, int, error) {
	if s.closed.Load() {
		return 0, 0, net.ErrClosed
	}
	s.rxMu.Lock()
	defer s.rxMu.Unlock()

	for {
		s.rxDst = dst
		s.rxN = 0
		s.rxErr = nil
		err := s.rawConn.Read(s.rxFn)
		n := s.rxN
		recvErr := s.rxErr
		s.rxDst = nil
		if err != nil {
			return 0, 0, err
		}
		if recvErr != nil {
			return 0, 0, recvErr
		}
		if n < ethMinWireFrame {
			continue
		}
		if binary.BigEndian.Uint16(dst[12:14]) != ethEtherTypeMuxocket {
			continue
		}
		if dst[0] != s.mac[0] || dst[1] != s.mac[1] || dst[2] != s.mac[2] ||
			dst[3] != s.mac[3] || dst[4] != s.mac[4] || dst[5] != s.mac[5] {
			continue
		}
		payLen := int(binary.BigEndian.Uint16(dst[14:16]))
		if payLen == 0 || ethHeaderLen+ethLenFieldSize+payLen > n {
			continue
		}
		return ethHeaderLen + ethLenFieldSize, payLen, nil
	}
}

// ReadPacketsRaw implements BatchPacketReader using SYS_RECVMMSG to receive up
// to maxRxBatchSize Ethernet II frames directly into muXocket's pooled slabs in
// a single syscall (0 allocs/op, 0 memmove).
func (s *rawEthSocket) ReadPacketsRaw(slots []RawPacketSlot) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	batch := len(slots)
	if batch == 0 {
		return 0, nil
	}
	if batch > maxRxBatchSize {
		batch = maxRxBatchSize
	}

	s.rxMu.Lock()
	defer s.rxMu.Unlock()

	for {
		for i := 0; i < batch; i++ {
			b := *slots[i].Buf
			s.rxIovs[i].Base = &b[0]
			s.rxIovs[i].SetLen(len(b))
			s.rxMsgs[i].hdr.Flags = 0
			s.rxMsgs[i].len = 0
		}

		s.rxCurMsgs = s.rxMsgs[:batch]
		s.rxBatchN = 0
		s.rxBatchErr = nil
		rcErr := s.rawConn.Read(s.rxBatchFn)
		count := s.rxBatchN
		recvErr := s.rxBatchErr
		s.rxCurMsgs = nil
		for i := 0; i < batch; i++ {
			s.rxIovs[i].Base = nil
		}

		if rcErr != nil {
			return 0, rcErr
		}
		if recvErr != nil {
			return 0, recvErr
		}

		out := 0
		for i := 0; i < count; i++ {
			n := int(s.rxMsgs[i].len)
			dst := *slots[i].Buf
			if n < ethMinWireFrame || n > len(dst) {
				continue
			}
			if binary.BigEndian.Uint16(dst[12:14]) != ethEtherTypeMuxocket {
				continue
			}
			if dst[0] != s.mac[0] || dst[1] != s.mac[1] || dst[2] != s.mac[2] ||
				dst[3] != s.mac[3] || dst[4] != s.mac[4] || dst[5] != s.mac[5] {
				continue
			}
			payLen := int(binary.BigEndian.Uint16(dst[14:16]))
			if payLen == 0 || ethHeaderLen+ethLenFieldSize+payLen > n {
				continue
			}
			if out != i {
				slots[out].Buf, slots[i].Buf = slots[i].Buf, slots[out].Buf
			}
			slots[out].Offset = ethHeaderLen + ethLenFieldSize
			slots[out].Length = payLen
			out++
		}
		if out > 0 {
			return out, nil
		}
	}
}

// ResolveSourceAddr implements PacketSourceResolver (invoked ONLY on handshakes/resumptions).
func (s *rawEthSocket) ResolveSourceAddr(rawFrame []byte) net.Addr {
	if len(rawFrame) < ethHeaderLen {
		return nil
	}
	return newEthAddr(rawFrame[6:12])
}

// NewPeerWriter implements PeerWriterFactory for zero-allocation per-peer TX.
func (s *rawEthSocket) NewPeerWriter(raddr net.Addr) (io.Writer, error) {
	ea, ok := raddr.(*ethAddr)
	if !ok || ea == nil || len(ea.mac) < 6 {
		return nil, errors.New("raw ethernet NewPeerWriter requires *ethAddr")
	}
	return newRawEthPeerWriter(s, macKey(ea.mac)), nil
}

func (s *rawEthSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	off, length, err := s.ReadPacketRaw(s.rxScratch)
	if err != nil {
		return 0, nil, err
	}
	var srcKey [6]byte
	copy(srcKey[:], s.rxScratch[6:12])
	copied := copy(b, s.rxScratch[off:off+length])
	return copied, newEthAddr(srcKey[:]), nil
}

func (s *rawEthSocket) WriteTo(b []byte, addr net.Addr) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	ea, ok := addr.(*ethAddr)
	if !ok {
		return 0, errors.New("raw ethernet WriteTo requires *ethAddr")
	}
	if len(b) > s.mtu {
		return 0, syscall.EMSGSIZE
	}

	s.txMu.Lock()
	wireLen := ethHeaderLen + ethLenFieldSize + len(b)
	padded := false
	if wireLen < ethMinWireFrame {
		wireLen = ethMinWireFrame
		padded = true
	}
	frame := s.txBuf[:wireLen]
	copy(frame[0:6], ea.mac[:6])
	binary.BigEndian.PutUint16(frame[14:16], uint16(len(b)))
	copy(frame[16:16+len(b)], b)
	if padded {
		clear(frame[16+len(b) : wireLen])
	}
	copy(s.txSA.Addr[:6], ea.mac[:6])
	s.txFrame = frame
	s.txErr = nil
	rcErr := s.rawConn.Write(s.txFn)
	sendErr := s.txErr
	s.txFrame = nil
	s.txMu.Unlock()

	if rcErr != nil {
		return 0, rcErr
	}
	if sendErr != nil {
		return 0, sendErr
	}
	return len(b), nil
}

func (s *rawEthSocket) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		return s.file.Close()
	}
	return nil
}

func (s *rawEthSocket) LocalAddr() net.Addr                { return s.addr }
func (s *rawEthSocket) SetDeadline(t time.Time) error      { return s.file.SetDeadline(t) }
func (s *rawEthSocket) SetReadDeadline(t time.Time) error  { return s.file.SetReadDeadline(t) }
func (s *rawEthSocket) SetWriteDeadline(t time.Time) error { return s.file.SetWriteDeadline(t) }

// rawEthConn adapts a rawEthSocket into a connected net.Conn for DialConfig.
// It inherits ReadPacketRaw + HeaderHeadroom from *rawEthSocket and caches a
// pre-bound rawEthPeerWriter for 0-alloc client TX.
type rawEthConn struct {
	*rawEthSocket
	remote     *ethAddr
	peerWriter *rawEthPeerWriter
}

func newRawEthConn(sock *rawEthSocket, dstMAC net.HardwareAddr) *rawEthConn {
	return &rawEthConn{
		rawEthSocket: sock,
		remote:       newEthAddr(dstMAC),
		peerWriter:   newRawEthPeerWriter(sock, macKey(dstMAC)),
	}
}

func (c *rawEthConn) MaxDatagramSize() int             { return c.mtu }
func (c *rawEthConn) Write(b []byte) (int, error)      { return c.peerWriter.Write(b) }
func (c *rawEthConn) WritePackets(pkts [][]byte) error { return c.peerWriter.WritePackets(pkts) }
func (c *rawEthConn) RemoteAddr() net.Addr             { return c.remote }
func (c *rawEthConn) Read(b []byte) (int, error) {
	off, length, err := c.rawEthSocket.ReadPacketRaw(c.rxScratch)
	if err != nil {
		return 0, err
	}
	return copy(b, c.rxScratch[off:off+length]), nil
}

func rawEthIface() string {
	if v := os.Getenv("MUXOCKET_ETH_IFACE"); v != "" {
		return v
	}
	return "lo"
}

func skipUnlessRawEthernet(tb testing.TB) {
	tb.Helper()
	sock, err := openRawEthSocket(rawEthIface(), makeTestMAC(0xFE), ethStandardMTU)
	if err != nil {
		tb.Skipf("skipping real Linux AF_PACKET Ethernet test: %v (requires root or CAP_NET_RAW)", err)
	}
	_ = sock.Close()
}

func createRawEthernetSessionPair(tb testing.TB, mtu int, cfg *Config) (*Listener, *Session, *Session, func()) {
	tb.Helper()
	skipUnlessRawEthernet(tb)

	iface := rawEthIface()
	srvMAC := makeTestMAC(0xA1)
	cliMAC := makeTestMAC(0xA2)

	srvSock, err := openRawEthSocket(iface, srvMAC, mtu)
	if err != nil {
		tb.Fatalf("openRawEthSocket server failed: %v", err)
	}
	ln, err := ListenPacket(srvSock, mtu, cfg)
	if err != nil {
		_ = srvSock.Close()
		tb.Fatalf("ListenPacket over AF_PACKET failed: %v", err)
	}

	cliSock, err := openRawEthSocket(iface, cliMAC, mtu)
	if err != nil {
		_ = ln.Close()
		tb.Fatalf("openRawEthSocket client failed: %v", err)
	}
	cliConn := newRawEthConn(cliSock, srvMAC)

	cli, err := DialConfig(cliConn, cfg)
	if err != nil {
		_ = cliConn.Close()
		_ = ln.Close()
		tb.Fatalf("DialConfig over AF_PACKET Ethernet failed: %v", err)
	}

	srv, err := ln.Accept()
	if err != nil {
		_ = cli.Close()
		_ = cliConn.Close()
		_ = ln.Close()
		tb.Fatalf("Accept over AF_PACKET Ethernet failed: %v", err)
	}

	cleanup := func() {
		_ = cli.Close()
		_ = srv.Close()
		_ = cliConn.Close()
		_ = ln.Close()
	}
	return ln, srv, cli, cleanup
}

func TestRawEthernet_SingleChannel_Echo(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.RetransmitTimeout = 30 * time.Millisecond

	_, srv, cli, cleanup := createRawEthernetSessionPair(t, ethStandardMTU, cfg)
	defer cleanup()

	chSrv, _ := srv.OpenChannel("raweth")
	chCli, _ := cli.OpenChannel("raweth")

	msg := []byte("hello over real Linux AF_PACKET SOCK_RAW Ethernet!")
	go func() { _, _ = chCli.Write(msg) }()

	got := make([]byte, len(msg))
	if _, err := io.ReadFull(chSrv, got); err != nil {
		t.Fatalf("server ReadFull over AF_PACKET failed: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q want %q", got, msg)
	}

	go func() { _, _ = chSrv.Write(got) }()
	echo := make([]byte, len(msg))
	if _, err := io.ReadFull(chCli, echo); err != nil {
		t.Fatalf("client echo ReadFull over AF_PACKET failed: %v", err)
	}
	if !bytes.Equal(echo, msg) {
		t.Fatalf("echo mismatch: got %q want %q", echo, msg)
	}
}

func TestRawEthernet_LargeTransfer_Reliable(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.RetransmitTimeout = 30 * time.Millisecond

	_, srv, cli, cleanup := createRawEthernetSessionPair(t, ethStandardMTU, cfg)
	defer cleanup()

	chSrv, _ := srv.OpenChannel("ethbig")
	chCli, _ := cli.OpenChannel("ethbig")

	const payloadSize = 256 * 1024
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
			done <- errors.New("sha256 mismatch over AF_PACKET Ethernet")
			return
		}
		done <- nil
	}()

	if _, err := chCli.Write(payload); err != nil {
		t.Fatalf("Write over AF_PACKET failed: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout transferring 256 KiB over AF_PACKET Ethernet")
	}
}

func BenchmarkRawEthernet_Throughput(b *testing.B) {
	skipUnlessRawEthernet(b)

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.KeepAlive = false
	cfg.MaxWriteBufferSize = 64
	cfg.InitialStreamWindow = 512 * 1024
	cfg.InitialSessionWindow = 1024 * 1024

	_, srv, cli, cleanup := createRawEthernetSessionPair(b, ethStandardMTU, cfg)
	defer cleanup()

	chCli, _ := cli.OpenChannel("ethb")
	chSrv, _ := srv.OpenChannel("ethb")

	const chunkSize = 64 * 1024
	payload := make([]byte, chunkSize)
	_, _ = rand.Read(payload)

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
}

func BenchmarkRawEthernet_Latency_PingPong(b *testing.B) {
	skipUnlessRawEthernet(b)

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.KeepAlive = false

	_, srv, cli, cleanup := createRawEthernetSessionPair(b, ethStandardMTU, cfg)
	defer cleanup()

	chCli, _ := cli.OpenChannel("epng")
	chSrv, _ := srv.OpenChannel("epng")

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

// TestRawEth_BPFAndZeroAllocReadPacketRaw runs WITHOUT root using a real Linux
// AF_UNIX SOCK_DGRAM socketpair to verify:
//  1. buildEthBPFFilter encodes exact dstMAC + EtherType filter jumps.
//  2. rawEthSocket.ReadPacketRaw reads Ethernet II frames directly into dst
//     with strictly 0 allocs/op, zero memmove, and accurate ResolveSourceAddr.
func TestRawEth_BPFAndZeroAllocReadPacketRaw(t *testing.T) {
	dstMAC := macKey(makeTestMAC(0xA1))
	srcMAC := macKey(makeTestMAC(0xA2))

	prog := buildEthBPFFilter(dstMAC, ethEtherTypeMuxocket)
	if len(prog) != 8 {
		t.Fatalf("expected 8 BPF instructions, got %d", len(prog))
	}
	if prog[1].K != binary.BigEndian.Uint32(dstMAC[0:4]) || prog[1].Jf != 5 {
		t.Fatalf("unexpected BPF macHi check: %+v", prog[1])
	}
	if prog[3].K != uint32(binary.BigEndian.Uint16(dstMAC[4:6])) || prog[3].Jf != 3 {
		t.Fatalf("unexpected BPF macLo check: %+v", prog[3])
	}
	if prog[5].K != uint32(ethEtherTypeMuxocket) || prog[5].Jf != 1 {
		t.Fatalf("unexpected BPF ethertype check: %+v", prog[5])
	}
	if prog[6].K != 0x00040000 || prog[7].K != 0 {
		t.Fatalf("unexpected BPF return instructions: %+v %+v", prog[6], prog[7])
	}

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("Socketpair failed: %v", err)
	}
	rxFile := os.NewFile(uintptr(fds[0]), "test-raweth-rx")
	txFile := os.NewFile(uintptr(fds[1]), "test-raweth-tx")
	defer rxFile.Close()
	defer txFile.Close()

	rc, err := rxFile.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn failed: %v", err)
	}
	sock := &rawEthSocket{
		file:    rxFile,
		rawConn: rc,
		mtu:     ethStandardMTU,
		mac:     dstMAC,
		addr:    newEthAddr(dstMAC[:]),
	}
	sock.rxFn = sock.doRecv

	// Compile-time interface assertions.
	var (
		_ RawPacketReader      = sock
		_ PacketSourceResolver = sock
		_ PeerWriterFactory    = sock
		_ PacketHeaderHeadroom = sock
	)

	payload := []byte("zero-alloc-af-packet-ethernet-frame-payload-test")
	frame := make([]byte, ethHeaderLen+ethLenFieldSize+len(payload))
	copy(frame[0:6], dstMAC[:])
	copy(frame[6:12], srcMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], ethEtherTypeMuxocket)
	binary.BigEndian.PutUint16(frame[14:16], uint16(len(payload)))
	copy(frame[16:], payload)

	dstBuf := make([]byte, 2048)

	if err := unix.Send(fds[1], frame, 0); err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	off, length, err := sock.ReadPacketRaw(dstBuf)
	if err != nil {
		t.Fatalf("ReadPacketRaw failed: %v", err)
	}
	if off != 16 || length != len(payload) || !bytes.Equal(dstBuf[off:off+length], payload) {
		t.Fatalf("ReadPacketRaw mismatch: off=%d len=%d data=%q", off, length, dstBuf[off:off+length])
	}
	resolved := sock.ResolveSourceAddr(dstBuf[:off+length])
	if resolved == nil || resolved.String() != newEthAddr(srcMAC[:]).String() {
		t.Fatalf("ResolveSourceAddr mismatch: got %v, want %v", resolved, newEthAddr(srcMAC[:]))
	}

	// Verify strictly 0 allocs/op on ReadPacketRaw + unix.Send.
	allocs := testing.AllocsPerRun(200, func() {
		if err := unix.Send(fds[1], frame, 0); err != nil {
			t.Errorf("Send failed: %v", err)
		}
		o, l, err := sock.ReadPacketRaw(dstBuf)
		if err != nil || o != 16 || l != len(payload) {
			t.Errorf("ReadPacketRaw failed: o=%d l=%d err=%v", o, l, err)
		}
	})
	if allocs != 0 {
		t.Fatalf("rawEthSocket.ReadPacketRaw allocated %.2f allocs/op, want 0", allocs)
	}

	// Also verify batched SYS_SENDMMSG + SYS_RECVMMSG (BatchPacketWriter + BatchPacketReader)
	// end-to-end over the unprivileged socketpair with strictly 0 allocs/op.
	txRC, err := txFile.SyscallConn()
	if err != nil {
		t.Fatalf("tx SyscallConn failed: %v", err)
	}
	txSock := &rawEthSocket{
		file:    txFile,
		rawConn: txRC,
		ifIndex: 0, // connected socketpair -> Name == nil
		mtu:     ethStandardMTU,
		mac:     srcMAC,
		addr:    newEthAddr(srcMAC[:]),
	}
	for i := range sock.rxMsgs {
		sock.rxMsgs[i].hdr.Iov = &sock.rxIovs[i]
		sock.rxMsgs[i].hdr.SetIovlen(1)
	}
	sock.rxBatchFn = sock.doRecvBatch

	pw := newRawEthPeerWriter(txSock, dstMAC)
	var (
		_ BatchPacketWriter = pw
		_ BatchPacketReader = sock
	)

	const burst = 8
	pkts := make([][]byte, burst)
	// Include short frames (< 44B payload) to exercise the 3-iovec zero-pad path
	// alongside normal frames (2-iovec zero-copy scatter-gather path).
	pkts[0] = []byte("short-l2-pad-test")
	for i := 1; i < burst; i++ {
		p := make([]byte, 128+i*10)
		p[0] = byte(i + 1)
		p[len(p)-1] = byte(0xA0 + i)
		pkts[i] = p
	}

	var slots [burst]RawPacketSlot
	for i := range slots {
		b := defaultAllocator.Get(2048)
		*b = (*b)[:2048]
		slots[i].Buf = b
		defer defaultAllocator.Put(b)
	}

	if err := pw.WritePackets(pkts); err != nil {
		t.Fatalf("rawEthPeerWriter.WritePackets failed: %v", err)
	}
	gotTotal := 0
	for gotTotal < burst {
		n, err := sock.ReadPacketsRaw(slots[gotTotal:])
		if err != nil {
			t.Fatalf("rawEthSocket.ReadPacketsRaw failed: %v", err)
		}
		gotTotal += n
	}
	for i := 0; i < burst; i++ {
		s := slots[i]
		got := (*s.Buf)[s.Offset : s.Offset+s.Length]
		if s.Offset != 16 || !bytes.Equal(got, pkts[i]) {
			t.Fatalf("batch slot %d mismatch: off=%d len=%d wantLen=%d", i, s.Offset, s.Length, len(pkts[i]))
		}
	}

	batchAllocs := testing.AllocsPerRun(100, func() {
		if err := pw.WritePackets(pkts); err != nil {
			t.Errorf("WritePackets error: %v", err)
		}
		recvd := 0
		for recvd < burst {
			n, err := sock.ReadPacketsRaw(slots[recvd:])
			if err != nil {
				t.Errorf("ReadPacketsRaw error: %v", err)
				return
			}
			recvd += n
		}
	})
	if batchAllocs != 0 {
		t.Fatalf("rawEth batched sendmmsg+recvmmsg allocated %.2f allocs/op, want 0", batchAllocs)
	}
}
