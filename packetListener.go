package muxocket

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const maxPacketQueueDepth = 4096

// ============================================================================
// VIRTUAL DATAGRAM CONNECTION ADAPTER (packetSubConn)
// Bridges any PacketConn (UDP/Raw IP/Ethernet/etc.) into an io.ReadWriteCloser
// stream for Session strictly by SessionID.
// ============================================================================

type packetSubConn struct {
	ln          *Listener
	remoteAddr  net.Addr
	udpAddrPort netip.AddrPort
	sessionID   uint64

	queue     RingBuffer
	readMu    sync.Mutex
	notify    chan struct{}
	die       chan struct{}
	closeOnce sync.Once

	readDeadlineNs atomic.Int64
	waitState      atomic.Uint32 // stateIdle or stateWaiting
	closed         atomic.Bool
}

func newPacketSubConn(ln *Listener, raddr net.Addr) *packetSubConn {
	var uap netip.AddrPort
	if u, ok := raddr.(*net.UDPAddr); ok {
		uap = u.AddrPort()
	}
	return newSessionPacketSubConn(ln, 0, raddr, uap)
}

func newSessionPacketSubConn(ln *Listener, sid uint64, raddr net.Addr, uap netip.AddrPort) *packetSubConn {
	return &packetSubConn{
		ln:          ln,
		remoteAddr:  raddr,
		udpAddrPort: uap,
		sessionID:   sid,
		queue:       NewBufferRing(MinChunkCap),
		notify:      make(chan struct{}, 1),
		die:         make(chan struct{}),
	}
}

// ListenPacket creates a datagram-oriented listener (UDP, Raw IP, Ethernet, or any net.PacketConn).
func ListenPacket(packetConn net.PacketConn, MTU int, config ...*Config) (*Listener, error) {
	if packetConn == nil {
		return nil, errors.New("packetConn cannot be nil")
	}
	if MTU < 64 || MTU > 65535 || MTU > MaxAllocSize {
		return nil, errors.New("MTU must be between 64 and 65535")
	}

	var cfg *Config
	if len(config) > 0 && config[0] != nil {
		c := *config[0]
		cfg = &c
	} else {
		cfg = DefaultConfig()
	}
	if maxData := uint32(MTU - FrameHeaderLen); cfg.MaxFrameDataSize == 0 || cfg.MaxFrameDataSize > maxData {
		cfg.MaxFrameDataSize = maxData
	}

	var udpConn *net.UDPConn
	if u, ok := packetConn.(*net.UDPConn); ok {
		udpConn = u
		_ = u.SetReadBuffer(cfg.SystemPacketReadBuffer)
		_ = u.SetWriteBuffer(cfg.SystemPacketWriteBuffer)
	}

	if ipConn, ok := packetConn.(*net.IPConn); ok {
		_ = ipConn.SetReadBuffer(cfg.SystemPacketReadBuffer)
		_ = ipConn.SetWriteBuffer(cfg.SystemPacketWriteBuffer)
	}

	if ugConn, ok := packetConn.(*net.UnixConn); ok {
		_ = ugConn.SetReadBuffer(cfg.SystemPacketReadBuffer)
		_ = ugConn.SetWriteBuffer(cfg.SystemPacketWriteBuffer)
	}

	ln := &Listener{
		pconn:                     packetConn,
		udpConn:                   udpConn,
		sessionConfig:             cfg,
		handshakeTimeout:          10 * time.Second,
		AllowConnectionResumption: true,
		TransparentResumption:     true,
		ConnectionResumeTimeout:   cfg.ConnectionResumeTimeout,
		sessions:                  make(map[uint64]*activeSession),
		peerConns:                 make(map[uint64]*packetSubConn),
		acceptChan:                make(chan *Session, 64),
		handshakeSem:              make(chan struct{}, maxConcurrentPacketHandshakes),
		acceptDone:                make(chan struct{}),
		mtu:                       MTU,
		die:                       make(chan struct{}),
	}

	go ln.packetReadLoop(MTU)

	return ln, nil
}

func isPacketHandshake(data []byte) bool {
	if len(data) < 2+MinInitiatorHandshakeLen || len(data) > 2+MaxHandshakeLen {
		return false
	}
	if int(binary.BigEndian.Uint16(data[0:2])) != len(data)-2 {
		return false
	}
	payload := data[2:]
	if payload[0] != PROTOCOL_VERSION {
		return false
	}
	pubLen := int(payload[43])
	if pubLen != ed25519.PublicKeySize || 44+pubLen+1 > len(payload) {
		return false
	}
	sigLen := int(payload[44+pubLen])
	return sigLen == ed25519.SignatureSize && 44+pubLen+1+sigLen == len(payload)
}

func (ln *Listener) swapPacketSubConn(sid uint64, sub *packetSubConn) (prev *packetSubConn, ok bool) {
	ln.peerMu.Lock()
	if ln.closed.Load() {
		ln.peerMu.Unlock()
		return nil, false
	}
	prev = ln.peerConns[sid]
	ln.peerConns[sid] = sub
	ln.peerMu.Unlock()
	return prev, true
}

func (ln *Listener) restorePacketSubConn(sid uint64, failed, prev *packetSubConn) {
	ln.peerMu.Lock()
	if ln.peerConns[sid] == failed {
		if prev != nil && !prev.closed.Load() {
			ln.peerConns[sid] = prev
		} else {
			delete(ln.peerConns, sid)
		}
	}
	ln.peerMu.Unlock()
}

func (ln *Listener) handlePacketHandshake(payload []byte, raddr net.Addr, udpAddrPort netip.AddrPort) {
	if ln.closed.Load() {
		return
	}
	parsedMsg, activeSess, isResumption, err := ln.verifyHandshakePayload(payload)
	if err != nil {
		return
	}

	if isResumption {
		activeSess.resumeMu.Lock()
		defer activeSess.resumeMu.Unlock()

		if activeSess.session.isClosed() || ln.closed.Load() {
			return
		}
		if uint32(parsedMsg.Nonce) <= activeSess.nonce.Load() {
			return
		}

		res, err := ln.buildResponderHandshake(activeSess.id, parsedMsg.Nonce, activeSess.responderPrivateKey[:], payload)
		if err != nil {
			return
		}
		newSub := newSessionPacketSubConn(ln, activeSess.id, raddr, udpAddrPort)
		prevSub, ok := ln.swapPacketSubConn(activeSess.id, newSub)
		if !ok {
			_ = newSub.Close()
			return
		}
		if _, err := newSub.Write(res); err != nil {
			ln.restorePacketSubConn(activeSess.id, newSub, prevSub)
			_ = newSub.Close()
			return
		}
		activeSess.nonce.Store(uint32(parsedMsg.Nonce))
		ln.resumeSession(activeSess, newSub)
		if ln.TransparentResumption {
			return
		}
		select {
		case <-ln.die:
		case ln.acceptChan <- activeSess.session:
		}
		return
	}

	sid := ln.nextSessionID()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	auth, err := deriveSessionAuth(priv, parsedMsg.PublicKey, sid, false)
	if err != nil {
		return
	}
	res, err := ln.buildResponderHandshake(sid, 0, priv, payload)
	if err != nil {
		return
	}

	sub := newSessionPacketSubConn(ln, sid, raddr, udpAddrPort)
	if _, ok := ln.swapPacketSubConn(sid, sub); !ok {
		_ = sub.Close()
		return
	}

	s := newSession(sub, ln.effectiveSessionConfig(), sid, auth)
	activeSess = ln.newActiveSession(sid, s, parsedMsg.PublicKey, priv)

	if _, err := sub.Write(res); err != nil {
		_ = s.Close()
		return
	}
	if ln.closed.Load() {
		_ = s.Close()
		return
	}

	select {
	case <-ln.die:
		_ = s.Close()
	case ln.acceptChan <- s:
	}
}

// packetReadLoop reads incoming datagrams and routes frames strictly by SessionID (0-alloc fast path).
func (ln *Listener) packetReadLoop(MTU int) {
	bufSize := MTU
	if ln.udpConn == nil {
		// Leave headroom for raw IPv4 headers stripped by IPConn.ReadFrom.
		bufSize = MTU + 64
	}
	if bufSize > MaxAllocSize {
		bufSize = MaxAllocSize
	}

	for {
		if ln.closed.Load() {
			return
		}
		pBuf := defaultAllocator.Get(bufSize)
		*pBuf = (*pBuf)[:bufSize]

		var n int
		var raddr net.Addr
		var udpAddrPort netip.AddrPort
		var err error

		if ln.udpConn != nil {
			n, udpAddrPort, err = ln.udpConn.ReadFromUDPAddrPort(*pBuf)
		} else {
			n, raddr, err = ln.pconn.ReadFrom(*pBuf)
		}

		if err != nil {
			_ = defaultAllocator.Put(pBuf)
			if ln.closed.Load() {
				return
			}
			if isTransientDatagramErr(err) {
				continue
			}
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			// Permanent PacketConn error (e.g. closed externally): stop loop & unblock Accept().
			ln.finishAccept(err)
			return
		}
		if n == 0 || n > MTU {
			_ = defaultAllocator.Put(pBuf)
			continue
		}

		*pBuf = (*pBuf)[:n]
		data := *pBuf

		if isPacketHandshake(data) {
			select {
			case ln.handshakeSem <- struct{}{}:
				go func(p *[]byte, ra net.Addr, uap netip.AddrPort) {
					defer func() {
						<-ln.handshakeSem
						_ = defaultAllocator.Put(p)
					}()
					ln.handlePacketHandshake((*p)[2:], ra, uap)
				}(pBuf, raddr, udpAddrPort)
			default:
				_ = defaultAllocator.Put(pBuf)
			}
			continue
		}

		if n < FrameHeaderLen {
			_ = defaultAllocator.Put(pBuf)
			continue
		}

		sid := binary.BigEndian.Uint64(data[4:12])
		if sid == 0 {
			_ = defaultAllocator.Put(pBuf)
			continue
		}

		ln.peerMu.RLock()
		subConn := ln.peerConns[sid]
		ln.peerMu.RUnlock()

		if subConn == nil || subConn.closed.Load() || subConn.feed(pBuf) != nil {
			_ = defaultAllocator.Put(pBuf)
		}
	}
}

func (s *packetSubConn) feed(buffer *[]byte) error {
	if s.closed.Load() {
		return io.ErrClosedPipe
	}

	if !s.queue.TryPush(*buffer, buffer, maxPacketQueueDepth) {
		return io.ErrShortBuffer
	}

	if s.waitState.Load() == stateWaiting {
		s.wakeReader()
	}
	return nil
}

func (s *packetSubConn) wakeReader() {
	select {
	case s.notify <- struct{}{}:
	default:
	}
}

func (s *packetSubConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if s.closed.Load() || (s.ln != nil && s.ln.closed.Load()) {
		return 0, io.ErrClosedPipe
	}

	s.readMu.Lock()
	defer func() {
		if s.closed.Load() || (s.ln != nil && s.ln.closed.Load()) {
			for {
				_, head, ok := s.queue.Pop()
				if !ok {
					break
				}
				if head != nil {
					_ = defaultAllocator.Put(head)
				}
			}
		}
		s.readMu.Unlock()
	}()

	totalRead := 0

	var timerCh <-chan time.Time
	if dlNs := s.readDeadlineNs.Load(); dlNs != 0 {
		d := time.Until(time.Unix(0, dlNs))
		if d <= 0 {
			return 0, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(d)
		defer t.Stop()
		timerCh = t.C
	}

	for {
		for len(b) > 0 {
			n, drainedBuf := s.queue.PartialRead(b)
			if drainedBuf != nil {
				defaultAllocator.Put(drainedBuf)
			}

			if n > 0 {
				totalRead += n
				b = b[n:]
				continue
			}
			break
		}

		if totalRead > 0 {
			return totalRead, nil
		}

		if s.closed.Load() || (s.ln != nil && s.ln.closed.Load()) {
			return 0, io.ErrClosedPipe
		}

		s.waitState.Store(stateWaiting)

		n, drainedBuf := s.queue.PartialRead(b)
		if drainedBuf != nil {
			defaultAllocator.Put(drainedBuf)
		}

		if n > 0 {
			s.waitState.Store(stateIdle)
			select {
			case <-s.notify:
			default:
			}

			totalRead += n
			b = b[n:]
			for len(b) > 0 {
				n2, d2 := s.queue.PartialRead(b)
				if d2 != nil {
					defaultAllocator.Put(d2)
				}
				if n2 > 0 {
					totalRead += n2
					b = b[n2:]
					continue
				}
				break
			}
			return totalRead, nil
		}

		if s.closed.Load() || (s.ln != nil && s.ln.closed.Load()) {
			s.waitState.Store(stateIdle)
			return 0, io.ErrClosedPipe
		}

		select {
		case <-s.die:
			s.waitState.Store(stateIdle)
			return 0, io.ErrClosedPipe
		case <-timerCh:
			s.waitState.Store(stateIdle)
			return 0, os.ErrDeadlineExceeded
		case <-s.notify:
			s.waitState.Store(stateIdle)
		}
	}
}

func (s *packetSubConn) ReadPacket() (*[]byte, error) {
	if s.closed.Load() || (s.ln != nil && s.ln.closed.Load()) {
		return nil, io.ErrClosedPipe
	}

	s.readMu.Lock()
	defer s.readMu.Unlock()

	for {
		_, head, ok := s.queue.Pop()
		if ok && head != nil {
			return head, nil
		}

		if s.closed.Load() || (s.ln != nil && s.ln.closed.Load()) {
			return nil, io.ErrClosedPipe
		}

		s.waitState.Store(stateWaiting)
		_, head, ok = s.queue.Pop()
		if ok && head != nil {
			s.waitState.Store(stateIdle)
			select {
			case <-s.notify:
			default:
			}
			return head, nil
		}
		if s.closed.Load() || (s.ln != nil && s.ln.closed.Load()) {
			s.waitState.Store(stateIdle)
			return nil, io.ErrClosedPipe
		}

		select {
		case <-s.die:
			s.waitState.Store(stateIdle)
			return nil, io.ErrClosedPipe
		case <-s.notify:
			s.waitState.Store(stateIdle)
		}
	}
}

func (s *packetSubConn) Write(b []byte) (int, error) {
	if s.closed.Load() || (s.ln != nil && s.ln.closed.Load()) {
		return 0, io.ErrClosedPipe
	}
	if s.ln == nil || s.ln.pconn == nil {
		return len(b), nil
	}

	var n int
	var err error
	if s.ln.udpConn != nil && s.udpAddrPort.IsValid() {
		n, err = s.ln.udpConn.WriteToUDPAddrPort(b, s.udpAddrPort)
	} else {
		n, err = s.ln.pconn.WriteTo(b, s.remoteAddr)
	}

	if err != nil && isTransientDatagramErr(err) {
		return len(b), nil
	}
	return n, err
}

func (s *packetSubConn) maxDatagramSize() int {
	if s.ln == nil || s.ln.mtu <= 0 {
		return 1400
	}
	max := s.ln.mtu
	if s.ln.sessionConfig != nil && max > 1500 {
		if lim := int(s.ln.sessionConfig.MaxFrameDataSize) + FrameHeaderLen; lim >= 1500 && lim < max {
			max = lim
		}
	}
	return max
}

func (s *packetSubConn) LocalAddr() net.Addr {
	if s.ln != nil && s.ln.pconn != nil {
		return s.ln.pconn.LocalAddr()
	}
	return nil
}

func (s *packetSubConn) RemoteAddr() net.Addr {
	if s.remoteAddr != nil {
		return s.remoteAddr
	}
	if s.udpAddrPort.IsValid() {
		return net.UDPAddrFromAddrPort(s.udpAddrPort)
	}
	return nil
}

func (s *packetSubConn) SetDeadline(t time.Time) error {
	return s.SetReadDeadline(t)
}

func (s *packetSubConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		s.readDeadlineNs.Store(0)
	} else {
		s.readDeadlineNs.Store(t.UnixNano())
	}
	return nil
}

func (s *packetSubConn) SetWriteDeadline(t time.Time) error {
	return nil
}

func (s *packetSubConn) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		close(s.die)

		if s.ln != nil && s.sessionID != 0 {
			s.ln.peerMu.Lock()
			if s.ln.peerConns[s.sessionID] == s {
				delete(s.ln.peerConns, s.sessionID)
			}
			s.ln.peerMu.Unlock()
		}

		s.readMu.Lock()
		s.queue.Close()
		s.readMu.Unlock()
	})
	return nil
}
