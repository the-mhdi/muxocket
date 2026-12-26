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
	if MTU > FrameHeaderLen {
		if maxData := uint32(MTU - FrameHeaderLen); cfg.MaxFrameDataSize == 0 || cfg.MaxFrameDataSize > maxData {
			cfg.MaxFrameDataSize = maxData
		}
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

	maxSess := cfg.MaxSessions
	if maxSess <= 0 {
		maxSess = DefaultMaxSessions
	}
	retryThresh := cfg.RetryTriggerThreshold
	if retryThresh <= 0 {
		retryThresh = DefaultRetryTriggerThreshold
	}
	if retryThresh > maxSess/2 && maxSess >= 4 {
		retryThresh = maxSess / 2
	}

	ln := &Listener{
		pconn:                     packetConn,
		udpConn:                   udpConn,
		sessionConfig:             cfg,
		handshakeTimeout:          10 * time.Second,
		AllowConnectionResumption: true,
		TransparentResumption:     true,
		ConnectionResumeTimeout:   cfg.ConnectionResumeTimeout,
		maxSessions:               maxSess,
		retry:                     newRetryManager(cfg.StatelessRetry, retryThresh),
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
	if len(data) < longHeaderLen+MinInitiatorHandshakeLen || len(data) > longHeaderLen+MaxHandshakeLen {
		return false
	}
	if data[0] != longPktHandshakeInit || data[1] != PROTOCOL_VERSION {
		return false
	}
	return int(binary.BigEndian.Uint16(data[2:4])) == len(data)-longHeaderLen
}

func (ln *Listener) writeRawPacket(b []byte, raddr net.Addr, uap netip.AddrPort) error {
	if ln.pconn == nil {
		return nil
	}
	var err error
	if ln.udpConn != nil && uap.IsValid() {
		_, err = ln.udpConn.WriteToUDPAddrPort(b, uap)
	} else {
		_, err = ln.pconn.WriteTo(b, raddr)
	}
	if err != nil && isTransientDatagramErr(err) {
		return nil
	}
	return err
}

func (ln *Listener) swapActiveSessionSubConn(as *activeSession, newSub *packetSubConn) (prev *packetSubConn, ok bool) {
	ln.mu.RLock()
	if ln.closed.Load() || as.forgotten {
		ln.mu.RUnlock()
		return nil, false
	}
	ln.peerMu.Lock()
	prev = as.subConn
	as.subConn = newSub
	for _, sid := range as.sids {
		ln.peerConns[sid] = newSub
	}
	ln.peerMu.Unlock()
	ln.mu.RUnlock()
	return prev, true
}

func (ln *Listener) restoreActiveSessionSubConn(as *activeSession, failed, prev *packetSubConn) {
	ln.mu.RLock()
	ln.peerMu.Lock()
	if as.subConn == failed {
		as.subConn = prev
		for _, sid := range as.sids {
			if ln.peerConns[sid] == failed {
				if prev != nil && !prev.closed.Load() {
					ln.peerConns[sid] = prev
				} else {
					delete(ln.peerConns, sid)
				}
			}
		}
	}
	ln.peerMu.Unlock()
	ln.mu.RUnlock()
}

func (ln *Listener) handlePacketHandshake(payload []byte, raddr net.Addr, udpAddrPort netip.AddrPort) {
	if ln.closed.Load() {
		return
	}

	// Step 1: Parse header syntax ONLY (zero asymmetric crypto before stateless DoS checks).
	parsedMsg, err := parseInitiatorHandshakeMessage(payload)
	if err != nil {
		return
	}

	// Step 2: Stateless DoS & MaxSessions gate for fresh (non-resumption) sessions.
	if parsedMsg.SessionID == 0 {
		if ln.isAtMaxSessions() {
			return
		}
		if ln.retry != nil {
			needChallenge := ln.retry.shouldChallenge(ln.activeSessionCount(), len(ln.acceptChan), cap(ln.acceptChan))
			if needChallenge {
				if len(parsedMsg.RetryToken) == 0 {
					tok := ln.retry.issueToken(raddr, udpAddrPort)
					retryPkt := buildRetryPacket(parsedMsg.Random[:8], &tok)
					_ = ln.writeRawPacket(retryPkt[:], raddr, udpAddrPort)
					return
				}
				if !ln.retry.verifyToken(parsedMsg.RetryToken, raddr, udpAddrPort) {
					return
				}
			} else if len(parsedMsg.RetryToken) > 0 {
				if !ln.retry.verifyToken(parsedMsg.RetryToken, raddr, udpAddrPort) {
					return
				}
			}
		}
	}

	// Step 3: Cryptographic Ed25519 signature + peer verification.
	parsedMsg, activeSess, isResumption, err := ln.verifyParsedInitiator(parsedMsg, payload)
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

		ephPriv, err := generateEphemeralX25519()
		if err != nil {
			return
		}
		suite := activeSess.session.CipherSuite()
		if suite == CipherAuto {
			suite = CipherAES128GCM
		}
		res, err := ln.buildResponderHandshake(
			parsedMsg.SessionID,
			parsedMsg.Nonce,
			suite,
			ephPriv.PublicKey().Bytes(),
			activeSess.responderPrivateKey[:],
			payload,
		)
		if err != nil {
			return
		}

		newSub := newSessionPacketSubConn(ln, parsedMsg.SessionID, raddr, udpAddrPort)
		prevSub, ok := ln.swapActiveSessionSubConn(activeSess, newSub)
		if !ok {
			_ = newSub.Close()
			return
		}
		if _, err := newSub.Write(res); err != nil {
			ln.restoreActiveSessionSubConn(activeSess, newSub, prevSub)
			_ = newSub.Close()
			return
		}

		keysHash := computeKeysTranscript(payload, res[longHeaderLen:longHeaderLen+responderSignedFieldsLen])
		if err := activeSess.session.crypto.rekeyOnResumption(ephPriv, parsedMsg.EphemeralX25519Pub[:], keysHash[:], parsedMsg.Nonce, false); err != nil {
			ln.restoreActiveSessionSubConn(activeSess, newSub, prevSub)
			_ = newSub.Close()
			return
		}

		activeSess.session.onPeerUsedSessionID(parsedMsg.SessionID)
		activeSess.nonce.Store(uint32(parsedMsg.Nonce))
		ln.resumeSession(activeSess, newSub)

		if ln.TransparentResumption {
			return
		}
		timer := time.NewTimer(ln.handshakeTimeout)
		defer timer.Stop()
		select {
		case <-ln.die:
		case ln.acceptChan <- activeSess.session:
		case <-timer.C:
		}
		return
	}

	// Fresh session: negotiate cipher suite, derive PFS keys, send PKT_HANDSHAKE_RESP before 1-RTT frames.
	localPref := CipherAuto
	if ln.sessionConfig != nil {
		localPref = ln.sessionConfig.CipherSuite
	}
	suite, err := selectCipherSuite(localPref, parsedMsg.CipherMask, parsedMsg.PreferredCipher)
	if err != nil {
		return
	}

	sid := ln.nextSessionID()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return
	}
	ephPriv, err := generateEphemeralX25519()
	if err != nil {
		return
	}

	res, err := ln.buildResponderHandshake(sid, 0, suite, ephPriv.PublicKey().Bytes(), priv, payload)
	if err != nil {
		return
	}

	keysHash := computeKeysTranscript(payload, res[longHeaderLen:longHeaderLen+responderSignedFieldsLen])
	pc, err := newPacketCrypto(suite, ephPriv, parsedMsg.EphemeralX25519Pub[:], keysHash[:], false)
	if err != nil {
		return
	}

	sub := newSessionPacketSubConn(ln, sid, raddr, udpAddrPort)

	// Register peerConns[sid] BEFORE sending PKT_HANDSHAKE_RESP so any immediate client 1-RTT packet
	// is queued cleanly, and send PKT_HANDSHAKE_RESP BEFORE newSession spawns writers (NEW_SESSION_ID).
	ln.peerMu.Lock()
	if ln.closed.Load() {
		ln.peerMu.Unlock()
		_ = sub.Close()
		return
	}
	ln.peerConns[sid] = sub
	ln.peerMu.Unlock()

	if _, err := sub.Write(res); err != nil {
		_ = sub.Close()
		return
	}

	s := newSession(sub, ln.effectiveSessionConfig(), sid, pc, true)
	_, ok := ln.registerNewActiveSession(sid, s, parsedMsg.PublicKey, priv, sub)
	if !ok {
		_ = s.Close()
		_ = sub.Close()
		return
	}
	if ln.closed.Load() {
		_ = s.Close()
		return
	}

	timer := time.NewTimer(ln.handshakeTimeout)
	defer timer.Stop()
	select {
	case <-ln.die:
		_ = s.Close()
	case ln.acceptChan <- s:
	case <-timer.C:
		_ = s.Close()
	}
}

// packetReadLoop reads incoming datagrams and routes Short-Header packets strictly by SessionID (0-alloc fast path).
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
					ln.handlePacketHandshake((*p)[longHeaderLen:], ra, uap)
				}(pBuf, raddr, udpAddrPort)
			default:
				_ = defaultAllocator.Put(pBuf)
			}
			continue
		}

		if n < ShortHeaderBaseLen || !isShortHeader(data[0]) {
			_ = defaultAllocator.Put(pBuf)
			continue
		}

		sid := binary.BigEndian.Uint64(data[1:9])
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
