package muxocket

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxPacketQueueBytes = 4 * 1024 * 1024 // 4 MiB slab cap per datagram subConn across all MTUs
	minPacketQueueDepth = 256
	maxPacketQueueDepth = 4096
	maxHeaderHeadroom   = 4096
)

// ============================================================================
// OPTIONAL ZERO-ALLOC L2 / CUSTOM PACKET TRANSPORT INTERFACES
// Any custom net.PacketConn or net.Conn (Ethernet/AF_PACKET, AF_XDP, TUN/TAP,
// VLAN, Bluetooth L2CAP, LoRa, custom NICs) may implement these interfaces to
// achieve 0-alloc, zero-memmove RX and pre-bound 0-alloc per-peer TX.
// ============================================================================

// RawPacketReader reads one complete L2/L3 frame directly into muXocket's pooled
// slab dst and returns the (offset, length) of the muXocket payload inside dst
// (0 <= offset, length > 0, offset+length <= len(dst)), avoiding L2-header
// memmoves and per-packet net.Addr allocations on 1-RTT data packets.
//
// On ListenPacket, a net.PacketConn implementing RawPacketReader must also
// implement PacketSourceResolver to lazily extract peer addresses on handshakes.
type RawPacketReader interface {
	ReadPacketRaw(dst []byte) (offset, length int, err error)
}

// PacketSourceResolver pairs with RawPacketReader on ListenPacket transports.
// ResolveSourceAddr is invoked synchronously on the listener reader goroutine
// ONLY for admitted handshake and resumption packets (never on 1-RTT data),
// before the next ReadPacketRaw call. rawFrame is dst[:offset+length].
type PacketSourceResolver interface {
	ResolveSourceAddr(rawFrame []byte) net.Addr
}

// PeerWriterFactory is an optional interface that any custom net.PacketConn may
// implement to bind a dedicated, zero-allocation io.Writer once per session or
// resumption (pre-caching peer L2 headers, SockaddrLinklayer, and SyscallConn
// callbacks instead of resolving net.Addr on every WriteTo).
type PeerWriterFactory interface {
	NewPeerWriter(raddr net.Addr) (io.Writer, error)
}

// PacketHeaderHeadroom is an optional interface that a RawPacketReader transport
// may implement to specify extra buffer headroom beyond MTU for L2/L3 headers
// (defaults to 64 bytes when RawPacketReader is implemented).
type PacketHeaderHeadroom interface {
	HeaderHeadroom() int
}

// BatchPacketWriter is an optional interface that a datagram io.Writer (or a
// PeerWriter returned by PeerWriterFactory) may implement to transmit a burst
// of datagrams in a single syscall (e.g. Linux UDP GSO UDP_SEGMENT or sendmmsg).
//
// WritePackets must send every packet in pkts[0..len(pkts)-1] in order.
// Slices in pkts are packed contiguously inside one staging buffer so UDP GSO
// transports can transmit equal-sized prefix runs with zero extra copy.
type BatchPacketWriter interface {
	WritePackets(pkts [][]byte) error
}

// RawPacketSlot describes one received datagram/frame inside a pooled slab
// supplied by muXocket to BatchPacketReader.ReadPacketsRaw.
type RawPacketSlot struct {
	Buf    *[]byte // Pooled slab provided by muXocket; do not replace the pointer
	Offset int     // Payload start offset within *Buf (e.g. 16 for Ethernet II)
	Length int     // Payload byte length within *Buf
}

// BatchPacketReader is an optional interface that any custom L2/L3 net.PacketConn
// or net.Conn (e.g. AF_PACKET Ethernet, AF_XDP, TUN/TAP) may implement to receive
// up to len(slots) frames in a single syscall (e.g. Linux recvmmsg).
//
// muXocket pre-populates slots[i].Buf with pooled slabs sized to MTU+headroom.
// Implementations fill up to len(slots) slabs, populate Offset and Length for
// each received slot [0..n-1], and return n >= 1 (or n == 0 with non-nil err).
type BatchPacketReader interface {
	ReadPacketsRaw(slots []RawPacketSlot) (n int, err error)
}

// ============================================================================
// VIRTUAL DATAGRAM CONNECTION ADAPTER (packetSubConn)
// Bridges any PacketConn (UDP/Raw IP/Ethernet/etc.) into an io.ReadWriteCloser
// stream for Session strictly by SessionID.
// ============================================================================

type packetSubConn struct {
	ln            *Listener
	remoteAddr    net.Addr
	udpAddrPort   netip.AddrPort
	udpBatch      *udpBatchTx
	rawIP         *rawIPTx
	peerWriter    io.Writer
	peerBatch     BatchPacketWriter
	sessionID     uint64
	maxQueueDepth int

	queue     RingBuffer
	readMu    sync.Mutex
	notify    chan struct{}
	die       chan struct{}
	closeOnce sync.Once

	readDeadlineNs atomic.Int64
	waitState      atomic.Uint32 // stateIdle or stateWaiting
	closed         atomic.Bool
}

func packetSubConnQueueDepth(ln *Listener) int {
	if ln == nil || ln.mtu <= 0 {
		return maxPacketQueueDepth
	}
	bufSize := ln.mtu + ln.headroom
	if ln.headroom == 0 && ln.udpConn == nil {
		bufSize += 64
	}
	if bufSize > MaxAllocSize {
		bufSize = MaxAllocSize
	}
	slabSize := 1
	if bufSize > 1 {
		slabSize = 1 << bits.Len32(uint32(bufSize-1))
	}
	depth := maxPacketQueueBytes / slabSize
	if depth < minPacketQueueDepth {
		depth = minPacketQueueDepth
	}
	if depth > maxPacketQueueDepth {
		depth = maxPacketQueueDepth
	}
	return depth
}

func newPacketSubConn(ln *Listener, raddr net.Addr) *packetSubConn {
	var uap netip.AddrPort
	if u, ok := raddr.(*net.UDPAddr); ok {
		uap = u.AddrPort()
	}
	return newSessionPacketSubConn(ln, 0, raddr, uap)
}

func newSessionPacketSubConn(ln *Listener, sid uint64, raddr net.Addr, uap netip.AddrPort) *packetSubConn {
	var ub *udpBatchTx
	var rtx *rawIPTx
	var pw io.Writer
	var pb BatchPacketWriter
	if ln != nil {
		if ln.udpConn != nil && uap.IsValid() {
			ub = newUDPBatchTx(ln.udpConn, uap)
		} else if ln.ipConn != nil {
			rtx = newRawIPTx(ln.ipConn, raddr)
		} else if ln.peerWriters != nil && raddr != nil {
			if w, err := ln.peerWriters.NewPeerWriter(raddr); err == nil {
				pw = w
				pb, _ = w.(BatchPacketWriter)
			}
		}
	}
	return &packetSubConn{
		ln:            ln,
		remoteAddr:    raddr,
		udpAddrPort:   uap,
		udpBatch:      ub,
		rawIP:         rtx,
		peerWriter:    pw,
		peerBatch:     pb,
		sessionID:     sid,
		maxQueueDepth: packetSubConnQueueDepth(ln),
		queue:         NewBufferRing(MinChunkCap),
		notify:        make(chan struct{}, 1),
		die:           make(chan struct{}),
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
	var serverPriv ed25519.PrivateKey
	if cfg.PrivateKey != nil {
		if len(cfg.PrivateKey) != ed25519.PrivateKeySize {
			return nil, errors.New("muxocket: invalid ed25519 private key")
		}
		serverPriv = make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		copy(serverPriv, cfg.PrivateKey)
		cfg.PrivateKey = nil
	}
	if MTU > FrameHeaderLen {
		if maxData := uint32(MTU - FrameHeaderLen); cfg.MaxFrameDataSize == 0 || cfg.MaxFrameDataSize > maxData {
			cfg.MaxFrameDataSize = maxData
		}
	}

	var udpConn *net.UDPConn
	var udpGRO *udpGRORx
	if u, ok := packetConn.(*net.UDPConn); ok {
		udpConn = u
		_ = u.SetReadBuffer(cfg.SystemPacketReadBuffer)
		_ = u.SetWriteBuffer(cfg.SystemPacketWriteBuffer)
		udpGRO = newUDPGRORx(u, true)
	}

	ipConn, fastIPv4Read := setupRawIPListener(packetConn)
	if ipConn != nil {
		_ = ipConn.SetReadBuffer(cfg.SystemPacketReadBuffer)
		_ = ipConn.SetWriteBuffer(cfg.SystemPacketWriteBuffer)
	}

	if ugConn, ok := packetConn.(*net.UnixConn); ok {
		_ = ugConn.SetReadBuffer(cfg.SystemPacketReadBuffer)
		_ = ugConn.SetWriteBuffer(cfg.SystemPacketWriteBuffer)
	}

	var rawReader RawPacketReader
	var batchReader BatchPacketReader
	var srcResolver PacketSourceResolver
	if fastIPv4Read {
		if rx := newRawIPv4BatchRx(ipConn); rx != nil {
			batchReader = rx
		}
	} else if udpConn == nil {
		if sr, ok := packetConn.(PacketSourceResolver); ok {
			if br, ok := packetConn.(BatchPacketReader); ok {
				batchReader = br
				srcResolver = sr
			}
			if rr, ok := packetConn.(RawPacketReader); ok {
				rawReader = rr
				srcResolver = sr
			}
		}
	}
	peerWriters, _ := packetConn.(PeerWriterFactory)

	headroom := 0
	if hh, ok := packetConn.(PacketHeaderHeadroom); ok {
		if h := hh.HeaderHeadroom(); h > 0 {
			if h > maxHeaderHeadroom {
				h = maxHeaderHeadroom
			}
			headroom = h
		}
	} else if udpConn == nil {
		headroom = 64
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
		udpGRO:                    udpGRO,
		ipConn:                    ipConn,
		fastIPv4Read:              fastIPv4Read,
		rawReader:                 rawReader,
		batchReader:               batchReader,
		srcResolver:               srcResolver,
		peerWriters:               peerWriters,
		headroom:                  headroom,
		sessionConfig:             cfg,
		serverPrivKey:             serverPriv,
		handshakeTimeout:          10 * time.Second,
		AllowConnectionResumption: true,
		TransparentResumption:     true,
		ConnectionResumeTimeout:   cfg.ConnectionResumeTimeout,
		maxSessions:               maxSess,
		retry:                     newRetryManager(cfg.StatelessRetry, retryThresh),
		sessions:                  make(map[uint64]*activeSession),
		acceptChan:                make(chan *Session, 64),
		handshakeSem:              make(chan struct{}, maxConcurrentPacketHandshakes),
		resumeSem:                 make(chan struct{}, maxConcurrentPacketResumes),
		acceptDone:                make(chan struct{}),
		mtu:                       MTU,
		die:                       make(chan struct{}),
	}

	go ln.packetReadLoop(MTU)

	return ln, nil
}

// parseRawIPv4Header validates a raw AF_INET SOCK_RAW datagram (which on Linux
// begins with the IPv4 header) and returns its header length in bytes (ihl >= 20).
func parseRawIPv4Header(pkt []byte) (ihl int, ok bool) {
	if len(pkt) < 20 || (pkt[0]>>4) != 4 {
		return 0, false
	}
	ihl = int(pkt[0]&0x0F) * 4
	if ihl < 20 || ihl > len(pkt) {
		return 0, false
	}
	return ihl, true
}

func isPacketHandshake(data []byte) bool {
	if len(data) < longHeaderLen+MinResumptionHandshakeLen || len(data) > longHeaderLen+MaxHandshakeLen {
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
	ln.mu.Lock()
	if ln.closed.Load() || as.forgotten {
		ln.mu.Unlock()
		return nil, false
	}
	prev = as.subConn
	as.subConn = newSub
	for _, sid := range as.sids {
		ln.setPeerConn(sid, newSub)
	}
	ln.mu.Unlock()
	return prev, true
}

func (ln *Listener) restoreActiveSessionSubConn(as *activeSession, failed, prev *packetSubConn) {
	ln.mu.Lock()
	if as.subConn == failed {
		as.subConn = prev
		for _, sid := range as.sids {
			if prev != nil && !prev.closed.Load() {
				sh := &ln.peerShards[sid&(peerConnShardCount-1)]
				sh.mu.Lock()
				if sh.conns != nil && sh.conns[sid] == failed {
					sh.conns[sid] = prev
				}
				sh.mu.Unlock()
			} else {
				ln.deletePeerConnIf(sid, failed)
			}
		}
	}
	ln.mu.Unlock()
}

func (ln *Listener) handlePacketHandshake(payload []byte, raddr net.Addr, udpAddrPort netip.AddrPort, releaseResources func()) {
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
		if parsedMsg.Nonce != 0 || ln.isAtMaxSessions() || (cap(ln.acceptChan) > 0 && len(ln.acceptChan) >= cap(ln.acceptChan)) {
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

	reqAddrDigest := computeAddrDigest(raddr, udpAddrPort)
	retryVerified := false

	// Step 2b: Anti-amplification & CPU-DoS gate for changed-address datagram resumption.
	// Enforce stateless Retry BEFORE running Ed25519 verification so spoofed-IP resumption
	// floods knowing a cleartext SessionID cannot burn Ed25519 CPU or starve resumeSem.
	if parsedMsg.SessionID != 0 {
		if !ln.AllowConnectionResumption {
			return
		}
		candidate, exists := ln.getSession(parsedMsg.SessionID)
		if !exists || parsedMsg.Nonce == 0 || uint32(parsedMsg.Nonce) <= candidate.nonce.Load() {
			return
		}
		if ln.retry != nil && ln.retry.mode != RetryNever {
			candidate.resumeMu.Lock()
			addrChanged := reqAddrDigest != candidate.addrDigest
			candidate.resumeMu.Unlock()
			if addrChanged {
				if len(parsedMsg.RetryToken) == 0 {
					tok := ln.retry.issueToken(raddr, udpAddrPort)
					retryPkt := buildRetryPacket(parsedMsg.Random[:8], &tok)
					_ = ln.writeRawPacket(retryPkt[:], raddr, udpAddrPort)
					return
				}
				if !ln.retry.verifyToken(parsedMsg.RetryToken, raddr, udpAddrPort) {
					return
				}
				retryVerified = true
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

		if activeSess.session.isClosed() || ln.closed.Load() {
			activeSess.resumeMu.Unlock()
			return
		}
		if uint32(parsedMsg.Nonce) <= activeSess.nonce.Load() {
			activeSess.resumeMu.Unlock()
			return
		}

		// Re-check under resumeMu in case a concurrent resumption migrated addrDigest after Step 2b.
		if !retryVerified && reqAddrDigest != activeSess.addrDigest && ln.retry != nil && ln.retry.mode != RetryNever {
			if len(parsedMsg.RetryToken) == 0 {
				tok := ln.retry.issueToken(raddr, udpAddrPort)
				retryPkt := buildRetryPacket(parsedMsg.Random[:8], &tok)
				_ = ln.writeRawPacket(retryPkt[:], raddr, udpAddrPort)
				activeSess.resumeMu.Unlock()
				return
			}
			if !ln.retry.verifyToken(parsedMsg.RetryToken, raddr, udpAddrPort) {
				activeSess.resumeMu.Unlock()
				return
			}
		}

		ephPriv, err := generateEphemeralX25519()
		if err != nil {
			activeSess.resumeMu.Unlock()
			return
		}
		shared, err := computeX25519Shared(ephPriv, parsedMsg.EphemeralX25519Pub[:])
		if err != nil {
			activeSess.resumeMu.Unlock()
			return
		}
		defer wipeBytes(shared)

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
			activeSess.resumeMu.Unlock()
			return
		}

		newSub := newSessionPacketSubConn(ln, parsedMsg.SessionID, raddr, udpAddrPort)
		prevSub, ok := ln.swapActiveSessionSubConn(activeSess, newSub)
		if !ok {
			activeSess.resumeMu.Unlock()
			_ = newSub.Close()
			return
		}
		prevWriter := activeSess.session.writer.swapConn(nil)
		if _, err := newSub.Write(res); err != nil {
			if prevWriter != nil {
				activeSess.session.writer.alterConn(prevWriter)
			}
			ln.restoreActiveSessionSubConn(activeSess, newSub, prevSub)
			activeSess.resumeMu.Unlock()
			_ = newSub.Close()
			return
		}

		keysHash := computeKeysTranscript(payload, res[longHeaderLen:longHeaderLen+responderSignedFieldsLen])
		if err := activeSess.session.crypto.rekeyOnResumptionShared(shared, keysHash[:], parsedMsg.Nonce, false); err != nil {
			if prevWriter != nil {
				activeSess.session.writer.alterConn(prevWriter)
			}
			ln.restoreActiveSessionSubConn(activeSess, newSub, prevSub)
			activeSess.resumeMu.Unlock()
			_ = newSub.Close()
			return
		}

		activeSess.addrDigest = reqAddrDigest
		activeSess.session.onPeerUsedSessionID(parsedMsg.SessionID)
		activeSess.nonce.Store(uint32(parsedMsg.Nonce))
		ln.resumeSession(activeSess, newSub)
		activeSess.resumeMu.Unlock()

		if releaseResources != nil {
			releaseResources()
		}
		if ln.TransparentResumption {
			return
		}
		select {
		case <-ln.die:
			return
		case ln.acceptChan <- activeSess.session:
			return
		default:
		}
		timer := time.NewTimer(ln.acceptEnqueueTimeout())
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
	priv, err := ln.responderPrivateKey()
	if err != nil {
		return
	}
	defer wipeBytes(priv)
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

	// Register peerShards[sid] BEFORE sending PKT_HANDSHAKE_RESP so any immediate client 1-RTT packet
	// is queued cleanly, and send PKT_HANDSHAKE_RESP BEFORE newSession spawns writers (NEW_SESSION_ID).
	if !ln.setPeerConnIfOpen(sid, sub) {
		_ = sub.Close()
		return
	}

	if _, err := sub.Write(res); err != nil {
		_ = sub.Close()
		return
	}

	s := newSession(sub, ln.effectiveSessionConfig(), sid, pc, true)
	_, ok := ln.registerNewActiveSession(sid, s, parsedMsg.PublicKey, priv, sub, reqAddrDigest)
	if !ok {
		_ = s.Close()
		_ = sub.Close()
		return
	}
	if ln.closed.Load() {
		_ = s.Close()
		return
	}

	// Release handshake semaphore & datagram buffer BEFORE potentially blocking on Accept().
	if releaseResources != nil {
		releaseResources()
	}

	select {
	case <-ln.die:
		_ = s.Close()
		return
	case ln.acceptChan <- s:
		return
	default:
	}
	timer := time.NewTimer(ln.acceptEnqueueTimeout())
	defer timer.Stop()
	select {
	case <-ln.die:
		_ = s.Close()
	case ln.acceptChan <- s:
	case <-timer.C:
		_ = s.Close()
	}
}

// dispatchPacket routes a single parsed datagram (either handshake/resumption or
// 1-RTT Short-Header) and takes ownership of pBuf.
func (ln *Listener) dispatchPacket(data []byte, pBuf *[]byte, rawFrame []byte, raddr net.Addr, udpAddrPort netip.AddrPort) {
	if isPacketHandshake(data) {
		initSID := binary.BigEndian.Uint64(data[longHeaderLen : longHeaderLen+8])
		sem := ln.handshakeSem
		if initSID != 0 {
			sem = ln.resumeSem
		} else if ln.isAtMaxSessions() || (cap(ln.acceptChan) > 0 && len(ln.acceptChan) >= cap(ln.acceptChan)) {
			_ = defaultAllocator.Put(pBuf)
			return
		}
		select {
		case sem <- struct{}{}:
			if ln.fastIPv4Read {
				// Lazily extract source IPv4 from raw IPv4 header bytes [12:16]
				// ONLY on admitted handshake/resumption packets (0 allocs on 1-RTT data & dropped floods).
				if len(rawFrame) < 20 {
					<-sem
					_ = defaultAllocator.Put(pBuf)
					return
				}
				srcIP := make(net.IP, 4)
				copy(srcIP, rawFrame[12:16])
				raddr = &net.IPAddr{IP: srcIP}
			} else if ln.srcResolver != nil {
				// Lazily extract L2/custom source address ONLY on admitted handshakes/resumptions.
				raddr = ln.srcResolver.ResolveSourceAddr(rawFrame)
				if raddr == nil {
					<-sem
					_ = defaultAllocator.Put(pBuf)
					return
				}
			}
			hsPayload := data[longHeaderLen:]
			go func(payload []byte, p *[]byte, ra net.Addr, uap netip.AddrPort, s chan struct{}) {
				var relOnce sync.Once
				release := func() {
					relOnce.Do(func() {
						<-s
						_ = defaultAllocator.Put(p)
					})
				}
				defer release()
				ln.handlePacketHandshake(payload, ra, uap, release)
			}(hsPayload, pBuf, raddr, udpAddrPort, sem)
		default:
			_ = defaultAllocator.Put(pBuf)
		}
		return
	}

	if len(data) < ShortHeaderBaseLen || !isShortHeader(data[0]) {
		_ = defaultAllocator.Put(pBuf)
		return
	}

	sid := binary.BigEndian.Uint64(data[1:9])
	if sid == 0 {
		_ = defaultAllocator.Put(pBuf)
		return
	}

	subConn := ln.getPeerConn(sid)
	if subConn == nil || subConn.closed.Load() || subConn.feedPayload(data, pBuf) != nil {
		_ = defaultAllocator.Put(pBuf)
	}
}

func (ln *Listener) packetReadLoopUDPGRO(MTU int) {
	defer ln.udpGRO.close()
	for {
		if ln.closed.Load() {
			return
		}
		raw, segSize, udpAddrPort, err := ln.udpGRO.read()
		if err != nil {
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
		if len(raw) == 0 || segSize <= 0 {
			continue
		}
		for off := 0; off < len(raw); off += segSize {
			end := off + segSize
			if end > len(raw) {
				end = len(raw)
			}
			seg := raw[off:end]
			if len(seg) == 0 || len(seg) > MTU {
				continue
			}
			pBuf := defaultAllocator.Get(len(seg))
			copy(*pBuf, seg)
			ln.dispatchPacket(*pBuf, pBuf, *pBuf, nil, udpAddrPort)
		}
	}
}

func (ln *Listener) packetReadLoopBatched(MTU, bufSize int) {
	var slots [maxRxBatchSize]RawPacketSlot
	defer func() {
		for i := range slots {
			if slots[i].Buf != nil {
				_ = defaultAllocator.Put(slots[i].Buf)
				slots[i].Buf = nil
			}
		}
	}()

	for {
		if ln.closed.Load() {
			return
		}
		for i := range slots {
			if slots[i].Buf == nil {
				p := defaultAllocator.Get(bufSize)
				*p = (*p)[:bufSize]
				slots[i].Buf = p
			} else {
				*slots[i].Buf = (*slots[i].Buf)[:bufSize]
			}
		}

		count, err := ln.batchReader.ReadPacketsRaw(slots[:])
		if err != nil {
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

		if count < 0 {
			count = 0
		} else if count > len(slots) {
			count = len(slots)
		}
		for i := 0; i < count; i++ {
			pBuf := slots[i].Buf
			off, length := slots[i].Offset, slots[i].Length
			slots[i].Buf = nil
			if pBuf == nil {
				continue
			}
			if off < 0 || length <= 0 || length > MTU || off+length > len(*pBuf) {
				_ = defaultAllocator.Put(pBuf)
				continue
			}
			ln.dispatchPacket((*pBuf)[off:off+length], pBuf, (*pBuf)[:off+length], nil, netip.AddrPort{})
		}
	}
}

// packetReadLoop reads incoming datagrams and routes Short-Header packets strictly by SessionID (0-alloc fast path).
func (ln *Listener) packetReadLoop(MTU int) {
	if ln.udpGRO != nil {
		ln.packetReadLoopUDPGRO(MTU)
		return
	}

	bufSize := MTU + ln.headroom
	if ln.headroom == 0 && ln.udpConn == nil {
		bufSize = MTU + 64
	}
	if bufSize > MaxAllocSize {
		bufSize = MaxAllocSize
	}

	if ln.batchReader != nil {
		ln.packetReadLoopBatched(MTU, bufSize)
		return
	}

	for {
		if ln.closed.Load() {
			return
		}
		pBuf := defaultAllocator.Get(bufSize)
		*pBuf = (*pBuf)[:bufSize]

		var n int
		var rawOff, rawLen int
		var raddr net.Addr
		var udpAddrPort netip.AddrPort
		var err error

		if ln.udpConn != nil {
			n, udpAddrPort, err = ln.udpConn.ReadFromUDPAddrPort(*pBuf)
		} else if ln.fastIPv4Read {
			n, err = ln.ipConn.Read(*pBuf)
		} else if ln.rawReader != nil {
			rawOff, rawLen, err = ln.rawReader.ReadPacketRaw(*pBuf)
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

		var data []byte
		var rawFrame []byte
		if ln.fastIPv4Read {
			ihl, ok := parseRawIPv4Header((*pBuf)[:n])
			if !ok {
				_ = defaultAllocator.Put(pBuf)
				continue
			}
			data = (*pBuf)[ihl:n]
			rawFrame = (*pBuf)[:n]
			if len(data) == 0 || len(data) > MTU {
				_ = defaultAllocator.Put(pBuf)
				continue
			}
		} else if ln.rawReader != nil {
			if rawOff < 0 || rawLen <= 0 || rawLen > MTU || rawOff+rawLen > len(*pBuf) {
				_ = defaultAllocator.Put(pBuf)
				continue
			}
			data = (*pBuf)[rawOff : rawOff+rawLen]
			rawFrame = (*pBuf)[:rawOff+rawLen]
		} else {
			if n == 0 || n > MTU {
				_ = defaultAllocator.Put(pBuf)
				continue
			}
			*pBuf = (*pBuf)[:n]
			data = *pBuf
			rawFrame = *pBuf
		}

		ln.dispatchPacket(data, pBuf, rawFrame, raddr, udpAddrPort)
	}
}

func (s *packetSubConn) feed(buffer *[]byte) error {
	return s.feedPayload(*buffer, buffer)
}

func (s *packetSubConn) feedPayload(payload []byte, head *[]byte) error {
	if s.closed.Load() {
		return io.ErrClosedPipe
	}

	depth := s.maxQueueDepth
	if depth <= 0 {
		depth = maxPacketQueueDepth
	}
	if !s.queue.TryPush(payload, head, depth) {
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

func (s *packetSubConn) ReadPacket() ([]byte, *[]byte, error) {
	if s.closed.Load() || (s.ln != nil && s.ln.closed.Load()) {
		return nil, nil, io.ErrClosedPipe
	}

	s.readMu.Lock()
	defer s.readMu.Unlock()

	for {
		buf, head, ok := s.queue.Pop()
		if ok && head != nil {
			return buf, head, nil
		}

		if s.closed.Load() || (s.ln != nil && s.ln.closed.Load()) {
			return nil, nil, io.ErrClosedPipe
		}

		s.waitState.Store(stateWaiting)
		buf, head, ok = s.queue.Pop()
		if ok && head != nil {
			s.waitState.Store(stateIdle)
			select {
			case <-s.notify:
			default:
			}
			return buf, head, nil
		}
		if s.closed.Load() || (s.ln != nil && s.ln.closed.Load()) {
			s.waitState.Store(stateIdle)
			return nil, nil, io.ErrClosedPipe
		}

		select {
		case <-s.die:
			s.waitState.Store(stateIdle)
			return nil, nil, io.ErrClosedPipe
		case <-s.notify:
			s.waitState.Store(stateIdle)
		}
	}
}

func (s *packetSubConn) canBatchWrite() bool {
	return s.udpBatch != nil || s.rawIP != nil || s.peerBatch != nil
}

func (s *packetSubConn) WritePackets(pkts [][]byte) error {
	if s.closed.Load() || (s.ln != nil && s.ln.closed.Load()) {
		return io.ErrClosedPipe
	}
	if s.ln == nil || s.ln.pconn == nil {
		return nil
	}
	var err error
	if s.udpBatch != nil {
		err = s.udpBatch.WritePackets(pkts)
	} else if s.rawIP != nil {
		err = s.rawIP.WritePackets(pkts)
	} else if s.peerBatch != nil {
		err = s.peerBatch.WritePackets(pkts)
	} else {
		for _, p := range pkts {
			if _, werr := s.Write(p); werr != nil {
				return werr
			}
		}
		return nil
	}
	if err != nil && isTransientDatagramErr(err) {
		return nil
	}
	return err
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
	} else if s.rawIP != nil {
		n, err = s.rawIP.write(b)
	} else if s.peerWriter != nil {
		n, err = s.peerWriter.Write(b)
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
			s.ln.deletePeerConnIf(s.sessionID, s)
		}

		s.readMu.Lock()
		s.queue.Close()
		s.readMu.Unlock()
	})
	return nil
}
