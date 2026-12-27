package muxocket

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Pool stores *[]byte: putting a plain []byte into a sync.Pool boxes the
// slice header and allocates on every Put.
var handshakeBuffer = sync.Pool{
	New: func() any {
		b := make([]byte, MaxHandshakeLen)
		return &b
	},
}

var (
	ErrProtocolVersionMismatch = errors.New("protocol version mismatch")
	ErrInvalidSignature        = errors.New("invalid signature")
	ErrHandshakeTimeout        = errors.New("handshake timeout")
	ErrSessionNotFound         = errors.New("session not found for resumption")
	ErrResumptionDisabled      = errors.New("connection resumption disabled")
	ErrInvalidNonce            = errors.New("invalid nonce")
	ErrMalformedHandshake      = errors.New("malformed handshake packet")
	ErrListenerClosed          = errors.New("listener closed")
	ErrMaxSessionsReached      = errors.New("listener max sessions limit reached")
	ErrPeerKeyRejected         = errors.New("peer public key rejected")
)

const (
	// Wire payload sizes for Protocol v3 (excluding 4-byte Long Header)
	MinResumptionHandshakeLen = 143 // 8 sid + 2 nonce + 1 mask + 1 pref + 32 rand + 32 x25519 + 1 tokLen + 1 pubLen(0) + 1 sigLen + 64 sig
	MinInitiatorHandshakeLen  = 175 // fresh handshake: includes 32-byte Ed25519 public key
	MaxHandshakeLen           = 512
	ResponderPayloadLen       = 159 // 8 sid + 2 nonce + 1 cipher + 16 params + 2 flags + 32 x25519 + 1 pubLen + 32 pub + 1 sigLen + 64 sig
	responderSignedFieldsLen  = 94  // everything before sigLen byte

	maxConcurrentStreamHandshakes = 512
	maxConcurrentPacketHandshakes = 64
	maxConcurrentPacketResumes    = 32
	peerConnShardCount            = 64
	maxAcceptEnqueueWait          = 2 * time.Second
	streamHeaderReadTimeout       = 3 * time.Second

	initSignLabel        = "muxocket/v3 init\x00"
	transcriptLabel      = "muxocket/v3 responder transcript\x00"
	keysTranscriptLabel  = "muxocket/v3 keys\x00"
)

type peerConnShard struct {
	mu    sync.RWMutex
	conns map[uint64]*packetSubConn
	_     [40]byte // cache-line padding to avoid false sharing
}

// Listener implements net.Listener-like session acceptance for both stream (TCP/Unix)
// and packet (UDP/Raw IP/Ethernet/etc.) transports.
type Listener struct {
	ln           net.Listener
	pconn        net.PacketConn       // Set if created via ListenPacket
	udpConn      *net.UDPConn         // Cached for 0-alloc ReadFromUDPAddrPort
	udpGRO       *udpGRORx            // Optional Linux UDP_GRO coalesced RX
	ipConn       *net.IPConn          // Cached for 0-alloc Raw IP TX/RX
	fastIPv4Read bool                 // True on Linux AF_INET *net.IPConn (0-alloc Read + zero-memmove IPv4 slice)
	rawReader    RawPacketReader      // Optional 0-alloc, zero-memmove L2/custom PacketConn reader
	batchReader  BatchPacketReader    // Optional 0-alloc batch RX (recvmmsg for Raw IPv4 / AF_PACKET / custom L2)
	srcResolver  PacketSourceResolver // Paired lazy peer address extractor (handshake/resumption only)
	peerWriters  PeerWriterFactory    // Optional per-peer pre-bound 0-alloc TX writer factory
	headroom     int                  // Extra RX buffer headroom beyond MTU for L2/L3 headers

	sessionConfig *Config
	serverPrivKey ed25519.PrivateKey // optional static identity key (immutable after Listen)

	handshakeTimeout          time.Duration
	ConnectionResumeTimeout   time.Duration
	AllowConnectionResumption bool
	TransparentResumption     bool
	maxSessions               int
	retry                     *retryManager

	// Lock ordering invariant: ALWAYS acquire mu before any single peerShards[i].mu.
	mu           sync.RWMutex
	sessions     map[uint64]*activeSession // maps EVERY active SessionID -> *activeSession
	sessionCount int                       // count of distinct active sessions

	// Sharded Datagram / PacketConn routing table (bridged strictly by SessionID).
	peerShards [peerConnShardCount]peerConnShard

	acceptChan   chan *Session
	handshakeSem chan struct{}
	resumeSem    chan struct{}

	mtu int

	acceptOnce     sync.Once
	acceptDoneOnce sync.Once
	acceptErr      atomic.Value
	acceptDone     chan struct{}

	die       chan struct{}
	closeOnce sync.Once
	closed    atomic.Bool
}

type activeSession struct {
	id                  uint64 // primary/initial SID
	sids                []uint64
	sidsBuf             [maxActiveSessionIDs]uint64
	session             *Session
	subConn             *packetSubConn
	resumeMu            sync.Mutex
	addrDigest          [32]byte // transport-agnostic peer address digest (guarded by resumeMu)
	nonce               atomic.Uint32
	initiatorPublicKey  [ed25519.PublicKeySize]byte
	responderPrivateKey [ed25519.PrivateKeySize]byte
	forgotten           bool
}

// Listen creates a stream-oriented listener (TCP, Unix domain sockets).
func Listen(listener net.Listener, config *Config) (*Listener, error) {
	var cfg *Config
	if config == nil {
		cfg = DefaultConfig()
	} else {
		c := *config
		cfg = &c
	}
	var serverPriv ed25519.PrivateKey
	if cfg.PrivateKey != nil {
		if len(cfg.PrivateKey) != ed25519.PrivateKeySize {
			return nil, errors.New("muxocket: invalid ed25519 private key")
		}
		serverPriv = make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		copy(serverPriv, cfg.PrivateKey)
		cfg.PrivateKey = nil // do not copy server identity key into per-session configs
	}
	maxSess := cfg.MaxSessions
	if maxSess <= 0 {
		maxSess = DefaultMaxSessions
	}

	return &Listener{
		ln:                        listener,
		sessionConfig:             cfg,
		serverPrivKey:             serverPriv,
		handshakeTimeout:          10 * time.Second,
		AllowConnectionResumption: true,
		ConnectionResumeTimeout:   cfg.ConnectionResumeTimeout,
		maxSessions:               maxSess,
		sessions:                  make(map[uint64]*activeSession),
		acceptChan:                make(chan *Session, 64),
		handshakeSem:              make(chan struct{}, maxConcurrentStreamHandshakes),
		acceptDone:                make(chan struct{}),
		die:                       make(chan struct{}),
	}, nil
}

func (ln *Listener) responderPrivateKey() (ed25519.PrivateKey, error) {
	ln.mu.RLock()
	if ln.closed.Load() {
		ln.mu.RUnlock()
		return nil, ErrListenerClosed
	}
	if len(ln.serverPrivKey) == ed25519.PrivateKeySize {
		cp := make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		copy(cp, ln.serverPrivKey)
		ln.mu.RUnlock()
		return cp, nil
	}
	ln.mu.RUnlock()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

func (ln *Listener) getPeerConn(sid uint64) *packetSubConn {
	sh := &ln.peerShards[sid&(peerConnShardCount-1)]
	sh.mu.RLock()
	sub := sh.conns[sid]
	sh.mu.RUnlock()
	return sub
}

func (ln *Listener) setPeerConn(sid uint64, sub *packetSubConn) {
	sh := &ln.peerShards[sid&(peerConnShardCount-1)]
	sh.mu.Lock()
	if sh.conns == nil {
		sh.conns = make(map[uint64]*packetSubConn)
	}
	sh.conns[sid] = sub
	sh.mu.Unlock()
}

func (ln *Listener) setPeerConnIfOpen(sid uint64, sub *packetSubConn) bool {
	sh := &ln.peerShards[sid&(peerConnShardCount-1)]
	sh.mu.Lock()
	if ln.closed.Load() {
		sh.mu.Unlock()
		return false
	}
	if sh.conns == nil {
		sh.conns = make(map[uint64]*packetSubConn)
	}
	sh.conns[sid] = sub
	sh.mu.Unlock()
	return true
}

func (ln *Listener) deletePeerConnIf(sid uint64, expected *packetSubConn) {
	sh := &ln.peerShards[sid&(peerConnShardCount-1)]
	sh.mu.Lock()
	if sh.conns != nil && sh.conns[sid] == expected {
		delete(sh.conns, sid)
	}
	sh.mu.Unlock()
}

func (ln *Listener) peerConnCount() int {
	total := 0
	for i := range ln.peerShards {
		sh := &ln.peerShards[i]
		sh.mu.RLock()
		total += len(sh.conns)
		sh.mu.RUnlock()
	}
	return total
}

func (ln *Listener) hasPeerConn(sid uint64) bool {
	return ln.getPeerConn(sid) != nil
}

func (ln *Listener) acceptEnqueueTimeout() time.Duration {
	d := ln.handshakeTimeout
	if d <= 0 || d > maxAcceptEnqueueWait {
		return maxAcceptEnqueueWait
	}
	return d
}

func (ln *Listener) effectiveSessionConfig() *Config {
	var cfg Config
	if ln.sessionConfig != nil {
		cfg = *ln.sessionConfig
	} else {
		cfg = *DefaultConfig()
	}
	cfg.AllowConnectionResumption = ln.AllowConnectionResumption
	if ln.ConnectionResumeTimeout > 0 {
		cfg.ConnectionResumeTimeout = ln.ConnectionResumeTimeout
	}
	return &cfg
}

func (ln *Listener) finishAccept(err error) {
	if err != nil {
		ln.acceptErr.Store(err)
	}
	ln.acceptDoneOnce.Do(func() {
		if ln.acceptDone != nil {
			close(ln.acceptDone)
		}
	})
}

func (ln *Listener) activeSessionCount() int {
	ln.mu.RLock()
	n := ln.sessionCount
	ln.mu.RUnlock()
	return n
}

func (ln *Listener) isAtMaxSessions() bool {
	if ln.maxSessions <= 0 {
		return false
	}
	ln.mu.RLock()
	full := ln.sessionCount >= ln.maxSessions
	ln.mu.RUnlock()
	return full
}

func (ln *Listener) Close() error {
	if ln.closed.CompareAndSwap(false, true) {
		ln.closeOnce.Do(func() {
			close(ln.die)
		})

		ln.mu.Lock()
		if len(ln.serverPrivKey) > 0 {
			wipeBytes(ln.serverPrivKey)
			ln.serverPrivKey = nil
		}
		seen := make(map[*activeSession]struct{}, ln.sessionCount)
		forgotten := make([]*activeSession, 0, ln.sessionCount)
		toClose := make([]*Session, 0, ln.sessionCount)
		for id, as := range ln.sessions {
			if _, ok := seen[as]; !ok {
				seen[as] = struct{}{}
				as.forgotten = true
				forgotten = append(forgotten, as)
				toClose = append(toClose, as.session)
			}
			delete(ln.sessions, id)
		}
		ln.sessionCount = 0

		var subs []*packetSubConn
		seenSub := make(map[*packetSubConn]struct{})
		for i := range ln.peerShards {
			sh := &ln.peerShards[i]
			sh.mu.Lock()
			for sid, sub := range sh.conns {
				if _, ok := seenSub[sub]; !ok {
					seenSub[sub] = struct{}{}
					subs = append(subs, sub)
				}
				delete(sh.conns, sid)
			}
			sh.mu.Unlock()
		}
		ln.mu.Unlock()

		for _, as := range forgotten {
			as.resumeMu.Lock()
			wipeBytes(as.responderPrivateKey[:])
			as.resumeMu.Unlock()
		}
		for _, s := range toClose {
			_ = s.Close()
		}
		for _, sub := range subs {
			_ = sub.Close()
		}

		if ln.pconn != nil {
			return ln.pconn.Close()
		}
		return ln.ln.Close()
	}
	return nil
}

func (ln *Listener) Addr() net.Addr {
	if ln.pconn != nil {
		return ln.pconn.LocalAddr()
	}
	return ln.ln.Addr()
}

// Accept returns the next established session.
func (ln *Listener) Accept() (*Session, error) {
	if ln.pconn == nil {
		ln.acceptOnce.Do(func() { go ln.streamAcceptLoop() })
	}

	select {
	case <-ln.die:
		return nil, ErrListenerClosed
	case sess, ok := <-ln.acceptChan:
		if !ok {
			return nil, ErrListenerClosed
		}
		return sess, nil
	case <-ln.acceptDone:
		if err, _ := ln.acceptErr.Load().(error); err != nil {
			return nil, err
		}
		return nil, ErrListenerClosed
	}
}

func (ln *Listener) streamAcceptLoop() {
	var backoff time.Duration
	for {
		conn, err := ln.ln.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() && !ln.closed.Load() {
				if backoff == 0 {
					backoff = 5 * time.Millisecond
				} else if backoff < time.Second {
					backoff *= 2
				}
				time.Sleep(backoff)
				continue
			}
			ln.finishAccept(err)
			return
		}
		backoff = 0
		if ln.handshakeSem != nil {
			select {
			case ln.handshakeSem <- struct{}{}:
				go func(c net.Conn) {
					var relOnce sync.Once
					releaseSem := func() { relOnce.Do(func() { <-ln.handshakeSem }) }
					defer releaseSem()
					ln.handleIncomingStreamConn(c, releaseSem)
				}(conn)
			default:
				_ = conn.Close()
			}
		} else {
			go ln.handleIncomingStreamConn(conn, nil)
		}
	}
}

func (ln *Listener) handleIncomingStreamConn(conn net.Conn, releaseSem func()) {
	activeSess, isResumed, err := ln.handshake(conn)
	if releaseSem != nil {
		releaseSem()
	}
	if err != nil {
		_ = conn.Close()
		return
	}
	if ln.closed.Load() {
		_ = activeSess.session.Close()
		return
	}
	if isResumed && ln.TransparentResumption {
		return
	}
	select {
	case <-ln.die:
		_ = activeSess.session.Close()
		return
	case ln.acceptChan <- activeSess.session:
		return
	default:
	}
	timer := time.NewTimer(ln.acceptEnqueueTimeout())
	defer timer.Stop()
	select {
	case <-ln.die:
		_ = activeSess.session.Close()
	case ln.acceptChan <- activeSess.session:
	case <-timer.C:
		_ = activeSess.session.Close()
	}
}

func initiatorSignedMessage(dst, signedFields []byte) []byte {
	dst = append(dst, initSignLabel...)
	return append(dst, signedFields...)
}

func responderSignedMessage(dst, responderFields, initiatorPayload []byte) []byte {
	var sum [sha256.Size]byte
	if len(transcriptLabel)+len(initiatorPayload) <= 640 {
		var buf [640]byte
		n := copy(buf[:], transcriptLabel)
		n += copy(buf[n:], initiatorPayload)
		sum = sha256.Sum256(buf[:n])
	} else {
		h := sha256.New()
		h.Write([]byte(transcriptLabel))
		h.Write(initiatorPayload)
		h.Sum(sum[:0])
	}
	dst = append(dst, responderFields...)
	return append(dst, sum[:]...)
}

func computeKeysTranscript(initiatorPayload, responderSignedFields []byte) [32]byte {
	if len(keysTranscriptLabel)+len(initiatorPayload)+len(responderSignedFields) <= 640 {
		var buf [640]byte
		n := copy(buf[:], keysTranscriptLabel)
		n += copy(buf[n:], initiatorPayload)
		n += copy(buf[n:], responderSignedFields)
		return sha256.Sum256(buf[:n])
	}
	h := sha256.New()
	h.Write([]byte(keysTranscriptLabel))
	h.Write(initiatorPayload)
	h.Write(responderSignedFields)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// verifyHandshakePayload parses and cryptographically verifies an initiator
// handshake payload (bytes following the 4-byte Long Header).
func (ln *Listener) verifyHandshakePayload(payload []byte) (*initiatorHandshakeMessage, *activeSession, bool, error) {
	parsedMsg, err := parseInitiatorHandshakeMessage(payload)
	if err != nil {
		return nil, nil, false, err
	}
	return ln.verifyParsedInitiator(parsedMsg, payload)
}

func (ln *Listener) verifyParsedInitiator(parsedMsg *initiatorHandshakeMessage, payload []byte) (*initiatorHandshakeMessage, *activeSession, bool, error) {
	var signBuf [MaxHandshakeLen + 32]byte
	signedMsg := initiatorSignedMessage(signBuf[:0], payload[:parsedMsg.signedLen])

	// 1. Session Resumption Flow
	if parsedMsg.SessionID != 0 {
		if !ln.AllowConnectionResumption {
			return nil, nil, false, ErrResumptionDisabled
		}

		session, exists := ln.getSession(parsedMsg.SessionID)
		if !exists {
			return nil, nil, false, ErrSessionNotFound
		}

		if uint32(parsedMsg.Nonce) <= session.nonce.Load() || parsedMsg.Nonce == 0 {
			return nil, nil, false, ErrInvalidNonce
		}

		// On resumption, client omits cleartext PublicKey for migration unlinkability;
		// if a peer does send it, verify it still matches the session's bound identity.
		if len(parsedMsg.PublicKey) != 0 && (len(parsedMsg.PublicKey) != ed25519.PublicKeySize || !bytes.Equal(parsedMsg.PublicKey, session.initiatorPublicKey[:])) {
			return nil, nil, false, errors.New("invalid public key for session resumption")
		}

		if !ed25519.Verify(session.initiatorPublicKey[:], signedMsg, parsedMsg.Signature) {
			return nil, nil, false, ErrInvalidSignature
		}

		return parsedMsg, session, true, nil
	}

	// 2. Fresh Session Flow
	if parsedMsg.Nonce != 0 {
		return nil, nil, false, errors.New("invalid nonce for new session: must be 0")
	}

	if len(parsedMsg.PublicKey) != ed25519.PublicKeySize {
		return nil, nil, false, errors.New("invalid public key size: expected 32-byte Ed25519 key")
	}

	if !ed25519.Verify(parsedMsg.PublicKey, signedMsg, parsedMsg.Signature) {
		return nil, nil, false, ErrInvalidSignature
	}

	if ln.sessionConfig != nil && ln.sessionConfig.VerifyPeerKey != nil {
		if err := ln.sessionConfig.VerifyPeerKey(ed25519.PublicKey(parsedMsg.PublicKey)); err != nil {
			return nil, nil, false, err
		}
	}

	return parsedMsg, nil, false, nil
}

func (ln *Listener) nextSessionIDLocked() uint64 {
	for {
		sid := genSessID()
		if _, exists := ln.sessions[sid]; !exists {
			return sid
		}
	}
}

func (ln *Listener) nextSessionID() uint64 {
	ln.mu.RLock()
	for {
		sid := genSessID()
		_, exists := ln.sessions[sid]
		if !exists {
			ln.mu.RUnlock()
			return sid
		}
	}
}

// registerNewActiveSession atomically checks MaxSessions, registers activeSess
// under sid (and optional subConn), and returns false if closed or at capacity.
func (ln *Listener) registerNewActiveSession(sid uint64, s *Session, pubKey []byte, priv ed25519.PrivateKey, sub *packetSubConn, addrDigest [32]byte) (*activeSession, bool) {
	ln.mu.Lock()
	if ln.closed.Load() || (ln.maxSessions > 0 && ln.sessionCount >= ln.maxSessions) {
		ln.mu.Unlock()
		return nil, false
	}
	if ln.sessions == nil {
		ln.sessions = make(map[uint64]*activeSession)
	}
	activeSess := &activeSession{
		id:         sid,
		session:    s,
		subConn:    sub,
		addrDigest: addrDigest,
	}
	activeSess.sidsBuf[0] = sid
	activeSess.sids = activeSess.sidsBuf[:1]
	copy(activeSess.initiatorPublicKey[:], pubKey)
	copy(activeSess.responderPrivateKey[:], priv)

	ln.sessions[sid] = activeSess
	ln.sessionCount++

	if sub != nil {
		ln.setPeerConn(sid, sub)
	}
	ln.mu.Unlock()

	s.addCloseHook(func() { ln.forgetSession(activeSess) })
	s.attachSessionIDHooks(
		func() uint64 { return ln.allocateExtraSessionID(activeSess) },
		func(oldSID uint64) { ln.retireExtraSessionID(activeSess, oldSID) },
	)
	return activeSess, true
}

func (ln *Listener) allocateExtraSessionID(as *activeSession) uint64 {
	ln.mu.Lock()
	defer ln.mu.Unlock()
	if ln.closed.Load() || as.forgotten || as.session.isClosed() || len(as.sids) >= maxActiveSessionIDs {
		return 0
	}
	sid := ln.nextSessionIDLocked()
	ln.sessions[sid] = as
	as.sids = append(as.sids, sid)
	if as.subConn != nil && !as.subConn.closed.Load() {
		ln.setPeerConn(sid, as.subConn)
	}
	return sid
}

func (ln *Listener) retireExtraSessionID(as *activeSession, sid uint64) {
	ln.mu.Lock()
	if cur, ok := ln.sessions[sid]; ok && cur == as {
		delete(ln.sessions, sid)
	}
	for i, existing := range as.sids {
		if existing == sid {
			as.sids[i] = as.sids[len(as.sids)-1]
			as.sids = as.sids[:len(as.sids)-1]
			break
		}
	}
	if as.subConn != nil {
		ln.deletePeerConnIf(sid, as.subConn)
	}
	ln.mu.Unlock()
}

func (ln *Listener) handshake(conn net.Conn) (*activeSession, bool, error) {
	hdrTimeout := ln.handshakeTimeout
	if hdrTimeout <= 0 || hdrTimeout > streamHeaderReadTimeout {
		hdrTimeout = streamHeaderReadTimeout
	}
	_ = conn.SetDeadline(time.Now().Add(hdrTimeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	pbuf := handshakeBuffer.Get().(*[]byte)
	defer handshakeBuffer.Put(pbuf)
	buf := *pbuf

	var lh [longHeaderLen]byte
	if _, err := io.ReadFull(conn, lh[:]); err != nil {
		return nil, false, err
	}
	if lh[0] != longPktHandshakeInit {
		return nil, false, ErrMalformedHandshake
	}
	if lh[1] != PROTOCOL_VERSION {
		return nil, false, ErrProtocolVersionMismatch
	}
	length := binary.BigEndian.Uint16(lh[2:4])
	if length < MinResumptionHandshakeLen {
		return nil, false, errors.New("handshake message too short")
	}
	if length > MaxHandshakeLen {
		return nil, false, errors.New("handshake message too long")
	}
	if ln.handshakeTimeout > hdrTimeout {
		_ = conn.SetDeadline(time.Now().Add(ln.handshakeTimeout))
	}

	if _, err := io.ReadFull(conn, buf[:length]); err != nil {
		return nil, false, err
	}
	initPayload := buf[:length]

	// Parse syntax and enforce capacity limits BEFORE running Ed25519 verification.
	rawMsg, err := parseInitiatorHandshakeMessage(initPayload)
	if err != nil {
		return nil, false, err
	}
	if rawMsg.SessionID == 0 && (ln.isAtMaxSessions() || (cap(ln.acceptChan) > 0 && len(ln.acceptChan) >= cap(ln.acceptChan))) {
		return nil, false, ErrMaxSessionsReached
	}

	parsedMsg, session, isResumption, err := ln.verifyParsedInitiator(rawMsg, initPayload)
	if err != nil {
		return nil, false, err
	}

	if isResumption {
		session.resumeMu.Lock()
		defer session.resumeMu.Unlock()

		if session.session.isClosed() {
			return nil, false, ErrSessionNotFound
		}
		if uint32(parsedMsg.Nonce) <= session.nonce.Load() {
			return nil, false, ErrInvalidNonce
		}

		ephPriv, err := generateEphemeralX25519()
		if err != nil {
			return nil, false, err
		}
		shared, err := computeX25519Shared(ephPriv, parsedMsg.EphemeralX25519Pub[:])
		if err != nil {
			return nil, false, err
		}
		defer wipeBytes(shared)
		suite := session.session.CipherSuite()
		if suite == CipherAuto {
			suite = CipherAES128GCM
		}
		res, err := ln.buildResponderHandshake(
			parsedMsg.SessionID,
			parsedMsg.Nonce,
			suite,
			ephPriv.PublicKey().Bytes(),
			session.responderPrivateKey[:],
			initPayload,
		)
		if err != nil {
			return nil, false, err
		}
		if _, err := conn.Write(res); err != nil {
			return nil, false, err
		}

		prevWriter := session.session.writer.swapConn(nil)
		keysHash := computeKeysTranscript(initPayload, res[longHeaderLen:longHeaderLen+responderSignedFieldsLen])
		if err := session.session.crypto.rekeyOnResumptionShared(shared, keysHash[:], parsedMsg.Nonce, false); err != nil {
			if prevWriter != nil {
				session.session.writer.alterConn(prevWriter)
			}
			return nil, false, err
		}
		session.session.onPeerUsedSessionID(parsedMsg.SessionID)
		session.nonce.Store(uint32(parsedMsg.Nonce))
		ln.resumeSession(session, conn)
		return session, true, nil
	}

	if ln.isAtMaxSessions() {
		return nil, false, ErrMaxSessionsReached
	}

	localPref := CipherAuto
	if ln.sessionConfig != nil {
		localPref = ln.sessionConfig.CipherSuite
	}
	suite, err := selectCipherSuite(localPref, parsedMsg.CipherMask, parsedMsg.PreferredCipher)
	if err != nil {
		return nil, false, err
	}

	sid := ln.nextSessionID()
	priv, err := ln.responderPrivateKey()
	if err != nil {
		return nil, false, err
	}
	defer wipeBytes(priv)
	ephPriv, err := generateEphemeralX25519()
	if err != nil {
		return nil, false, err
	}

	res, err := ln.buildResponderHandshake(sid, 0, suite, ephPriv.PublicKey().Bytes(), priv, initPayload)
	if err != nil {
		return nil, false, err
	}

	keysHash := computeKeysTranscript(initPayload, res[longHeaderLen:longHeaderLen+responderSignedFieldsLen])
	pc, err := newPacketCrypto(suite, ephPriv, parsedMsg.EphemeralX25519Pub[:], keysHash[:], false)
	if err != nil {
		return nil, false, err
	}

	if _, err := conn.Write(res); err != nil {
		return nil, false, err
	}

	s := newSession(conn, ln.effectiveSessionConfig(), sid, pc, true)
	activeSess, ok := ln.registerNewActiveSession(sid, s, parsedMsg.PublicKey, priv, nil, [32]byte{})
	if !ok {
		_ = s.Close()
		return nil, false, ErrMaxSessionsReached
	}
	return activeSess, false, nil
}

func (ln *Listener) buildResponderHandshake(
	sid uint64,
	nonce uint16,
	suite CipherSuite,
	ephX25519Pub []byte,
	priv ed25519.PrivateKey,
	initiatorPayload []byte,
) ([]byte, error) {
	cfg := ln.sessionConfig
	if cfg == nil {
		cfg = DefaultConfig()
	}

	pub := priv.Public().(ed25519.PublicKey)
	packet := make([]byte, longHeaderLen+ResponderPayloadLen)
	packet[0] = longPktHandshakeResp
	packet[1] = PROTOCOL_VERSION
	binary.BigEndian.PutUint16(packet[2:4], ResponderPayloadLen)
	payload := packet[longHeaderLen:]

	binary.BigEndian.PutUint64(payload[0:8], sid)
	binary.BigEndian.PutUint16(payload[8:10], nonce)
	payload[10] = uint8(suite)
	binary.BigEndian.PutUint32(payload[11:15], cfg.InitialStreamWindow)
	binary.BigEndian.PutUint32(payload[15:19], cfg.InitialSessionWindow)
	binary.BigEndian.PutUint32(payload[19:23], DefaultWindowUpdateRatio)
	binary.BigEndian.PutUint32(payload[23:27], cfg.MaxFrameDataSize)
	if cfg.Reliability {
		payload[27] = 1
	}
	if ln.AllowConnectionResumption {
		payload[28] = 1
	}
	copy(payload[29:61], ephX25519Pub[:32])
	payload[61] = byte(len(pub))
	copy(payload[62:94], pub)

	var signBuf [responderSignedFieldsLen + sha256.Size]byte
	signedMsg := responderSignedMessage(signBuf[:0], payload[:responderSignedFieldsLen], initiatorPayload)
	sig := ed25519.Sign(priv, signedMsg)
	payload[responderSignedFieldsLen] = byte(len(sig))
	copy(payload[responderSignedFieldsLen+1:], sig)

	return packet, nil
}

func (ln *Listener) resumeSession(session *activeSession, conn io.ReadWriteCloser) {
	session.session.alterConnection(conn)
}

func (ln *Listener) getSession(id uint64) (*activeSession, bool) {
	ln.mu.RLock()
	defer ln.mu.RUnlock()

	s, exists := ln.sessions[id]
	if exists && (s.forgotten || s.session.isClosed()) {
		return nil, false
	}
	return s, exists
}

func (ln *Listener) saveSession(id uint64, s *activeSession) {
	ln.mu.Lock()
	defer ln.mu.Unlock()
	if ln.sessions == nil {
		ln.sessions = make(map[uint64]*activeSession)
	}
	if _, existed := ln.sessions[id]; !existed {
		ln.sessionCount++
	}
	if len(s.sids) == 0 {
		s.sids = []uint64{id}
	}
	ln.sessions[id] = s
}

func (ln *Listener) forgetSession(as *activeSession) {
	ln.mu.Lock()
	if as.forgotten {
		ln.mu.Unlock()
		return
	}
	as.forgotten = true
	removedAny := false
	for _, sid := range as.sids {
		if cur, ok := ln.sessions[sid]; ok && cur == as {
			delete(ln.sessions, sid)
			removedAny = true
		}
	}
	if removedAny && ln.sessionCount > 0 {
		ln.sessionCount--
	}

	if as.subConn != nil {
		for _, sid := range as.sids {
			ln.deletePeerConnIf(sid, as.subConn)
		}
	}
	as.sids = nil
	ln.mu.Unlock()

	as.resumeMu.Lock()
	wipeBytes(as.responderPrivateKey[:])
	as.resumeMu.Unlock()
}

func (ln *Listener) deleteSession(id uint64) {
	ln.mu.Lock()
	s, exists := ln.sessions[id]
	ln.mu.Unlock()
	if !exists {
		return
	}
	ln.forgetSession(s)
	go s.session.Close()
}

// ============================================================================
// HANDSHAKE PACKET PARSING & BUILDERS (Protocol v3)
// ============================================================================

type initiatorHandshakeMessage struct {
	SessionID          uint64
	Nonce              uint16
	CipherMask         uint8
	PreferredCipher    CipherSuite
	Random             [32]byte
	EphemeralX25519Pub [32]byte
	RetryToken         []byte
	PublicKey          []byte
	Signature          []byte
	signedLen          int
}

func parseInitiatorHandshakeMessage(data []byte) (*initiatorHandshakeMessage, error) {
	if len(data) < MinResumptionHandshakeLen {
		return nil, ErrMalformedHandshake
	}

	msg := &initiatorHandshakeMessage{
		SessionID:       binary.BigEndian.Uint64(data[0:8]),
		Nonce:           binary.BigEndian.Uint16(data[8:10]),
		CipherMask:      data[10],
		PreferredCipher: CipherSuite(data[11]),
	}
	copy(msg.Random[:], data[12:44])
	copy(msg.EphemeralX25519Pub[:], data[44:76])

	tokLen := int(data[76])
	if tokLen != 0 && tokLen != retryTokenLen {
		return nil, ErrMalformedHandshake
	}
	off := 77
	if len(data) < off+tokLen+1+1+ed25519.SignatureSize {
		return nil, ErrMalformedHandshake
	}
	if tokLen > 0 {
		msg.RetryToken = data[off : off+tokLen]
		off += tokLen
	}

	pubLen := int(data[off])
	off++
	if msg.SessionID == 0 {
		if pubLen != ed25519.PublicKeySize || len(data) < off+pubLen+1 {
			return nil, errors.New("malformed handshake: public key out of bounds")
		}
	} else {
		// Resumption may omit cleartext public key (pubLen == 0) for migration unlinkability.
		if (pubLen != 0 && pubLen != ed25519.PublicKeySize) || len(data) < off+pubLen+1 {
			return nil, errors.New("malformed handshake: public key out of bounds")
		}
	}
	if pubLen > 0 {
		msg.PublicKey = data[off : off+pubLen]
		off += pubLen
	}
	msg.signedLen = off

	sigLen := int(data[off])
	off++
	if sigLen != ed25519.SignatureSize || len(data) != off+sigLen {
		return nil, errors.New("malformed handshake: signature out of bounds")
	}
	msg.Signature = data[off : off+sigLen]

	return msg, nil
}

type responderHandshakeMessage struct {
	SessionID                 uint64
	Nonce                     uint16
	ChosenCipher              CipherSuite
	InitialStreamWindow       uint32
	InitialSessionWindow      uint32
	WindowUpdateRatio         uint32
	MaxFrameDataLen           uint32
	Reliability               bool
	AllowConnectionResumption bool
	EphemeralX25519Pub        [32]byte
	PublicKey                 []byte
	Signature                 []byte
}

func parseResponderHandshakeMessage(data []byte) (*responderHandshakeMessage, error) {
	if len(data) != ResponderPayloadLen {
		return nil, errors.New("responder handshake message invalid length")
	}

	msg := &responderHandshakeMessage{
		SessionID:                 binary.BigEndian.Uint64(data[0:8]),
		Nonce:                     binary.BigEndian.Uint16(data[8:10]),
		ChosenCipher:              CipherSuite(data[10]),
		InitialStreamWindow:       binary.BigEndian.Uint32(data[11:15]),
		InitialSessionWindow:      binary.BigEndian.Uint32(data[15:19]),
		WindowUpdateRatio:         binary.BigEndian.Uint32(data[19:23]),
		MaxFrameDataLen:           binary.BigEndian.Uint32(data[23:27]),
		Reliability:               data[27] == 1,
		AllowConnectionResumption: data[28] == 1,
	}
	copy(msg.EphemeralX25519Pub[:], data[29:61])

	if data[61] != ed25519.PublicKeySize {
		return nil, errors.New("malformed responder handshake: public key length")
	}
	msg.PublicKey = data[62:94]
	if data[94] != ed25519.SignatureSize {
		return nil, errors.New("malformed responder handshake: signature length")
	}
	msg.Signature = data[95:159]
	return msg, nil
}

func buildInitiatorHandshakeFull(
	sessionID uint64,
	nonce uint16,
	priv ed25519.PrivateKey,
	ephPub []byte,
	cipherPref CipherSuite,
	token []byte,
) (packet []byte, randomBytes [32]byte, err error) {
	pub := priv.Public().(ed25519.PublicKey)
	if _, err = rand.Read(randomBytes[:]); err != nil {
		return nil, randomBytes, err
	}
	if len(ephPub) != 32 {
		return nil, randomBytes, errors.New("invalid ephemeral x25519 public key length")
	}
	if len(token) != 0 && len(token) != retryTokenLen {
		return nil, randomBytes, errors.New("invalid retry token length")
	}

	cipherMask := cipherPref.maskBit()
	// Omit cleartext static Ed25519 PublicKey on resumption (sessionID != 0) so passive
	// observers cannot link sessions across IP/MAC migrations despite rotated Session IDs.
	includePub := sessionID == 0
	pubWireLen := 0
	if includePub {
		pubWireLen = len(pub)
	}
	payloadLen := MinResumptionHandshakeLen + pubWireLen + len(token)
	packet = make([]byte, longHeaderLen+payloadLen)
	packet[0] = longPktHandshakeInit
	packet[1] = PROTOCOL_VERSION
	binary.BigEndian.PutUint16(packet[2:4], uint16(payloadLen))
	payload := packet[longHeaderLen:]

	binary.BigEndian.PutUint64(payload[0:8], sessionID)
	binary.BigEndian.PutUint16(payload[8:10], nonce)
	payload[10] = cipherMask
	payload[11] = uint8(cipherPref)
	copy(payload[12:44], randomBytes[:])
	copy(payload[44:76], ephPub)
	payload[76] = byte(len(token))
	off := 77
	if len(token) > 0 {
		copy(payload[off:off+len(token)], token)
		off += len(token)
	}
	payload[off] = byte(pubWireLen)
	off++
	if includePub {
		copy(payload[off:off+len(pub)], pub)
		off += len(pub)
	}

	var signBuf [MaxHandshakeLen + 32]byte
	signedMsg := initiatorSignedMessage(signBuf[:0], payload[:off])
	sig := ed25519.Sign(priv, signedMsg)
	payload[off] = byte(len(sig))
	off++
	copy(payload[off:], sig)

	return packet, randomBytes, nil
}

// BuildInitiatorHandshake builds a signed v3 Long Header PKT_HANDSHAKE_INIT packet
// with a fresh ephemeral X25519 keypair and default cipher preferences.
func BuildInitiatorHandshake(
	sessionID uint64,
	nonce uint16,
	priv ed25519.PrivateKey,
) ([]byte, error) {
	ephPriv, err := generateEphemeralX25519()
	if err != nil {
		return nil, err
	}
	pkt, _, err := buildInitiatorHandshakeFull(sessionID, nonce, priv, ephPriv.PublicKey().Bytes(), CipherAuto, nil)
	return pkt, err
}

// Helper for tests needing ephemeral keypair access.
func buildInitiatorHandshakeWithKey(
	sessionID uint64,
	nonce uint16,
	priv ed25519.PrivateKey,
	cipherPref CipherSuite,
	token []byte,
) ([]byte, *ecdh.PrivateKey, [32]byte, error) {
	ephPriv, err := generateEphemeralX25519()
	if err != nil {
		return nil, nil, [32]byte{}, err
	}
	pkt, rnd, err := buildInitiatorHandshakeFull(sessionID, nonce, priv, ephPriv.PublicKey().Bytes(), cipherPref, token)
	return pkt, ephPriv, rnd, err
}
