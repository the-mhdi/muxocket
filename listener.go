package muxocket

import (
	"bytes"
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
)

const (
	// Wire sizes (v2 uses 8-byte uint64 SessionID)
	MinInitiatorHandshakeLen = 141
	MaxHandshakeLen          = 512
	ResponderPayloadLen      = 127

	maxConcurrentStreamHandshakes = 256
	maxConcurrentPacketHandshakes = 64
)

// Listener implements net.Listener-like session acceptance for both stream (TCP/Unix)
// and packet (UDP/Raw IP/Ethernet/etc.) transports.
type Listener struct {
	ln      net.Listener
	pconn   net.PacketConn // Set if created via ListenPacket
	udpConn *net.UDPConn   // Cached for 0-alloc ReadFromUDPAddrPort

	sessionConfig *Config

	handshakeTimeout          time.Duration
	ConnectionResumeTimeout   time.Duration
	AllowConnectionResumption bool
	TransparentResumption     bool

	mu       sync.RWMutex
	sessions map[uint64]*activeSession

	// Datagram / PacketConn Management (bridged strictly by SessionID)
	peerMu    sync.RWMutex
	peerConns map[uint64]*packetSubConn

	acceptChan   chan *Session
	handshakeSem chan struct{}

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
	id                  uint64
	session             *Session
	resumeMu            sync.Mutex
	nonce               atomic.Uint32
	initiatorPublicKey  [ed25519.PublicKeySize]byte
	responderPrivateKey [ed25519.PrivateKeySize]byte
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

	return &Listener{
		ln:                        listener,
		sessionConfig:             cfg,
		handshakeTimeout:          10 * time.Second,
		AllowConnectionResumption: true,
		ConnectionResumeTimeout:   cfg.ConnectionResumeTimeout,
		sessions:                  make(map[uint64]*activeSession),
		acceptChan:                make(chan *Session, 64),
		handshakeSem:              make(chan struct{}, maxConcurrentStreamHandshakes),
		acceptDone:                make(chan struct{}),
		die:                       make(chan struct{}),
	}, nil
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

func (ln *Listener) Close() error {
	if ln.closed.CompareAndSwap(false, true) {
		ln.closeOnce.Do(func() {
			close(ln.die)
		})

		ln.mu.Lock()
		toClose := make([]*Session, 0, len(ln.sessions))
		for id, sess := range ln.sessions {
			toClose = append(toClose, sess.session)
			delete(ln.sessions, id)
		}
		ln.mu.Unlock()
		for _, s := range toClose {
			_ = s.Close()
		}

		ln.peerMu.Lock()
		subs := make([]*packetSubConn, 0, len(ln.peerConns))
		for sid, sub := range ln.peerConns {
			subs = append(subs, sub)
			delete(ln.peerConns, sid)
		}
		ln.peerMu.Unlock()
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
					defer func() { <-ln.handshakeSem }()
					ln.handleIncomingStreamConn(c)
				}(conn)
			default:
				_ = conn.Close()
			}
		} else {
			go ln.handleIncomingStreamConn(conn)
		}
	}
}

func (ln *Listener) handleIncomingStreamConn(conn net.Conn) {
	activeSess, isResumed, err := ln.handshake(conn)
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
	case ln.acceptChan <- activeSess.session:
	}
}

// verifyHandshakePayload parses and cryptographically verifies an initiator
// handshake. For resumption, it checks the key, signature, and preliminary
// nonce without mutating session.nonce; the caller commits the nonce under
// session.resumeMu to preserve strict ordering.
func (ln *Listener) verifyHandshakePayload(payload []byte) (*initiatorHandshakeMessage, *activeSession, bool, error) {
	parsedMsg, err := parseInitiatorHandshakeMessage(payload)
	if err != nil {
		return nil, nil, false, err
	}

	if parsedMsg.ProtocolVersion != PROTOCOL_VERSION {
		return nil, nil, false, ErrProtocolVersionMismatch
	}

	signedData := payload[:44+int(parsedMsg.publicKeyLen)]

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

		if len(parsedMsg.PublicKey) != ed25519.PublicKeySize || !bytes.Equal(parsedMsg.PublicKey, session.initiatorPublicKey[:]) {
			return nil, nil, false, errors.New("invalid public key for session resumption")
		}

		if !ed25519.Verify(session.initiatorPublicKey[:], signedData, parsedMsg.Signature) {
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

	if !ed25519.Verify(parsedMsg.PublicKey, signedData, parsedMsg.Signature) {
		return nil, nil, false, ErrInvalidSignature
	}

	return parsedMsg, nil, false, nil
}

func (ln *Listener) nextSessionID() uint64 {
	for {
		sid := genSessID()
		ln.mu.RLock()
		_, exists := ln.sessions[sid]
		ln.mu.RUnlock()
		if !exists {
			return sid
		}
	}
}

func (ln *Listener) newActiveSession(sid uint64, s *Session, pubKey []byte, priv ed25519.PrivateKey) *activeSession {
	activeSess := &activeSession{
		id:      sid,
		session: s,
	}
	copy(activeSess.initiatorPublicKey[:], pubKey)
	copy(activeSess.responderPrivateKey[:], priv)
	ln.saveSession(sid, activeSess)
	s.addCloseHook(func() { ln.forgetSession(sid, activeSess) })
	return activeSess
}

func (ln *Listener) handshake(conn net.Conn) (*activeSession, bool, error) {
	_ = conn.SetDeadline(time.Now().Add(ln.handshakeTimeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	pbuf := handshakeBuffer.Get().(*[]byte)
	defer handshakeBuffer.Put(pbuf)
	buf := *pbuf

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, false, err
	}

	length := binary.BigEndian.Uint16(lenBuf[:])
	if length < MinInitiatorHandshakeLen {
		return nil, false, errors.New("handshake message too short")
	}
	if length > MaxHandshakeLen {
		return nil, false, errors.New("handshake message too long")
	}

	if _, err := io.ReadFull(conn, buf[:length]); err != nil {
		return nil, false, err
	}

	parsedMsg, session, isResumption, err := ln.verifyHandshakePayload(buf[:length])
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

		res, err := ln.buildResponderHandshake(session.id, parsedMsg.Nonce, session.responderPrivateKey[:], buf[:length])
		if err != nil {
			return nil, false, err
		}
		if _, err := conn.Write(res); err != nil {
			return nil, false, err
		}
		session.nonce.Store(uint32(parsedMsg.Nonce))
		ln.resumeSession(session, conn)
		return session, true, nil
	}

	sid := ln.nextSessionID()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}

	auth, err := deriveSessionAuth(priv, parsedMsg.PublicKey, sid, false)
	if err != nil {
		return nil, false, err
	}

	res, err := ln.buildResponderHandshake(sid, 0, priv, buf[:length])
	if err != nil {
		return nil, false, err
	}

	if _, err := conn.Write(res); err != nil {
		return nil, false, err
	}

	s := newSession(conn, ln.effectiveSessionConfig(), sid, auth)
	activeSess := ln.newActiveSession(sid, s, parsedMsg.PublicKey, priv)
	return activeSess, false, nil
}

func (ln *Listener) buildResponderHandshake(
	sid uint64,
	nonce uint16,
	priv ed25519.PrivateKey,
	initiatorPayload []byte,
) ([]byte, error) {
	cfg := ln.sessionConfig
	if cfg == nil {
		cfg = DefaultConfig()
	}

	pub := priv.Public().(ed25519.PublicKey)
	signedLen := 1 + 8 + 2 + 4 + 4 + 4 + 4 + 1 + 1 + 1 + len(pub) // 62 bytes
	totalPayloadLen := signedLen + 1 + ed25519.SignatureSize      // 127 bytes

	packet := make([]byte, 2+totalPayloadLen)
	binary.BigEndian.PutUint16(packet[0:2], uint16(totalPayloadLen))
	payload := packet[2:]

	payload[0] = PROTOCOL_VERSION
	binary.BigEndian.PutUint64(payload[1:9], sid)
	binary.BigEndian.PutUint16(payload[9:11], nonce)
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

	payload[29] = byte(len(pub))
	copy(payload[30:30+len(pub)], pub)

	var signBuf [94]byte // 62 + 32 (sha256.Size) on stack for standard Ed25519
	signedMsg := responderSignedMessage(signBuf[:0], payload[:signedLen], initiatorPayload)
	sig := ed25519.Sign(priv, signedMsg)
	payload[signedLen] = byte(len(sig))
	copy(payload[signedLen+1:], sig)

	return packet, nil
}

func responderSignedMessage(dst, responderFields, initiatorPayload []byte) []byte {
	h := sha256.New()
	h.Write([]byte(transcriptLabel))
	h.Write(initiatorPayload)
	dst = append(dst, responderFields...)
	return h.Sum(dst)
}

const transcriptLabel = "muxocket/v2 responder transcript\x00"

func (ln *Listener) resumeSession(session *activeSession, conn io.ReadWriteCloser) {
	session.session.alterConnection(conn)
}

func (ln *Listener) getSession(id uint64) (*activeSession, bool) {
	ln.mu.RLock()
	defer ln.mu.RUnlock()

	s, exists := ln.sessions[id]
	if exists && s.session.isClosed() {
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
	ln.sessions[id] = s
}

func (ln *Listener) forgetSession(id uint64, s *activeSession) {
	ln.mu.Lock()
	if cur, ok := ln.sessions[id]; ok && cur == s {
		delete(ln.sessions, id)
	}
	ln.mu.Unlock()
}

func (ln *Listener) deleteSession(id uint64) {
	ln.mu.Lock()
	defer ln.mu.Unlock()

	s, exists := ln.sessions[id]
	if !exists {
		return
	}
	delete(ln.sessions, id)
	go s.session.Close()
}

// ============================================================================
// PACKET PARSING & CLIENT HELPERS
// ============================================================================

type initiatorHandshakeMessage struct {
	SessionID       uint64
	Random          [32]byte
	PublicKey       []byte
	Signature       []byte
	Nonce           uint16
	ProtocolVersion uint8
	publicKeyLen    uint8
	signatureLen    uint8
}

func parseInitiatorHandshakeMessage(data []byte) (*initiatorHandshakeMessage, error) {
	if len(data) < MinInitiatorHandshakeLen {
		return nil, ErrMalformedHandshake
	}

	msg := &initiatorHandshakeMessage{
		ProtocolVersion: data[0],
		SessionID:       binary.BigEndian.Uint64(data[1:9]),
		Nonce:           binary.BigEndian.Uint16(data[9:11]),
		publicKeyLen:    data[43],
	}
	copy(msg.Random[:], data[11:43])

	pubKeyEnd := 44 + int(msg.publicKeyLen)
	if len(data) < pubKeyEnd+1 {
		return nil, errors.New("malformed handshake: public key out of bounds")
	}
	msg.PublicKey = data[44:pubKeyEnd]

	msg.signatureLen = data[pubKeyEnd]
	sigEnd := pubKeyEnd + 1 + int(msg.signatureLen)
	if len(data) != sigEnd {
		return nil, errors.New("malformed handshake: signature out of bounds")
	}
	msg.Signature = data[pubKeyEnd+1 : sigEnd]

	return msg, nil
}

type responderHandshakeMessage struct {
	SessionID                 uint64
	PublicKey                 []byte
	Signature                 []byte
	InitialStreamWindow       uint32
	InitialSessionWindow      uint32
	WindowUpdateRatio         uint32
	MaxFrameDataLen           uint32
	Nonce                     uint16
	ProtocolVersion           uint8
	publicKeyLen              uint8
	signatureLen              uint8
	Reliability               bool
	AllowConnectionResumption bool
}

func parseResponderHandshakeMessage(data []byte) (*responderHandshakeMessage, error) {
	if len(data) < ResponderPayloadLen {
		return nil, errors.New("responder handshake message too short")
	}

	msg := &responderHandshakeMessage{
		ProtocolVersion:           data[0],
		SessionID:                 binary.BigEndian.Uint64(data[1:9]),
		Nonce:                     binary.BigEndian.Uint16(data[9:11]),
		InitialStreamWindow:       binary.BigEndian.Uint32(data[11:15]),
		InitialSessionWindow:      binary.BigEndian.Uint32(data[15:19]),
		WindowUpdateRatio:         binary.BigEndian.Uint32(data[19:23]),
		MaxFrameDataLen:           binary.BigEndian.Uint32(data[23:27]),
		Reliability:               data[27] == 1,
		AllowConnectionResumption: data[28] == 1,
		publicKeyLen:              data[29],
	}

	pubEnd := 30 + int(msg.publicKeyLen)
	if len(data) < pubEnd+1 {
		return nil, errors.New("malformed responder handshake: public key out of bounds")
	}
	msg.PublicKey = data[30:pubEnd]

	msg.signatureLen = data[pubEnd]
	sigEnd := pubEnd + 1 + int(msg.signatureLen)
	if len(data) != sigEnd {
		return nil, errors.New("malformed responder handshake: signature out of bounds")
	}
	msg.Signature = data[pubEnd+1 : sigEnd]

	return msg, nil
}

func BuildInitiatorHandshake(
	sessionID uint64,
	nonce uint16,
	priv ed25519.PrivateKey,
) ([]byte, error) {
	pub := priv.Public().(ed25519.PublicKey)
	var randomBytes [32]byte
	if _, err := rand.Read(randomBytes[:]); err != nil {
		return nil, err
	}

	signedLen := 1 + 8 + 2 + 32 + 1 + len(pub) // 76 bytes
	totalLen := signedLen + 1 + ed25519.SignatureSize

	packet := make([]byte, 2+totalLen)
	binary.BigEndian.PutUint16(packet[0:2], uint16(totalLen))
	payload := packet[2:]

	payload[0] = PROTOCOL_VERSION
	binary.BigEndian.PutUint64(payload[1:9], sessionID)
	binary.BigEndian.PutUint16(payload[9:11], nonce)
	copy(payload[11:43], randomBytes[:])
	payload[43] = byte(len(pub))
	copy(payload[44:44+len(pub)], pub)

	sig := ed25519.Sign(priv, payload[:signedLen])
	payload[signedLen] = byte(len(sig))
	copy(payload[signedLen+1:], sig)

	return packet, nil
}
