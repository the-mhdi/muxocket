package muxocket

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	DefaultHandshakeTimeout = 5 * time.Second
	defaultDatagramBufSize  = 2048
	maxUDPPayload           = 65535
)

var (
	ErrNotResumable      = errors.New("session was not created by a dialer and cannot be resumed")
	ErrResumeInProgress  = errors.New("session resumption already in progress")
	ErrNonceExhausted    = errors.New("resumption nonce space exhausted")
	ErrServerKeyMismatch = errors.New("responder public key changed during resumption")
	ErrSessionIDMismatch = errors.New("responder returned a different session id")
	ErrInvalidHandshake  = errors.New("invalid responder handshake parameters")
)

// Dialer establishes client-side (initiator) sessions on top of an already
// connected transport: TCP/Unix stream conns, or connected UDP / raw IP conns.
//
// The zero value is usable.
type Dialer struct {
	Config           *Config
	PrivateKey       ed25519.PrivateKey
	HandshakeTimeout time.Duration
	Redial           func() (net.Conn, error)
}

// dialer is the per-session client state needed for resumption.
type dialer struct {
	session            *Session
	PrivateKey         ed25519.PrivateKey
	redial             func() (net.Conn, error)
	timeout            time.Duration
	sessionID          uint64
	mu                 sync.Mutex
	nonce              atomic.Uint32
	responderPublicKey [ed25519.PublicKeySize]byte
	resuming           atomic.Bool
}

// Dial performs the initiator handshake over conn with default settings and
// returns the established session.
func Dial(conn net.Conn) (*Session, error) {
	var d Dialer
	return d.Dial(conn)
}

// DialConfig is Dial with a custom local config.
func DialConfig(conn net.Conn, cfg *Config) (*Session, error) {
	d := Dialer{Config: cfg}
	return d.Dial(conn)
}

// Dial performs the initiator handshake over conn and returns the session.
// On failure conn is left open; the caller owns it.
func (d *Dialer) Dial(conn net.Conn) (*Session, error) {
	if conn == nil {
		return nil, errors.New("muxocket: nil conn")
	}
	priv := d.PrivateKey
	if priv == nil {
		var err error
		if _, priv, err = ed25519.GenerateKey(rand.Reader); err != nil {
			return nil, err
		}
	} else if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("muxocket: invalid ed25519 private key")
	}

	sess, _, err := d.dial(conn, priv)
	return sess, err
}

func (d *Dialer) timeout() time.Duration {
	if d != nil && d.HandshakeTimeout > 0 {
		return d.HandshakeTimeout
	}
	return DefaultHandshakeTimeout
}

func (d *Dialer) dial(conn net.Conn, priv ed25519.PrivateKey) (*Session, *responderHandshakeMessage, error) {
	cfg := d.Config
	if cfg == nil {
		cfg = DefaultConfig()
	}

	tconn := wrapTransport(conn)
	timeout := d.timeout()

	resp, err := initiatorExchange(tconn, timeout, 0, 0, priv)
	if err != nil {
		return nil, nil, err
	}
	if resp.Nonce != 0 {
		return nil, nil, ErrInvalidNonce
	}

	sessCfg, err := negotiatedConfig(cfg, resp)
	if err != nil {
		return nil, nil, err
	}
	if dc, ok := tconn.(*datagramConn); ok {
		dc.setMaxOut(int(sessCfg.MaxFrameDataSize) + FrameHeaderLen)
	}

	st := &dialer{
		PrivateKey: priv,
		sessionID:  resp.SessionID,
		timeout:    timeout,
		redial:     d.Redial,
	}
	copy(st.responderPublicKey[:], resp.PublicKey)

	sess := NewSessionWithID(tconn, sessCfg, resp.SessionID)
	st.session = sess
	sess.dialer.Store(st)
	return sess, resp, nil
}

// clientHandshake is the low-level initiator handshake (kept for tests and
// internal callers).
func clientHandshake(conn net.Conn, cfg *Config, priv ed25519.PrivateKey) (*Session, *responderHandshakeMessage, error) {
	d := Dialer{Config: cfg}
	return d.dial(conn, priv)
}

// negotiatedConfig applies the listener-advertised parameters to a copy of
// the local config, validating them first.
func negotiatedConfig(local *Config, resp *responderHandshakeMessage) (*Config, error) {
	if resp.MaxFrameDataLen == 0 || resp.MaxFrameDataLen > MaxAllocSize {
		return nil, fmt.Errorf("%w: max frame data size %d", ErrInvalidHandshake, resp.MaxFrameDataLen)
	}
	if resp.InitialStreamWindow == 0 || resp.InitialStreamWindow > math.MaxInt32 ||
		resp.InitialSessionWindow > math.MaxInt32 {
		return nil, fmt.Errorf("%w: window sizes", ErrInvalidHandshake)
	}

	sessCfg := *local
	sessCfg.InitialStreamWindow = resp.InitialStreamWindow
	sessCfg.InitialSessionWindow = resp.InitialSessionWindow
	sessCfg.MaxFrameDataSize = resp.MaxFrameDataLen
	sessCfg.Reliability = resp.Reliability
	sessCfg.AllowConnectionResumption = local.AllowConnectionResumption && resp.AllowConnectionResumption
	return &sessCfg, nil
}

// initiatorExchange sends one initiator handshake and reads/validates the
// responder's reply. It does not create a session.
func initiatorExchange(conn net.Conn, timeout time.Duration, sid uint64, nonce uint16, priv ed25519.PrivateKey) (*responderHandshakeMessage, error) {
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	req, err := BuildInitiatorHandshake(sid, nonce, priv)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}

	respLen := binary.BigEndian.Uint16(lenBuf[:])
	if respLen < ResponderPayloadLen || respLen > MaxHandshakeLen {
		return nil, fmt.Errorf("invalid responder handshake length: %d", respLen)
	}

	pbuf := handshakeBuffer.Get().(*[]byte)
	defer handshakeBuffer.Put(pbuf)
	respBuf := (*pbuf)[:respLen]
	if _, err := io.ReadFull(conn, respBuf); err != nil {
		return nil, err
	}

	resp, err := parseResponderHandshakeMessage(respBuf)
	if err != nil {
		return nil, err
	}

	if resp.ProtocolVersion != PROTOCOL_VERSION {
		return nil, ErrProtocolVersionMismatch
	}
	if resp.SessionID == 0 {
		return nil, ErrInvalidHandshake
	}
	if len(resp.PublicKey) != ed25519.PublicKeySize || len(resp.Signature) != ed25519.SignatureSize {
		return nil, ErrMalformedHandshake
	}

	signedPortion := respBuf[:30+int(resp.publicKeyLen)]
	var signBuf [94]byte
	if !ed25519.Verify(resp.PublicKey, responderSignedMessage(signBuf[:0], signedPortion, req[2:]), resp.Signature) {
		return nil, ErrInvalidSignature
	}
	if nonce != 0 && resp.Nonce != nonce {
		return nil, ErrInvalidNonce
	}
	if sid != 0 && resp.SessionID != sid {
		return nil, ErrSessionIDMismatch
	}
	// Detach PublicKey from pooled handshakeBuffer before returning resp.
	pubCopy := make([]byte, ed25519.PublicKeySize)
	copy(pubCopy, resp.PublicKey)
	resp.PublicKey = pubCopy
	resp.Signature = nil
	return resp, nil
}

func (d *dialer) resume(conn net.Conn) error {
	s := d.session
	if s.isClosed() {
		return ErrSessionClosed
	}
	if !s.config.AllowConnectionResumption {
		return ErrResumptionDisabled
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	next := d.nonce.Add(1)
	if next > math.MaxUint16 {
		return ErrNonceExhausted
	}

	tconn := wrapTransport(conn)
	resp, err := initiatorExchange(tconn, d.timeout, d.sessionID, uint16(next), d.PrivateKey)
	if err != nil {
		return err
	}
	if !bytes.Equal(resp.PublicKey, d.responderPublicKey[:]) {
		return ErrServerKeyMismatch
	}
	if dc, ok := tconn.(*datagramConn); ok {
		dc.setMaxOut(int(s.config.MaxFrameDataSize) + FrameHeaderLen)
	}
	if s.isClosed() {
		return ErrSessionClosed
	}

	s.resumeWithConnection(tconn)
	return nil
}

func (d *dialer) autoResume() {
	if !d.resuming.CompareAndSwap(false, true) {
		return
	}
	defer d.resuming.Store(false)

	s := d.session
	deadline := time.Now().Add(s.config.ConnectionResumeTimeout)
	backoff := 50 * time.Millisecond

	for time.Now().Before(deadline) && !s.isClosed() && s.suspended.Load() {
		conn, err := d.redial()
		if err == nil {
			if err = d.resume(conn); err == nil {
				return
			}
			_ = conn.Close()
		}

		select {
		case <-s.die:
			return
		case <-time.After(backoff):
		}
		if backoff < time.Second {
			backoff *= 2
		}
	}
}

// ============================================================================
// DATAGRAM TRANSPORT ADAPTER (client side)
// ============================================================================

// datagramConn turns a connected packet conn (UDP, raw IP, unixgram) into the
// byte stream Session expects. Every datagram is read whole and served piecewise.
type datagramConn struct {
	net.Conn
	readMu  sync.Mutex
	buf     []byte
	r, w    int
	maxOut  atomic.Int32
	isRawIP bool
}

func isDatagramNetwork(network string) bool {
	switch {
	case strings.HasPrefix(network, "udp"),
		strings.HasPrefix(network, "ip"),
		network == "unixgram", network == "unixpacket":
		return true
	}
	return false
}

func wrapTransport(conn net.Conn) net.Conn {
	if _, ok := conn.(*datagramConn); ok {
		return conn
	}
	la := conn.LocalAddr()
	if la == nil || !isDatagramNetwork(la.Network()) {
		return conn
	}
	dc := &datagramConn{
		Conn:    conn,
		buf:     make([]byte, defaultDatagramBufSize),
		isRawIP: strings.HasPrefix(la.Network(), "ip"),
	}
	dc.maxOut.Store(1500 - 28)
	return dc
}

func (c *datagramConn) setMaxOut(n int) {
	if n > maxUDPPayload {
		n = maxUDPPayload
	}
	c.maxOut.Store(int32(n))

	need := n + 64 // +64 for maximum raw IPv4 header
	if need > maxUDPPayload {
		need = maxUDPPayload
	}
	c.readMu.Lock()
	if need > len(c.buf) {
		newBuf := make([]byte, need)
		if c.r < c.w {
			copied := copy(newBuf, c.buf[c.r:c.w])
			c.r, c.w = 0, copied
		} else {
			c.r, c.w = 0, 0
		}
		c.buf = newBuf
	}
	c.readMu.Unlock()
}

func (c *datagramConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err != nil && isTransientDatagramErr(err) {
		return len(b), nil
	}
	return n, err
}

func (c *datagramConn) maxDatagramSize() int { return int(c.maxOut.Load()) }

// Read uses 0-alloc Conn.Read() and strips raw IPv4 headers in-place.
func (c *datagramConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for c.r == c.w {
		n, err := c.Conn.Read(c.buf)
		if err != nil {
			if isTransientDatagramErr(err) {
				continue
			}
			return 0, err
		}

		start := 0
		if c.isRawIP && n >= 20 && (c.buf[0]>>4) == 4 {
			ihl := int(c.buf[0]&0x0F) * 4
			if ihl >= 20 && ihl <= n {
				start = ihl
			}
		}

		c.r, c.w = start, n
	}
	n := copy(b, c.buf[c.r:c.w])
	c.r += n
	return n, nil
}

func isTransientDatagramErr(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case syscall.ENOBUFS, syscall.EAGAIN, syscall.ECONNREFUSED, syscall.EHOSTUNREACH,
		syscall.ENETUNREACH, syscall.EHOSTDOWN, syscall.ENETDOWN, syscall.EMSGSIZE,
		syscall.ENOPROTOOPT:
		return true
	}
	return false
}
