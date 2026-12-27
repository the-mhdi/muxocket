package muxocket

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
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
	DefaultHandshakeTimeout    = 4 * time.Second
	defaultDatagramBufSize     = 2048
	maxUDPPayload              = 65535
	maxHandshakeVerifyFailures = 64
	minNegotiatedFrameDataLen  = 64
	maxNegotiatedWindow        = 64 * 1024 * 1024 // 64 MiB default cap on server-advertised windows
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

	resp, ephPriv, keysHash, err := initiatorExchange(tconn, timeout, 0, 0, priv, cfg.CipherSuite, cfg.VerifyPeerKey, nil)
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

	pc, err := newPacketCrypto(resp.ChosenCipher, ephPriv, resp.EphemeralX25519Pub[:], keysHash[:], true)
	if err != nil {
		return nil, nil, err
	}

	st := &dialer{
		PrivateKey: priv,
		timeout:    timeout,
		redial:     d.Redial,
	}
	copy(st.responderPublicKey[:], resp.PublicKey)

	sess := newSession(tconn, sessCfg, resp.SessionID, pc, false)
	st.session = sess
	sess.dialer.Store(st)
	return sess, resp, nil
}

// clientHandshake is the low-level initiator handshake (kept for tests and internal callers).
func clientHandshake(conn net.Conn, cfg *Config, priv ed25519.PrivateKey) (*Session, *responderHandshakeMessage, error) {
	d := Dialer{Config: cfg}
	return d.dial(conn, priv)
}

// negotiatedConfig applies the listener-advertised parameters to a copy of
// the local config, validating them first.
func negotiatedConfig(local *Config, resp *responderHandshakeMessage) (*Config, error) {
	if resp.MaxFrameDataLen < minNegotiatedFrameDataLen || resp.MaxFrameDataLen > MaxAllocSize-64 {
		return nil, fmt.Errorf("%w: max frame data size %d", ErrInvalidHandshake, resp.MaxFrameDataLen)
	}
	maxStreamWin := uint32(maxNegotiatedWindow)
	if local.InitialStreamWindow > maxStreamWin && local.InitialStreamWindow <= math.MaxInt32 {
		maxStreamWin = local.InitialStreamWindow
	}
	maxSessWin := uint32(maxNegotiatedWindow)
	if local.InitialSessionWindow > maxSessWin && local.InitialSessionWindow <= math.MaxInt32 {
		maxSessWin = local.InitialSessionWindow
	}
	if resp.InitialStreamWindow == 0 || resp.InitialStreamWindow > maxStreamWin ||
		resp.InitialSessionWindow > maxSessWin {
		return nil, fmt.Errorf("%w: window sizes", ErrInvalidHandshake)
	}

	sessCfg := *local
	sessCfg.InitialStreamWindow = resp.InitialStreamWindow
	sessCfg.InitialSessionWindow = resp.InitialSessionWindow
	sessCfg.MaxFrameDataSize = resp.MaxFrameDataLen
	sessCfg.Reliability = resp.Reliability
	sessCfg.AllowConnectionResumption = local.AllowConnectionResumption && resp.AllowConnectionResumption
	sessCfg.CipherSuite = resp.ChosenCipher
	return &sessCfg, nil
}

// initiatorExchange performs the v3 initiator handshake (transparently handling
// at most one stateless PKT_RETRY cookie round-trip) and validates the responder reply.
func initiatorExchange(
	conn net.Conn,
	timeout time.Duration,
	sid uint64,
	nonce uint16,
	priv ed25519.PrivateKey,
	cipherPref CipherSuite,
	verifyPeer func(ed25519.PublicKey) error,
	expectedServerPub []byte,
) (*responderHandshakeMessage, *ecdh.PrivateKey, [32]byte, error) {
	if timeout > 0 {
		_ = conn.SetDeadline(time.Now().Add(timeout))
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	var retryToken []byte
	dc, isDatagram := conn.(*datagramConn)
	var pbuf *[]byte
	var dgramSlab *[]byte
	var dgramBuf []byte
	if isDatagram {
		dgramSlab = defaultAllocator.Get(defaultDatagramBufSize)
		dgramBuf = (*dgramSlab)[:defaultDatagramBufSize]
		defer defaultAllocator.Put(dgramSlab)
	} else {
		pbuf = handshakeBuffer.Get().(*[]byte)
		defer handshakeBuffer.Put(pbuf)
	}

	for attempt := 0; attempt < 2; attempt++ {
		ephPriv, err := generateEphemeralX25519()
		if err != nil {
			return nil, nil, [32]byte{}, err
		}

		req, sentRandom, err := buildInitiatorHandshakeFull(sid, nonce, priv, ephPriv.PublicKey().Bytes(), cipherPref, retryToken)
		if err != nil {
			return nil, nil, [32]byte{}, err
		}
		if _, err := conn.Write(req); err != nil {
			return nil, nil, [32]byte{}, err
		}

		if isDatagram {
			// On datagram transports, ignore stray/forged/replayed datagrams until
			// a valid PKT_RETRY (matching sentRandom) or validly signed PKT_HANDSHAKE_RESP
			// arrives, or the handshake deadline expires.
			gotRetry := false
			badVerifyCount := 0
			for {
				n, err := dc.readDatagram(dgramBuf)
				if err != nil {
					return nil, nil, [32]byte{}, err
				}
				if n < longHeaderLen || dgramBuf[1] != PROTOCOL_VERSION {
					continue
				}
				respLen := int(binary.BigEndian.Uint16(dgramBuf[2:4]))
				if respLen == 0 || respLen > MaxHandshakeLen || n < longHeaderLen+respLen {
					continue
				}
				// Tolerate trailing zero padding from L2 minimum frame lengths (e.g., IEEE 802.3
				// 46-byte minimum Ethernet payload padding a 45-byte PKT_RETRY to 46 bytes).
				if n > longHeaderLen+respLen {
					if n > 64 {
						continue
					}
					allZero := true
					for _, b := range dgramBuf[longHeaderLen+respLen : n] {
						if b != 0 {
							allZero = false
							break
						}
					}
					if !allZero {
						continue
					}
				}
				pktType := dgramBuf[0]
				respBuf := dgramBuf[longHeaderLen : longHeaderLen+respLen]

				if pktType == longPktRetry {
					if attempt > 0 {
						continue
					}
					echoRnd, tok, ok := parseRetryPacket(respBuf)
					if !ok || !bytes.Equal(echoRnd[:], sentRandom[:8]) {
						continue
					}
					retryToken = make([]byte, len(tok))
					copy(retryToken, tok)
					gotRetry = true
					break
				}
				if pktType != longPktHandshakeResp || respLen != ResponderPayloadLen {
					continue
				}

				resp, err := parseResponderHandshakeMessage(respBuf)
				if err != nil || resp.SessionID == 0 {
					continue
				}
				if resp.Nonce != nonce {
					continue
				}
				if sid != 0 && resp.SessionID != sid {
					continue
				}
				if resp.ChosenCipher != CipherAES128GCM && resp.ChosenCipher != CipherChaCha20Poly1305 {
					continue
				}
				if cipherPref != CipherAuto && resp.ChosenCipher != cipherPref {
					continue
				}
				// On resumption, silently ignore any self-signed response from an unknown server key
				// so a LAN/on-path observer cannot abort Resume() before the real server replies.
				if len(expectedServerPub) > 0 && !bytes.Equal(resp.PublicKey, expectedServerPub) {
					continue
				}

				signedPortion := respBuf[:responderSignedFieldsLen]
				var signBuf [responderSignedFieldsLen + sha256.Size]byte
				if !ed25519.Verify(resp.PublicKey, responderSignedMessage(signBuf[:0], signedPortion, req[longHeaderLen:]), resp.Signature) {
					badVerifyCount++
					if badVerifyCount >= maxHandshakeVerifyFailures {
						return nil, nil, [32]byte{}, ErrInvalidSignature
					}
					continue
				}
				// Cryptographically bound to our exact Init transcript: now enforce caller key pin.
				if verifyPeer != nil {
					if err := verifyPeer(ed25519.PublicKey(resp.PublicKey)); err != nil {
						return nil, nil, [32]byte{}, err
					}
				}

				keysHash := computeKeysTranscript(req[longHeaderLen:], signedPortion)
				pubCopy := make([]byte, ed25519.PublicKeySize)
				copy(pubCopy, resp.PublicKey)
				resp.PublicKey = pubCopy
				resp.Signature = nil
				return resp, ephPriv, keysHash, nil
			}
			if gotRetry {
				continue
			}
		}

		var lh [longHeaderLen]byte
		if _, err := io.ReadFull(conn, lh[:]); err != nil {
			return nil, nil, [32]byte{}, err
		}
		if lh[1] != PROTOCOL_VERSION {
			return nil, nil, [32]byte{}, ErrProtocolVersionMismatch
		}
		respLen := binary.BigEndian.Uint16(lh[2:4])
		if respLen == 0 || respLen > MaxHandshakeLen {
			return nil, nil, [32]byte{}, fmt.Errorf("invalid responder handshake length: %d", respLen)
		}

		respBuf := (*pbuf)[:respLen]
		if _, err := io.ReadFull(conn, respBuf); err != nil {
			return nil, nil, [32]byte{}, err
		}

		// Handle stateless DoS Retry challenge transparently (max 1 Retry per exchange).
		if lh[0] == longPktRetry {
			if attempt > 0 {
				return nil, nil, [32]byte{}, ErrMalformedHandshake
			}
			echoRnd, tok, ok := parseRetryPacket(respBuf)
			if !ok || !bytes.Equal(echoRnd[:], sentRandom[:8]) {
				return nil, nil, [32]byte{}, ErrMalformedHandshake
			}
			retryToken = make([]byte, len(tok))
			copy(retryToken, tok)
			continue
		}

		if lh[0] != longPktHandshakeResp {
			return nil, nil, [32]byte{}, ErrMalformedHandshake
		}
		if respLen != ResponderPayloadLen {
			return nil, nil, [32]byte{}, fmt.Errorf("invalid responder handshake length: %d", respLen)
		}

		resp, err := parseResponderHandshakeMessage(respBuf)
		if err != nil {
			return nil, nil, [32]byte{}, err
		}

		if resp.SessionID == 0 {
			return nil, nil, [32]byte{}, ErrInvalidHandshake
		}
		if resp.ChosenCipher != CipherAES128GCM && resp.ChosenCipher != CipherChaCha20Poly1305 {
			return nil, nil, [32]byte{}, ErrCipherNegotiationFailed
		}
		if cipherPref != CipherAuto && resp.ChosenCipher != cipherPref {
			return nil, nil, [32]byte{}, ErrCipherNegotiationFailed
		}

		signedPortion := respBuf[:responderSignedFieldsLen]
		var signBuf [responderSignedFieldsLen + sha256.Size]byte
		if !ed25519.Verify(resp.PublicKey, responderSignedMessage(signBuf[:0], signedPortion, req[longHeaderLen:]), resp.Signature) {
			return nil, nil, [32]byte{}, ErrInvalidSignature
		}
		if verifyPeer != nil {
			if err := verifyPeer(ed25519.PublicKey(resp.PublicKey)); err != nil {
				return nil, nil, [32]byte{}, err
			}
		}
		if nonce != 0 && resp.Nonce != nonce {
			return nil, nil, [32]byte{}, ErrInvalidNonce
		}
		if sid != 0 && resp.SessionID != sid {
			return nil, nil, [32]byte{}, ErrSessionIDMismatch
		}

		keysHash := computeKeysTranscript(req[longHeaderLen:], signedPortion)
		pubCopy := make([]byte, ed25519.PublicKeySize)
		copy(pubCopy, resp.PublicKey)
		resp.PublicKey = pubCopy
		resp.Signature = nil
		return resp, ephPriv, keysHash, nil
	}

	return nil, nil, [32]byte{}, ErrMalformedHandshake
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

	// Rotate to an uncorrelated spare Session ID on resumption/migration if available.
	resumeSID, hasSpare := s.peekNextSessionIDForResume()

	tconn := wrapTransport(conn)
	resp, ephPriv, keysHash, err := initiatorExchange(
		tconn,
		d.timeout,
		resumeSID,
		uint16(next),
		d.PrivateKey,
		s.CipherSuite(),
		s.config.VerifyPeerKey,
		d.responderPublicKey[:],
	)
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

	// Install fresh ephemeral X25519 PFS keys for the resumed transport.
	if s.crypto != nil {
		if err := s.crypto.rekeyOnResumption(ephPriv, resp.EphemeralX25519Pub[:], keysHash[:], uint16(next), true); err != nil {
			return err
		}
	}

	var retireSeq uint64
	var rotated bool
	if hasSpare {
		retireSeq, rotated = s.commitResumedSessionID(resumeSID)
	}

	s.resumeWithConnection(tconn)
	if rotated {
		s.writeControlFrameNonBlocking(writeFrame{flag: FLG_RETIRE_SID, seq: retireSeq})
	}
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

type datagramConn struct {
	net.Conn
	readMu      sync.Mutex
	buf         []byte
	r, w        int
	maxOut      atomic.Int32
	isRawIP     bool
	rawReader   RawPacketReader
	batchReader BatchPacketReader
	batchWriter BatchPacketWriter
	headroom    int

	// Client RX batching state (owned exclusively by Session.datagramReadLoop;
	// cleaned up by releaseRxCache on datagramReadLoop exit).
	udpGROInit bool
	udpGRO     *udpGRORx
	groData    []byte
	groOff     int
	groSeg     int
	rxSlots    [maxRxBatchSize]RawPacketSlot
	rxIdx      int
	rxCount    int
}

func isDatagramNetwork(network string) bool {
	switch {
	case strings.HasPrefix(network, "udp"),
		strings.HasPrefix(network, "ip"),
		strings.HasPrefix(network, "eth"),
		network == "packet", network == "af_packet",
		network == "unixgram", network == "unixpacket":
		return true
	}
	return false
}

// datagramMTUConn can be implemented by custom L2/datagram net.Conn types
// (e.g., Ethernet, AF_PACKET, custom radio/tunnel links) to advertise datagram
// framing and MTU directly to Dial / Resume regardless of LocalAddr().Network().
type datagramMTUConn interface {
	MaxDatagramSize() int
}

func isRawIPv4Conn(conn net.Conn) bool {
	if ic, ok := conn.(*net.IPConn); ok {
		if fam, ok := rawIPSocketFamily(ic); ok {
			return fam == afInetFamily
		}
	}
	la := conn.LocalAddr()
	if la == nil {
		return false
	}
	network := la.Network()
	if !strings.HasPrefix(network, "ip") || strings.HasPrefix(network, "ip6") {
		return false
	}
	if ia, ok := la.(*net.IPAddr); ok && ia != nil && len(ia.IP) > 0 {
		return ia.IP.To4() != nil
	}
	return true
}

func wrapTransport(conn net.Conn) net.Conn {
	if _, ok := conn.(*datagramConn); ok {
		return conn
	}
	la := conn.LocalAddr()
	mtuConn, hasMTU := conn.(datagramMTUConn)
	rawReader, hasRawReader := conn.(RawPacketReader)
	batchReader, hasBatchReader := conn.(BatchPacketReader)
	isDgramNet := la != nil && isDatagramNetwork(la.Network())
	if !isDgramNet && !hasMTU && !hasRawReader && !hasBatchReader {
		return conn
	}
	isRawIP := isRawIPv4Conn(conn)
	if batchReader == nil && isRawIP {
		batchReader = setupClientRawIPBatchRx(conn)
	}
	batchWriter := setupClientBatchTx(conn)

	headroom := 0
	if hh, ok := conn.(PacketHeaderHeadroom); ok {
		if h := hh.HeaderHeadroom(); h > 0 {
			if h > maxHeaderHeadroom {
				h = maxHeaderHeadroom
			}
			headroom = h
		}
	} else if isRawIP || hasRawReader || batchReader != nil {
		headroom = 64
	}
	maxOut := 1500 - 28
	if hasMTU && mtuConn.MaxDatagramSize() > 0 {
		maxOut = mtuConn.MaxDatagramSize()
	} else if la != nil && (strings.HasPrefix(la.Network(), "eth") || la.Network() == "packet" || la.Network() == "af_packet") {
		maxOut = 1500
	}
	dc := &datagramConn{
		Conn:        conn,
		isRawIP:     isRawIP,
		rawReader:   rawReader,
		batchReader: batchReader,
		batchWriter: batchWriter,
		headroom:    headroom,
	}
	dc.maxOut.Store(int32(maxOut))
	return dc
}

func (c *datagramConn) setMaxOut(n int) {
	if n > maxUDPPayload {
		n = maxUDPPayload
	}
	c.maxOut.Store(int32(n))
}

func (c *datagramConn) canBatchWrite() bool {
	return c.batchWriter != nil
}

func (c *datagramConn) WritePackets(pkts [][]byte) error {
	if c.batchWriter != nil {
		err := c.batchWriter.WritePackets(pkts)
		if err != nil && isTransientDatagramErr(err) {
			return nil
		}
		return err
	}
	for _, p := range pkts {
		if _, err := c.Write(p); err != nil {
			return err
		}
	}
	return nil
}

func (c *datagramConn) releaseRxCache() {
	if c.udpGRO != nil {
		c.udpGRO.close()
		c.udpGRO = nil
		c.groData = nil
		c.groOff = 0
		c.groSeg = 0
	}
	for i := range c.rxSlots {
		if c.rxSlots[i].Buf != nil {
			_ = defaultAllocator.Put(c.rxSlots[i].Buf)
			c.rxSlots[i].Buf = nil
		}
	}
	c.rxIdx = 0
	c.rxCount = 0
}

func (c *datagramConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err != nil && isTransientDatagramErr(err) {
		return len(b), nil
	}
	return n, err
}

func (c *datagramConn) maxDatagramSize() int { return int(c.maxOut.Load()) }

// readDatagram reads one complete datagram into dst (stripping raw IPv4 or L2 headers if needed).
// Used during initiatorExchange so stray datagrams can be cleanly discarded without
// desynchronizing framing.
func (c *datagramConn) readDatagram(dst []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.r < c.w {
		n := copy(dst, c.buf[c.r:c.w])
		c.r, c.w = 0, 0
		return n, nil
	}

	for {
		if c.rawReader != nil {
			off, length, err := c.rawReader.ReadPacketRaw(dst)
			if err != nil {
				if isTransientDatagramErr(err) {
					continue
				}
				return 0, err
			}
			if off < 0 || length <= 0 || off+length > len(dst) {
				continue
			}
			if off > 0 {
				copy(dst[0:], dst[off:off+length])
			}
			return length, nil
		}
		n, err := c.Conn.Read(dst)
		if err != nil {
			if isTransientDatagramErr(err) {
				continue
			}
			return 0, err
		}
		if n == 0 {
			continue
		}
		if c.isRawIP {
			if ihl, ok := parseRawIPv4Header(dst[:n]); ok {
				copy(dst[0:], dst[ihl:n])
				n -= ihl
			}
		}
		return n, nil
	}
}

// Read is used during the initiator handshake; strips raw IPv4 or L2 headers in-place.
func (c *datagramConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.buf == nil {
		c.buf = make([]byte, defaultDatagramBufSize)
	}

	for c.r == c.w {
		if c.rawReader != nil {
			off, length, err := c.rawReader.ReadPacketRaw(c.buf)
			if err != nil {
				if isTransientDatagramErr(err) {
					continue
				}
				return 0, err
			}
			if off < 0 || length <= 0 || off+length > len(c.buf) {
				continue
			}
			c.r, c.w = off, off+length
			continue
		}
		n, err := c.Conn.Read(c.buf)
		if err != nil {
			if isTransientDatagramErr(err) {
				continue
			}
			return 0, err
		}

		start := 0
		if c.isRawIP {
			if ihl, ok := parseRawIPv4Header(c.buf[:n]); ok {
				start = ihl
			}
		}

		c.r, c.w = start, n
	}
	n := copy(b, c.buf[c.r:c.w])
	c.r += n
	return n, nil
}

// ReadPacket reads one complete datagram directly into a pooled allocator slab,
// preserving datagram boundaries and eliminating double copies (and L2/IPv4 header memmove).
func (c *datagramConn) ReadPacket() ([]byte, *[]byte, error) {
	c.readMu.Lock()
	if c.r < c.w {
		rem := c.w - c.r
		p := defaultAllocator.Get(rem)
		copy(*p, c.buf[c.r:c.w])
		c.r, c.w = 0, 0
		c.buf = nil
		c.readMu.Unlock()
		return *p, p, nil
	}
	c.buf = nil // release handshake buffer once switched to ReadPacket
	c.readMu.Unlock()

	readCap := int(c.maxOut.Load())
	if readCap < 1500 {
		readCap = 1500
	}
	readCap += c.headroom
	if readCap > MaxAllocSize {
		readCap = MaxAllocSize
	}

	// Fast path A: Linux UDP_GRO coalesced RX (enabled lazily post-handshake so
	// handshake reads into defaultDatagramBufSize never encounter MSG_TRUNC).
	if !c.udpGROInit {
		c.udpGROInit = true
		c.udpGRO = setupClientUDPGRORx(c.Conn)
	}
	if c.udpGRO != nil {
		for {
			if c.groOff < len(c.groData) {
				end := c.groOff + c.groSeg
				if end > len(c.groData) {
					end = len(c.groData)
				}
				seg := c.groData[c.groOff:end]
				c.groOff = end
				if len(seg) == 0 || len(seg) > readCap {
					continue
				}
				p := defaultAllocator.Get(len(seg))
				copy(*p, seg)
				return *p, p, nil
			}
			raw, segSize, _, err := c.udpGRO.read()
			if err != nil {
				if isTransientDatagramErr(err) {
					continue
				}
				return nil, nil, err
			}
			if len(raw) == 0 || segSize <= 0 {
				continue
			}
			c.groData = raw
			c.groOff = 0
			c.groSeg = segSize
		}
	}

	// Fast path B: BatchPacketReader (Raw IPv4 recvmmsg, AF_PACKET Ethernet recvmmsg, custom L2).
	if c.batchReader != nil {
		for {
			for c.rxIdx < c.rxCount {
				slot := &c.rxSlots[c.rxIdx]
				pBuf := slot.Buf
				off, length := slot.Offset, slot.Length
				slot.Buf = nil
				c.rxIdx++
				if pBuf == nil {
					continue
				}
				if off >= 0 && length > 0 && off+length <= len(*pBuf) {
					return (*pBuf)[off : off+length], pBuf, nil
				}
				_ = defaultAllocator.Put(pBuf)
			}

			for i := range c.rxSlots {
				if c.rxSlots[i].Buf == nil {
					p := defaultAllocator.Get(readCap)
					*p = (*p)[:readCap]
					c.rxSlots[i].Buf = p
				} else {
					*c.rxSlots[i].Buf = (*c.rxSlots[i].Buf)[:readCap]
				}
			}
			count, err := c.batchReader.ReadPacketsRaw(c.rxSlots[:])
			if err != nil {
				if isTransientDatagramErr(err) {
					continue
				}
				return nil, nil, err
			}
			if count < 0 {
				count = 0
			} else if count > len(c.rxSlots) {
				count = len(c.rxSlots)
			}
			c.rxIdx = 0
			c.rxCount = count
		}
	}

	pBuf := defaultAllocator.Get(readCap)
	*pBuf = (*pBuf)[:readCap]

	for {
		if c.rawReader != nil {
			off, length, err := c.rawReader.ReadPacketRaw(*pBuf)
			if err != nil {
				if isTransientDatagramErr(err) {
					continue
				}
				_ = defaultAllocator.Put(pBuf)
				return nil, nil, err
			}
			if off < 0 || length <= 0 || off+length > len(*pBuf) {
				continue
			}
			return (*pBuf)[off : off+length], pBuf, nil
		}

		n, err := c.Conn.Read(*pBuf)
		if err != nil {
			if isTransientDatagramErr(err) {
				continue
			}
			_ = defaultAllocator.Put(pBuf)
			return nil, nil, err
		}
		if n == 0 {
			continue
		}

		if c.isRawIP {
			if ihl, ok := parseRawIPv4Header((*pBuf)[:n]); ok {
				return (*pBuf)[ihl:n], pBuf, nil
			}
		}

		*pBuf = (*pBuf)[:n]
		return *pBuf, pBuf, nil
	}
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
