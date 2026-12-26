package muxocket

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const PROTOCOL_VERSION uint8 = 2

const FrameHeaderLen = 25

var (
	ErrSessionClosed    = errors.New("session has been closed")
	ErrSessionSuspended = errors.New("session is suspended awaiting reconnect")
)

const (
	FLG_DATA uint8 = 1
	FLG_NOOP uint8 = 2
	FLG_FIN  uint8 = 3
	FLG_PING uint8 = 4
	FLG_PONG uint8 = 5
	FLG_UPD  uint8 = 6 // WINDOW_UPDATE
	FLG_ACK  uint8 = 7 // ARQ ACKNOWLEDGEMENT
	// FLG_GOAWAY is the last frame of a graceful Close: the peer closes the
	// session immediately instead of suspending it for resumption.
	FLG_GOAWAY uint8 = 8 // session level RST
	// FLG_RST tells the peer that the sender has fully closed the channel and
	// discards anything else it receives on it. The peer stops writing and
	// sends its FIN, so both sides can finalize.
	FLG_RST uint8 = 9 // channel level RST
)

const (
	DEFAULT_MAX_FRAME_DATA_LEN   uint32 = 32 << 10
	DEFAULT_MAX_FRAME_LEN        uint32 = DEFAULT_MAX_FRAME_DATA_LEN + FrameHeaderLen
	DEFAULT_MAX_CHANNEL_DATA_LEN uint32 = DEFAULT_MAX_FRAME_DATA_LEN
	DEFAULT_MIN_FRAME_LEN        uint32 = FrameHeaderLen
)

const (
	DefaultSystemPacketReadBuffer  int = 4 * 1024 * 1024
	DefaultSystemPacketWriteBuffer int = 4 * 1024 * 1024
)

const MaxBatchFramesInWriter int = 24

type Session struct {
	id     uint64
	config *Config
	auth   sessionAuth
	connMu sync.RWMutex
	conn   io.ReadWriteCloser
	// connEpoch is bumped every time the transport is swapped or dropped.
	// Grace-period timers capture it so a stale timer can't kill a session
	// that has been resumed (and possibly dropped again) in the meantime.
	connEpoch atomic.Uint64
	// readerMu guarantees a single readLoop at a time. Channel rings are SPSC,
	// so two overlapping readLoops (old + resumed conn) would corrupt them.
	readerMu sync.Mutex

	channelsMu sync.RWMutex
	channels   map[uint32]*Channel

	writer *writeScheduler
	flow   SessionFlow

	die       chan struct{}
	closeOnce sync.Once

	// dialer holds client-side resumption state (nil on the listener side).
	dialer atomic.Pointer[dialer]

	hooksMu    sync.Mutex
	closeHooks []func()

	// Shared ARQ timer: one goroutine/ticker per session scans only the
	// channels that currently have unacknowledged data.
	arqOnce sync.Once
	arqMu   sync.Mutex
	arqSet  map[*Channel]struct{}

	pingSeq              atomic.Uint32
	unknownChannelErrors atomic.Uint32
	closed               atomic.Bool
	suspended            atomic.Bool
	rxActivity           atomic.Bool
	goAwayRecv           atomic.Bool
	lingering            atomic.Bool
}

type PacketFrame struct {
	DataLength uint32
	SessionID  uint64
	Flag       uint8
	ChID       uint32
	Offset     uint64
	Data       []byte
}

type packetReader interface {
	ReadPacket() (pBuf *[]byte, err error)
}

type Config struct {
	MaxFrameDataSize uint32

	// high mtu - low MaxWriteBufferSize | low mtu - high MaxWriteBufferSize
	MaxWriteBufferSize   uint32
	InitialStreamWindow  uint32
	InitialSessionWindow uint32

	// Only applicable to packet-based protocols
	SystemPacketReadBuffer  int
	SystemPacketWriteBuffer int

	KeepAlive               bool
	KeepAliveInterval       time.Duration
	KeepAliveTimeout        time.Duration
	MaxUnknownChannelErrors uint32 // default 128; closes session when exceeded (non-reliable mode)

	// Reliability Engine (ARQ)
	Reliability                 bool          // Enable ARQ, stream offsets, in-order reassembly, and ACKs
	RetransmitTimeout           time.Duration // Base RTO
	MaxRetransmit               int           // Max attempts before closing channel
	AckInterval                 time.Duration // Delay ACK window
	StreamingAckRatio           uint32        // Acknowledge every Nth in-order packet during continuous bursts
	ImmediateACKForLargePackets bool          // default false

	// Resumption Configuration
	AllowConnectionResumption bool
	ConnectionResumeTimeout   time.Duration

	// Close behavior
	LingerOnCloseSession bool          // default false: end a stream transport gracefully after Close has flushed
	LingerCloseTimeout   time.Duration // default: 3s

	ChannelCloseTimeout time.Duration // default: 4s: max time to wait for peer FIN after Close
}

func DefaultConfig() *Config {
	return &Config{
		MaxFrameDataSize:            DEFAULT_MAX_FRAME_DATA_LEN,
		MaxWriteBufferSize:          32,
		InitialStreamWindow:         DefaultInitialStreamWindow,
		InitialSessionWindow:        DefaultInitialSessionWindow,
		SystemPacketReadBuffer:      DefaultSystemPacketReadBuffer,
		SystemPacketWriteBuffer:     DefaultSystemPacketWriteBuffer,
		MaxUnknownChannelErrors:     128,
		KeepAlive:                   true,
		KeepAliveInterval:           5 * time.Second,
		KeepAliveTimeout:            30 * time.Second,
		Reliability:                 false,
		RetransmitTimeout:           150 * time.Millisecond,
		MaxRetransmit:               16,
		AckInterval:                 10 * time.Millisecond,
		StreamingAckRatio:           2,
		ImmediateACKForLargePackets: false,
		AllowConnectionResumption:   false,
		ConnectionResumeTimeout:     5 * time.Second,
		LingerOnCloseSession:        false,
		LingerCloseTimeout:          3 * time.Second,
		ChannelCloseTimeout:         DefaultChannelCloseTimeout,
	}
}

func NewSession(conn io.ReadWriteCloser, cfg *Config) *Session {
	return newSession(conn, cfg, 0, sessionAuth{})
}

func NewSessionWithID(conn io.ReadWriteCloser, cfg *Config, id uint64) *Session {
	return newSession(conn, cfg, id, sessionAuth{})
}

func newSession(conn io.ReadWriteCloser, cfg *Config, id uint64, auth sessionAuth) *Session {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	c := *cfg
	cfg = &c

	if cfg.MaxFrameDataSize == 0 {
		cfg.MaxFrameDataSize = DEFAULT_MAX_FRAME_DATA_LEN
	}
	if cfg.MaxFrameDataSize > MaxAllocSize {
		cfg.MaxFrameDataSize = MaxAllocSize
	}
	if cfg.InitialStreamWindow == 0 {
		cfg.InitialStreamWindow = DefaultInitialStreamWindow
	}
	if cfg.InitialSessionWindow == 0 {
		cfg.InitialSessionWindow = DefaultInitialSessionWindow
	}
	if cfg.SystemPacketReadBuffer == 0 {
		cfg.SystemPacketReadBuffer = DefaultSystemPacketReadBuffer
	}
	if cfg.SystemPacketWriteBuffer == 0 {
		cfg.SystemPacketWriteBuffer = DefaultSystemPacketWriteBuffer
	}
	if cfg.RetransmitTimeout == 0 {
		cfg.RetransmitTimeout = 150 * time.Millisecond
	}
	if cfg.MaxRetransmit == 0 {
		cfg.MaxRetransmit = 16
	}
	if cfg.StreamingAckRatio == 0 {
		cfg.StreamingAckRatio = 2
	}
	if cfg.MaxUnknownChannelErrors == 0 {
		cfg.MaxUnknownChannelErrors = 128
	}
	if cfg.ConnectionResumeTimeout == 0 {
		cfg.ConnectionResumeTimeout = 5 * time.Second
	}
	if cfg.LingerCloseTimeout == 0 {
		cfg.LingerCloseTimeout = 5 * time.Second
	}
	if cfg.ChannelCloseTimeout == 0 {
		cfg.ChannelCloseTimeout = DefaultChannelCloseTimeout
	}

	s := &Session{
		id:       id,
		config:   cfg,
		auth:     auth,
		conn:     conn,
		channels: make(map[uint32]*Channel),
		die:      make(chan struct{}),
	}

	s.flow.init(int32(cfg.InitialSessionWindow), s)
	s.writer = newWriteScheduler(s, conn, int(cfg.MaxWriteBufferSize))

	go s.readLoop(conn)
	if cfg.KeepAlive && cfg.KeepAliveInterval > 0 {
		go s.keepAliveLoop()
	}
	return s
}

func (s *Session) OpenChannel(label string) (*Channel, error) {
	if s.isClosed() {
		return nil, ErrSessionClosed
	}

	id, ok := stringToUint32(label)
	if !ok {
		return nil, errors.New("channel name has to be 1 to 6 chars long [a-z, A-Z, 0-9]")
	}

	s.channelsMu.Lock()
	if s.isClosed() || s.channels == nil {
		s.channelsMu.Unlock()
		return nil, ErrSessionClosed
	}
	if _, exists := s.channels[id]; exists {
		s.channelsMu.Unlock()
		return nil, errors.New("channel with this label and ID already exists")
	}

	ch := newChannel(id, s)
	s.channels[id] = ch
	s.channelsMu.Unlock()
	return ch, nil
}

func (s *Session) ensureARQ() {
	s.arqOnce.Do(func() {
		s.arqMu.Lock()
		if !s.isClosed() && s.arqSet == nil {
			s.arqSet = make(map[*Channel]struct{})
		}
		s.arqMu.Unlock()
		if !s.isClosed() {
			go s.arqLoop()
		}
	})
}

func (s *Session) arqAdd(ch *Channel) {
	s.arqMu.Lock()
	if s.isClosed() {
		s.arqMu.Unlock()
		return
	}
	if s.arqSet == nil {
		s.arqSet = make(map[*Channel]struct{})
	}
	s.arqSet[ch] = struct{}{}
	s.arqMu.Unlock()
}

func (s *Session) arqRemove(ch *Channel) {
	s.arqMu.Lock()
	delete(s.arqSet, ch)
	s.arqMu.Unlock()
}

func (s *Session) arqLoop() {
	rto := s.config.RetransmitTimeout
	tick := rto / 2
	if tick < time.Millisecond {
		tick = time.Millisecond
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	var batch []*Channel
	for {
		select {
		case <-s.die:
			return
		case <-ticker.C:
		}
		if s.suspended.Load() {
			continue
		}

		batch = batch[:0]
		s.arqMu.Lock()
		for ch := range s.arqSet {
			batch = append(batch, ch)
		}
		s.arqMu.Unlock()

		for i, ch := range batch {
			ch.unackedMu.Lock()
			if ch.unackedLenLocked() == 0 {
				ch.inARQ = false
				s.arqRemove(ch)
				ch.unackedMu.Unlock()
				ch.maybeFinalize()
			} else {
				ch.unackedMu.Unlock()
				ch.checkRetransmissions(rto)
			}
			batch[i] = nil
		}
	}
}

func (s *Session) getChannel(id uint32) *Channel {
	s.channelsMu.RLock()
	ch := s.channels[id]
	s.channelsMu.RUnlock()
	return ch
}

func (s *Session) removeChannelIf(id uint32, ch *Channel) {
	s.channelsMu.Lock()
	if s.channels[id] == ch {
		delete(s.channels, id)
	}
	s.channelsMu.Unlock()
}

func (s *Session) isClosed() bool {
	return s.closed.Load()
}

func (s *Session) writeDataFrame(f writeFrame) error {
	if s.isClosed() {
		return ErrSessionClosed
	}
	select {
	case <-s.die:
		return ErrSessionClosed
	case s.writer.writes <- f:
		return nil
	}
}

func (s *Session) writeChannelDataFrame(f writeFrame, chClose <-chan struct{}) error {
	if s.isClosed() {
		return ErrSessionClosed
	}
	select {
	case <-s.die:
		return ErrSessionClosed
	case <-chClose:
		return io.ErrClosedPipe
	case s.writer.writes <- f:
		return nil
	}
}

func (s *Session) writeControlFrameFallback(f writeFrame) {
	select {
	case <-s.die:
		releaseFrame(&f)
	case s.writer.ctrlQueue <- f:
	}
}

func (s *Session) writeControlFrameNonBlocking(f writeFrame) bool {
	if s.isClosed() {
		releaseFrame(&f)
		return false
	}
	select {
	case <-s.die:
		releaseFrame(&f)
		return false
	case s.writer.ctrlQueue <- f:
		return true
	default:
		go s.writeControlFrameFallback(f)
		return true
	}
}

func (s *Session) writeDataFrameNonBlocking(f writeFrame) bool {
	if s.isClosed() {
		return false
	}
	select {
	case <-s.die:
		return false
	case s.writer.writes <- f:
		return true
	default:
		return false
	}
}

func (s *Session) creditDiscarded(n uint32) {
	if s.config.Reliability || !s.flow.enabled || n == 0 {
		return
	}
	s.flow.OnRead(int32(n))
}

func (s *Session) onUnknownChannelData(dataLength uint32) bool {
	s.creditDiscarded(dataLength)
	if !s.config.Reliability && s.unknownChannelErrors.Add(1) > s.config.MaxUnknownChannelErrors {
		s.Close()
		return true
	}
	return false
}

func (s *Session) readLoop(c io.ReadWriteCloser) {
	if c == nil {
		return
	}
	s.readerMu.Lock()
	defer s.readerMu.Unlock()

	if pr, ok := c.(packetReader); ok {
		s.datagramReadLoop(c, pr)
		return
	}

	s.streamReadLoop(c)
}

func (s *Session) drainLingeringStream(c io.ReadWriteCloser) {
	defer c.Close()
	buf := make([]byte, 2048)
	for {
		if _, err := c.Read(buf); err != nil {
			return
		}
	}
}

func (s *Session) streamReadLoop(c io.ReadWriteCloser) {
	var header [FrameHeaderLen]byte

	for {
		if s.isClosed() {
			if s.lingering.Load() {
				s.drainLingeringStream(c)
			}
			return
		}

		if _, err := io.ReadFull(c, header[:]); err != nil {
			if s.lingering.Load() {
				_ = c.Close()
				return
			}
			s.handleDisconnect(c)
			return
		}

		dataLength := binary.BigEndian.Uint32(header[0:4])
		sessionID := binary.BigEndian.Uint64(header[4:12])
		flag := header[12]
		channelID := binary.BigEndian.Uint32(header[13:17])
		offset := binary.BigEndian.Uint64(header[17:25])

		if sessionID != s.id {
			s.handleDisconnect(c)
			return
		}
		if flag != FLG_DATA && flag != FLG_UPD && dataLength != 0 {
			s.handleDisconnect(c)
			return
		}

		switch flag {
		case FLG_DATA:
			if dataLength == 0 {
				continue
			}
			if dataLength > s.config.MaxFrameDataSize || dataLength > MaxAllocSize {
				s.handleDisconnect(c)
				return
			}

			pNewbuf := defaultAllocator.Get(int(dataLength))
			if _, err := io.ReadFull(c, *pNewbuf); err != nil {
				_ = defaultAllocator.Put(pNewbuf)
				if s.lingering.Load() {
					_ = c.Close()
					return
				}
				s.handleDisconnect(c)
				return
			}
			s.rxActivity.Store(true)

			ch := s.getChannel(channelID)
			if ch == nil {
				_ = defaultAllocator.Put(pNewbuf)
				if s.onUnknownChannelData(dataLength) {
					return
				}
				continue
			}

			if s.config.Reliability {
				ch.feedReliable(offset, pNewbuf, dataLength)
			} else if err := ch.feed(pNewbuf); err != nil {
				_ = defaultAllocator.Put(pNewbuf)
				if err == io.ErrClosedPipe {
					s.creditDiscarded(dataLength)
				}
			}

		case FLG_ACK:
			s.rxActivity.Store(true)
			if s.config.Reliability {
				if ch := s.getChannel(channelID); ch != nil {
					ch.onAck(offset)
				}
			}

		case FLG_UPD:
			s.rxActivity.Store(true)
			if channelID == 0 {
				s.flow.OnWindowUpdate(dataLength, offset)
			} else if ch := s.getChannel(channelID); ch != nil {
				ch.flow.OnWindowUpdate(dataLength, offset)
			}

		case FLG_FIN:
			s.rxActivity.Store(true)
			if ch := s.getChannel(channelID); ch != nil {
				if s.config.Reliability {
					ch.handleFinReliable(offset)
				} else {
					ch.remoteClose()
				}
			}

		case FLG_RST:
			if !s.auth.verifyRstTag(channelID, offset) {
				continue
			}
			s.rxActivity.Store(true)
			if ch := s.getChannel(channelID); ch != nil {
				ch.peerReset()
			}

		case FLG_PING:
			if !s.auth.verifyPingTag(channelID, offset) {
				continue
			}
			s.rxActivity.Store(true)
			select {
			case s.writer.ctrlQueue <- writeFrame{flag: FLG_PONG, chID: channelID, offset: s.auth.txPongTag(channelID)}:
			default:
			}

		case FLG_GOAWAY:
			if !s.auth.verifyGoAway(offset) {
				continue
			}
			s.rxActivity.Store(true)
			s.goAwayRecv.Store(true)
			s.Close()
			return

		case FLG_PONG:
			if s.auth.verifyPongTag(channelID, offset) {
				s.rxActivity.Store(true)
			}

		case FLG_NOOP:
			if !s.auth.enabled {
				s.rxActivity.Store(true)
			}

		default:
			s.handleDisconnect(c)
			return
		}
	}
}

func (s *Session) datagramReadLoop(c io.ReadWriteCloser, pr packetReader) {
	for {
		if s.isClosed() {
			return
		}

		pBuf, err := pr.ReadPacket()
		if err != nil {
			s.handleDisconnect(c)
			return
		}

		data := *pBuf
		offsetInPacket := 0

	frameLoop:
		for offsetInPacket+FrameHeaderLen <= len(data) {
			hdr := data[offsetInPacket : offsetInPacket+FrameHeaderLen]
			dataLength := binary.BigEndian.Uint32(hdr[0:4])
			sessionID := binary.BigEndian.Uint64(hdr[4:12])
			flag := hdr[12]
			channelID := binary.BigEndian.Uint32(hdr[13:17])
			offset := binary.BigEndian.Uint64(hdr[17:25])

			payloadLen := 0
			if flag == FLG_DATA {
				if dataLength > s.config.MaxFrameDataSize || dataLength > MaxAllocSize {
					break frameLoop
				}
				payloadLen = int(dataLength)
			} else if flag != FLG_UPD && dataLength != 0 {
				break frameLoop
			}

			frameEnd := offsetInPacket + FrameHeaderLen + payloadLen
			if frameEnd > len(data) {
				break frameLoop
			}

			if sessionID != s.id {
				offsetInPacket = frameEnd
				continue
			}

			switch flag {
			case FLG_DATA:
				if dataLength == 0 {
					offsetInPacket = frameEnd
					continue
				}

				payload := data[offsetInPacket+FrameHeaderLen : frameEnd]

				ch := s.getChannel(channelID)
				if ch == nil {
					if s.onUnknownChannelData(dataLength) {
						_ = defaultAllocator.Put(pBuf)
						return
					}
					offsetInPacket = frameEnd
					continue
				}
				s.rxActivity.Store(true)

				// Direct handoff only when this is the sole frame in the datagram AND
				// the payload uses at least half the slab (prevents small-packet slab amplification).
				if offsetInPacket == 0 && frameEnd == len(data) && int(dataLength)*2 >= cap(*pBuf) {
					if s.config.Reliability {
						ch.feedReliablePayload(offset, payload, pBuf, dataLength)
					} else if err := ch.feedPayload(payload, pBuf); err == io.ErrClosedPipe {
						s.creditDiscarded(dataLength)
					}
					pBuf = nil
				} else {
					pCopy := defaultAllocator.Get(int(dataLength))
					copy(*pCopy, payload)
					if s.config.Reliability {
						ch.feedReliable(offset, pCopy, dataLength)
					} else if err := ch.feed(pCopy); err != nil {
						_ = defaultAllocator.Put(pCopy)
						if err == io.ErrClosedPipe {
							s.creditDiscarded(dataLength)
						}
					}
				}

			case FLG_ACK:
				if s.config.Reliability {
					if ch := s.getChannel(channelID); ch != nil {
						s.rxActivity.Store(true)
						ch.onAck(offset)
					}
				}

			case FLG_UPD:
				if channelID == 0 {
					s.rxActivity.Store(true)
					s.flow.OnWindowUpdate(dataLength, offset)
				} else if ch := s.getChannel(channelID); ch != nil {
					s.rxActivity.Store(true)
					ch.flow.OnWindowUpdate(dataLength, offset)
				}

			case FLG_FIN:
				if ch := s.getChannel(channelID); ch != nil {
					s.rxActivity.Store(true)
					if s.config.Reliability {
						ch.handleFinReliable(offset)
					} else {
						ch.remoteClose()
					}
				}

			case FLG_RST:
				if !s.auth.verifyRstTag(channelID, offset) {
					offsetInPacket = frameEnd
					continue
				}
				if ch := s.getChannel(channelID); ch != nil {
					s.rxActivity.Store(true)
					ch.peerReset()
				}

			case FLG_PING:
				if !s.auth.verifyPingTag(channelID, offset) {
					offsetInPacket = frameEnd
					continue
				}
				s.rxActivity.Store(true)
				select {
				case s.writer.ctrlQueue <- writeFrame{flag: FLG_PONG, chID: channelID, offset: s.auth.txPongTag(channelID)}:
				default:
				}

			case FLG_GOAWAY:
				if !s.auth.verifyGoAway(offset) {
					offsetInPacket = frameEnd
					continue
				}
				s.rxActivity.Store(true)
				s.goAwayRecv.Store(true)
				if pBuf != nil {
					_ = defaultAllocator.Put(pBuf)
				}
				s.Close()
				return

			case FLG_PONG:
				if s.auth.verifyPongTag(channelID, offset) {
					s.rxActivity.Store(true)
				}

			case FLG_NOOP:
				if !s.auth.enabled {
					s.rxActivity.Store(true)
				}

			default:
				// On datagram transports, never tear down the session on a single
				// malformed/spoofed datagram; simply drop the rest of this packet.
				break frameLoop
			}

			offsetInPacket = frameEnd
		}

		if pBuf != nil {
			_ = defaultAllocator.Put(pBuf)
		}
	}
}

func (s *Session) keepAliveLoop() {
	interval := s.config.KeepAliveInterval
	timeout := s.config.KeepAliveTimeout
	if timeout < interval {
		timeout = 3 * interval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	lastSeen := time.Now()

	for {
		select {
		case <-s.die:
			return
		case now := <-ticker.C:
			if s.suspended.Load() {
				lastSeen = now
				continue
			}
			if s.rxActivity.Swap(false) {
				lastSeen = now
			} else if now.Sub(lastSeen) > timeout {
				if c := s.getConn(); c != nil {
					s.handleDisconnect(c)
				}
				lastSeen = now
				continue
			}
			seq := s.pingSeq.Add(1)
			select {
			case s.writer.ctrlQueue <- writeFrame{flag: FLG_PING, chID: seq, offset: s.auth.txPingTag(seq)}:
			default:
			}
		}
	}
}

func (s *Session) handleDisconnect(failed io.ReadWriteCloser) {
	if s.isClosed() {
		return
	}
	if !s.config.AllowConnectionResumption {
		go s.Close()
		return
	}

	s.connMu.Lock()
	if s.conn == nil || (failed != nil && s.conn != failed) {
		s.connMu.Unlock()
		return
	}
	old := s.conn
	s.conn = nil
	epoch := s.connEpoch.Add(1)
	s.writer.alterConn(nil)
	s.suspended.Store(true)
	s.connMu.Unlock()

	_ = old.Close()

	go func() {
		t := time.NewTimer(s.config.ConnectionResumeTimeout)
		defer t.Stop()
		select {
		case <-s.die:
		case <-t.C:
			if s.suspended.Load() && s.connEpoch.Load() == epoch {
				s.Close()
			}
		}
	}()

	if d := s.dialer.Load(); d != nil && d.redial != nil {
		go d.autoResume()
	}
}

func (s *Session) resumeWithConnection(conn io.ReadWriteCloser) {
	s.connMu.Lock()
	if s.isClosed() {
		s.connMu.Unlock()
		if conn != nil {
			_ = conn.Close()
		}
		return
	}
	old := s.conn
	s.conn = conn
	s.connEpoch.Add(1)
	s.writer.alterConn(conn)
	s.suspended.Store(false)
	s.connMu.Unlock()

	if old != nil && old != conn {
		_ = old.Close()
	}

	// Sync cumulative window updates and retransmit unacked frames on the new transport.
	s.channelsMu.RLock()
	chans := make([]*Channel, 0, len(s.channels))
	for _, ch := range s.channels {
		chans = append(chans, ch)
	}
	s.channelsMu.RUnlock()

	s.flow.SendCurrentUpdate()
	for _, ch := range chans {
		ch.flow.SendCurrentUpdate()
	}

	if s.config.Reliability && len(chans) > 0 {
		go func() {
			for _, ch := range chans {
				ch.retransmitAllUnacked()
			}
		}()
	}

	go s.readLoop(conn)
}

func (s *Session) wakeWaitingChannels() {
	s.channelsMu.RLock()
	for _, ch := range s.channels {
		ch.flow.WakeWriter()
	}
	s.channelsMu.RUnlock()
}

func (s *Session) ID() uint64 {
	return s.id
}

func (s *Session) addCloseHook(fn func()) {
	s.hooksMu.Lock()
	if s.isClosed() {
		s.hooksMu.Unlock()
		fn()
		return
	}
	s.closeHooks = append(s.closeHooks, fn)
	s.hooksMu.Unlock()
}

func (s *Session) Done() <-chan struct{} { return s.die }

func (s *Session) IsClosed() bool { return s.isClosed() }

func (s *Session) RemoteAddr() net.Addr {
	if c, ok := s.getConn().(interface{ RemoteAddr() net.Addr }); ok {
		return c.RemoteAddr()
	}
	return nil
}

func (s *Session) Resume(conn net.Conn) error {
	d := s.dialer.Load()
	if d == nil {
		return ErrNotResumable
	}
	return d.resume(conn)
}

func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		s.hooksMu.Lock()
		s.closed.Store(true)
		hooks := s.closeHooks
		s.closeHooks = nil
		s.hooksMu.Unlock()

		close(s.die)

		s.channelsMu.Lock()
		activeChannels := make([]*Channel, 0, len(s.channels))
		for _, ch := range s.channels {
			activeChannels = append(activeChannels, ch)
		}
		s.channels = nil
		s.channelsMu.Unlock()

		s.arqMu.Lock()
		s.arqSet = nil
		s.arqMu.Unlock()

		graceful := s.goAwayRecv.Load()
		for _, ch := range activeChannels {
			if graceful {
				ch.peerGone()
			} else {
				ch.localClose()
			}
		}

		s.writer.Close()
		select {
		case <-s.writer.exited:
		case <-time.After(2 * gracefulFlushTimeout):
		}

		s.connMu.Lock()
		conn := s.conn
		s.conn = nil
		s.writer.alterConn(nil)
		s.connMu.Unlock()

		if conn != nil {
			if s.config.LingerOnCloseSession {
				s.lingerCloseStream(conn, s.config.LingerCloseTimeout)
			} else {
				_ = conn.Close()
			}
		}

		for _, fn := range hooks {
			fn()
		}
	})
	return nil
}

// lingerCloseStream half-closes a stream transport without spawning a second
// concurrent reader against streamReadLoop (safe for both TCP and TLS).
func (s *Session) lingerCloseStream(c io.ReadWriteCloser, timeout time.Duration) {
	cw, ok := c.(interface{ CloseWrite() error })
	if !ok {
		_ = c.Close()
		return
	}
	type deadliner interface {
		SetReadDeadline(time.Time) error
		SetWriteDeadline(time.Time) error
	}
	d, hasDeadline := c.(deadliner)
	if hasDeadline {
		_ = d.SetWriteDeadline(time.Now().Add(timeout))
	}
	s.lingering.Store(true)
	if err := cw.CloseWrite(); err != nil {
		s.lingering.Store(false)
		_ = c.Close()
		return
	}
	if hasDeadline {
		_ = d.SetReadDeadline(time.Now().Add(timeout))
	} else {
		time.AfterFunc(timeout, func() { _ = c.Close() })
	}
	// If streamReadLoop already exited (not holding readerMu), close immediately.
	if s.readerMu.TryLock() {
		s.readerMu.Unlock()
		_ = c.Close()
	}
}

func (s *Session) getConn() io.ReadWriteCloser {
	s.connMu.RLock()
	defer s.connMu.RUnlock()
	return s.conn
}

func (s *Session) alterConnection(conn io.ReadWriteCloser) {
	s.resumeWithConnection(conn)
}

func stringToUint32(s string) (uint32, bool) {
	if len(s) == 0 || len(s) > 6 {
		return 0, false
	}
	var n uint32
	for i := 0; i < len(s); i++ {
		c := s[i]
		var val uint32
		if c >= '0' && c <= '9' {
			val = uint32(c - '0')
		} else if c >= 'a' && c <= 'z' {
			val = uint32(c - 'a' + 10)
		} else if c >= 'A' && c <= 'Z' {
			val = uint32(c - 'A' + 10)
		} else {
			return 0, false
		}
		n = n*36 + val + 1
	}
	return n, true
}

func uint32ToString(n uint32) (string, bool) {
	if n == 0 || n > 2238976116 {
		return "", false
	}
	var buf [6]byte
	idx := 6
	for n > 0 {
		idx--
		n--
		rem := n % 36
		if rem < 10 {
			buf[idx] = byte('0' + rem)
		} else {
			buf[idx] = byte('a' + (rem - 10))
		}
		n /= 36
	}
	return string(buf[idx:]), true
}

func genSessID() uint64 {
	var b [8]byte
	for {
		_, _ = rand.Read(b[:])
		if id := binary.BigEndian.Uint64(b[:]); id != 0 {
			return id
		}
	}
}

func (s *Session) sendReset(chID uint32, offset uint64) {
	if s.isClosed() {
		return
	}
	select {
	case s.writer.ctrlQueue <- writeFrame{flag: FLG_RST, chID: chID, offset: offset}:
	default:
	}
}
