package muxocket

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const PROTOCOL_VERSION uint8 = 3

// FrameHeaderLen is the worst-case single-frame datagram packet overhead in v3
// (short header + 4B PN + 16B AEAD tag + varint STREAM frame header).
const FrameHeaderLen = MaxDatagramFrameOverhead

var (
	ErrSessionClosed    = errors.New("session has been closed")
	ErrSessionSuspended = errors.New("session is suspended awaiting reconnect")
	ErrNoSpareSessionID = errors.New("no spare session ID available for rotation")
	ErrMalformedPacket  = errors.New("malformed packet")
)

const (
	FLG_DATA       uint8 = 1
	FLG_NOOP       uint8 = 2
	FLG_FIN        uint8 = 3
	FLG_PING       uint8 = 4
	FLG_PONG       uint8 = 5
	FLG_UPD        uint8 = 6 // WINDOW_UPDATE (MAX_DATA / MAX_STREAM_DATA)
	FLG_ACK        uint8 = 7 // RFC 9000 SACK ACK
	FLG_GOAWAY     uint8 = 8 // Graceful session close
	FLG_RST        uint8 = 9 // Channel reset (RESET_STREAM)
	FLG_NEW_SID    uint8 = 10
	FLG_RETIRE_SID uint8 = 11
)

const (
	// 16320B leaves 64B headroom for v3 Short Header + AEAD tag so full default TCP
	// packets fit inside a 16 KiB slab instead of spilling into the 32 KiB pool bucket.
	DEFAULT_MAX_FRAME_DATA_LEN   uint32 = (16 << 10) - 64
	DEFAULT_MAX_FRAME_LEN        uint32 = DEFAULT_MAX_FRAME_DATA_LEN + FrameHeaderLen
	DEFAULT_MAX_CHANNEL_DATA_LEN uint32 = DEFAULT_MAX_FRAME_DATA_LEN
	DEFAULT_MIN_FRAME_LEN        uint32 = ShortHeaderBaseLen + 1
)

const (
	DefaultSystemPacketReadBuffer  int = 4 * 1024 * 1024
	DefaultSystemPacketWriteBuffer int = 4 * 1024 * 1024
	DefaultSessionIDPoolSize       int = 4
	maxActiveSessionIDs            int = 8
	maxSIDRetiresPerSec            int = 32
	maxCtrlFallbackGoroutines          = 16
)

const MaxBatchFramesInWriter int = 48

type sessionIDEntry struct {
	seq uint64
	id  uint64
}

type sidManager struct {
	mu            sync.RWMutex
	active        [maxActiveSessionIDs]sessionIDEntry
	activeCount   int
	txSeq         uint64
	prevTxSID     uint64 // brief grace SID on client while server transitions
	nextSeq       uint64 // server-side sequence counter
	retirePriorTo uint64
	retireWinSec  int64
	retireWinCnt  int
	poolSize      int
	isServer      bool

	onAllocate func() uint64
	onRetire   func(sid uint64)
}

type Session struct {
	txSessionID atomic.Uint64
	sidMgr      sidManager

	config    *Config
	configVal Config
	crypto    *packetCrypto

	connMu    sync.RWMutex
	conn      io.ReadWriteCloser
	connEpoch atomic.Uint64
	readerMu  sync.Mutex

	channelsMu sync.RWMutex
	channels   map[uint32]*Channel

	writer       *writeScheduler
	writerState  writeScheduler
	flow         SessionFlow
	recovery     atomic.Pointer[lossRecovery]
	recoveryOnce sync.Once
	ackTracker   ackTracker

	// Unencrypted PN reconstruction state (used only for raw NewSession without handshake).
	unencLargestRxPN uint64
	unencHasRx       bool

	die       chan struct{}
	closeOnce sync.Once

	dialer atomic.Pointer[dialer]

	hooksMu    sync.Mutex
	closeHooks []func()

	pingSeq              atomic.Uint32
	txPacketCount        atomic.Uint64
	recvBuffered         atomic.Int64 // aggregate bytes buffered across all channel rings & reorder maps
	ctrlFallbackActive   atomic.Int32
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
	ReadPacket() (data []byte, pBuf *[]byte, err error)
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

	// Reliability Engine (RFC 9002 RTT estimation, SACK, Fast Retransmit, PTO)
	Reliability                 bool          // Enable ARQ, stream offsets, in-order reassembly, SACK, and CC
	RetransmitTimeout           time.Duration // Initial RTT / base RTO before first RTT sample
	MaxRetransmit               int           // Max retransmit attempts before closing channel
	AckInterval                 time.Duration // Delayed ACK window (max 25ms)
	StreamingAckRatio           uint32        // Acknowledge every Nth ack-eliciting packet (default 2)
	ImmediateACKForLargePackets bool          // default false

	// Congestion Control (active when Reliability is true; default CUBIC)
	CongestionControl CongestionAlgorithm

	// Cryptography (Protocol v3 AEAD + Header Protection)
	CipherSuite   CipherSuite
	PrivateKey    ed25519.PrivateKey            // Optional static server identity key for Listen/ListenPacket (enables client VerifyPeerKey pinning)
	VerifyPeerKey func(ed25519.PublicKey) error // Optional peer Ed25519 key verifier

	// Stateless DoS & Session-Table Exhaustion Protection (Listen / ListenPacket)
	StatelessRetry        StatelessRetryMode
	RetryTriggerThreshold int
	MaxSessions           int

	// Rotating Session IDs (unlinkable across migrations / periodic rotation)
	SessionIDPoolSize      int    // Spare uncorrelated SessionIDs issued per session (default 4)
	SessionIDRotatePackets uint64 // Optional automatic rotation every N TX packets (0 = manual & on-resume only)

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
		KeepAliveInterval:           1 * time.Second,
		KeepAliveTimeout:            8 * time.Second,
		Reliability:                 false,
		RetransmitTimeout:           150 * time.Millisecond,
		MaxRetransmit:               16,
		AckInterval:                 10 * time.Millisecond,
		StreamingAckRatio:           2,
		ImmediateACKForLargePackets: false,
		CongestionControl:           CongestionDefault,
		CipherSuite:                 CipherAuto,
		StatelessRetry:              RetryAuto,
		RetryTriggerThreshold:       DefaultRetryTriggerThreshold,
		MaxSessions:                 DefaultMaxSessions,
		SessionIDPoolSize:           DefaultSessionIDPoolSize,
		SessionIDRotatePackets:      0,
		AllowConnectionResumption:   true,
		ConnectionResumeTimeout:     5 * time.Second,
		LingerOnCloseSession:        false,
		LingerCloseTimeout:          3 * time.Second,
		ChannelCloseTimeout:         DefaultChannelCloseTimeout,
	}
}

func NewSession(conn io.ReadWriteCloser, cfg *Config) *Session {
	return newSession(conn, cfg, 0, nil, false)
}

func NewSessionWithID(conn io.ReadWriteCloser, cfg *Config, id uint64) *Session {
	return newSession(conn, cfg, id, nil, false)
}

func newSession(conn io.ReadWriteCloser, cfg *Config, id uint64, crypto *packetCrypto, isServer bool) *Session {
	s := &Session{
		crypto:   crypto,
		conn:     conn,
		channels: make(map[uint32]*Channel),
		die:      make(chan struct{}),
	}
	if cfg == nil {
		s.configVal = *DefaultConfig()
	} else {
		s.configVal = *cfg
	}
	cfg = &s.configVal
	s.config = cfg

	if cfg.MaxFrameDataSize == 0 {
		cfg.MaxFrameDataSize = DEFAULT_MAX_FRAME_DATA_LEN
	}
	if cfg.MaxFrameDataSize > MaxAllocSize-64 {
		cfg.MaxFrameDataSize = MaxAllocSize - 64
	}
	if cfg.InitialStreamWindow == 0 {
		cfg.InitialStreamWindow = DefaultInitialStreamWindow
	} else if cfg.InitialStreamWindow > math.MaxInt32 {
		cfg.InitialStreamWindow = math.MaxInt32
	}
	if cfg.InitialSessionWindow == 0 {
		cfg.InitialSessionWindow = DefaultInitialSessionWindow
	} else if cfg.InitialSessionWindow > math.MaxInt32 {
		cfg.InitialSessionWindow = math.MaxInt32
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
		cfg.LingerCloseTimeout = 3 * time.Second
	}
	if cfg.ChannelCloseTimeout == 0 {
		cfg.ChannelCloseTimeout = DefaultChannelCloseTimeout
	}
	if cfg.SessionIDPoolSize <= 0 {
		cfg.SessionIDPoolSize = DefaultSessionIDPoolSize
	}
	if cfg.SessionIDPoolSize > maxActiveSessionIDs {
		cfg.SessionIDPoolSize = maxActiveSessionIDs
	}

	s.ackTracker = newAckTracker(int(cfg.StreamingAckRatio))
	s.txSessionID.Store(id)
	s.sidMgr.active[0] = sessionIDEntry{seq: 0, id: id}
	s.sidMgr.activeCount = 1
	s.sidMgr.nextSeq = 1
	s.sidMgr.poolSize = cfg.SessionIDPoolSize
	s.sidMgr.isServer = isServer

	if cfg.Reliability {
		s.initRecoveryLocked(conn)
	}

	s.flow.init(int32(cfg.InitialSessionWindow), s)
	s.writer = &s.writerState
	s.writerState.init(s, conn, int(cfg.MaxWriteBufferSize))

	if lr := s.recovery.Load(); lr != nil {
		go lr.runLoop()
	}
	go s.readLoop(conn)
	if cfg.KeepAlive && cfg.KeepAliveInterval > 0 {
		go s.keepAliveLoop()
	}
	return s
}

func (s *Session) initRecoveryLocked(conn io.ReadWriteCloser) *lossRecovery {
	mss := int(s.config.MaxFrameDataSize) + FrameHeaderLen
	if dw, ok := conn.(datagramWriter); ok && dw.maxDatagramSize() > 0 {
		mss = dw.maxDatagramSize()
	}
	if mss > 65535 {
		mss = 65535
	}
	lr := newLossRecovery(s, mss)
	s.recovery.Store(lr)
	return lr
}

func (s *Session) ensureRecovery() *lossRecovery {
	if lr := s.recovery.Load(); lr != nil {
		return lr
	}
	s.recoveryOnce.Do(func() {
		if s.recovery.Load() != nil || s.isClosed() {
			return
		}
		lr := s.initRecoveryLocked(s.getConn())
		go lr.runLoop()
	})
	return s.recovery.Load()
}

func (s *Session) getRecovery() *lossRecovery {
	return s.recovery.Load()
}

// ============================================================================
// ROTATING SESSION IDs (NEW_SESSION_ID / RETIRE_SESSION_ID)
// ============================================================================

func (s *Session) attachSessionIDHooks(allocFn func() uint64, retireFn func(uint64)) {
	s.sidMgr.mu.Lock()
	s.sidMgr.onAllocate = allocFn
	s.sidMgr.onRetire = retireFn
	s.sidMgr.mu.Unlock()
	s.replenishSessionIDs()
}

func (s *Session) replenishSessionIDs() {
	if s.isClosed() {
		return
	}
	var toSend [maxActiveSessionIDs]writeFrame
	nSend := 0

	s.sidMgr.mu.Lock()
	if !s.sidMgr.isServer || s.sidMgr.onAllocate == nil {
		s.sidMgr.mu.Unlock()
		return
	}
	target := s.sidMgr.poolSize
	if target > maxActiveSessionIDs {
		target = maxActiveSessionIDs
	}
	for s.sidMgr.activeCount < target {
		allocFn := s.sidMgr.onAllocate
		s.sidMgr.mu.Unlock()
		newID := allocFn()
		s.sidMgr.mu.Lock()
		if newID == 0 || s.isClosed() || s.sidMgr.activeCount >= target {
			if newID != 0 && s.sidMgr.onRetire != nil {
				retFn := s.sidMgr.onRetire
				s.sidMgr.mu.Unlock()
				retFn(newID)
				s.sidMgr.mu.Lock()
			}
			break
		}
		seq := s.sidMgr.nextSeq
		s.sidMgr.nextSeq++
		s.sidMgr.active[s.sidMgr.activeCount] = sessionIDEntry{seq: seq, id: newID}
		s.sidMgr.activeCount++
		if nSend < len(toSend) {
			toSend[nSend] = writeFrame{
				flag:        FLG_NEW_SID,
				seq:         seq,
				sid:         newID,
				retirePrior: s.sidMgr.retirePriorTo,
			}
			nSend++
		}
	}
	s.sidMgr.mu.Unlock()

	for i := 0; i < nSend; i++ {
		s.writeControlFrameNonBlocking(toSend[i])
	}
}

func (s *Session) isValidRxSessionID(sid uint64) bool {
	if sid == s.txSessionID.Load() {
		return true
	}
	s.sidMgr.mu.RLock()
	if sid == s.sidMgr.prevTxSID && sid != 0 {
		s.sidMgr.mu.RUnlock()
		return true
	}
	for i := 0; i < s.sidMgr.activeCount; i++ {
		if s.sidMgr.active[i].id == sid {
			s.sidMgr.mu.RUnlock()
			return true
		}
	}
	s.sidMgr.mu.RUnlock()
	return false
}

func (s *Session) onPeerUsedSessionID(sid uint64) {
	cur := s.txSessionID.Load()
	if sid == cur {
		// Once client receives a packet carrying its new active SID, clear grace prevTxSID.
		s.sidMgr.mu.RLock()
		hasPrev := s.sidMgr.prevTxSID != 0
		s.sidMgr.mu.RUnlock()
		if hasPrev {
			s.sidMgr.mu.Lock()
			s.sidMgr.prevTxSID = 0
			s.sidMgr.mu.Unlock()
		}
		return
	}
	s.sidMgr.mu.Lock()
	if s.sidMgr.isServer {
		for i := 0; i < s.sidMgr.activeCount; i++ {
			if s.sidMgr.active[i].id == sid {
				s.sidMgr.txSeq = s.sidMgr.active[i].seq
				s.txSessionID.Store(sid)
				break
			}
		}
	}
	s.sidMgr.mu.Unlock()
}

func (s *Session) onNewSessionID(seq, retirePrior, sid uint64) {
	if sid == 0 || retirePrior > seq {
		return
	}
	var retireSeqs [maxActiveSessionIDs]uint64
	nRetire := 0

	s.sidMgr.mu.Lock()
	if s.sidMgr.isServer {
		s.sidMgr.mu.Unlock()
		return
	}
	if retirePrior > s.sidMgr.retirePriorTo {
		s.sidMgr.retirePriorTo = retirePrior
	}

	exists := false
	for i := 0; i < s.sidMgr.activeCount; i++ {
		if s.sidMgr.active[i].seq == seq || s.sidMgr.active[i].id == sid {
			exists = true
			break
		}
	}

	// Evict retired entries BEFORE inserting so a full active table never drops a fresh SID.
	if s.sidMgr.txSeq < s.sidMgr.retirePriorTo {
		switched := false
		for i := 0; i < s.sidMgr.activeCount; i++ {
			if s.sidMgr.active[i].seq >= s.sidMgr.retirePriorTo {
				s.sidMgr.prevTxSID = s.txSessionID.Load()
				s.sidMgr.txSeq = s.sidMgr.active[i].seq
				s.txSessionID.Store(s.sidMgr.active[i].id)
				switched = true
				break
			}
		}
		if !switched && seq >= s.sidMgr.retirePriorTo {
			s.sidMgr.prevTxSID = s.txSessionID.Load()
			s.sidMgr.txSeq = seq
			s.txSessionID.Store(sid)
		}
	}
	dst := 0
	for i := 0; i < s.sidMgr.activeCount; i++ {
		e := s.sidMgr.active[i]
		if e.seq < s.sidMgr.retirePriorTo && e.seq != s.sidMgr.txSeq {
			if nRetire < len(retireSeqs) {
				retireSeqs[nRetire] = e.seq
				nRetire++
			}
			continue
		}
		s.sidMgr.active[dst] = e
		dst++
	}
	for i := dst; i < s.sidMgr.activeCount; i++ {
		s.sidMgr.active[i] = sessionIDEntry{}
	}
	s.sidMgr.activeCount = dst

	if seq >= s.sidMgr.retirePriorTo && !exists && s.sidMgr.activeCount < maxActiveSessionIDs {
		s.sidMgr.active[s.sidMgr.activeCount] = sessionIDEntry{seq: seq, id: sid}
		s.sidMgr.activeCount++
	}
	s.sidMgr.mu.Unlock()

	for i := 0; i < nRetire; i++ {
		s.writeControlFrameNonBlocking(writeFrame{flag: FLG_RETIRE_SID, seq: retireSeqs[i]})
	}
}

func (s *Session) maxSessionRecvBytes() int64 {
	m := int64(s.config.InitialSessionWindow) * 2
	if sw := int64(s.config.InitialStreamWindow) * 2; sw > m {
		m = sw
	}
	if minM := int64(s.config.MaxFrameDataSize) * 4; minM > m {
		m = minM
	}
	return m
}

func (s *Session) onRetireSessionID(seq uint64) {
	var retiredID uint64
	var retireFn func(uint64)

	s.sidMgr.mu.Lock()
	if !s.sidMgr.isServer {
		s.sidMgr.mu.Unlock()
		return
	}
	nowSec := time.Now().Unix()
	if s.sidMgr.retireWinSec != nowSec {
		s.sidMgr.retireWinSec = nowSec
		s.sidMgr.retireWinCnt = 1
	} else {
		if s.sidMgr.retireWinCnt >= maxSIDRetiresPerSec {
			s.sidMgr.mu.Unlock()
			return
		}
		s.sidMgr.retireWinCnt++
	}
	if s.sidMgr.activeCount <= 1 {
		s.sidMgr.mu.Unlock()
		return
	}
	for i := 0; i < s.sidMgr.activeCount; i++ {
		if s.sidMgr.active[i].seq == seq {
			retiredID = s.sidMgr.active[i].id
			copy(s.sidMgr.active[i:], s.sidMgr.active[i+1:s.sidMgr.activeCount])
			s.sidMgr.activeCount--
			s.sidMgr.active[s.sidMgr.activeCount] = sessionIDEntry{}
			if s.sidMgr.txSeq == seq && s.sidMgr.activeCount > 0 {
				s.sidMgr.txSeq = s.sidMgr.active[0].seq
				s.txSessionID.Store(s.sidMgr.active[0].id)
			}
			retireFn = s.sidMgr.onRetire
			break
		}
	}
	isSrv := s.sidMgr.isServer
	s.sidMgr.mu.Unlock()

	if retiredID != 0 && retireFn != nil {
		retireFn(retiredID)
	}
	if isSrv && retiredID != 0 {
		s.replenishSessionIDs()
	}
}

// RotateSessionID switches the session to an uncorrelated spare Session ID
// previously issued by the peer and retires the old Session ID.
func (s *Session) RotateSessionID() error {
	if s.isClosed() {
		return ErrSessionClosed
	}
	if s.sidMgr.isServer {
		return ErrNoSpareSessionID
	}
	oldSeq, _, ok := s.rotateSessionIDInternal()
	if !ok {
		return ErrNoSpareSessionID
	}
	s.writeControlFrameNonBlocking(writeFrame{flag: FLG_RETIRE_SID, seq: oldSeq})
	return nil
}

func (s *Session) rotateSessionIDInternal() (oldSeq uint64, newSID uint64, ok bool) {
	s.sidMgr.mu.Lock()
	defer s.sidMgr.mu.Unlock()

	if s.sidMgr.activeCount < 2 {
		return 0, 0, false
	}
	curIdx := -1
	nextIdx := -1
	for i := 0; i < s.sidMgr.activeCount; i++ {
		if s.sidMgr.active[i].seq == s.sidMgr.txSeq {
			curIdx = i
		} else if nextIdx == -1 || s.sidMgr.active[i].seq < s.sidMgr.active[nextIdx].seq {
			nextIdx = i
		}
	}
	if nextIdx == -1 {
		return 0, 0, false
	}

	oldSeq = s.sidMgr.txSeq
	oldID := s.txSessionID.Load()
	next := s.sidMgr.active[nextIdx]

	s.sidMgr.prevTxSID = oldID
	s.sidMgr.txSeq = next.seq
	s.txSessionID.Store(next.id)

	// Remove old entry from client's active pool (still accepted via prevTxSID until server follows).
	if curIdx >= 0 {
		copy(s.sidMgr.active[curIdx:], s.sidMgr.active[curIdx+1:s.sidMgr.activeCount])
		s.sidMgr.activeCount--
		s.sidMgr.active[s.sidMgr.activeCount] = sessionIDEntry{}
	}
	return oldSeq, next.id, true
}

func (s *Session) peekNextSessionIDForResume() (candidateSID uint64, hasSpare bool) {
	s.sidMgr.mu.RLock()
	defer s.sidMgr.mu.RUnlock()

	if s.sidMgr.activeCount < 2 {
		return s.txSessionID.Load(), false
	}
	nextIdx := -1
	for i := 0; i < s.sidMgr.activeCount; i++ {
		if s.sidMgr.active[i].seq == s.sidMgr.txSeq {
			continue
		}
		if nextIdx == -1 || s.sidMgr.active[i].seq < s.sidMgr.active[nextIdx].seq {
			nextIdx = i
		}
	}
	if nextIdx == -1 {
		return s.txSessionID.Load(), false
	}
	return s.sidMgr.active[nextIdx].id, true
}

func (s *Session) commitResumedSessionID(newSID uint64) (oldSeq uint64, rotated bool) {
	s.sidMgr.mu.Lock()
	defer s.sidMgr.mu.Unlock()

	curID := s.txSessionID.Load()
	if newSID == 0 || newSID == curID {
		return 0, false
	}
	curIdx := -1
	nextIdx := -1
	for i := 0; i < s.sidMgr.activeCount; i++ {
		if s.sidMgr.active[i].seq == s.sidMgr.txSeq {
			curIdx = i
		}
		if s.sidMgr.active[i].id == newSID {
			nextIdx = i
		}
	}
	if nextIdx == -1 {
		return 0, false
	}

	oldSeq = s.sidMgr.txSeq
	s.sidMgr.prevTxSID = curID
	s.sidMgr.txSeq = s.sidMgr.active[nextIdx].seq
	s.txSessionID.Store(newSID)
	if curIdx >= 0 && curIdx != nextIdx {
		copy(s.sidMgr.active[curIdx:], s.sidMgr.active[curIdx+1:s.sidMgr.activeCount])
		s.sidMgr.activeCount--
		s.sidMgr.active[s.sidMgr.activeCount] = sessionIDEntry{}
	}
	return oldSeq, true
}

func (s *Session) onPacketTransmitted() {
	limit := s.config.SessionIDRotatePackets
	if limit == 0 || s.sidMgr.isServer {
		return
	}
	if s.txPacketCount.Add(1)%limit == 0 {
		_ = s.RotateSessionID()
	}
}

func (s *Session) activeSessionIDsSnapshot() []uint64 {
	s.sidMgr.mu.RLock()
	out := make([]uint64, s.sidMgr.activeCount)
	for i := 0; i < s.sidMgr.activeCount; i++ {
		out[i] = s.sidMgr.active[i].id
	}
	s.sidMgr.mu.RUnlock()
	return out
}

// ============================================================================
// CHANNELS & WRITE HELPERS
// ============================================================================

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
	defer s.ctrlFallbackActive.Add(-1)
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
		if s.ctrlFallbackActive.Add(1) > maxCtrlFallbackGoroutines {
			s.ctrlFallbackActive.Add(-1)
			releaseFrame(&f)
			return false
		}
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

func (s *Session) sendSessionAck() {
	if s.isClosed() {
		return
	}

	if !s.ackTracker.ackPending.CompareAndSwap(false, true) {
		return
	}
	frame := writeFrame{
		flag: FLG_ACK,
		meta: &s.ackTracker,
	}
	if !s.writeControlFrameNonBlocking(frame) {
		s.ackTracker.ackPending.Store(false)
	}
}

func (s *Session) onDelayedAckTimer(interval time.Duration) {
	now := time.Now()
	s.ackTracker.mu.Lock()
	if s.ackTracker.closed || s.isClosed() {
		s.ackTracker.ackTimerArmed.Store(false)
		s.ackTracker.mu.Unlock()
		return
	}
	if s.ackTracker.ackElicitingSince == 0 {
		// All packets were already ACKed by threshold during active streaming; stay idle.
		s.ackTracker.ackTimerArmed.Store(false)
		s.ackTracker.mu.Unlock()
		return
	}
	if !s.ackTracker.firstUnackedTime.IsZero() {
		if elapsed := now.Sub(s.ackTracker.firstUnackedTime); elapsed < interval {
			// Timer was left over from an earlier burst; re-arm for the remaining delay
			// without firing early or resetting steady-state ACK decimation.
			if t := s.ackTracker.ackTimer.Load(); t != nil {
				t.Reset(interval - elapsed)
				s.ackTracker.mu.Unlock()
				return
			}
		}
	}
	// Genuine delayed-ACK timeout: sender paused with < effRatio unacked packets.
	s.ackTracker.ackTimerArmed.Store(false)
	s.ackTracker.inOrderPackets = 0
	s.ackTracker.mu.Unlock()
	s.sendSessionAck()
}

func (s *Session) scheduleDelayedSessionAck() {
	if s.ackTracker.ackPending.Load() || s.ackTracker.ackTimerArmed.Load() || s.isClosed() {
		return
	}
	interval := s.config.AckInterval
	if interval <= 0 {
		s.sendSessionAck()
		return
	}
	if interval > maxAckDelayCap {
		interval = maxAckDelayCap
	}

	s.ackTracker.mu.Lock()
	if s.ackTracker.closed || s.isClosed() || s.ackTracker.ackTimerArmed.Load() {
		s.ackTracker.mu.Unlock()
		return
	}
	s.ackTracker.ackTimerArmed.Store(true)
	if t := s.ackTracker.ackTimer.Load(); t != nil {
		t.Reset(interval)
		s.ackTracker.mu.Unlock()
		return
	}
	t := time.AfterFunc(interval, func() {
		s.onDelayedAckTimer(interval)
	})
	s.ackTracker.ackTimer.Store(t)
	s.ackTracker.mu.Unlock()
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

// ============================================================================
// READ LOOPS & VARINT FRAME DISPATCH
// ============================================================================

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

// processPacketFrames decodes all varint-encoded frames inside a decrypted packet.
// If slabPtr != nil and a single DATA frame spans >= 50% of the slab, ownership of
// *slabPtr is handed off zero-copy to the channel and *slabPtr is set to nil.
func (s *Session) processPacketFrames(plain []byte, slabPtr **[]byte, pn uint64) (closed bool, malformed bool) {
	pos := 0
	ackEliciting := false
	acceptPacket := true
	var now time.Time
	if s.config.Reliability {
		now = time.Now()
	}
	var af ackFrame

	for pos < len(plain) {
		ft := plain[pos]
		pos++

		switch {
		case ft == frameTypePadding:
			continue

		case ft == frameTypeAck:
			n, ok := parseAckFrame(plain[pos:], &af)
			if !ok {
				return false, true
			}
			pos += n
			if lr := s.getRecovery(); lr != nil {
				if now.IsZero() {
					now = time.Now()
				}
				var nextPN uint64
				if s.writer != nil {
					nextPN = s.writer.txPN.Load()
				}
				if lr.onAckReceived(&af, now, nextPN) {
					return false, true
				}
			}

		case ft >= frameTypeStreamBase && ft <= frameTypeStreamBase|frameStreamBitFin|frameStreamBitOff|frameStreamBitLen:
			ackEliciting = true
			isFin := (ft & frameStreamBitFin) != 0
			hasOff := (ft & frameStreamBitOff) != 0
			hasLen := (ft & frameStreamBitLen) != 0

			chID64, n, ok := readVarint(plain[pos:])
			if !ok || chID64 > 0xFFFFFFFF {
				return false, true
			}
			pos += n
			chID := uint32(chID64)

			var offset uint64
			if hasOff {
				offset, n, ok = readVarint(plain[pos:])
				if !ok {
					return false, true
				}
				pos += n
			}

			var dataLen uint64
			if hasLen {
				dataLen, n, ok = readVarint(plain[pos:])
				if !ok {
					return false, true
				}
				pos += n
			} else {
				dataLen = uint64(len(plain) - pos)
			}

			if dataLen > uint64(s.config.MaxFrameDataSize) || dataLen > uint64(MaxAllocSize) || uint64(len(plain)-pos) < dataLen {
				return false, true
			}

			payload := plain[pos : pos+int(dataLen)]
			pos += int(dataLen)

			ch := s.getChannel(chID)
			if ch == nil {
				if s.config.Reliability {
					// Channel not open locally yet: do not ACK this packet so RFC 9002
					// retransmission delivers it once the peer opens the channel.
					acceptPacket = false
				} else if dataLen > 0 {
					if s.onUnknownChannelData(uint32(dataLen)) {
						return true, false
					}
				}
				continue
			}

			payloadAccepted := true
			if dataLen > 0 {
				if slabPtr != nil && *slabPtr != nil && pos == len(plain) && int(dataLen)*2 >= cap(**slabPtr) {
					slab := *slabPtr
					*slabPtr = nil
					if s.config.Reliability {
						if !ch.feedReliablePayload(offset, payload, slab, uint32(dataLen)) {
							acceptPacket = false
							payloadAccepted = false
						}
					} else if err := ch.feedPayload(payload, slab); err != nil {
						s.creditDiscarded(uint32(dataLen))
					}
				} else {
					pCopy := defaultAllocator.Get(int(dataLen))
					copy(*pCopy, payload)
					if s.config.Reliability {
						if !ch.feedReliable(offset, pCopy, uint32(dataLen)) {
							acceptPacket = false
							payloadAccepted = false
						}
					} else if err := ch.feed(pCopy); err != nil {
						_ = defaultAllocator.Put(pCopy)
						s.creditDiscarded(uint32(dataLen))
					}
				}
			}

			if isFin {
				if s.config.Reliability {
					if payloadAccepted {
						if !ch.handleFinReliable(offset + dataLen) {
							return false, true
						}
					}
				} else {
					ch.remoteClose()
				}
			}

		case ft == frameTypeMaxData:
			ackEliciting = true
			delta, n, ok := readVarint(plain[pos:])
			if !ok || delta > math.MaxUint32 {
				return false, true
			}
			pos += n
			cum, n, ok := readVarint(plain[pos:])
			if !ok {
				return false, true
			}
			pos += n
			s.flow.OnWindowUpdate(uint32(delta), cum)

		case ft == frameTypeMaxStreamData:
			ackEliciting = true
			chID64, n, ok := readVarint(plain[pos:])
			if !ok || chID64 > 0xFFFFFFFF {
				return false, true
			}
			pos += n
			delta, n, ok := readVarint(plain[pos:])
			if !ok || delta > math.MaxUint32 {
				return false, true
			}
			pos += n
			cum, n, ok := readVarint(plain[pos:])
			if !ok {
				return false, true
			}
			pos += n
			if ch := s.getChannel(uint32(chID64)); ch != nil {
				ch.flow.OnWindowUpdate(uint32(delta), cum)
			}

		case ft == frameTypeResetStream:
			ackEliciting = true
			chID64, n, ok := readVarint(plain[pos:])
			if !ok || chID64 > 0xFFFFFFFF {
				return false, true
			}
			pos += n
			if ch := s.getChannel(uint32(chID64)); ch != nil {
				ch.peerReset()
			}

		case ft == frameTypePing:
			ackEliciting = true
			seq, n, ok := readVarint(plain[pos:])
			if !ok {
				return false, true
			}
			pos += n
			select {
			case s.writer.ctrlQueue <- writeFrame{flag: FLG_PONG, chID: uint32(seq)}:
			default:
			}

		case ft == frameTypePong:
			_, n, ok := readVarint(plain[pos:])
			if !ok {
				return false, true
			}
			pos += n

		case ft == frameTypeGoAway:
			s.goAwayRecv.Store(true)
			s.Close()
			return true, false

		case ft == frameTypeNewSessionID:
			ackEliciting = true
			seq, n, ok := readVarint(plain[pos:])
			if !ok {
				return false, true
			}
			pos += n
			retirePrior, n, ok := readVarint(plain[pos:])
			if !ok {
				return false, true
			}
			pos += n
			if len(plain)-pos < 8 {
				return false, true
			}
			newSID := binary.BigEndian.Uint64(plain[pos : pos+8])
			pos += 8
			if s.sidMgr.isServer || newSID == 0 || retirePrior > seq {
				return false, true
			}
			s.onNewSessionID(seq, retirePrior, newSID)

		case ft == frameTypeRetireSessionID:
			ackEliciting = true
			seq, n, ok := readVarint(plain[pos:])
			if !ok {
				return false, true
			}
			pos += n
			if !s.sidMgr.isServer {
				return false, true
			}
			s.onRetireSessionID(seq)

		default:
			return false, true
		}
	}

	if s.config.Reliability && acceptPacket {
		immediate := s.ackTracker.record(pn, now, ackEliciting)
		if ackEliciting {
			if immediate {
				s.sendSessionAck()
			} else {
				s.scheduleDelayedSessionAck()
			}
		}
	}
	return false, false
}

func (s *Session) unprotectRaw(pkt []byte, pnOffset int) ([]byte, uint64, error) {
	pnLen := int(pkt[0]&shortFlagPNLenMask) + 1
	hdrLen := pnOffset + pnLen
	if len(pkt) < hdrLen {
		return nil, 0, ErrMalformedPacket
	}
	trunc := readTruncatedPN(pkt[pnOffset:hdrLen], pnLen)
	pn := decodePacketNumber(s.unencLargestRxPN, s.unencHasRx, trunc, pnLen)
	if !s.unencHasRx || pn > s.unencLargestRxPN {
		s.unencLargestRxPN = pn
		s.unencHasRx = true
	}
	return pkt[hdrLen:], pn, nil
}

func (s *Session) streamReadLoop(c io.ReadWriteCloser) {
	var hdrBuf [MaxShortHeaderLen]byte

	for {
		if s.isClosed() {
			if s.lingering.Load() {
				s.drainLingeringStream(c)
			}
			return
		}

		if _, err := io.ReadFull(c, hdrBuf[:ShortHeaderBaseLen]); err != nil {
			if s.lingering.Load() {
				_ = c.Close()
				return
			}
			s.handleDisconnect(c)
			return
		}

		flags := hdrBuf[0]
		if !isShortHeader(flags) || (flags&shortFlagHasLength) == 0 {
			s.handleDisconnect(c)
			return
		}

		sid := binary.BigEndian.Uint64(hdrBuf[1:9])
		if !s.isValidRxSessionID(sid) {
			s.handleDisconnect(c)
			return
		}

		pktLen64, vn, err := readVarintInto(c, hdrBuf[:], ShortHeaderBaseLen)
		if err != nil {
			if s.lingering.Load() {
				_ = c.Close()
				return
			}
			s.handleDisconnect(c)
			return
		}

		pnOffset := ShortHeaderBaseLen + vn
		hdrSlice := hdrBuf[:pnOffset]
		if pktLen64 == 0 || pktLen64 > uint64(MaxAllocSize-pnOffset) {
			s.handleDisconnect(c)
			return
		}
		pktLen := int(pktLen64)

		pBuf := defaultAllocator.Get(pnOffset + pktLen)
		copy((*pBuf)[:pnOffset], hdrSlice)
		if _, err := io.ReadFull(c, (*pBuf)[pnOffset:pnOffset+pktLen]); err != nil {
			_ = defaultAllocator.Put(pBuf)
			if s.lingering.Load() {
				_ = c.Close()
				return
			}
			s.handleDisconnect(c)
			return
		}

		var plain []byte
		var pn uint64
		if s.crypto != nil {
			plain, pn, err = s.crypto.unprotectAndOpen(*pBuf, pnOffset)
		} else {
			plain, pn, err = s.unprotectRaw(*pBuf, pnOffset)
		}
		if err != nil {
			_ = defaultAllocator.Put(pBuf)
			if errors.Is(err, ErrIntegrityLimitExceeded) || errors.Is(err, ErrKeyUpdateRateLimit) {
				s.Close()
				return
			}
			s.handleDisconnect(c)
			return
		}

		s.rxActivity.Store(true)
		s.onPeerUsedSessionID(sid)

		closed, malformed := s.processPacketFrames(plain, &pBuf, pn)
		if pBuf != nil {
			_ = defaultAllocator.Put(pBuf)
		}
		if closed {
			if s.lingering.Load() {
				s.drainLingeringStream(c)
			}
			return
		}
		if malformed {
			if s.crypto != nil {
				s.Close()
				return
			}
			s.handleDisconnect(c)
			return
		}
	}
}

func (s *Session) datagramReadLoop(c io.ReadWriteCloser, pr packetReader) {
	if rc, ok := pr.(interface{ releaseRxCache() }); ok {
		defer rc.releaseRxCache()
	}
	for {
		if s.isClosed() {
			return
		}

		data, pBuf, err := pr.ReadPacket()
		if err != nil {
			s.handleDisconnect(c)
			return
		}

		offsetInPacket := 0

		for offsetInPacket+ShortHeaderBaseLen <= len(data) {
			flags := data[offsetInPacket]
			if !isShortHeader(flags) {
				break
			}
			sid := binary.BigEndian.Uint64(data[offsetInPacket+1 : offsetInPacket+9])
			pnOffset := ShortHeaderBaseLen
			var pktEnd int

			if (flags & shortFlagHasLength) != 0 {
				pktLen64, n, ok := readVarint(data[offsetInPacket+ShortHeaderBaseLen:])
				if !ok || pktLen64 == 0 {
					break
				}
				pnOffset += n
				if uint64(len(data)-offsetInPacket-pnOffset) < pktLen64 {
					break
				}
				pktEnd = offsetInPacket + pnOffset + int(pktLen64)
			} else {
				pktEnd = len(data)
			}

			if !s.isValidRxSessionID(sid) {
				offsetInPacket = pktEnd
				continue
			}

			pktSlice := data[offsetInPacket:pktEnd]
			var plain []byte
			var pn uint64
			if s.crypto != nil {
				plain, pn, err = s.crypto.unprotectAndOpen(pktSlice, pnOffset)
			} else {
				plain, pn, err = s.unprotectRaw(pktSlice, pnOffset)
			}
			if err != nil {
				if errors.Is(err, ErrIntegrityLimitExceeded) || errors.Is(err, ErrKeyUpdateRateLimit) {
					if pBuf != nil {
						_ = defaultAllocator.Put(pBuf)
					}
					s.Close()
					return
				}
				// On datagram transports, silently discard forged/tampered/replayed packets.
				offsetInPacket = pktEnd
				continue
			}

			s.rxActivity.Store(true)
			s.onPeerUsedSessionID(sid)

			var slabPtr **[]byte
			if offsetInPacket == 0 && pktEnd == len(data) {
				slabPtr = &pBuf
			}
			closed, malformed := s.processPacketFrames(plain, slabPtr, pn)
			if closed {
				if pBuf != nil {
					_ = defaultAllocator.Put(pBuf)
				}
				return
			}
			if malformed {
				if s.crypto != nil {
					if pBuf != nil {
						_ = defaultAllocator.Put(pBuf)
					}
					s.Close()
					return
				}
				break
			}
			offsetInPacket = pktEnd
		}

		if pBuf != nil {
			_ = defaultAllocator.Put(pBuf)
		}
	}
}

// ============================================================================
// KEEPALIVE, DISCONNECT, RESUMPTION & LIFECYCLE
// ============================================================================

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
			case s.writer.ctrlQueue <- writeFrame{flag: FLG_PING, chID: seq}:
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

	if lr := s.getRecovery(); lr != nil {
		lr.onResume()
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
	return s.txSessionID.Load()
}

// CipherSuite returns the negotiated AEAD/HP cipher suite (CipherAuto if unencrypted raw session).
func (s *Session) CipherSuite() CipherSuite {
	if s.crypto == nil {
		return CipherAuto
	}
	return s.crypto.suite
}

// RTT returns the current RFC 9002 smoothed RTT estimate (0 when Reliability is disabled).
func (s *Session) RTT() time.Duration {
	lr := s.getRecovery()
	if lr == nil {
		return 0
	}
	return time.Duration(lr.srttNs.Load())
}

// CongestionWindow returns the active congestion window in bytes (0 when CC is disabled).
func (s *Session) CongestionWindow() int {
	lr := s.getRecovery()
	if lr == nil {
		return 0
	}
	return int(lr.cwndAtomic.Load())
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

var closeTimerPool = sync.Pool{}

func acquireCloseTimer(d time.Duration) *time.Timer {
	if v := closeTimerPool.Get(); v != nil {
		t := v.(*time.Timer)
		t.Reset(d)
		return t
	}
	return time.NewTimer(d)
}

func releaseCloseTimer(t *time.Timer) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	closeTimerPool.Put(t)
}

func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		s.hooksMu.Lock()
		s.closed.Store(true)
		hooks := s.closeHooks
		s.closeHooks = nil
		s.hooksMu.Unlock()

		s.channelsMu.Lock()
		activeChannels := make([]*Channel, 0, len(s.channels))
		for _, ch := range s.channels {
			activeChannels = append(activeChannels, ch)
		}
		s.channels = nil
		s.channelsMu.Unlock()

		graceful := s.goAwayRecv.Load()
		for _, ch := range activeChannels {
			if graceful {
				ch.peerGone()
			} else {
				ch.localClose()
			}
		}

		// Close s.die AFTER channels are transitioned (e.g., drainable=true on GOAWAY)
		// so callers woken by <-s.Done() immediately see final channel state.
		close(s.die)

		// Close writer and wait for final flush (GOAWAY) BEFORE closing recovery/ackTracker.
		s.writer.Close()
		select {
		case <-s.writer.exited:
		default:
			t := acquireCloseTimer(2 * gracefulFlushTimeout)
			select {
			case <-s.writer.exited:
			case <-t.C:
			}
			releaseCloseTimer(t)
		}

		s.ackTracker.close()
		if lr := s.getRecovery(); lr != nil {
			lr.close()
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

		if s.crypto != nil {
			s.crypto.zeroize()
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

func (s *Session) sendReset(chID uint32) {
	if s.isClosed() {
		return
	}
	select {
	case s.writer.ctrlQueue <- writeFrame{flag: FLG_RST, chID: chID}:
	default:
	}
}
