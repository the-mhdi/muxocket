package muxocket

import (
	"sync"
	"sync/atomic"
	"time"
)

const (
	kPacketThreshold      = 3
	rttGranularity        = 1 * time.Millisecond
	rttInitialDefault     = 150 * time.Millisecond
	maxAckDelayCap        = 25 * time.Millisecond
	maxRetainedSent       = 1024
	maxTrackedSentPackets = 16384
)

// ============================================================================
// RFC 9002 RTT ESTIMATOR (SRTT / RTTVAR / minRTT / Dynamic PTO)
// ============================================================================

type rttStats struct {
	minRTT      time.Duration
	smoothedRTT time.Duration
	rttVar      time.Duration
	latestRTT   time.Duration
	maxAckDelay time.Duration
	hasSample   bool
}

func newRTTStats(initialRTO, ackInterval time.Duration) rttStats {
	if initialRTO <= 0 {
		initialRTO = rttInitialDefault
	}
	mad := ackInterval
	if mad <= 0 {
		mad = 10 * time.Millisecond
	}
	if mad > maxAckDelayCap {
		mad = maxAckDelayCap
	}
	return rttStats{
		smoothedRTT: initialRTO,
		rttVar:      initialRTO / 2,
		latestRTT:   initialRTO,
		maxAckDelay: mad,
	}
}

func (r *rttStats) update(latestRTT, ackDelay time.Duration) {
	if latestRTT < 0 {
		latestRTT = 0
	}
	r.latestRTT = latestRTT
	if !r.hasSample {
		r.hasSample = true
		r.minRTT = latestRTT
		r.smoothedRTT = latestRTT
		r.rttVar = latestRTT / 2
		return
	}
	if latestRTT < r.minRTT {
		r.minRTT = latestRTT
	}
	if ackDelay < 0 {
		ackDelay = 0
	}
	if ackDelay > r.maxAckDelay {
		ackDelay = r.maxAckDelay
	}
	adjusted := latestRTT
	if latestRTT >= r.minRTT+ackDelay {
		adjusted = latestRTT - ackDelay
	}
	diff := r.smoothedRTT - adjusted
	if diff < 0 {
		diff = -diff
	}
	r.rttVar = (3*r.rttVar + diff) / 4
	r.smoothedRTT = (7*r.smoothedRTT + adjusted) / 8
}

// pto returns RFC 9002 Section 6.2.1 Probe Timeout:
// PTO = smoothed_rtt + max(4 * rttvar, kGranularity) + max_ack_delay
func (r *rttStats) pto() time.Duration {
	v := 4 * r.rttVar
	if v < rttGranularity {
		v = rttGranularity
	}
	d := r.smoothedRTT + v + r.maxAckDelay
	if d < 2*rttGranularity {
		d = 2 * rttGranularity
	}
	return d
}

// lossDelay returns RFC 9002 Section 6.1.2 time threshold:
// max(9/8 * max(latest_rtt, smoothed_rtt), kGranularity)
func (r *rttStats) lossDelay() time.Duration {
	m := r.latestRTT
	if r.smoothedRTT > m {
		m = r.smoothedRTT
	}
	d := m + m/8
	if d < rttGranularity {
		d = rttGranularity
	}
	return d
}

// ============================================================================
// RECEIVER SACK TRACKER (0-alloc fixed-capacity sorted intervals)
// ============================================================================

const (
	ackDecimationStart   = 64 // switch to decimated ACKs after initial slow-start ramp-up
	maxDecimatedAckRatio = 8  // steady-state in-order ACK decimation (<= initial CWND of 10 pkts)
)

type ackTracker struct {
	mu                sync.Mutex
	ranges            [maxAckRanges]ackRange // descending by high: ranges[0].high == largest
	rangeCount        int
	largestTime       time.Time
	firstUnackedTime  time.Time
	ackElicitingSince int
	ackRatio          int
	inOrderPackets    int
	ackPending        atomic.Bool
	ackTimerArmed     atomic.Bool
	ackTimer          atomic.Pointer[time.Timer]
	closed            bool
}

func newAckTracker(ackRatio int) ackTracker {
	if ackRatio < 1 {
		ackRatio = 2
	}
	return ackTracker{ackRatio: ackRatio}
}

// record adds pn into the SACK interval list. Returns true if an ACK should be
// sent immediately (gap/out-of-order detected, or effective ACK ratio reached).
func (at *ackTracker) record(pn uint64, now time.Time, ackEliciting bool) (immediate bool) {
	at.mu.Lock()
	defer at.mu.Unlock()
	if at.closed {
		return false
	}

	outOfOrder := false
	if at.rangeCount == 0 {
		at.ranges[0] = ackRange{low: pn, high: pn}
		at.rangeCount = 1
		at.largestTime = now
	} else {
		if pn > at.ranges[0].high {
			if pn > at.ranges[0].high+1 {
				outOfOrder = true
			}
			at.largestTime = now
		} else {
			outOfOrder = true
		}
		at.insertLocked(pn)
	}

	if outOfOrder || at.rangeCount > 1 {
		// Any loss/reordering immediately drops back to rapid ACKs for fast recovery.
		at.inOrderPackets = 0
		if ackEliciting {
			if at.ackElicitingSince == 0 {
				at.firstUnackedTime = now
			}
			at.ackElicitingSince++
			return true
		}
		return false
	}

	if !ackEliciting {
		return false
	}
	if at.ackElicitingSince == 0 {
		at.firstUnackedTime = now
	}
	at.ackElicitingSince++
	if at.inOrderPackets < ackDecimationStart {
		at.inOrderPackets++
	}
	effRatio := at.ackRatio
	if effRatio >= 2 && at.inOrderPackets >= ackDecimationStart && effRatio < maxDecimatedAckRatio {
		effRatio = maxDecimatedAckRatio
	}
	return at.ackElicitingSince >= effRatio
}

func (at *ackTracker) insertLocked(pn uint64) {
	// Find first range where pn >= low - 1 (or end of list).
	// Ranges are strictly descending and separated by >= 2: ranges[i].low > ranges[i+1].high + 1.
	for i := 0; i < at.rangeCount; i++ {
		r := &at.ranges[i]
		if pn >= r.low && pn <= r.high {
			return // already recorded
		}
		if pn == r.high+1 {
			r.high = pn
			if i > 0 && at.ranges[i-1].low == r.high+1 {
				at.ranges[i-1].low = r.low
				copy(at.ranges[i:], at.ranges[i+1:at.rangeCount])
				at.rangeCount--
			}
			return
		}
		if pn > r.high+1 {
			// Insert new range [pn, pn] at index i.
			if at.rangeCount < maxAckRanges {
				copy(at.ranges[i+1:], at.ranges[i:at.rangeCount])
				at.rangeCount++
			} else {
				// Drop oldest (lowest) range to preserve newest SACK gaps.
				copy(at.ranges[i+1:], at.ranges[i:maxAckRanges-1])
			}
			at.ranges[i] = ackRange{low: pn, high: pn}
			return
		}
		if r.low > 0 && pn == r.low-1 {
			r.low = pn
			if i+1 < at.rangeCount && at.ranges[i+1].high+1 == r.low {
				r.low = at.ranges[i+1].low
				copy(at.ranges[i+1:], at.ranges[i+2:at.rangeCount])
				at.rangeCount--
			}
			return
		}
	}
	// Smaller than all existing ranges; append if space remains.
	if at.rangeCount < maxAckRanges {
		at.ranges[at.rangeCount] = ackRange{low: pn, high: pn}
		at.rangeCount++
	}
}

func (at *ackTracker) buildAckFrame(now time.Time, out *ackFrame) bool {
	at.mu.Lock()
	if at.rangeCount == 0 {
		at.mu.Unlock()
		return false
	}
	out.largestAcked = at.ranges[0].high
	delay := now.Sub(at.largestTime)
	if delay < 0 {
		delay = 0
	}
	out.ackDelayUs = uint64(delay.Microseconds())
	out.rangeCount = at.rangeCount
	copy(out.ranges[:at.rangeCount], at.ranges[:at.rangeCount])
	at.ackElicitingSince = 0
	at.firstUnackedTime = time.Time{}
	at.mu.Unlock()
	return true
}

func (at *ackTracker) onDelayedAckTimeout() bool {
	at.mu.Lock()
	at.ackTimerArmed.Store(false)
	closed := at.closed
	// Delayed-ACK timer firing means the sender paused with fewer than effRatio
	// packets in flight (e.g., BBR ProbeRTT or small CWND): drop back to base ratio.
	at.inOrderPackets = 0
	at.mu.Unlock()
	return !closed
}

func (at *ackTracker) close() {
	at.mu.Lock()
	at.closed = true
	at.ackTimerArmed.Store(false)
	t := at.ackTimer.Swap(nil)
	at.mu.Unlock()
	if t != nil {
		t.Stop()
	}
}

// ============================================================================
// SENT PACKET TRACKING & RFC 9002 LOSS DETECTION ENGINE
// ============================================================================

const (
	sentFrameData      uint8 = 1
	sentFrameFin       uint8 = 2
	sentFrameRst       uint8 = 3
	sentFrameNewSID    uint8 = 4
	sentFrameRetireSID uint8 = 5
)

type sentFrameRef struct {
	kind        uint8
	retxCount   uint8
	ch          *Channel
	uf          *unackedFrame
	chID        uint32
	seq         uint64
	sid         uint64
	retirePrior uint64
}

type ctrlDedupKey struct {
	kind uint8
	chID uint32
	seq  uint64
}

type sentPacket struct {
	pn           uint64
	sentTime     time.Time
	size         int
	ackEliciting bool
	inFlight     bool
	acked        bool
	lost         bool

	// BBR delivery rate snapshot at send time
	deliveredAtSend     uint64
	deliveredTimeAtSend time.Time
	firstSentAtSend     time.Time
	isAppLimitedAtSend  bool

	inlineFrames [4]sentFrameRef
	extraFrames  []sentFrameRef
	frameCount   int
}

var sentPacketPool = sync.Pool{
	New: func() any { return new(sentPacket) },
}

func acquireSentPacket(pn uint64, sentTime time.Time, size int, ackEliciting, inFlight bool) *sentPacket {
	p := sentPacketPool.Get().(*sentPacket)
	p.pn = pn
	p.sentTime = sentTime
	p.size = size
	p.ackEliciting = ackEliciting
	p.inFlight = inFlight
	p.acked = false
	p.lost = false
	p.frameCount = 0
	p.extraFrames = p.extraFrames[:0]
	return p
}

func (p *sentPacket) addFrame(ref sentFrameRef) {
	if p.frameCount < len(p.inlineFrames) {
		p.inlineFrames[p.frameCount] = ref
	} else {
		p.extraFrames = append(p.extraFrames, ref)
	}
	p.frameCount++
}

func (p *sentPacket) frameAt(i int) sentFrameRef {
	if i < len(p.inlineFrames) {
		return p.inlineFrames[i]
	}
	return p.extraFrames[i-len(p.inlineFrames)]
}

func (p *sentPacket) framePtr(i int) *sentFrameRef {
	if i < len(p.inlineFrames) {
		return &p.inlineFrames[i]
	}
	return &p.extraFrames[i-len(p.inlineFrames)]
}

func (p *sentPacket) clearFramesAndRecycle() {
	for i := 0; i < p.frameCount && i < len(p.inlineFrames); i++ {
		p.inlineFrames[i] = sentFrameRef{}
	}
	for i := range p.extraFrames {
		p.extraFrames[i] = sentFrameRef{}
	}
	p.extraFrames = p.extraFrames[:0]
	p.frameCount = 0
	sentPacketPool.Put(p)
}

type retransmitEntry struct {
	frame writeFrame
	isPTO bool
}

type ackedSegment struct {
	ch *Channel
	uf *unackedFrame
}

// lossRecovery implements RFC 9002 RTT estimation, SACK loss detection,
// fast retransmit, PTO probes, CUBIC/BBR congestion control, and packet pacing.
type lossRecovery struct {
	session *Session
	mss     int

	mu                   sync.Mutex
	rtt                  rttStats
	cc                   congestionController
	pacer                *packetPacer
	sent                 []*sentPacket
	sentHead             int
	unackedCount         int
	bytesInFlight        int
	largestSentPN        uint64
	hasSent              bool
	largestAcked         uint64
	hasLargestAcked      bool
	lastAckElicitingSent time.Time
	lossTime             time.Time
	ptoCount             uint
	closed               bool

	// BBR delivery rate estimator state
	delivered       uint64
	deliveredTime   time.Time
	firstSentTime   time.Time
	appLimitedUntil uint64
	rsScratch       rateSample // scratch guarded by lr.mu; avoids interface escape on cc.OnAck

	// Non-blocking retransmit queue drained by writeScheduler with priority over fresh writes.
	retransmitQ    []retransmitEntry
	retransmitHead int
	retransmitLen  atomic.Int32

	// Dynamic timer wakeup channel for recoveryLoop (lazy hysteresis, 0 polling when idle).
	timerReset    chan struct{}
	deadline      time.Time
	armedDeadline time.Time

	// Atomic mirror for lock-free reads in metrics/tests.
	largestAckedAtomic atomic.Uint64
	hasAckedAtomic     atomic.Bool
	srttNs             atomic.Int64
	cwndAtomic         atomic.Int64
	fastRetransmits    atomic.Uint64
	ptoProbes          atomic.Uint64
}

func newLossRecovery(s *Session, mss int) *lossRecovery {
	cfg := s.config
	cc := newCongestionController(cfg.CongestionControl, cfg.Reliability, mss)
	var pacer *packetPacer
	if cc != nil {
		pacer = newPacketPacer(mss)
	}
	lr := &lossRecovery{
		session:    s,
		mss:        mss,
		rtt:        newRTTStats(cfg.RetransmitTimeout, cfg.AckInterval),
		cc:         cc,
		pacer:      pacer,
		timerReset: make(chan struct{}, 1),
	}
	lr.srttNs.Store(int64(lr.rtt.smoothedRTT))
	if cc != nil {
		lr.cwndAtomic.Store(int64(cc.CongestionWindow()))
	}
	return lr
}

func (lr *lossRecovery) largestAckedInfo() (uint64, bool) {
	return lr.largestAckedAtomic.Load(), lr.hasAckedAtomic.Load()
}

// acquireTxState returns CC permission, available CWND, pacing delay, and an optional
// queued retransmission frame in a single lr.mu acquisition (hot TX path).
func (lr *lossRecovery) acquireTxState(now time.Time, wantRetx bool) (canSend bool, availCWND int, paceWait time.Duration, retx writeFrame, hasRetx bool) {
	var skipped [8]*unackedFrame
	nSkipped := 0

	lr.mu.Lock()
	if lr.cc == nil {
		canSend = true
		availCWND = maxCongestionWindow
	} else {
		canSend = lr.cc.CanSend(lr.bytesInFlight)
		if canSend {
			cwnd := lr.cc.CongestionWindow()
			if lr.bytesInFlight == 0 {
				availCWND = cwnd
			} else if rem := cwnd - lr.bytesInFlight; rem > 0 {
				availCWND = rem
			}
			if lr.pacer != nil {
				rate := lr.cc.PacingRate(&lr.rtt)
				paceWait = lr.pacer.timeUntilSend(now, rate)
			}
		}
	}

	if wantRetx && lr.retransmitHead < len(lr.retransmitQ) {
		allowNonPTO := canSend && paceWait == 0
		retx, _, hasRetx = lr.popRetransmitLocked(allowNonPTO, &skipped, &nSkipped)
	}
	lr.mu.Unlock()

	for i := 0; i < nSkipped; i++ {
		skipped[i].release()
	}
	return
}

func (lr *lossRecovery) canSend() bool {
	lr.mu.Lock()
	ok := lr.cc == nil || lr.cc.CanSend(lr.bytesInFlight)
	lr.mu.Unlock()
	return ok
}

func (lr *lossRecovery) availableCWND() int {
	lr.mu.Lock()
	defer lr.mu.Unlock()
	if lr.cc == nil {
		return maxCongestionWindow
	}
	cwnd := lr.cc.CongestionWindow()
	if lr.bytesInFlight == 0 {
		return cwnd
	}
	rem := cwnd - lr.bytesInFlight
	if rem < 0 {
		return 0
	}
	return rem
}

func (lr *lossRecovery) timeUntilSend(now time.Time) time.Duration {
	lr.mu.Lock()
	if lr.cc == nil || lr.pacer == nil {
		lr.mu.Unlock()
		return 0
	}
	rate := lr.cc.PacingRate(&lr.rtt)
	d := lr.pacer.timeUntilSend(now, rate)
	lr.mu.Unlock()
	return d
}

func (lr *lossRecovery) markAppLimited() {
	lr.mu.Lock()
	if lr.bytesInFlight > 0 {
		lr.appLimitedUntil = lr.delivered + uint64(lr.bytesInFlight)
		if lr.appLimitedUntil == 0 {
			lr.appLimitedUntil = 1
		}
	}
	lr.mu.Unlock()
}

func (lr *lossRecovery) onPacketSent(pkt *sentPacket) {
	lr.mu.Lock()
	if lr.closed {
		lr.mu.Unlock()
		releaseSentPacketFrames(pkt)
		pkt.clearFramesAndRecycle()
		return
	}

	if !lr.hasSent || pkt.pn > lr.largestSentPN {
		lr.largestSentPN = pkt.pn
		lr.hasSent = true
	}

	if lr.bytesInFlight == 0 {
		lr.firstSentTime = pkt.sentTime
		lr.deliveredTime = pkt.sentTime
	}
	pkt.deliveredAtSend = lr.delivered
	pkt.deliveredTimeAtSend = lr.deliveredTime
	pkt.firstSentAtSend = lr.firstSentTime
	pkt.isAppLimitedAtSend = lr.appLimitedUntil > 0 && lr.delivered < lr.appLimitedUntil

	if pkt.inFlight {
		lr.bytesInFlight += pkt.size
		if lr.cc != nil {
			lr.cc.OnPacketSent(pkt.sentTime, lr.bytesInFlight, pkt.size, false)
			if lr.pacer != nil {
				rate := lr.cc.PacingRate(&lr.rtt)
				lr.pacer.onPacketSent(pkt.sentTime, pkt.size, rate)
			}
		}
	}

	if pkt.ackEliciting {
		if lr.unackedCount >= maxTrackedSentPackets || len(lr.sent)-lr.sentHead >= maxTrackedSentPackets {
			lr.pruneControlOnlySentLocked(maxTrackedSentPackets / 4)
			if lr.unackedCount >= maxTrackedSentPackets || len(lr.sent)-lr.sentHead >= maxTrackedSentPackets {
				if pkt.inFlight {
					lr.bytesInFlight -= pkt.size
					if lr.bytesInFlight < 0 {
						lr.bytesInFlight = 0
					}
				}
				lr.mu.Unlock()
				releaseSentPacketFrames(pkt)
				pkt.clearFramesAndRecycle()
				go lr.session.Close()
				return
			}
		}
		lr.lastAckElicitingSent = pkt.sentTime
		lr.sent = append(lr.sent, pkt)
		lr.unackedCount++
		lr.updateTimerLocked()
	} else {
		releaseSentPacketFrames(pkt)
		pkt.clearFramesAndRecycle()
	}
	lr.mu.Unlock()
}

// pruneControlOnlySentLocked sheds up to limit oldest unacked control-only packets
// (frameCount == 0, e.g. FLG_UPD/FLG_PING) and compacts lr.sent in-place while
// preserving ascending PN order so an un-ACKing peer cannot grow lr.sent unboundedly.
func (lr *lossRecovery) pruneControlOnlySentLocked(limit int) {
	pruned := 0
	for i := lr.sentHead; i < len(lr.sent) && pruned < limit; i++ {
		p := lr.sent[i]
		if p == nil || p.acked || p.lost || p.frameCount > 0 {
			continue
		}
		p.lost = true
		if lr.unackedCount > 0 {
			lr.unackedCount--
		}
		if p.inFlight {
			lr.bytesInFlight -= p.size
			if lr.bytesInFlight < 0 {
				lr.bytesInFlight = 0
			}
		}
		pruned++
	}
	// Compact all nil/acked/lost entries out of lr.sent while keeping ascending PN order.
	dst := 0
	for i := lr.sentHead; i < len(lr.sent); i++ {
		p := lr.sent[i]
		if p == nil || p.acked || p.lost {
			if p != nil {
				p.clearFramesAndRecycle()
			}
			continue
		}
		lr.sent[dst] = p
		dst++
	}
	for i := dst; i < len(lr.sent); i++ {
		lr.sent[i] = nil
	}
	lr.sent = lr.sent[:dst]
	lr.sentHead = 0
}

func releaseSentPacketFrames(p *sentPacket) {
	for i := 0; i < p.frameCount; i++ {
		ref := p.frameAt(i)
		if ref.uf != nil {
			ref.uf.release()
		}
	}
}

// onAckReceived processes an incoming RFC 9000 SACK frame and executes RFC 9002
// RTT updates, loss detection, fast retransmit, and congestion control updates.
// Returns true on protocol violation (acknowledging an unsent packet number >= maxSentPN).
func (lr *lossRecovery) onAckReceived(af *ackFrame, now time.Time, maxSentPN uint64) (protocolViolation bool) {
	if af == nil || af.rangeCount <= 0 {
		return false
	}
	// RFC 9000 Section 13.1: acknowledging a packet number never sent is a protocol error.
	if af.largestAcked >= maxSentPN {
		return true
	}

	var ackedSegs [64]ackedSegment
	ackedList := ackedSegs[:0]
	var toRelease [64]*unackedFrame
	relList := toRelease[:0]
	var giveUp []*Channel
	wakeWriter := false

	lr.mu.Lock()
	if lr.closed {
		lr.mu.Unlock()
		return false
	}
	if lr.hasSent && af.largestAcked > lr.largestSentPN {
		lr.mu.Unlock()
		return true
	}

	priorInFlight := lr.bytesInFlight
	ackedBytes := 0
	newlyAckedAny := false
	newlyAckedAckEliciting := false
	largestNewlyAckedFound := false
	var largestNewlyAckedSent time.Time
	var maxDeliveredAtSend uint64
	var ratePkt *sentPacket

	// Binary-search lr.sent[lr.sentHead:] for the lowest acknowledged PN to avoid O(W) scans.
	rIdx := af.rangeCount - 1
	minLow := af.ranges[rIdx].low
	lo, hi := lr.sentHead, len(lr.sent)
	for lo < hi {
		mid := lo + (hi-lo)/2
		if lr.sent[mid].pn < minLow {
			lo = mid + 1
		} else {
			hi = mid
		}
	}

	// Walk sent packets (ascending) against af.ranges (descending -> iterate from end).
	for i := lo; i < len(lr.sent) && rIdx >= 0; {
		p := lr.sent[i]
		if p == nil || p.acked || p.lost {
			i++
			continue
		}
		r := af.ranges[rIdx]
		if p.pn < r.low {
			i++
			continue
		}
		if p.pn > r.high {
			rIdx--
			continue
		}

		// p.pn is inside [r.low, r.high] -> newly acknowledged!
		p.acked = true
		if lr.unackedCount > 0 {
			lr.unackedCount--
		}
		newlyAckedAny = true
		if p.ackEliciting {
			newlyAckedAckEliciting = true
		}
		if p.inFlight {
			lr.bytesInFlight -= p.size
			if lr.bytesInFlight < 0 {
				lr.bytesInFlight = 0
			}
			ackedBytes += p.size
			lr.delivered += uint64(p.size)
			lr.deliveredTime = now
			if p.deliveredAtSend >= maxDeliveredAtSend {
				maxDeliveredAtSend = p.deliveredAtSend
				ratePkt = p
			}
		}
		if p.pn == af.largestAcked {
			largestNewlyAckedFound = true
			largestNewlyAckedSent = p.sentTime
		} else if !largestNewlyAckedFound && p.sentTime.After(largestNewlyAckedSent) {
			largestNewlyAckedSent = p.sentTime
		}

		for j := 0; j < p.frameCount; j++ {
			ref := p.frameAt(j)
			if ref.uf != nil {
				if ref.ch != nil {
					ackedList = append(ackedList, ackedSegment{ch: ref.ch, uf: ref.uf})
				}
				relList = append(relList, ref.uf)
			}
		}
		// Clear frame refs now so recycle doesn't double-release.
		for j := 0; j < p.frameCount && j < len(p.inlineFrames); j++ {
			p.inlineFrames[j] = sentFrameRef{}
		}
		for j := range p.extraFrames {
			p.extraFrames[j] = sentFrameRef{}
		}
		p.frameCount = 0
		i++
	}

	if !newlyAckedAny {
		lr.mu.Unlock()
		return false
	}

	if !lr.hasLargestAcked || af.largestAcked > lr.largestAcked {
		lr.largestAcked = af.largestAcked
		lr.hasLargestAcked = true
		lr.largestAckedAtomic.Store(af.largestAcked)
		lr.hasAckedAtomic.Store(true)
	}

	if lr.appLimitedUntil > 0 && lr.delivered >= lr.appLimitedUntil {
		lr.appLimitedUntil = 0
	}

	// RFC 9002 Section 5.1: Update RTT only if largestAcked was newly acknowledged
	// and at least one newly acknowledged packet was ack-eliciting.
	var latestRTT time.Duration
	if largestNewlyAckedFound && newlyAckedAckEliciting {
		latestRTT = now.Sub(largestNewlyAckedSent)
		var ackDelay time.Duration
		if maxUs := uint64(maxAckDelayCap / time.Microsecond); af.ackDelayUs >= maxUs {
			ackDelay = maxAckDelayCap
		} else {
			ackDelay = time.Duration(af.ackDelayUs) * time.Microsecond
		}
		lr.rtt.update(latestRTT, ackDelay)
		lr.srttNs.Store(int64(lr.rtt.smoothedRTT))
	}

	lr.ptoCount = 0

	// Compute BBR delivery rate sample (using scratch under lr.mu to avoid heap escape).
	lr.rsScratch = rateSample{
		ackedBytes:    ackedBytes,
		priorInFlight: priorInFlight,
		rtt:           latestRTT,
	}
	if ratePkt != nil {
		lr.rsScratch.isAppLimited = ratePkt.isAppLimitedAtSend
		sendElapsed := ratePkt.sentTime.Sub(ratePkt.firstSentAtSend)
		ackElapsed := now.Sub(ratePkt.deliveredTimeAtSend)
		interval := ackElapsed
		if sendElapsed > interval {
			interval = sendElapsed
		}
		deliv := lr.delivered - ratePkt.deliveredAtSend
		if interval > 0 && deliv > 0 {
			r := float64(deliv) / interval.Seconds()
			if r >= float64(1<<50) {
				lr.rsScratch.deliveryRate = 1 << 50
			} else {
				lr.rsScratch.deliveryRate = uint64(r)
			}
		}
	}

	// Detect lost packets (RFC 9002 packet threshold = 3 + time threshold = 9/8 RTT)
	lostBytes, largestLostSent, persistent, fastRetx, gu, relLost := lr.detectLostPacketsLocked(now)
	giveUp = append(giveUp, gu...)
	relList = append(relList, relLost...)
	lr.rsScratch.lostBytes = lostBytes
	if fastRetx > 0 {
		lr.fastRetransmits.Add(uint64(fastRetx))
		wakeWriter = true
	}

	lr.compactSentLocked()

	if lr.cc != nil {
		if ackedBytes > 0 {
			lr.cc.OnAck(now, &lr.rtt, ackedBytes, largestNewlyAckedSent, &lr.rsScratch, lr.bytesInFlight)
			wakeWriter = true
		}
		if lostBytes > 0 {
			if persistent {
				lr.cc.OnPersistentCongestion(now)
			} else {
				lr.cc.OnCongestionEvent(now, lostBytes, largestLostSent)
			}
		}
		lr.cwndAtomic.Store(int64(lr.cc.CongestionWindow()))
	}

	lr.updateTimerLocked()
	lr.mu.Unlock()

	// Process channel ACK callbacks & buffer releases strictly outside lr.mu!
	for _, seg := range ackedList {
		seg.ch.onFrameAcked(seg.uf)
	}
	for _, uf := range relList {
		uf.release()
	}
	for _, ch := range giveUp {
		go ch.localClose()
	}
	if wakeWriter && lr.session.writer != nil {
		lr.session.writer.wake()
	}
	return false
}

func (lr *lossRecovery) detectLostPacketsLocked(now time.Time) (
	lostBytes int,
	largestLostSent time.Time,
	persistent bool,
	requeued int,
	giveUp []*Channel,
	toRelease []*unackedFrame,
) {
	if !lr.hasLargestAcked {
		lr.lossTime = time.Time{}
		return
	}

	lossDelay := lr.rtt.lossDelay()
	lostSendTime := now.Add(-lossDelay)
	lr.lossTime = time.Time{}

	var firstLostSent time.Time
	maxRetx := lr.session.config.MaxRetransmit

	for i := lr.sentHead; i < len(lr.sent); i++ {
		p := lr.sent[i]
		if p == nil || p.acked || p.lost {
			continue
		}
		if p.pn >= lr.largestAcked {
			break
		}

		// RFC 9002 Section 6.1: Packet threshold (3) OR Time threshold (9/8 RTT).
		byTime := !p.sentTime.After(lostSendTime)
		byPacket := lr.largestAcked >= p.pn+kPacketThreshold
		if !byTime && !byPacket {
			t := p.sentTime.Add(lossDelay)
			if lr.lossTime.IsZero() || t.Before(lr.lossTime) {
				lr.lossTime = t
			}
			continue
		}

		p.lost = true
		if lr.unackedCount > 0 {
			lr.unackedCount--
		}
		if p.inFlight {
			lr.bytesInFlight -= p.size
			if lr.bytesInFlight < 0 {
				lr.bytesInFlight = 0
			}
			lostBytes += p.size
			if firstLostSent.IsZero() {
				firstLostSent = p.sentTime
			}
			largestLostSent = p.sentTime
		}

		for j := 0; j < p.frameCount; j++ {
			ref := p.framePtr(j)
			nReq, gu := lr.enqueueRefRetransmitLocked(ref, false, maxRetx)
			requeued += nReq
			if gu != nil {
				giveUp = append(giveUp, gu)
			}
			if ref.uf != nil {
				toRelease = append(toRelease, ref.uf)
			}
		}
		for j := 0; j < p.frameCount && j < len(p.inlineFrames); j++ {
			p.inlineFrames[j] = sentFrameRef{}
		}
		for j := range p.extraFrames {
			p.extraFrames[j] = sentFrameRef{}
		}
		p.frameCount = 0
	}

	// RFC 9002 Section 7.6.2: Persistent congestion if lost packets span >= 3 * PTO.
	if !firstLostSent.IsZero() && largestLostSent.Sub(firstLostSent) >= 3*lr.rtt.pto() {
		persistent = true
	}
	return
}

func (lr *lossRecovery) appendRetransmitLocked(e retransmitEntry) {
	lr.retransmitQ = append(lr.retransmitQ, e)
	lr.retransmitLen.Store(int32(len(lr.retransmitQ) - lr.retransmitHead))
}

func (lr *lossRecovery) enqueueRefRetransmitLocked(ref *sentFrameRef, isPTO bool, maxRetx int) (int, *Channel) {
	switch ref.kind {
	case sentFrameData, sentFrameFin:
		uf := ref.uf
		if uf == nil || uf.acked.Load() || uf.cancelled.Load() {
			return 0, nil
		}
		if maxRetx > 0 && int(uf.retransmits.Add(1)) > maxRetx {
			uf.cancelled.Store(true)
			return 0, ref.ch
		}
		uf.retain()
		flag := FLG_DATA
		if ref.kind == sentFrameFin {
			flag = FLG_FIN
		}
		wf := writeFrame{
			flag:   flag,
			chID:   ref.ch.id,
			pBuf:   uf.pBuf,
			length: uf.length,
			offset: uf.offset,
			meta:   uf,
			ch:     ref.ch,
		}
		lr.appendRetransmitLocked(retransmitEntry{frame: wf, isPTO: isPTO})
		return 1, nil

	case sentFrameRst, sentFrameNewSID, sentFrameRetireSID:
		nextRetx := int(ref.retxCount) + 1
		if maxRetx > 0 && nextRetx > maxRetx {
			return 0, nil
		}
		var nextU8 uint8
		if nextRetx > 255 {
			nextU8 = 255
		} else {
			nextU8 = uint8(nextRetx)
		}
		ref.retxCount = nextU8
		switch ref.kind {
		case sentFrameRst:
			lr.appendRetransmitLocked(retransmitEntry{
				frame: writeFrame{flag: FLG_RST, chID: ref.chID, retxCount: nextU8},
				isPTO: isPTO,
			})
		case sentFrameNewSID:
			lr.appendRetransmitLocked(retransmitEntry{
				frame: writeFrame{flag: FLG_NEW_SID, seq: ref.seq, sid: ref.sid, retirePrior: ref.retirePrior, retxCount: nextU8},
				isPTO: isPTO,
			})
		case sentFrameRetireSID:
			lr.appendRetransmitLocked(retransmitEntry{
				frame: writeFrame{flag: FLG_RETIRE_SID, seq: ref.seq, retxCount: nextU8},
				isPTO: isPTO,
			})
		}
		return 1, nil
	}
	return 0, nil
}

func (lr *lossRecovery) compactSentLocked() {
	for lr.sentHead < len(lr.sent) {
		p := lr.sent[lr.sentHead]
		if p == nil || p.acked || p.lost {
			if p != nil {
				p.clearFramesAndRecycle()
				lr.sent[lr.sentHead] = nil
			}
			lr.sentHead++
		} else {
			break
		}
	}
	if lr.sentHead == len(lr.sent) {
		if cap(lr.sent) > maxRetainedSent {
			lr.sent = nil
		} else {
			lr.sent = lr.sent[:0]
		}
		lr.sentHead = 0
	} else if lr.sentHead >= 64 && lr.sentHead*2 >= cap(lr.sent) {
		n := copy(lr.sent, lr.sent[lr.sentHead:])
		for i := n; i < len(lr.sent); i++ {
			lr.sent[i] = nil
		}
		lr.sent = lr.sent[:n]
		lr.sentHead = 0
	}
}

func (lr *lossRecovery) hasUnackedLocked() bool {
	return lr.unackedCount > 0
}

func (lr *lossRecovery) updateTimerLocked() {
	var next time.Time
	if !lr.lossTime.IsZero() {
		next = lr.lossTime
	} else if lr.unackedCount > 0 {
		shift := lr.ptoCount
		if shift > 6 {
			shift = 6
		}
		pto := lr.rtt.pto() << shift
		next = lr.lastAckElicitingSent.Add(pto)
	}

	lr.deadline = next
	if next.IsZero() {
		return
	}
	// Lazy hysteresis: wake recoveryLoop ONLY when timer is currently unarmed or
	// the new deadline is strictly sooner than what recoveryLoop armed (e.g., lossTime).
	// Advancing PTO forward on every sent packet does not wake recoveryLoop.
	if lr.armedDeadline.IsZero() || next.Before(lr.armedDeadline) {
		select {
		case lr.timerReset <- struct{}{}:
		default:
		}
	}
}

// onTimeout handles RFC 9002 loss-time expiration and PTO probe firing.
func (lr *lossRecovery) onTimeout(now time.Time) {
	var giveUp []*Channel
	var toRelease []*unackedFrame
	wakeWriter := false

	lr.mu.Lock()
	if lr.closed || lr.session.suspended.Load() {
		lr.mu.Unlock()
		return
	}

	if !lr.lossTime.IsZero() && !now.Before(lr.lossTime) {
		lostBytes, largestLostSent, persistent, req, gu, rel := lr.detectLostPacketsLocked(now)
		giveUp = append(giveUp, gu...)
		toRelease = append(toRelease, rel...)
		if req > 0 {
			wakeWriter = true
		}
		lr.compactSentLocked()
		if lr.cc != nil && lostBytes > 0 {
			if persistent {
				lr.cc.OnPersistentCongestion(now)
			} else {
				lr.cc.OnCongestionEvent(now, lostBytes, largestLostSent)
			}
			lr.cwndAtomic.Store(int64(lr.cc.CongestionWindow()))
		}
		lr.updateTimerLocked()
		lr.mu.Unlock()
	} else if lr.hasUnackedLocked() {
		// PTO expired: prune any sent packets whose frames are all acked/cancelled/exhausted,
		// then send up to 2 deduplicated probe packets (bypassing CWND per RFC 9002 Section 6.2.4).
		lr.ptoCount++
		lr.ptoProbes.Add(1)
		maxRetx := lr.session.config.MaxRetransmit
		probed := 0
		var probedUFs [8]*unackedFrame
		probedUFCount := 0
		var probedCtrls [8]ctrlDedupKey
		probedCtrlCount := 0
		hasActiveData := false

		for i := lr.sentHead; i < len(lr.sent); i++ {
			p := lr.sent[i]
			if p == nil || p.acked || p.lost {
				continue
			}

			// Check if packet only held DATA/FIN/control frames that are now all acked/cancelled/exhausted.
			if p.frameCount > 0 {
				anyLive := false
				for j := 0; j < p.frameCount; j++ {
					ref := p.frameAt(j)
					if ref.uf == nil {
						if maxRetx <= 0 || (int(ref.retxCount) < maxRetx && int(lr.ptoCount) <= maxRetx) {
							anyLive = true
						}
					} else if !ref.uf.acked.Load() && !ref.uf.cancelled.Load() {
						anyLive = true
					}
				}
				if !anyLive {
					p.lost = true
					if lr.unackedCount > 0 {
						lr.unackedCount--
					}
					if p.inFlight {
						lr.bytesInFlight -= p.size
						if lr.bytesInFlight < 0 {
							lr.bytesInFlight = 0
						}
					}
					for j := 0; j < p.frameCount; j++ {
						if uf := p.frameAt(j).uf; uf != nil {
							toRelease = append(toRelease, uf)
						}
					}
					for j := 0; j < p.frameCount && j < len(p.inlineFrames); j++ {
						p.inlineFrames[j] = sentFrameRef{}
					}
					for j := range p.extraFrames {
						p.extraFrames[j] = sentFrameRef{}
					}
					p.frameCount = 0
					continue
				}
				hasActiveData = true
			}

			if probed >= 2 {
				continue
			}

			pktProbed := false
			for j := 0; j < p.frameCount; j++ {
				ref := p.framePtr(j)
				if ref.uf != nil {
					dup := false
					for k := 0; k < probedUFCount; k++ {
						if probedUFs[k] == ref.uf {
							dup = true
							break
						}
					}
					if dup {
						continue
					}
				} else {
					ck := ctrlDedupKey{kind: ref.kind, chID: ref.chID, seq: ref.seq}
					dup := false
					for k := 0; k < probedCtrlCount; k++ {
						if probedCtrls[k] == ck {
							dup = true
							break
						}
					}
					if dup {
						continue
					}
				}
				nReq, gu := lr.enqueueRefRetransmitLocked(ref, true, maxRetx)
				if nReq > 0 {
					pktProbed = true
					if ref.uf != nil {
						if probedUFCount < len(probedUFs) {
							probedUFs[probedUFCount] = ref.uf
							probedUFCount++
						}
					} else if probedCtrlCount < len(probedCtrls) {
						probedCtrls[probedCtrlCount] = ctrlDedupKey{kind: ref.kind, chID: ref.chID, seq: ref.seq}
						probedCtrlCount++
					}
				}
				if gu != nil {
					giveUp = append(giveUp, gu)
				}
			}
			if pktProbed {
				probed++
			}
		}

		lr.compactSentLocked()

		if probed == 0 && lr.hasUnackedLocked() {
			if !hasActiveData && maxRetx > 0 && int(lr.ptoCount) > maxRetx {
				// Retire stale control-only sent packets if peer is unreachable.
				for i := lr.sentHead; i < len(lr.sent); i++ {
					if p := lr.sent[i]; p != nil && !p.acked && !p.lost && p.frameCount == 0 {
						p.lost = true
						if lr.unackedCount > 0 {
							lr.unackedCount--
						}
						if p.inFlight {
							lr.bytesInFlight -= p.size
							if lr.bytesInFlight < 0 {
								lr.bytesInFlight = 0
							}
						}
					}
				}
				lr.compactSentLocked()
			} else if lr.hasUnackedLocked() {
				// Fallback PING probe so peer replies with ACK.
				seq := lr.session.pingSeq.Add(1)
				lr.appendRetransmitLocked(retransmitEntry{
					frame: writeFrame{flag: FLG_PING, chID: seq},
					isPTO: true,
				})
				wakeWriter = true
			}
		} else if probed > 0 {
			wakeWriter = true
		}

		lr.lastAckElicitingSent = now
		lr.updateTimerLocked()
		lr.mu.Unlock()
	} else {
		lr.deadline = time.Time{}
		lr.mu.Unlock()
	}

	for _, uf := range toRelease {
		uf.release()
	}
	for _, ch := range giveUp {
		go ch.localClose()
	}
	if wakeWriter && lr.session.writer != nil {
		lr.session.writer.wake()
	}
}

// enqueueRetransmit queues explicit frames (e.g. on session resumption) into the high-priority retransmit queue.
func (lr *lossRecovery) enqueueRetransmit(wf writeFrame, isPTO bool) bool {
	lr.mu.Lock()
	if lr.closed {
		lr.mu.Unlock()
		return false
	}
	lr.appendRetransmitLocked(retransmitEntry{frame: wf, isPTO: isPTO})
	lr.mu.Unlock()
	if lr.session.writer != nil {
		lr.session.writer.wake()
	}
	return true
}

func (lr *lossRecovery) hasPendingRetransmit() (hasAny bool, hasPTO bool) {
	if lr.retransmitLen.Load() == 0 {
		return false, false
	}
	lr.mu.Lock()
	if lr.retransmitHead < len(lr.retransmitQ) {
		hasAny = true
		hasPTO = lr.retransmitQ[lr.retransmitHead].isPTO
	}
	lr.mu.Unlock()
	return
}

func (lr *lossRecovery) popRetransmitLocked(allowNonPTO bool, skipped *[8]*unackedFrame, nSkipped *int) (writeFrame, bool, bool) {
	for lr.retransmitHead < len(lr.retransmitQ) {
		e := lr.retransmitQ[lr.retransmitHead]
		if !e.isPTO && !allowNonPTO {
			return writeFrame{}, false, false
		}
		lr.retransmitQ[lr.retransmitHead] = retransmitEntry{}
		lr.retransmitHead++
		if lr.retransmitHead == len(lr.retransmitQ) {
			if cap(lr.retransmitQ) > 256 {
				lr.retransmitQ = nil
			} else {
				lr.retransmitQ = lr.retransmitQ[:0]
			}
			lr.retransmitHead = 0
		} else if lr.retransmitHead >= 64 && lr.retransmitHead*2 >= cap(lr.retransmitQ) {
			n := copy(lr.retransmitQ, lr.retransmitQ[lr.retransmitHead:])
			for i := n; i < len(lr.retransmitQ); i++ {
				lr.retransmitQ[i] = retransmitEntry{}
			}
			lr.retransmitQ = lr.retransmitQ[:n]
			lr.retransmitHead = 0
		}
		lr.retransmitLen.Store(int32(len(lr.retransmitQ) - lr.retransmitHead))
		// Skip frames that were already ACKed or cancelled while waiting in retransmitQ.
		if uf, ok := e.frame.meta.(*unackedFrame); ok {
			if uf.acked.Load() || uf.cancelled.Load() {
				if *nSkipped < len(skipped) {
					skipped[*nSkipped] = uf
					*nSkipped++
				} else {
					lr.mu.Unlock()
					uf.release()
					lr.mu.Lock()
				}
				continue
			}
		}
		return e.frame, e.isPTO, true
	}
	lr.retransmitLen.Store(0)
	return writeFrame{}, false, false
}

func (lr *lossRecovery) popRetransmit(allowNonPTO bool) (writeFrame, bool, bool) {
	if lr.retransmitLen.Load() == 0 {
		return writeFrame{}, false, false
	}
	var skipped [8]*unackedFrame
	nSkipped := 0
	lr.mu.Lock()
	wf, isPTO, ok := lr.popRetransmitLocked(allowNonPTO, &skipped, &nSkipped)
	lr.mu.Unlock()
	for i := 0; i < nSkipped; i++ {
		skipped[i].release()
	}
	return wf, isPTO, ok
}

// onResume resets PTO backoff and congestion control state (RFC 9000 Section 9.4)
// and schedules retransmission on the new transport path.
func (lr *lossRecovery) onResume() {
	lr.mu.Lock()
	if lr.closed {
		lr.mu.Unlock()
		return
	}
	lr.ptoCount = 0
	lr.lossTime = time.Time{}
	lr.lastAckElicitingSent = time.Now()
	if lr.cc != nil {
		lr.cc = newCongestionController(lr.session.config.CongestionControl, lr.session.config.Reliability, lr.mss)
		if lr.cc != nil {
			lr.cwndAtomic.Store(int64(lr.cc.CongestionWindow()))
		}
	}
	if lr.pacer != nil {
		lr.pacer = newPacketPacer(lr.mss)
	}
	lr.updateTimerLocked()
	lr.mu.Unlock()
}

// runLoop drives the exact dynamic loss/PTO timer with lazy hysteresis (0 polling when idle).
func (lr *lossRecovery) runLoop() {
	var timer *time.Timer
	var timerCh <-chan time.Time
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	for {
		lr.mu.Lock()
		dl := lr.deadline
		closed := lr.closed
		lr.armedDeadline = dl
		lr.mu.Unlock()
		if closed {
			return
		}

		if dl.IsZero() {
			if timer != nil {
				timer.Stop()
			}
			timerCh = nil
		} else {
			wait := time.Until(dl)
			if wait < 0 {
				wait = 0
			}
			if timer == nil {
				timer = time.NewTimer(wait)
			} else {
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(wait)
			}
			timerCh = timer.C
		}

		select {
		case <-lr.session.die:
			return
		case <-lr.timerReset:
		case now := <-timerCh:
			lr.mu.Lock()
			curDL := lr.deadline
			closed := lr.closed
			lr.armedDeadline = time.Time{}
			lr.mu.Unlock()
			if closed {
				return
			}
			if curDL.IsZero() || now.Before(curDL) {
				// Deadline moved later (or cleared) while we slept — re-arm lazily.
				continue
			}
			lr.onTimeout(now)
		}
	}
}

func (lr *lossRecovery) close() {
	var toRelease []*unackedFrame
	lr.mu.Lock()
	lr.closed = true
	for i := lr.sentHead; i < len(lr.sent); i++ {
		if p := lr.sent[i]; p != nil {
			for j := 0; j < p.frameCount; j++ {
				if uf := p.frameAt(j).uf; uf != nil {
					toRelease = append(toRelease, uf)
				}
			}
			p.clearFramesAndRecycle()
			lr.sent[i] = nil
		}
	}
	lr.sent = nil
	lr.sentHead = 0
	lr.unackedCount = 0
	lr.retransmitLen.Store(0)
	for i := lr.retransmitHead; i < len(lr.retransmitQ); i++ {
		if uf, ok := lr.retransmitQ[i].frame.meta.(*unackedFrame); ok && uf != nil {
			toRelease = append(toRelease, uf)
		}
		lr.retransmitQ[i] = retransmitEntry{}
	}
	lr.retransmitQ = nil
	lr.retransmitHead = 0
	lr.mu.Unlock()

	for _, uf := range toRelease {
		uf.release()
	}
}
