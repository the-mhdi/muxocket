package muxocket

import (
	"math"
	"time"
)

// CongestionAlgorithm selects the RFC 9002 congestion controller.
type CongestionAlgorithm uint8

const (
	// CongestionDefault enables CUBIC when Reliability is true and disables CC otherwise.
	CongestionDefault CongestionAlgorithm = 0
	// CongestionNone disables congestion control and packet pacing.
	CongestionNone CongestionAlgorithm = 1
	// CongestionCUBIC enables RFC 9438 / RFC 9002 CUBIC with packet pacing.
	CongestionCUBIC CongestionAlgorithm = 2
	// CongestionBBR enables BBR (Bottleneck Bandwidth and Round-trip propagation time) with pacing.
	CongestionBBR CongestionAlgorithm = 3
)

func (a CongestionAlgorithm) String() string {
	switch a {
	case CongestionNone:
		return "None"
	case CongestionCUBIC:
		return "CUBIC"
	case CongestionBBR:
		return "BBR"
	default:
		return "Default"
	}
}

const (
	maxCongestionWindow = 256 * 1024 * 1024 // 256 MiB ceiling
	cubicBeta           = 0.7
	cubicC              = 0.4
	bbrHighGain         = 2.8853900817779268 // 2 / ln(2)
	bbrDrainGain        = 1.0 / bbrHighGain
	bbrBWWindowRounds   = 10
	bbrMinRTTExpiry     = 10 * time.Second
	bbrProbeRTTDuration = 200 * time.Millisecond
)

// rateSample holds delivery-rate measurements produced by lossRecovery for BBR.
type rateSample struct {
	deliveryRate uint64 // bytes/sec
	ackedBytes   int
	lostBytes    int
	priorInFlight int
	isAppLimited bool
	rtt          time.Duration
}

type congestionController interface {
	CanSend(bytesInFlight int) bool
	CongestionWindow() int
	PacingRate(rtt *rttStats) uint64 // bytes/sec; 0 = unlimited
	OnPacketSent(sentTime time.Time, bytesInFlight, bytes int, isRetransmit bool)
	OnAck(now time.Time, rtt *rttStats, ackedBytes int, largestAckedSentTime time.Time, rs *rateSample, bytesInFlight int)
	OnCongestionEvent(now time.Time, lostBytes int, largestLostSentTime time.Time)
	OnPersistentCongestion(now time.Time)
	SetMaxDatagramSize(mss int)
}

func newCongestionController(alg CongestionAlgorithm, reliable bool, mss int) congestionController {
	if mss < 1200 {
		mss = 1200
	}
	if alg == CongestionDefault {
		if reliable {
			alg = CongestionCUBIC
		} else {
			alg = CongestionNone
		}
	}
	switch alg {
	case CongestionCUBIC:
		return newCubicCC(mss)
	case CongestionBBR:
		return newBBRCC(mss)
	default:
		return nil
	}
}

// ============================================================================
// CUBIC CONGESTION CONTROLLER (RFC 9438 + RFC 9002)
// ============================================================================

type cubicCC struct {
	mss               int
	initialWindow     int
	minWindow         int
	cwnd              int
	ssthresh          int
	recoveryStartTime time.Time

	epochStart  time.Time
	originPoint float64 // W_max in MSS units
	lastMaxCWND float64 // for fast convergence (RFC 9438 Section 4.7)
	k           float64 // time to reach originPoint (seconds)
	ackCount    float64 // fractional byte accumulator
}

func newCubicCC(mss int) *cubicCC {
	initWin := 10 * mss
	if initWin < 14720 {
		initWin = 14720
	}
	minWin := 2 * mss
	if minWin < 2400 {
		minWin = 2400
	}
	return &cubicCC{
		mss:           mss,
		initialWindow: initWin,
		minWindow:     minWin,
		cwnd:          initWin,
		ssthresh:      maxCongestionWindow,
	}
}

func (c *cubicCC) SetMaxDatagramSize(mss int) {
	if mss < 1200 {
		mss = 1200
	}
	c.mss = mss
	c.minWindow = 2 * mss
	if c.cwnd < c.minWindow {
		c.cwnd = c.minWindow
	}
}

func (c *cubicCC) CanSend(bytesInFlight int) bool {
	return bytesInFlight == 0 || bytesInFlight < c.cwnd
}

func (c *cubicCC) CongestionWindow() int {
	return c.cwnd
}

func (c *cubicCC) PacingRate(rtt *rttStats) uint64 {
	if rtt == nil || !rtt.hasSample {
		// Conservative startup rate until first RTT sample arrives.
		return uint64(float64(c.cwnd) * 2.0 / rttInitialDefault.Seconds())
	}
	srtt := rtt.smoothedRTT
	if srtt < 200*time.Microsecond {
		// Sub-200us loopback/IPC: pacing granularity would only burn CPU.
		return 0
	}
	gain := 1.25
	if c.cwnd < c.ssthresh {
		gain = 2.0
	}
	rate := float64(c.cwnd) * gain / srtt.Seconds()
	if rate > float64(1<<50) {
		return 0
	}
	return uint64(rate)
}

func (c *cubicCC) OnPacketSent(_ time.Time, _, _ int, _ bool) {}

func (c *cubicCC) OnAck(now time.Time, rtt *rttStats, ackedBytes int, largestAckedSentTime time.Time, rs *rateSample, _ int) {
	if ackedBytes <= 0 {
		return
	}
	// Do not grow cwnd for packets sent before entering current recovery epoch.
	if !c.recoveryStartTime.IsZero() && !largestAckedSentTime.After(c.recoveryStartTime) {
		return
	}
	// App-limited safeguard: don't grow cwnd unboundedly when idle.
	if rs != nil && rs.isAppLimited && c.cwnd >= c.initialWindow*2 && rs.priorInFlight*2 < c.cwnd {
		return
	}

	// Slow Start
	if c.cwnd < c.ssthresh {
		c.cwnd += ackedBytes
		if c.cwnd > maxCongestionWindow {
			c.cwnd = maxCongestionWindow
		}
		return
	}

	// Congestion Avoidance (RFC 9438 Section 4.2 & 4.3)
	mssF := float64(c.mss)
	cwndPkts := float64(c.cwnd) / mssF
	if c.epochStart.IsZero() {
		c.epochStart = now
		if cwndPkts < c.originPoint {
			c.k = math.Cbrt((c.originPoint - cwndPkts) / cubicC)
		} else {
			c.k = 0
			c.originPoint = cwndPkts
		}
	}

	t := now.Sub(c.epochStart).Seconds()
	rttSec := 0.01
	if rtt != nil && rtt.smoothedRTT > 0 {
		rttSec = rtt.smoothedRTT.Seconds()
		if rttSec < 0.0001 {
			rttSec = 0.0001
		}
	}

	dt := (t + rttSec) - c.k
	wCubic := cubicC*dt*dt*dt + c.originPoint

	// TCP-friendly region estimate (RFC 9438 Eq. 4)
	wEst := c.originPoint*cubicBeta + (3.0*(1.0-cubicBeta)/(1.0+cubicBeta))*(t/rttSec)

	target := wCubic
	if wEst > target {
		target = wEst
	}
	if target > cwndPkts {
		deltaPkts := (target - cwndPkts) / cwndPkts
		incBytes := deltaPkts * float64(ackedBytes)
		c.ackCount += incBytes
	} else {
		// Gentle minimum linear increment (0.01 MSS per cwnd)
		c.ackCount += float64(ackedBytes) * 0.01 * mssF / float64(c.cwnd)
	}

	if c.ackCount >= 1.0 {
		add := int(c.ackCount)
		c.ackCount -= float64(add)
		c.cwnd += add
		if c.cwnd > maxCongestionWindow {
			c.cwnd = maxCongestionWindow
		}
	}
}

func (c *cubicCC) OnCongestionEvent(now time.Time, lostBytes int, largestLostSentTime time.Time) {
	if lostBytes <= 0 {
		return
	}
	// RFC 9002 Section 7.3.2: react at most once per RTT/recovery epoch.
	if !c.recoveryStartTime.IsZero() && !largestLostSentTime.After(c.recoveryStartTime) {
		return
	}
	c.recoveryStartTime = now
	c.epochStart = time.Time{}
	c.ackCount = 0

	wMax := float64(c.cwnd) / float64(c.mss)
	// Fast convergence (RFC 9438 Section 4.7)
	if wMax < c.lastMaxCWND {
		c.lastMaxCWND = wMax
		c.originPoint = wMax * (1.0 + cubicBeta) / 2.0
	} else {
		c.lastMaxCWND = wMax
		c.originPoint = wMax
	}

	c.ssthresh = int(float64(c.cwnd) * cubicBeta)
	if c.ssthresh < c.minWindow {
		c.ssthresh = c.minWindow
	}
	c.cwnd = c.ssthresh
}

func (c *cubicCC) OnPersistentCongestion(now time.Time) {
	c.cwnd = c.minWindow
	c.ssthresh = c.minWindow
	c.recoveryStartTime = now
	c.epochStart = time.Time{}
	c.originPoint = float64(c.minWindow) / float64(c.mss)
}

// ============================================================================
// BBR CONGESTION CONTROLLER (Startup / Drain / ProbeBW / ProbeRTT)
// ============================================================================

type bbrMode uint8

const (
	bbrStartup bbrMode = iota
	bbrDrain
	bbrProbeBW
	bbrProbeRTT
)

var bbrProbeBWGains = [8]float64{1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0}

// bwSample / windowedMaxFilter implements Kathleen Nichols' O(1) 3-slot max filter
// used in Linux TCP BBR & QUIC BBR (0 allocations).
type bwSample struct {
	round uint64
	bw    uint64
}

type windowedMaxFilter struct {
	win uint64
	s   [3]bwSample
}

func (f *windowedMaxFilter) best() uint64 { return f.s[0].bw }

func (f *windowedMaxFilter) reset(bw, round uint64) {
	v := bwSample{round: round, bw: bw}
	f.s[0], f.s[1], f.s[2] = v, v, v
}

func (f *windowedMaxFilter) update(bw, round uint64) {
	val := bwSample{round: round, bw: bw}
	if f.s[0].bw == 0 || bw >= f.s[0].bw || round-f.s[2].round > f.win {
		f.reset(bw, round)
		return
	}
	if bw >= f.s[1].bw {
		f.s[2] = val
		f.s[1] = val
	} else if bw >= f.s[2].bw {
		f.s[2] = val
	}
	if round-f.s[0].round > f.win {
		f.s[0] = f.s[1]
		f.s[1] = f.s[2]
		f.s[2] = val
		if round-f.s[0].round > f.win {
			f.s[0] = f.s[1]
			f.s[1] = f.s[2]
			f.s[2] = val
		}
		return
	}
	if f.s[1].bw == f.s[0].bw && round-f.s[1].round > f.win/4 {
		f.s[2] = val
		f.s[1] = val
		return
	}
	if f.s[2].bw == f.s[1].bw && round-f.s[2].round > f.win/2 {
		f.s[2] = val
	}
}

type bbrCC struct {
	mss           int
	initialWindow int
	minWindow     int
	cwnd          int

	mode       bbrMode
	pacingGain float64
	cwndGain   float64

	bwFilter       windowedMaxFilter
	roundCount     uint64
	nextRoundDeliv uint64
	totalDelivered uint64

	// Full bandwidth detection for Startup -> Drain transition
	fullBWReached bool
	fullBW        uint64
	fullBWCount   int

	// Min-RTT tracking for ProbeRTT
	minRTT            time.Duration
	minRTTStamp       time.Time
	probeRTTDoneStamp time.Time
	probeRTTRoundDone bool
	priorCWND         int

	// ProbeBW 8-phase cycle
	cycleIdx   int
	cycleStamp time.Time

	// Loss conservation (gentle short-term conservation on heavy packet loss)
	inPacketConservation bool
	recoveryStamp        time.Time
}

func newBBRCC(mss int) *bbrCC {
	initWin := 10 * mss
	if initWin < 14720 {
		initWin = 14720
	}
	minWin := 4 * mss
	if minWin < 4800 {
		minWin = 4800
	}
	return &bbrCC{
		mss:           mss,
		initialWindow: initWin,
		minWindow:     minWin,
		cwnd:          initWin,
		mode:          bbrStartup,
		pacingGain:    bbrHighGain,
		cwndGain:      2.0,
		bwFilter:      windowedMaxFilter{win: bbrBWWindowRounds},
	}
}

func (b *bbrCC) SetMaxDatagramSize(mss int) {
	if mss < 1200 {
		mss = 1200
	}
	b.mss = mss
	b.minWindow = 4 * mss
	if b.cwnd < b.minWindow {
		b.cwnd = b.minWindow
	}
}

func (b *bbrCC) CanSend(bytesInFlight int) bool {
	return bytesInFlight == 0 || bytesInFlight < b.cwnd
}

func (b *bbrCC) CongestionWindow() int {
	return b.cwnd
}

func (b *bbrCC) PacingRate(rtt *rttStats) uint64 {
	bw := b.bwFilter.best()
	if bw == 0 {
		r := rttInitialDefault
		if rtt != nil && rtt.smoothedRTT > 0 {
			r = rtt.smoothedRTT
		}
		if r < 200*time.Microsecond {
			return 0
		}
		return uint64(float64(b.initialWindow) * b.pacingGain / r.Seconds())
	}
	// If minRTT is sub-200us and bandwidth is already huge (loopback), don't throttle on OS timer ticks.
	if b.minRTT > 0 && b.minRTT < 200*time.Microsecond && bw > 500*1024*1024 {
		return 0
	}
	rate := float64(bw) * b.pacingGain * 0.99 // 1% headroom per BBR spec
	if rate > float64(1<<50) {
		return 0
	}
	if rate < float64(b.mss)*4 {
		rate = float64(b.mss) * 4
	}
	return uint64(rate)
}

func (b *bbrCC) OnPacketSent(_ time.Time, _, _ int, _ bool) {}

func (b *bbrCC) targetCWND(gain float64) int {
	bw := b.bwFilter.best()
	if bw == 0 || b.minRTT <= 0 {
		return b.initialWindow
	}
	bdp := float64(bw) * b.minRTT.Seconds()
	w := int(bdp*gain) + 3*b.mss
	// In active sending modes (Startup/Drain/ProbeBW), keep at least initialWindow
	// (10*MSS) of ACK-aggregation headroom so ultra-low-RTT links do not starve
	// delayed/decimated ACKs or GSO bursts. ProbeRTT still clamps to minWindow (4*MSS).
	floor := b.minWindow
	if b.mode != bbrProbeRTT && floor < b.initialWindow {
		floor = b.initialWindow
	}
	if w < floor {
		w = floor
	}
	if w > maxCongestionWindow {
		w = maxCongestionWindow
	}
	return w
}

func (b *bbrCC) OnAck(now time.Time, rtt *rttStats, ackedBytes int, largestAckedSentTime time.Time, rs *rateSample, bytesInFlight int) {
	if ackedBytes <= 0 {
		return
	}
	b.totalDelivered += uint64(ackedBytes)

	// 1. Update round counter
	roundStart := false
	if b.totalDelivered >= b.nextRoundDeliv {
		b.nextRoundDeliv = b.totalDelivered + uint64(max(bytesInFlight, b.mss))
		b.roundCount++
		roundStart = true
	}

	// 2. Update windowed max-bandwidth filter
	if rs != nil && rs.deliveryRate > 0 {
		if !rs.isAppLimited || rs.deliveryRate >= b.bwFilter.best() {
			b.bwFilter.update(rs.deliveryRate, b.roundCount)
		}
	}

	// 3. Update min-RTT filter & check ProbeRTT expiry
	sampleRTT := time.Duration(0)
	if rs != nil && rs.rtt > 0 {
		sampleRTT = rs.rtt
	} else if rtt != nil && rtt.latestRTT > 0 {
		sampleRTT = rtt.latestRTT
	}

	minRTTExpired := !b.minRTTStamp.IsZero() && now.Sub(b.minRTTStamp) > bbrMinRTTExpiry
	if sampleRTT > 0 && (b.minRTT == 0 || sampleRTT <= b.minRTT || minRTTExpired) {
		b.minRTT = sampleRTT
		b.minRTTStamp = now
	}

	// 4. State machine transitions
	switch b.mode {
	case bbrStartup:
		if roundStart && (rs == nil || !rs.isAppLimited) {
			bw := b.bwFilter.best()
			if bw >= uint64(float64(b.fullBW)*1.25) {
				b.fullBW = bw
				b.fullBWCount = 0
			} else {
				b.fullBWCount++
				if b.fullBWCount >= 3 {
					b.fullBWReached = true
					b.mode = bbrDrain
					b.pacingGain = bbrDrainGain
					b.cwndGain = 2.0
				}
			}
		}

	case bbrDrain:
		bdp := b.targetCWND(1.0)
		if bytesInFlight <= bdp {
			b.enterProbeBW(now)
		}

	case bbrProbeBW:
		if b.minRTT > 0 && now.Sub(b.cycleStamp) > b.minRTT {
			// If probing up (1.25x) and we hit loss or inflight >= 1.25*BDP, advance cycle.
			b.cycleIdx = (b.cycleIdx + 1) % len(bbrProbeBWGains)
			b.cycleStamp = now
			b.pacingGain = bbrProbeBWGains[b.cycleIdx]
		}

	case bbrProbeRTT:
		if b.probeRTTDoneStamp.IsZero() {
			if bytesInFlight <= b.minWindow {
				b.probeRTTDoneStamp = now.Add(bbrProbeRTTDuration)
				b.probeRTTRoundDone = false
				b.nextRoundDeliv = b.totalDelivered + uint64(max(bytesInFlight, b.mss))
			}
		} else {
			if roundStart {
				b.probeRTTRoundDone = true
			}
			if b.probeRTTRoundDone && !now.Before(b.probeRTTDoneStamp) {
				b.minRTTStamp = now
				b.cwnd = max(b.cwnd, b.priorCWND)
				if b.fullBWReached {
					b.enterProbeBW(now)
				} else {
					b.mode = bbrStartup
					b.pacingGain = bbrHighGain
					b.cwndGain = 2.0
				}
			}
		}
	}

	if minRTTExpired && b.mode != bbrProbeRTT && b.minRTT > 0 {
		b.mode = bbrProbeRTT
		b.pacingGain = 1.0
		b.cwndGain = 1.0
		b.priorCWND = max(b.cwnd, b.targetCWND(b.cwndGain))
		b.probeRTTDoneStamp = time.Time{}
		b.probeRTTRoundDone = false
	}

	// 5. Update CWND
	if b.mode == bbrProbeRTT {
		if b.cwnd > b.minWindow {
			b.cwnd = b.minWindow
		}
		return
	}

	if b.inPacketConservation && largestAckedSentTime.After(b.recoveryStamp) {
		b.inPacketConservation = false
	}

	target := b.targetCWND(b.cwndGain)
	if b.inPacketConservation {
		b.cwnd = max(b.minWindow, min(target, bytesInFlight+ackedBytes))
		return
	}
	if b.fullBWReached {
		b.cwnd = min(b.cwnd+ackedBytes, target)
	} else if b.cwnd < target || b.totalDelivered < uint64(b.initialWindow) {
		b.cwnd += ackedBytes
	}
	if b.cwnd < b.minWindow {
		b.cwnd = b.minWindow
	}
	if b.cwnd > maxCongestionWindow {
		b.cwnd = maxCongestionWindow
	}
}

func (b *bbrCC) enterProbeBW(now time.Time) {
	b.mode = bbrProbeBW
	b.cycleIdx = 0
	b.cycleStamp = now
	b.pacingGain = bbrProbeBWGains[0]
	b.cwndGain = 2.0
}

func (b *bbrCC) OnCongestionEvent(now time.Time, lostBytes int, largestLostSentTime time.Time) {
	if lostBytes <= 0 {
		return
	}
	if !b.recoveryStamp.IsZero() && !largestLostSentTime.After(b.recoveryStamp) {
		return
	}
	b.recoveryStamp = now
	b.inPacketConservation = true
	// In ProbeBW high-gain phase (1.25x), immediately step to drain phase (0.75x) on loss.
	if b.mode == bbrProbeBW && b.cycleIdx == 0 {
		b.cycleIdx = 1
		b.cycleStamp = now
		b.pacingGain = bbrProbeBWGains[1]
	}
}

func (b *bbrCC) OnPersistentCongestion(now time.Time) {
	b.cwnd = b.minWindow
	b.recoveryStamp = now
	b.inPacketConservation = false
}

// ============================================================================
// RFC 9002 PACKET PACER (Token Bucket with Burst Allowance)
// ============================================================================

type packetPacer struct {
	mss       int
	maxBurst  float64
	budget    float64
	lastCheck time.Time
}

func newPacketPacer(mss int) *packetPacer {
	if mss < 1200 {
		mss = 1200
	}
	burst := float64(10 * mss)
	if burst < 16384 {
		burst = 16384
	}
	return &packetPacer{
		mss:      mss,
		maxBurst: burst,
		budget:   burst,
	}
}

func (p *packetPacer) refill(now time.Time, rate uint64) {
	if p.lastCheck.IsZero() {
		p.lastCheck = now
		p.budget = p.maxBurst
		return
	}
	dt := now.Sub(p.lastCheck)
	if dt <= 0 {
		return
	}
	p.lastCheck = now
	if rate == 0 {
		p.budget = p.maxBurst
		return
	}
	p.budget += dt.Seconds() * float64(rate)
	if p.budget > p.maxBurst {
		p.budget = p.maxBurst
	}
}

func (p *packetPacer) onPacketSent(now time.Time, bytes int, rate uint64) {
	p.refill(now, rate)
	if rate == 0 {
		return
	}
	p.budget -= float64(bytes)
	if p.budget < -p.maxBurst {
		p.budget = -p.maxBurst
	}
}

func (p *packetPacer) timeUntilSend(now time.Time, rate uint64) time.Duration {
	if rate == 0 {
		return 0
	}
	p.refill(now, rate)
	if p.budget > 0 {
		return 0
	}
	needBytes := -p.budget + float64(p.mss)
	waitSec := needBytes / float64(rate)
	d := time.Duration(waitSec * float64(time.Second))
	if d < 200*time.Microsecond {
		return 0
	}
	if d > 100*time.Millisecond {
		return 100 * time.Millisecond
	}
	return d
}
