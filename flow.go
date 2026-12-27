package muxocket

import (
	"io"
	"sync/atomic"
	"time"
)

const (
	DefaultInitialStreamWindow  uint32        = 1 * 1024 * 1024 // 1 MB per channel
	DefaultInitialSessionWindow uint32        = 4 * 1024 * 1024 // 4 MB per session
	DefaultWindowUpdateRatio    uint32        = 4               // Replenish at 1/4 window consumed
	minZeroWindowProbeInterval  time.Duration = 100 * time.Millisecond
)

type StreamFlow struct {
	channel         *Channel
	winNotify       chan struct{}
	totalDeducted   atomic.Uint64
	peerConsumed    atomic.Uint64
	totalRead       atomic.Uint64
	lastProbeRespNs atomic.Int64
	sendCredits     atomic.Int32
	consumed        atomic.Int32
	unflushed       atomic.Int32
	initialWindow   int32
	threshold       int32
	updPending      atomic.Bool
}

func (sf *StreamFlow) init(initialWindow int32, ch *Channel) {
	if initialWindow <= 0 {
		initialWindow = int32(DefaultInitialStreamWindow)
	}

	thresh := initialWindow / int32(DefaultWindowUpdateRatio)
	if thresh <= 0 {
		thresh = 1
	}

	sf.channel = ch
	sf.initialWindow = initialWindow
	sf.threshold = thresh
	sf.winNotify = make(chan struct{}, 1)
	sf.sendCredits.Store(initialWindow)
}

func (sf *StreamFlow) AcquireCredits(desired int32) (int32, error) {
	ch := sf.channel
	sess := ch.session
	var probeTimer *time.Timer
	var probeDelay time.Duration
	defer func() {
		if probeTimer != nil {
			probeTimer.Stop()
		}
	}()

	for {
		if ch.closed.Load() || ch.writeClosed.Load() || sess.isClosed() {
			return 0, io.ErrClosedPipe
		}

		cAvail := sf.sendCredits.Load()
		sAvail := int32(1 << 30)
		if sess.flow.enabled {
			sAvail = sess.flow.sendCredits.Load()
		}

		avail := cAvail
		if sAvail < avail {
			avail = sAvail
		}

		if avail <= 0 {
			if ch.closed.Load() || ch.writeClosed.Load() || sess.isClosed() {
				return 0, io.ErrClosedPipe
			}

			var probeCh <-chan time.Time
			if sess.config.Reliability {
				if probeDelay == 0 {
					probeDelay = sess.config.RetransmitTimeout * 2
					if probeDelay < 100*time.Millisecond {
						probeDelay = 100 * time.Millisecond
					}
				}
				if probeTimer == nil {
					probeTimer = time.NewTimer(probeDelay)
				} else {
					probeTimer.Reset(probeDelay)
				}
				probeCh = probeTimer.C
			}

			select {
			case <-sess.die:
				return 0, ErrSessionClosed
			case <-ch.closeChan:
				return 0, io.ErrClosedPipe
			case <-sf.winNotify:
				if probeTimer != nil {
					probeTimer.Stop()
				}
				probeDelay = 0
				continue
			case <-probeCh:
				// Zero-window probe: prompts peer to re-emit cumulative FLG_UPD
				// in case earlier FLG_UPD packets were dropped on a lossy link.
				if !sess.suspended.Load() {
					if cAvail <= 0 {
						sess.writeControlFrameNonBlocking(writeFrame{flag: FLG_UPD, chID: ch.id})
					}
					if sAvail <= 0 {
						sess.writeControlFrameNonBlocking(writeFrame{flag: FLG_UPD, chID: 0})
					}
				}
				if probeDelay < 2*time.Second {
					probeDelay *= 2
				}
				continue
			}
		}

		take := desired
		if take > avail {
			take = avail
		}

		if sess.flow.enabled {
			if !sess.flow.TryDeduct(take) {
				continue
			}
		}

		if !sf.TryDeduct(take) {
			if sess.flow.enabled {
				sess.flow.Refund(take)
			}
			continue
		}

		return take, nil
	}
}

func (sf *StreamFlow) TryDeduct(n int32) bool {
	for {
		curr := sf.sendCredits.Load()
		if curr < n {
			return false
		}
		if sf.sendCredits.CompareAndSwap(curr, curr-n) {
			sf.totalDeducted.Add(uint64(n))
			return true
		}
	}
}

func (sf *StreamFlow) Refund(n int32) {
	if n <= 0 {
		return
	}
	sf.totalDeducted.Add(^uint64(n - 1))
	sf.addCreditsClamped(uint64(n))
	if sf.channel.session.flow.enabled {
		sf.channel.session.flow.Refund(n)
	}
}

func (sf *StreamFlow) addCreditsClamped(delta uint64) {
	if delta == 0 {
		return
	}
	maxWin := int64(sf.initialWindow)
	for {
		curr := sf.sendCredits.Load()
		next := int64(curr) + int64(delta)
		if delta > uint64(maxWin) || next > maxWin {
			next = maxWin
		}
		if int32(next) <= curr {
			return
		}
		if sf.sendCredits.CompareAndSwap(curr, int32(next)) {
			sf.WakeWriter()
			return
		}
	}
}

func (sf *StreamFlow) OnWindowUpdate(delta uint32, cumOffset uint64) {
	if delta == 0 && cumOffset == 0 {
		sf.sendCurrentUpdate(true)
		return
	}
	if cumOffset == 0 {
		// Protocol v3 always sends monotonic cumulative offsets; reject credit-only updates.
		return
	}
	sent := sf.totalDeducted.Load()
	if cumOffset > sent {
		cumOffset = sent
	}
	for {
		prev := sf.peerConsumed.Load()
		if cumOffset <= prev {
			return
		}
		if sf.peerConsumed.CompareAndSwap(prev, cumOffset) {
			sf.addCreditsClamped(cumOffset - prev)
			return
		}
	}
}

func (sf *StreamFlow) WakeWriter() {
	select {
	case sf.winNotify <- struct{}{}:
	default:
	}
}

func (sf *StreamFlow) OnRead(n int) {
	if n <= 0 {
		return
	}
	n32 := int32(n)
	sf.totalRead.Add(uint64(n))

	if sf.consumed.Add(n32) >= sf.threshold {
		sf.flushUpdate()
	}

	if sf.channel.session.flow.enabled {
		sf.channel.session.flow.OnRead(n32)
	}
}

func (sf *StreamFlow) flushUpdate() {
	curr := sf.consumed.Swap(0)
	if curr <= 0 {
		return
	}
	sf.unflushed.Add(curr)

	if !sf.updPending.CompareAndSwap(false, true) {
		return
	}

	frame := writeFrame{
		flag: FLG_UPD,
		chID: sf.channel.id,
		meta: sf,
	}

	if !sf.channel.session.writeControlFrameNonBlocking(frame) {
		sf.updPending.Store(false)
	}
}

// SendCurrentUpdate queues a cumulative FLG_UPD reflecting totalRead so far.
// Used on session resumption and in response to zero-window probes.
func (sf *StreamFlow) SendCurrentUpdate() {
	sf.sendCurrentUpdate(false)
}

func (sf *StreamFlow) sendCurrentUpdate(rateLimited bool) {
	if sf.totalRead.Load() == 0 {
		return
	}
	if rateLimited {
		now := time.Now().UnixNano()
		last := sf.lastProbeRespNs.Load()
		if now-last < int64(minZeroWindowProbeInterval) || !sf.lastProbeRespNs.CompareAndSwap(last, now) {
			return
		}
	}
	if !sf.updPending.CompareAndSwap(false, true) {
		return
	}
	frame := writeFrame{
		flag:   FLG_UPD,
		chID:   sf.channel.id,
		offset: 1, // sentinel: force emit even if unflushed == 0
		meta:   sf,
	}
	if !sf.channel.session.writeControlFrameNonBlocking(frame) {
		sf.updPending.Store(false)
	}
}

type SessionFlow struct {
	session         *Session
	totalDeducted   atomic.Uint64
	peerConsumed    atomic.Uint64
	totalRead       atomic.Uint64
	lastProbeRespNs atomic.Int64
	sendCredits     atomic.Int32
	consumed        atomic.Int32
	unflushed       atomic.Int32
	initialWindow   int32
	threshold       int32
	updPending      atomic.Bool
	enabled         bool
}

func (sf *SessionFlow) init(initialWindow int32, s *Session) {
	sf.session = s
	if initialWindow <= 0 {
		sf.enabled = false
		return
	}

	thresh := initialWindow / int32(DefaultWindowUpdateRatio)
	if thresh <= 0 {
		thresh = 1
	}

	sf.initialWindow = initialWindow
	sf.threshold = thresh
	sf.enabled = true
	sf.sendCredits.Store(initialWindow)
}

func (sf *SessionFlow) TryDeduct(n int32) bool {
	for {
		curr := sf.sendCredits.Load()
		if curr < n {
			return false
		}
		if sf.sendCredits.CompareAndSwap(curr, curr-n) {
			sf.totalDeducted.Add(uint64(n))
			return true
		}
	}
}

func (sf *SessionFlow) Refund(n int32) {
	if n <= 0 {
		return
	}
	sf.totalDeducted.Add(^uint64(n - 1))
	sf.addCreditsClamped(uint64(n))
}

func (sf *SessionFlow) addCreditsClamped(delta uint64) {
	if delta == 0 || !sf.enabled {
		return
	}
	maxWin := int64(sf.initialWindow)
	for {
		curr := sf.sendCredits.Load()
		next := int64(curr) + int64(delta)
		if delta > uint64(maxWin) || next > maxWin {
			next = maxWin
		}
		if int32(next) <= curr {
			return
		}
		if sf.sendCredits.CompareAndSwap(curr, int32(next)) {
			sf.session.wakeWaitingChannels()
			return
		}
	}
}

func (sf *SessionFlow) OnWindowUpdate(delta uint32, cumOffset uint64) {
	if !sf.enabled {
		return
	}
	if delta == 0 && cumOffset == 0 {
		sf.sendCurrentUpdate(true)
		return
	}
	if cumOffset == 0 {
		// Protocol v3 always sends monotonic cumulative offsets; reject credit-only updates.
		return
	}
	sent := sf.totalDeducted.Load()
	if cumOffset > sent {
		cumOffset = sent
	}
	for {
		prev := sf.peerConsumed.Load()
		if cumOffset <= prev {
			return
		}
		if sf.peerConsumed.CompareAndSwap(prev, cumOffset) {
			sf.addCreditsClamped(cumOffset - prev)
			return
		}
	}
}

func (sf *SessionFlow) OnRead(n int32) {
	if !sf.enabled || n <= 0 {
		return
	}
	sf.totalRead.Add(uint64(n))
	if sf.consumed.Add(n) >= sf.threshold {
		sf.flushUpdate()
	}
}

func (sf *SessionFlow) flushUpdate() {
	curr := sf.consumed.Swap(0)
	if curr <= 0 {
		return
	}
	sf.unflushed.Add(curr)

	if !sf.updPending.CompareAndSwap(false, true) {
		return
	}

	frame := writeFrame{
		flag: FLG_UPD,
		chID: 0,
		meta: sf,
	}

	if !sf.session.writeControlFrameNonBlocking(frame) {
		sf.updPending.Store(false)
	}
}

func (sf *SessionFlow) SendCurrentUpdate() {
	sf.sendCurrentUpdate(false)
}

func (sf *SessionFlow) sendCurrentUpdate(rateLimited bool) {
	if !sf.enabled || sf.totalRead.Load() == 0 {
		return
	}
	if rateLimited {
		now := time.Now().UnixNano()
		last := sf.lastProbeRespNs.Load()
		if now-last < int64(minZeroWindowProbeInterval) || !sf.lastProbeRespNs.CompareAndSwap(last, now) {
			return
		}
	}
	if !sf.updPending.CompareAndSwap(false, true) {
		return
	}
	frame := writeFrame{
		flag:   FLG_UPD,
		chID:   0,
		offset: 1, // sentinel: force emit even if unflushed == 0
		meta:   sf,
	}
	if !sf.session.writeControlFrameNonBlocking(frame) {
		sf.updPending.Store(false)
	}
}
