package muxocket

import (
	"io"
	"sync/atomic"
)

const (
	DefaultInitialStreamWindow  uint32 = 1 * 1024 * 1024 // 1 MB per channel
	DefaultInitialSessionWindow uint32 = 4 * 1024 * 1024 // 4 MB per session
	DefaultWindowUpdateRatio    uint32 = 4               // Replenish at 1/4 window consumed
)

type StreamFlow struct {
	channel     *Channel
	winNotify   chan struct{}
	sendCredits atomic.Int32
	consumed    atomic.Int32
	threshold   int32
	unflushed   atomic.Int32
	updPending  atomic.Bool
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
	sf.threshold = thresh
	sf.winNotify = make(chan struct{}, 1)
	sf.sendCredits.Store(initialWindow)
}

func (sf *StreamFlow) AcquireCredits(desired int32) (int32, error) {
	ch := sf.channel
	sess := ch.session
	for {
		// Fast exit if channel or session was closed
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
			// Double check under race before sleeping
			if ch.closed.Load() || sess.isClosed() {
				return 0, io.ErrClosedPipe
			}

			// Block writer until WINDOW_UPDATE arrives, channel closes, or session dies
			select {
			case <-sess.die:
				return 0, ErrSessionClosed
			case <-ch.closeChan: // Instantly unblocks when Channel.Close() is called!
				return 0, io.ErrClosedPipe
			case <-sf.winNotify:
				continue
			}
		}

		take := desired
		if take > avail {
			take = avail
		}

		// Deduct from session flow first
		if sess.flow.enabled {
			if !sess.flow.TryDeduct(take) {
				continue
			}
		}

		// Deduct from stream flow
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
			return true
		}
	}
}

func (sf *StreamFlow) Refund(n int32) {
	if n <= 0 {
		return
	}
	sf.sendCredits.Add(n)
	sf.WakeWriter()
	if sf.channel.session.flow.enabled {
		sf.channel.session.flow.Refund(n)
	}
}

func (sf *StreamFlow) AddCredits(delta int32) {
	if delta <= 0 {
		return
	}
	sf.sendCredits.Add(delta)
	sf.WakeWriter()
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
	// Accumulate credits into unflushed
	sf.unflushed.Add(curr)

	// If a window update frame is already queued in ctrlQueue,
	// it will atomically pick up the newly accumulated credits at flush time.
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

type SessionFlow struct {
	session     *Session
	sendCredits atomic.Int32
	consumed    atomic.Int32
	threshold   int32
	unflushed   atomic.Int32
	updPending  atomic.Bool
	enabled     bool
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
			return true
		}
	}
}

func (sf *SessionFlow) Refund(n int32) {
	if n <= 0 {
		return
	}
	sf.sendCredits.Add(n)
	sf.session.wakeWaitingChannels()
}

func (sf *SessionFlow) AddCredits(delta int32) {
	if delta <= 0 {
		return
	}
	sf.sendCredits.Add(delta)
	sf.session.wakeWaitingChannels()
}

func (sf *SessionFlow) OnRead(n int32) {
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
