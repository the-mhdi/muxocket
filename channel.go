package muxocket

import (
	"errors"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrChannelReset = errors.New("channel reset by peer")
)

const DefaultChannelCloseTimeout = 3 * time.Second

const (
	maxRetainedUnacked       = 1024
	maxReorderEntriesHardCap = 8192
)

const (
	stateIdle    uint32 = 0
	stateWaiting uint32 = 1
)

var reorderPool = sync.Pool{
	New: func() any { return new(reorderFrame) },
}

type Channel struct {
	id      uint32
	session *Session

	ring      RingBuffer
	ringBytes atomic.Int64
	notify    chan struct{}

	waitState atomic.Uint32
	readMu    sync.Mutex
	writeMu   sync.Mutex

	flow StreamFlow

	closeOnce sync.Once
	closeChan chan struct{}
	drainOnce sync.Once
	closed    atomic.Bool
	readDone  atomic.Bool
	drainable atomic.Bool

	writeClosed  atomic.Bool
	finQueued    atomic.Bool
	resetByPeer  atomic.Bool
	finalized    atomic.Bool
	lastRst      atomic.Int64
	closeTimer   atomic.Pointer[time.Timer]
	writeOnce    sync.Once
	finalizeOnce sync.Once
	done         chan struct{}

	// Reliability Engine (ARQ & In-Order Reassembly)
	writeOffset   uint64
	readOffset    uint64
	unackedMu     sync.Mutex
	unacked       []*unackedFrame
	unackedHead   int
	unackedCount  int
	unackedClosed bool

	reorderMu    sync.Mutex
	reorderMap   map[uint64]*reorderFrame
	reorderBytes uint64
	finOffset    uint64
	reorderPeak  int
	hasFin       bool
	relCleaned   bool
}

func (c *Channel) maxReorderBytes() uint64 {
	return uint64(c.session.config.InitialStreamWindow) * 2
}

func (c *Channel) maxReorderEntries() int {
	frameSz := uint64(c.session.config.MaxFrameDataSize)
	if frameSz < 64 {
		frameSz = 64
	}
	m := (c.maxReorderBytes() / frameSz) * 4
	if m < 256 {
		return 256
	}
	if m > maxReorderEntriesHardCap {
		return maxReorderEntriesHardCap
	}
	return int(m)
}

func (c *Channel) maxRecvBytes() int64 {
	m := int64(c.session.config.InitialStreamWindow) * 2
	minM := int64(c.session.config.MaxFrameDataSize) * 4
	if m < minM {
		m = minM
	}
	return m
}

func (c *Channel) unackedLenLocked() int {
	return c.unackedCount
}

func newChannel(id uint32, session *Session) *Channel {
	ch := &Channel{
		id:        id,
		session:   session,
		ring:      NewBufferRing(MinChunkCap),
		notify:    make(chan struct{}, 1),
		closeChan: make(chan struct{}),
		done:      make(chan struct{}),
	}
	ch.flow.init(int32(session.config.InitialStreamWindow), ch)

	if session.config.Reliability {
		session.ensureRecovery()
	}

	return ch
}

func (c *Channel) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if c.closed.Load() || c.writeClosed.Load() || c.session.isClosed() {
		return 0, c.writeErr()
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeClosed.Load() {
		return 0, c.writeErr()
	}

	maxChunk := int(c.session.config.MaxFrameDataSize)
	totalSent := 0

	for len(b) > 0 {
		desired := len(b)
		if desired > maxChunk {
			desired = maxChunk
		}

		sz, err := c.flow.AcquireCredits(int32(desired))
		if err != nil {
			if err == io.ErrClosedPipe {
				err = c.writeErr()
			}
			return totalSent, err
		}

		pBuf := defaultAllocator.Get(int(sz))
		copy(*pBuf, b[:sz])
		if err := c.queueDataLocked(pBuf, sz); err != nil {
			return totalSent, err
		}

		totalSent += int(sz)
		b = b[sz:]
	}

	return totalSent, nil
}

func (c *Channel) queueDataLocked(pBuf *[]byte, sz int32) error {
	currOffset := atomic.AddUint64(&c.writeOffset, uint64(sz)) - uint64(sz)

	frame := writeFrame{
		flag:   FLG_DATA,
		chID:   c.id,
		ch:     c,
		pBuf:   pBuf,
		length: uint32(sz),
		offset: currOffset,
	}

	var uf *unackedFrame
	if c.session.config.Reliability {
		c.unackedMu.Lock()
		if c.unackedClosed || c.session.isClosed() {
			c.unackedMu.Unlock()
			_ = defaultAllocator.Put(pBuf)
			c.flow.Refund(sz)
			return c.writeErr()
		}
		uf = newUnackedFrame(pBuf, currOffset, uint32(sz), false, 2)
		frame.meta = uf
		c.unacked = append(c.unacked, uf)
		c.unackedCount++
		c.unackedMu.Unlock()
	}

	if err := c.session.writeChannelDataFrame(frame, c.closeChan); err != nil {
		if uf != nil {
			if uf.cancelled.CompareAndSwap(false, true) {
				c.unackedMu.Lock()
				if c.unackedCount > 0 {
					c.unackedCount--
				}
				c.pruneUnackedLocked()
				c.unackedMu.Unlock()
			}
			uf.release()
		} else {
			_ = defaultAllocator.Put(pBuf)
		}
		c.flow.Refund(sz)
		if err == io.ErrClosedPipe {
			return c.writeErr()
		}
		return err
	}
	return nil
}

func (c *Channel) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	if c.readAborted() {
		return 0, io.ErrClosedPipe
	}

	c.readMu.Lock()
	defer func() {
		c.readMu.Unlock()
		if c.readAborted() {
			c.tryDrainRing()
		}
	}()

	totalRead := 0
	sawDone := false

	for {
		for len(b) > 0 {
			n, drainedBuf := c.ring.PartialRead(b)
			if drainedBuf != nil {
				defaultAllocator.Put(drainedBuf)
			}

			if n > 0 {
				totalRead += n
				b = b[n:]
				continue
			}
			break
		}

		if totalRead > 0 {
			c.ringBytes.Add(-int64(totalRead))
			c.session.recvBuffered.Add(-int64(totalRead))
			c.flow.OnRead(totalRead)
			return totalRead, nil
		}

		if c.readAborted() {
			return 0, io.ErrClosedPipe
		}
		if c.readDone.Load() {
			if sawDone {
				c.ring.Close()
				return 0, io.EOF
			}
			sawDone = true
			continue
		}

		c.waitState.Store(stateWaiting)

		n, drainedBuf := c.ring.PartialRead(b)
		if drainedBuf != nil {
			defaultAllocator.Put(drainedBuf)
		}
		if n > 0 {
			c.waitState.Store(stateIdle)
			select {
			case <-c.notify:
			default:
			}

			totalRead += n
			b = b[n:]
			for len(b) > 0 {
				n2, d2 := c.ring.PartialRead(b)
				if d2 != nil {
					defaultAllocator.Put(d2)
				}
				if n2 > 0 {
					totalRead += n2
					b = b[n2:]
					continue
				}
				break
			}
			c.ringBytes.Add(-int64(totalRead))
			c.session.recvBuffered.Add(-int64(totalRead))
			c.flow.OnRead(totalRead)
			return totalRead, nil
		}

		if c.readAborted() {
			c.waitState.Store(stateIdle)
			return 0, io.ErrClosedPipe
		}
		if c.readDone.Load() {
			c.waitState.Store(stateIdle)
			if sawDone {
				c.ring.Close()
				return 0, io.EOF
			}
			sawDone = true
			continue
		}

		select {
		case <-c.notify:
		case <-c.closeChan:
			c.waitState.Store(stateIdle)
			return 0, io.ErrClosedPipe
		}
		c.waitState.Store(stateIdle)
	}
}

var (
	_ io.ReaderFrom = (*Channel)(nil)
	_ io.WriterTo   = (*Channel)(nil)
)

func (c *Channel) ReadFrom(r io.Reader) (int64, error) {
	if c.closed.Load() || c.writeClosed.Load() || c.session.isClosed() {
		return 0, c.writeErr()
	}
	maxChunk := int(c.session.config.MaxFrameDataSize)
	var total int64
	var spare *[]byte
	defer func() {
		if spare != nil {
			_ = defaultAllocator.Put(spare)
		}
	}()

	for {
		pBuf := spare
		spare = nil
		if pBuf == nil {
			pBuf = defaultAllocator.Get(maxChunk)
		} else {
			*pBuf = (*pBuf)[:maxChunk]
		}

		n, rerr := r.Read(*pBuf)
		if n > 0 {
			sent, keep, err := c.sendFromRead(pBuf, n)
			total += int64(sent)
			if keep {
				spare = pBuf
			}
			if err != nil {
				return total, err
			}
		} else {
			spare = pBuf
		}

		if rerr == io.EOF {
			return total, nil
		}
		if rerr != nil {
			return total, rerr
		}
	}
}

func (c *Channel) sendFromRead(pBuf *[]byte, n int) (sent int, keep bool, err error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() || c.writeClosed.Load() {
		return 0, true, c.writeErr()
	}

	maxChunk := int(c.session.config.MaxFrameDataSize)
	copySmall := c.session.config.Reliability && n <= maxChunk/2
	data := (*pBuf)[:n]
	keep = true

	for sent < n {
		sz, err := c.flow.AcquireCredits(int32(n - sent))
		if err != nil {
			if err == io.ErrClosedPipe {
				err = c.writeErr()
			}
			return sent, keep, err
		}
		var fb *[]byte
		if sent == 0 && int(sz) == n && !copySmall {
			*pBuf = data
			fb, keep = pBuf, false
		} else {
			fb = defaultAllocator.Get(int(sz))
			copy(*fb, data[sent:sent+int(sz)])
		}
		if err := c.queueDataLocked(fb, sz); err != nil {
			return sent, keep, err
		}
		sent += int(sz)
	}
	return sent, keep, nil
}

func (c *Channel) WriteTo(w io.Writer) (int64, error) {
	if c.readAborted() {
		return 0, io.ErrClosedPipe
	}

	c.readMu.Lock()
	defer func() {
		c.readMu.Unlock()
		if c.readAborted() {
			c.tryDrainRing()
		}
	}()

	var total int64
	sawDone := false

	for {
		for {
			buf, drained, ok := c.ring.Peek()
			if !ok {
				break
			}
			if drained != nil {
				_ = defaultAllocator.Put(drained)
				continue
			}
			n, err := w.Write(buf)
			if n < 0 {
				return total, io.ErrShortWrite
			}
			if n > len(buf) {
				n = len(buf)
			}
			if n > 0 {
				total += int64(n)
				if d := c.ring.Advance(n); d != nil {
					_ = defaultAllocator.Put(d)
				}
				c.ringBytes.Add(-int64(n))
				c.session.recvBuffered.Add(-int64(n))
				c.flow.OnRead(n)
			}
			if err != nil {
				return total, err
			}
			if n < len(buf) {
				return total, io.ErrShortWrite
			}
		}

		if c.readAborted() {
			return total, io.ErrClosedPipe
		}
		if c.readDone.Load() {
			if sawDone {
				c.ring.Close()
				return total, nil
			}
			sawDone = true
			continue
		}

		c.waitState.Store(stateWaiting)
		if _, _, ok := c.ring.Peek(); ok {
			c.waitState.Store(stateIdle)
			select {
			case <-c.notify:
			default:
			}
			continue
		}
		if c.readAborted() {
			c.waitState.Store(stateIdle)
			return total, io.ErrClosedPipe
		}
		if c.readDone.Load() {
			c.waitState.Store(stateIdle)
			continue
		}

		select {
		case <-c.notify:
		case <-c.closeChan:
			c.waitState.Store(stateIdle)
			return total, io.ErrClosedPipe
		}
		c.waitState.Store(stateIdle)
	}
}

func (c *Channel) feedReliable(offset uint64, pBuf *[]byte, length uint32) bool {
	return c.feedReliablePayload(offset, (*pBuf)[:length], pBuf, length)
}

func (c *Channel) creditSession(n uint32) {
	if c.session.flow.enabled && n > 0 {
		c.session.flow.OnRead(int32(n))
	}
}

func (c *Channel) pruneUnackedLocked() {
	head := c.unackedHead
	total := len(c.unacked)
	for head < total {
		f := c.unacked[head]
		if f == nil || f.acked.Load() || f.cancelled.Load() {
			if f != nil {
				f.release()
				c.unacked[head] = nil
			}
			head++
		} else {
			break
		}
	}
	if head != c.unackedHead {
		c.unackedHead = head
		if head == total {
			if cap(c.unacked) > maxRetainedUnacked {
				c.unacked = nil
			} else {
				c.unacked = c.unacked[:0]
			}
			c.unackedHead = 0
		} else if head >= 64 && head*2 >= cap(c.unacked) {
			n := copy(c.unacked, c.unacked[head:])
			for i := n; i < total; i++ {
				c.unacked[i] = nil
			}
			c.unacked = c.unacked[:n]
			c.unackedHead = 0
		}
	}
}

// onFrameAcked is invoked by lossRecovery when a packet containing uf is acknowledged.
func (c *Channel) onFrameAcked(uf *unackedFrame) {
	if uf == nil || !uf.acked.CompareAndSwap(false, true) {
		return
	}
	c.unackedMu.Lock()
	if !uf.cancelled.Load() && c.unackedCount > 0 {
		c.unackedCount--
	}
	c.pruneUnackedLocked()
	drained := c.unackedCount == 0
	c.unackedMu.Unlock()

	if drained {
		c.maybeFinalize()
	}
}

func (c *Channel) retransmitAllUnacked() {
	lr := c.session.getRecovery()
	if lr == nil {
		return
	}
	c.unackedMu.Lock()
	active := c.unacked[c.unackedHead:]
	if len(active) == 0 {
		c.unackedMu.Unlock()
		return
	}
	due := make([]*unackedFrame, 0, len(active))
	for _, f := range active {
		if f == nil || f.acked.Load() || f.cancelled.Load() {
			continue
		}
		f.retain()
		due = append(due, f)
	}
	c.unackedMu.Unlock()

	for i, f := range due {
		flag := FLG_DATA
		if f.fin {
			flag = FLG_FIN
		}
		frame := writeFrame{
			flag:   flag,
			chID:   c.id,
			ch:     c,
			pBuf:   f.pBuf,
			length: f.length,
			offset: f.offset,
			meta:   f,
		}
		if !lr.enqueueRetransmit(frame, true) {
			for _, g := range due[i:] {
				g.release()
			}
			return
		}
	}
}

func (c *Channel) feed(buffer *[]byte) error {
	if c.closed.Load() || c.session.isClosed() {
		if c.closed.Load() && !c.session.config.Reliability {
			c.resetPeer(false)
		}
		return io.ErrClosedPipe
	}
	n := int64(len(*buffer))
	if c.ringBytes.Load() >= c.maxRecvBytes() || c.session.recvBuffered.Load()+n > c.session.maxSessionRecvBytes() {
		return io.ErrShortBuffer
	}
	if !c.ring.TryPush(*buffer, buffer, 0) {
		return io.ErrClosedPipe
	}
	c.ringBytes.Add(n)
	c.session.recvBuffered.Add(n)

	if c.waitState.Load() == stateWaiting {
		c.wakeReader()
	}
	return nil
}

func (c *Channel) feedPayload(payload []byte, head *[]byte) error {
	if c.closed.Load() || c.session.isClosed() {
		if c.closed.Load() && !c.session.config.Reliability {
			c.resetPeer(false)
		}
		if head != nil {
			_ = defaultAllocator.Put(head)
		}
		return io.ErrClosedPipe
	}
	n := int64(len(payload))
	if c.ringBytes.Load() >= c.maxRecvBytes() || c.session.recvBuffered.Load()+n > c.session.maxSessionRecvBytes() {
		if head != nil {
			_ = defaultAllocator.Put(head)
		}
		return io.ErrShortBuffer
	}
	if !c.ring.TryPush(payload, head, 0) {
		if head != nil {
			_ = defaultAllocator.Put(head)
		}
		return io.ErrClosedPipe
	}
	c.ringBytes.Add(n)
	c.session.recvBuffered.Add(n)

	if c.waitState.Load() == stateWaiting {
		c.wakeReader()
	}
	return nil
}

// pushRingFromReorder transfers an already-accepted, already-accounted segment
// from c.reorderMap into c.ring (net 0 change to session.recvBuffered on success,
// and decrements session.recvBuffered if discarded due to channel/session close).
func (c *Channel) pushRingFromReorder(payload []byte, head *[]byte) error {
	n := int64(len(payload))
	if c.closed.Load() || c.session.isClosed() || !c.ring.TryPush(payload, head, 0) {
		if head != nil {
			_ = defaultAllocator.Put(head)
		}
		c.session.recvBuffered.Add(-n)
		return io.ErrClosedPipe
	}
	c.ringBytes.Add(n)
	if c.waitState.Load() == stateWaiting {
		c.wakeReader()
	}
	return nil
}

func (c *Channel) feedReliablePayload(offset uint64, payload []byte, head *[]byte, length uint32) bool {
	shouldClose := false
	accepted := true

	c.reorderMu.Lock()
	switch {
	case c.relCleaned:
		if head != nil {
			_ = defaultAllocator.Put(head)
		}
		c.creditSession(length)

	case c.hasFin && offset+uint64(length) > c.finOffset:
		if head != nil {
			_ = defaultAllocator.Put(head)
		}
		accepted = false

	case offset+uint64(length) <= c.readOffset:
		if head != nil {
			_ = defaultAllocator.Put(head)
		}

	case offset == c.readOffset:
		// Receiver-enforced flow-control cap: do not advance readOffset or ACK
		// if a misbehaving peer floods beyond per-stream or session-wide receive limits.
		if !c.closed.Load() && (c.ringBytes.Load() >= c.maxRecvBytes() || c.session.recvBuffered.Load()+int64(length) > c.session.maxSessionRecvBytes()) {
			if head != nil {
				_ = defaultAllocator.Put(head)
			}
			accepted = false
			break
		}

		if err := c.feedPayload(payload, head); err != nil {
			if err == io.ErrShortBuffer {
				accepted = false
				break
			}
			c.creditSession(length)
			c.resetPeer(false)
		}
		c.readOffset += uint64(length)

		for len(c.reorderMap) > 0 {
			nextFrame, exists := c.reorderMap[c.readOffset]
			if !exists {
				break
			}
			delete(c.reorderMap, c.readOffset)
			c.reorderBytes -= uint64(nextFrame.length)
			if err := c.pushRingFromReorder(nextFrame.payload, nextFrame.head); err != nil {
				c.creditSession(nextFrame.length)
			}
			c.readOffset += uint64(nextFrame.length)
			*nextFrame = reorderFrame{}
			reorderPool.Put(nextFrame)
		}
		if len(c.reorderMap) == 0 && c.reorderPeak > 16 {
			c.reorderMap = nil
			c.reorderPeak = 0
		}

		shouldClose = c.hasFin && c.readOffset >= c.finOffset

	case offset > c.readOffset:
		maxBytes := c.maxReorderBytes()
		if offset-c.readOffset > maxBytes ||
			c.reorderBytes+uint64(length) > maxBytes ||
			c.session.recvBuffered.Load()+int64(length) > c.session.maxSessionRecvBytes() ||
			len(c.reorderMap) >= c.maxReorderEntries() {
			if head != nil {
				_ = defaultAllocator.Put(head)
			}
			accepted = false
		} else {
			if c.reorderMap == nil {
				c.reorderMap = make(map[uint64]*reorderFrame)
			}
			if _, exists := c.reorderMap[offset]; !exists {
				rf := reorderPool.Get().(*reorderFrame)
				rf.payload = payload
				rf.head = head
				rf.offset = offset
				rf.length = length
				c.reorderMap[offset] = rf
				c.reorderBytes += uint64(length)
				c.session.recvBuffered.Add(int64(length))
				if len(c.reorderMap) > c.reorderPeak {
					c.reorderPeak = len(c.reorderMap)
				}
			} else if head != nil {
				_ = defaultAllocator.Put(head)
			}
		}

	default:
		// Partial overlap with already-delivered bytes (rare): drop and let sender retransmit if needed.
		if head != nil {
			_ = defaultAllocator.Put(head)
		}
		accepted = false
	}
	c.reorderMu.Unlock()

	if shouldClose {
		c.remoteClose()
	}
	return accepted
}

func (c *Channel) wakeReader() {
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

func (c *Channel) CloseWrite() error {
	if c.session.isClosed() {
		return ErrSessionClosed
	}
	c.closeWrite()
	c.maybeFinalize()
	return nil
}

func (c *Channel) closeWrite() {
	c.writeOnce.Do(func() {
		c.writeClosed.Store(true)
		c.flow.WakeWriter()

		if c.writeMu.TryLock() {
			c.sendFinLocked()
			c.writeMu.Unlock()
		} else {
			go func() {
				c.writeMu.Lock()
				c.sendFinLocked()
				c.writeMu.Unlock()
				c.maybeFinalize()
			}()
		}
	})
}

func (c *Channel) writeFinFallback(frame writeFrame, uf *unackedFrame) {
	if c.session.writeDataFrame(frame) != nil && uf != nil {
		if uf.cancelled.CompareAndSwap(false, true) {
			c.unackedMu.Lock()
			if c.unackedCount > 0 {
				c.unackedCount--
			}
			c.pruneUnackedLocked()
			c.unackedMu.Unlock()
		}
		uf.release()
	}
}

func (c *Channel) sendFinLocked() {
	frame := writeFrame{
		flag:   FLG_FIN,
		chID:   c.id,
		ch:     c,
		offset: atomic.LoadUint64(&c.writeOffset),
	}
	var uf *unackedFrame
	if c.session.config.Reliability {
		c.unackedMu.Lock()
		if c.unackedClosed || c.session.isClosed() {
			c.unackedMu.Unlock()
			c.finQueued.Store(true)
			return
		}
		uf = newUnackedFrame(nil, frame.offset, 0, true, 2)
		frame.meta = uf
		c.unacked = append(c.unacked, uf)
		c.unackedCount++
		c.unackedMu.Unlock()
	}
	c.finQueued.Store(true)
	if !c.session.writeDataFrameNonBlocking(frame) {
		go c.writeFinFallback(frame, uf)
	}
}

func (c *Channel) Close() error {
	c.closeWrite()
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeChan)
		c.wakeReader()
		c.flow.WakeWriter()
		c.tryDrainRing()
		if !c.readDone.Load() {
			c.resetPeer(true)
		}
	})
	c.maybeFinalize()
	if !c.finalized.Load() {
		c.armCloseTimer()
	}
	return nil
}

func (c *Channel) remoteClose() {
	c.drainable.Store(true)
	c.readDone.Store(true)
	c.wakeReader()
	c.flow.WakeWriter()
	c.maybeFinalize()
}

func (c *Channel) maybeFinalize() {
	if !c.finQueued.Load() || !c.readDone.Load() {
		return
	}
	c.unackedMu.Lock()
	pending := c.unackedLenLocked()
	c.unackedMu.Unlock()
	if pending > 0 {
		return
	}
	c.finalize()
}

func (c *Channel) finalize() {
	c.finalizeOnce.Do(func() {
		c.finalized.Store(true)
		if t := c.closeTimer.Swap(nil); t != nil {
			t.Stop()
		}
		c.cleanupReliability()
		c.readMu.Lock()
		if !c.drainable.Load() || c.ring.Length() == 0 {
			c.drainRing()
		}
		c.readMu.Unlock()
		c.session.removeChannelIf(c.id, c)
		close(c.done)
	})
}

func (c *Channel) localClose() {
	c.writeOnce.Do(func() { c.writeClosed.Store(true) })
	c.finQueued.Store(true)
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closeChan)
	})
	c.readDone.Store(true)
	c.wakeReader()
	c.flow.WakeWriter()
	if !c.drainable.Load() {
		c.tryDrainRing()
	}
	c.finalize()
}

func (c *Channel) peerGone() {
	c.writeOnce.Do(func() { c.writeClosed.Store(true) })
	c.finQueued.Store(true)
	c.drainable.Store(true)
	c.readDone.Store(true)
	c.wakeReader()
	c.flow.WakeWriter()
	c.finalize()
}

func (c *Channel) readAborted() bool {
	return c.closed.Load() || (c.session.isClosed() && !c.drainable.Load() && !c.session.goAwayRecv.Load())
}

func (c *Channel) Done() <-chan struct{} { return c.done }

func (c *Channel) Label() string {
	l, _ := uint32ToString(c.id)
	return l
}

func (c *Channel) cleanupReliability() {
	if t := c.closeTimer.Swap(nil); t != nil {
		t.Stop()
	}
	c.unackedMu.Lock()
	c.unackedClosed = true
	unacked := c.unacked[c.unackedHead:]
	c.unacked = nil
	c.unackedHead = 0
	c.unackedCount = 0
	c.unackedMu.Unlock()
	for _, f := range unacked {
		if f != nil {
			f.cancelled.Store(true)
			f.release()
		}
	}

	c.reorderMu.Lock()
	c.relCleaned = true
	for _, f := range c.reorderMap {
		if f.head != nil {
			defaultAllocator.Put(f.head)
			f.head = nil
		}
		*f = reorderFrame{}
		reorderPool.Put(f)
	}
	c.reorderMap = nil
	if c.reorderBytes > 0 {
		c.session.recvBuffered.Add(-int64(c.reorderBytes))
		c.reorderBytes = 0
	}
	c.reorderPeak = 0
	c.reorderMu.Unlock()
}

func (c *Channel) tryDrainRing() {
	if c.readMu.TryLock() {
		c.drainRing()
		c.readMu.Unlock()
	}
}

func (c *Channel) drainRing() {
	c.drainOnce.Do(func() {
		var discardedBytes int64
		for {
			buf, head, ok := c.ring.Pop()
			if !ok {
				break
			}
			discardedBytes += int64(len(buf))
			if head != nil {
				defaultAllocator.Put(head)
			}
		}

		if discardedBytes > 0 {
			c.ringBytes.Add(-discardedBytes)
			c.session.recvBuffered.Add(-discardedBytes)
			if c.session.flow.enabled {
				rem := discardedBytes
				for rem > 0 {
					chunk := rem
					if chunk > math.MaxInt32 {
						chunk = math.MaxInt32
					}
					c.session.flow.OnRead(int32(chunk))
					rem -= chunk
				}
			}
		}
		c.ring.Close()
	})
}

func (c *Channel) handleFinReliable(finOffset uint64) bool {
	c.reorderMu.Lock()
	if c.relCleaned {
		c.reorderMu.Unlock()
		return true
	}
	if c.hasFin {
		ok := c.finOffset == finOffset
		c.reorderMu.Unlock()
		return ok
	}
	if finOffset < c.readOffset {
		c.reorderMu.Unlock()
		return false
	}
	for _, rf := range c.reorderMap {
		if rf.offset+uint64(rf.length) > finOffset {
			c.reorderMu.Unlock()
			return false
		}
	}
	c.hasFin = true
	c.finOffset = finOffset
	shouldClose := c.readOffset >= finOffset
	c.reorderMu.Unlock()

	if shouldClose {
		c.remoteClose()
	}
	return true
}

func (c *Channel) writeErr() error {
	if c.resetByPeer.Load() {
		return ErrChannelReset
	}
	return io.ErrClosedPipe
}

func (c *Channel) resetPeer(force bool) {
	if c.readDone.Load() {
		return
	}
	now := time.Now().UnixNano()
	if !force {
		last := c.lastRst.Load()
		if now-last < int64(c.session.config.RetransmitTimeout) || !c.lastRst.CompareAndSwap(last, now) {
			return
		}
	} else {
		c.lastRst.Store(now)
	}
	c.session.sendReset(c.id)
}

func (c *Channel) armCloseTimer() {
	d := c.session.config.ChannelCloseTimeout
	if d <= 0 || c.closeTimer.Load() != nil {
		return
	}
	t := time.AfterFunc(d, func() {
		select {
		case <-c.done:
		default:
			c.localClose()
		}
	})
	if !c.closeTimer.CompareAndSwap(nil, t) {
		t.Stop()
		return
	}
	select {
	case <-c.done:
		if old := c.closeTimer.Swap(nil); old != nil {
			old.Stop()
		}
	default:
	}
}

func (c *Channel) peerReset() {
	c.resetByPeer.Store(true)
	c.closeWrite()
	c.maybeFinalize()
}
