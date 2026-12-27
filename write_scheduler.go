package muxocket

import (
	"encoding/binary"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

type writeFrame struct {
	pBuf        *[]byte
	meta        any // *unackedFrame | *ackTracker | *StreamFlow | *SessionFlow
	ch          *Channel
	offset      uint64
	seq         uint64 // NEW_SID / RETIRE_SID sequence
	sid         uint64 // NEW_SID value
	retirePrior uint64 // NEW_SID retire_prior_to
	length      uint32
	chID        uint32
	flag        uint8
	retxCount   uint8 // control-frame retransmit attempt counter
}

type unackedFrame struct {
	pBuf        *[]byte
	offset      uint64
	length      uint32
	retransmits atomic.Int32
	refs        atomic.Int32
	acked       atomic.Bool
	cancelled   atomic.Bool
	fin         bool
}

func (f *unackedFrame) end() uint64 {
	if f.fin {
		return f.offset + 1
	}
	return f.offset + uint64(f.length)
}

func (f *unackedFrame) retain() { f.refs.Add(1) }

var unackedPool = sync.Pool{New: func() any { return new(unackedFrame) }}

func newUnackedFrame(pBuf *[]byte, offset uint64, length uint32, fin bool, refs int32) *unackedFrame {
	f := unackedPool.Get().(*unackedFrame)
	f.pBuf = pBuf
	f.offset = offset
	f.length = length
	f.fin = fin
	f.retransmits.Store(0)
	f.acked.Store(false)
	f.cancelled.Store(false)
	f.refs.Store(refs)
	return f
}

func (f *unackedFrame) release() {
	if f.refs.Add(-1) != 0 {
		return
	}
	if f.pBuf != nil {
		_ = defaultAllocator.Put(f.pBuf)
		f.pBuf = nil
	}
	f.offset = 0
	f.length = 0
	f.fin = false
	unackedPool.Put(f)
}

type reorderFrame struct {
	payload []byte
	head    *[]byte
	offset  uint64
	length  uint32
}

type datagramWriter interface {
	maxDatagramSize() int
}

type writeScheduler struct {
	session   *Session
	connMu    sync.RWMutex
	conn      io.Writer
	connReady chan struct{}
	writes    chan writeFrame
	ctrlQueue chan writeFrame
	wakeCh    chan struct{}
	die       chan struct{}
	exited    chan struct{}
	pktBuf    *[]byte
	batchPkts [MaxBatchFramesInWriter][]byte
	txPN      atomic.Uint64
	closed    atomic.Bool
}

func (ws *writeScheduler) init(s *Session, conn io.Writer, queueDepth int) {
	if queueDepth <= 0 {
		queueDepth = 32
	}
	ctrlDepth := queueDepth
	if ctrlDepth < 32 {
		ctrlDepth = 32
	}

	ws.session = s
	ws.conn = conn
	ws.connReady = make(chan struct{}, 1)
	ws.writes = make(chan writeFrame, queueDepth)
	ws.ctrlQueue = make(chan writeFrame, ctrlDepth)
	ws.wakeCh = make(chan struct{}, 1)
	ws.die = make(chan struct{})
	ws.exited = make(chan struct{})

	go ws.writeLoop()
}

func newWriteScheduler(s *Session, conn io.Writer, queueDepth int) *writeScheduler {
	ws := new(writeScheduler)
	ws.init(s, conn, queueDepth)
	return ws
}

func (ws *writeScheduler) wake() {
	select {
	case ws.wakeCh <- struct{}{}:
	default:
	}
}

func (ws *writeScheduler) alterConn(conn io.Writer) {
	ws.connMu.Lock()
	ws.conn = conn
	ws.connMu.Unlock()
	select {
	case ws.connReady <- struct{}{}:
	default:
	}
}

func (ws *writeScheduler) swapConn(conn io.Writer) io.Writer {
	ws.connMu.Lock()
	prev := ws.conn
	ws.conn = conn
	ws.connMu.Unlock()
	if conn != nil {
		select {
		case ws.connReady <- struct{}{}:
		default:
		}
	}
	return prev
}

func (ws *writeScheduler) currentConn() io.Writer {
	ws.connMu.RLock()
	defer ws.connMu.RUnlock()
	return ws.conn
}

func releaseFrame(f *writeFrame) {
	if uf, ok := f.meta.(*unackedFrame); ok {
		uf.release()
	} else if f.pBuf != nil {
		_ = defaultAllocator.Put(f.pBuf)
	}
	*f = writeFrame{}
}

type batchState struct {
	frames [MaxBatchFramesInWriter + 1]writeFrame
	ack    ackFrame
	hasAck bool
}

var batchStatePool = sync.Pool{
	New: func() any { return new(batchState) },
}

func (ws *writeScheduler) compactAndResolveControlFrames(b *batchState, n int, now time.Time) int {
	outIdx := 0
	b.hasAck = false

	for i := 0; i < n; i++ {
		f := &b.frames[i]

		switch m := f.meta.(type) {
		case *ackTracker:
			m.ackPending.Store(false)
			if !b.hasAck {
				if now.IsZero() {
					now = time.Now()
				}
				if m.buildAckFrame(now, &b.ack) {
					b.hasAck = true
				} else {
					releaseFrame(f)
					continue
				}
			}
		case *StreamFlow:
			delta := m.unflushed.Swap(0)
			m.updPending.Store(false)
			if delta <= 0 && f.offset == 0 {
				releaseFrame(f)
				continue
			}
			if delta < 0 {
				delta = 0
			}
			f.length = uint32(delta)
			f.offset = m.totalRead.Load()
		case *SessionFlow:
			delta := m.unflushed.Swap(0)
			m.updPending.Store(false)
			if delta <= 0 && f.offset == 0 {
				releaseFrame(f)
				continue
			}
			if delta < 0 {
				delta = 0
			}
			f.length = uint32(delta)
			f.offset = m.totalRead.Load()
		}

		merged := false
		if f.flag == FLG_ACK {
			if !b.hasAck {
				releaseFrame(f)
				continue
			}
			for j := 0; j < outIdx; j++ {
				if b.frames[j].flag == FLG_ACK {
					merged = true
					break
				}
			}
		} else if f.flag == FLG_UPD {
			for j := 0; j < outIdx; j++ {
				if b.frames[j].flag == FLG_UPD && b.frames[j].chID == f.chID {
					b.frames[j].length += f.length
					if f.offset > b.frames[j].offset {
						b.frames[j].offset = f.offset
					}
					merged = true
					break
				}
			}
		}

		if merged {
			releaseFrame(f)
			continue
		}

		if outIdx != i {
			b.frames[outIdx] = *f
			*f = writeFrame{}
		}
		outIdx++
	}
	return outIdx
}

func (ws *writeScheduler) ensurePktBuf(need int) {
	if ws.pktBuf != nil && cap(*ws.pktBuf) >= need {
		return
	}
	if ws.pktBuf != nil {
		_ = defaultAllocator.Put(ws.pktBuf)
	}
	if need <= MaxAllocSize {
		ws.pktBuf = defaultAllocator.Get(need)
	} else {
		buf := make([]byte, need)
		ws.pktBuf = &buf
	}
}

func (ws *writeScheduler) writeBatch(b *batchState, writer io.Writer, n int, now time.Time) error {
	outCount := ws.compactAndResolveControlFrames(b, n, now)
	if outCount == 0 {
		return nil
	}
	frames := b.frames[:outCount]
	defer func() {
		for i := 0; i < outCount; i++ {
			releaseFrame(&frames[i])
		}
	}()

	var af *ackFrame
	if b.hasAck {
		af = &b.ack
	}

	return ws.flushPackets(writer, frames, af, now)
}

func (ws *writeScheduler) flushPackets(writer io.Writer, frames []writeFrame, af *ackFrame, now time.Time) error {
	dw, isDatagram := writer.(datagramWriter)
	var maxPkt int
	if isDatagram {
		maxPkt = dw.maxDatagramSize()
		if maxPkt < 128 {
			maxPkt = 128
		}
	} else {
		maxPkt = int(ws.session.config.MaxFrameDataSize) + 1024
		if maxPkt < 65536 {
			maxPkt = 65536
		}
		if maxPkt > MaxAllocSize-64 {
			maxPkt = MaxAllocSize - 64
		}
	}

	crypto := ws.session.crypto
	lr := ws.session.getRecovery()
	if lr != nil && now.IsZero() {
		now = time.Now()
	}
	tagLen := 0
	if crypto != nil {
		tagLen = AEADTagSize
	}

	if isDatagram && len(frames) > 1 {
		if bw, ok := writer.(BatchPacketWriter); ok {
			if cb, hasCheck := writer.(interface{ canBatchWrite() bool }); !hasCheck || cb.canBatchWrite() {
				return ws.flushPacketsBatched(writer, bw, maxPkt, frames, af, now, crypto, lr, tagLen)
			}
		}
	}

	idx := 0
	for idx < len(frames) {
		pn := ws.txPN.Add(1) - 1
		if pn >= maxVarint8 {
			return ErrSessionClosed
		}
		var largestAcked uint64
		var hasAcked bool
		if lr != nil {
			largestAcked, hasAcked = lr.largestAckedInfo()
		}
		pnLen := packetNumberLen(pn, largestAcked, hasAcked)

		hdrReserve := ShortHeaderBaseLen + pnLen
		if !isDatagram {
			hdrReserve += 4 // worst-case varint PacketLength
		}
		availPayload := maxPkt - hdrReserve - tagLen
		if availPayload < 64 {
			availPayload = 64
		}

		// Pack as many frames as fit in one packet (always at least 1).
		endIdx := idx
		estPayload := 0
		for endIdx < len(frames) {
			f := &frames[endIdx]
			sz := encodedWriteFrameSize(f, af, false)
			if endIdx > idx && estPayload+sz > availPayload {
				break
			}
			estPayload += sz
			endIdx++
		}

		// Omit STREAM LEN varint on the final frame if it cannot require trailing PADDING.
		lastFrame := &frames[endIdx-1]
		omitLastLen := false
		if lastFrame.flag == FLG_DATA || lastFrame.flag == FLG_FIN {
			lastSzOmit := encodedWriteFrameSize(lastFrame, af, true)
			lastSzFull := encodedWriteFrameSize(lastFrame, af, false)
			estWithOmit := estPayload - lastSzFull + lastSzOmit
			if crypto == nil || pnLen+estWithOmit >= hpSampleOffset {
				omitLastLen = true
				estPayload = estWithOmit
			}
		}

		bufNeed := MaxShortHeaderLen + estPayload + hpSampleOffset + tagLen
		ws.ensurePktBuf(bufNeed)
		raw := (*ws.pktBuf)[:MaxShortHeaderLen]

		ackEliciting := false
		for i := idx; i < endIdx; i++ {
			f := &frames[i]
			if f.flag != FLG_ACK && f.flag != FLG_PONG && f.flag != FLG_NOOP {
				ackEliciting = true
			}
			raw = appendWriteFrame(raw, f, af, i == endIdx-1 && omitLastLen)
		}

		plainLen := len(raw) - MaxShortHeaderLen
		if plainLen == 0 {
			idx = endIdx
			continue
		}

		// RFC 9001 Section 5.4.2: ensure pnLen + plainLen >= 4 so the 16-byte HP sample
		// starting at pnOffset+4 always exists inside ciphertext+tag.
		if crypto != nil && pnLen+plainLen < hpSampleOffset {
			pad := hpSampleOffset - (pnLen + plainLen)
			for p := 0; p < pad; p++ {
				raw = append(raw, frameTypePadding)
			}
			plainLen += pad
		}

		pktLenField := uint64(pnLen + plainLen + tagLen)
		var hdrLen int
		if isDatagram {
			hdrLen = ShortHeaderBaseLen + pnLen
		} else {
			hdrLen = ShortHeaderBaseLen + varintLen(pktLenField) + pnLen
		}

		hdrStart := MaxShortHeaderLen - hdrLen
		pktBuf := (*ws.pktBuf)[hdrStart : MaxShortHeaderLen+plainLen+tagLen]

		flags := shortFlagBase | uint8(pnLen-1)
		if !isDatagram {
			flags |= shortFlagHasLength
		}
		pktBuf[0] = flags
		sid := ws.session.txSessionID.Load()
		binary.BigEndian.PutUint64(pktBuf[1:9], sid)

		pnOffset := ShortHeaderBaseLen
		if !isDatagram {
			pnOffset += putVarint(pktBuf[ShortHeaderBaseLen:], pktLenField)
		}
		putPacketNumber(pktBuf[pnOffset:], pn, pnLen)

		var wire []byte
		if crypto != nil {
			wire = crypto.sealAndProtect(pktBuf, pnOffset, pnLen, plainLen, pn)
		} else {
			wire = pktBuf[:hdrLen+plainLen]
		}

		// Register in RFC 9002 loss recovery BEFORE writing so an immediate loopback ACK
		// can never race ahead of sent-packet registration.
		if lr != nil {
			sp := acquireSentPacket(pn, now, len(wire), ackEliciting, ackEliciting)
			if ackEliciting {
				for i := idx; i < endIdx; i++ {
					f := &frames[i]
					switch f.flag {
					case FLG_DATA:
						if uf, ok := f.meta.(*unackedFrame); ok && uf != nil && f.ch != nil {
							uf.retain()
							sp.addFrame(sentFrameRef{kind: sentFrameData, ch: f.ch, uf: uf})
						}
					case FLG_FIN:
						if uf, ok := f.meta.(*unackedFrame); ok && uf != nil && f.ch != nil {
							uf.retain()
							sp.addFrame(sentFrameRef{kind: sentFrameFin, ch: f.ch, uf: uf})
						}
					case FLG_RST:
						sp.addFrame(sentFrameRef{kind: sentFrameRst, chID: f.chID, retxCount: f.retxCount})
					case FLG_NEW_SID:
						sp.addFrame(sentFrameRef{kind: sentFrameNewSID, seq: f.seq, sid: f.sid, retirePrior: f.retirePrior, retxCount: f.retxCount})
					case FLG_RETIRE_SID:
						sp.addFrame(sentFrameRef{kind: sentFrameRetireSID, seq: f.seq, retxCount: f.retxCount})
					}
				}
			}
			lr.onPacketSent(sp)
		}

		if _, err := writer.Write(wire); err != nil {
			return err
		}
		ws.session.onPacketTransmitted()

		idx = endIdx
	}
	return nil
}

// flushPacketsBatched packs a burst of datagrams contiguously into *ws.pktBuf
// so BatchPacketWriter implementations can transmit them in a single syscall
// (zero-copy Linux UDP GSO UDP_SEGMENT or sendmmsg).
func (ws *writeScheduler) flushPacketsBatched(
	writer io.Writer,
	bw BatchPacketWriter,
	maxPkt int,
	frames []writeFrame,
	af *ackFrame,
	now time.Time,
	crypto *packetCrypto,
	lr *lossRecovery,
	tagLen int,
) error {
	estTotal := len(frames) * (maxPkt + 32)
	if estTotal > MaxAllocSize {
		estTotal = MaxAllocSize
	}
	ws.ensurePktBuf(estTotal)
	bufCap := cap(*ws.pktBuf)

	pos := 0
	pktCount := 0
	idx := 0

	for idx < len(frames) {
		pn := ws.txPN.Add(1) - 1
		if pn >= maxVarint8 {
			return ErrSessionClosed
		}
		var largestAcked uint64
		var hasAcked bool
		if lr != nil {
			largestAcked, hasAcked = lr.largestAckedInfo()
		}
		pnLen := packetNumberLen(pn, largestAcked, hasAcked)

		hdrLen := ShortHeaderBaseLen + pnLen
		availPayload := maxPkt - hdrLen - tagLen
		if availPayload < 64 {
			availPayload = 64
		}

		endIdx := idx
		estPayload := 0
		for endIdx < len(frames) {
			f := &frames[endIdx]
			sz := encodedWriteFrameSize(f, af, false)
			if endIdx > idx && estPayload+sz > availPayload {
				break
			}
			estPayload += sz
			endIdx++
		}

		lastFrame := &frames[endIdx-1]
		omitLastLen := false
		if lastFrame.flag == FLG_DATA || lastFrame.flag == FLG_FIN {
			lastSzOmit := encodedWriteFrameSize(lastFrame, af, true)
			lastSzFull := encodedWriteFrameSize(lastFrame, af, false)
			estWithOmit := estPayload - lastSzFull + lastSzOmit
			if crypto == nil || pnLen+estWithOmit >= hpSampleOffset {
				omitLastLen = true
				estPayload = estWithOmit
			}
		}

		need := hdrLen + estPayload + hpSampleOffset + tagLen
		if pktCount > 0 && (pktCount >= len(ws.batchPkts) || pos+need > bufCap) {
			var err error
			if pktCount == 1 {
				_, err = writer.Write(ws.batchPkts[0])
			} else {
				err = bw.WritePackets(ws.batchPkts[:pktCount])
			}
			if err != nil {
				return err
			}
			pos = 0
			pktCount = 0
		}
		if pos == 0 && need > bufCap {
			ws.ensurePktBuf(need)
			bufCap = cap(*ws.pktBuf)
		}

		raw := (*ws.pktBuf)[:pos+hdrLen]
		ackEliciting := false
		for i := idx; i < endIdx; i++ {
			f := &frames[i]
			if f.flag != FLG_ACK && f.flag != FLG_PONG && f.flag != FLG_NOOP {
				ackEliciting = true
			}
			raw = appendWriteFrame(raw, f, af, i == endIdx-1 && omitLastLen)
		}

		plainLen := len(raw) - (pos + hdrLen)
		if plainLen == 0 {
			idx = endIdx
			continue
		}

		if crypto != nil && pnLen+plainLen < hpSampleOffset {
			pad := hpSampleOffset - (pnLen + plainLen)
			for p := 0; p < pad; p++ {
				raw = append(raw, frameTypePadding)
			}
			plainLen += pad
		}

		pktBuf := (*ws.pktBuf)[pos : pos+hdrLen+plainLen+tagLen]
		pktBuf[0] = shortFlagBase | uint8(pnLen-1)
		sid := ws.session.txSessionID.Load()
		binary.BigEndian.PutUint64(pktBuf[1:9], sid)
		putPacketNumber(pktBuf[ShortHeaderBaseLen:], pn, pnLen)

		var wire []byte
		if crypto != nil {
			wire = crypto.sealAndProtect(pktBuf, ShortHeaderBaseLen, pnLen, plainLen, pn)
		} else {
			wire = pktBuf[:hdrLen+plainLen]
		}

		if lr != nil {
			sp := acquireSentPacket(pn, now, len(wire), ackEliciting, ackEliciting)
			if ackEliciting {
				for i := idx; i < endIdx; i++ {
					f := &frames[i]
					switch f.flag {
					case FLG_DATA:
						if uf, ok := f.meta.(*unackedFrame); ok && uf != nil && f.ch != nil {
							uf.retain()
							sp.addFrame(sentFrameRef{kind: sentFrameData, ch: f.ch, uf: uf})
						}
					case FLG_FIN:
						if uf, ok := f.meta.(*unackedFrame); ok && uf != nil && f.ch != nil {
							uf.retain()
							sp.addFrame(sentFrameRef{kind: sentFrameFin, ch: f.ch, uf: uf})
						}
					case FLG_RST:
						sp.addFrame(sentFrameRef{kind: sentFrameRst, chID: f.chID, retxCount: f.retxCount})
					case FLG_NEW_SID:
						sp.addFrame(sentFrameRef{kind: sentFrameNewSID, seq: f.seq, sid: f.sid, retirePrior: f.retirePrior, retxCount: f.retxCount})
					case FLG_RETIRE_SID:
						sp.addFrame(sentFrameRef{kind: sentFrameRetireSID, seq: f.seq, retxCount: f.retxCount})
					}
				}
			}
			lr.onPacketSent(sp)
		}

		ws.session.onPacketTransmitted()
		ws.batchPkts[pktCount] = wire
		pktCount++
		pos += len(wire)
		idx = endIdx
	}

	if pktCount == 1 {
		_, err := writer.Write(ws.batchPkts[0])
		return err
	}
	if pktCount > 1 {
		return bw.WritePackets(ws.batchPkts[:pktCount])
	}
	return nil
}

func (ws *writeScheduler) collect(b *batchState, start int, allowData bool, availCWND int) int {
	n := start
	dataBytes := 0
	if start > 0 && b.frames[0].flag == FLG_DATA {
		dataBytes = int(b.frames[0].length)
	}
	lr := ws.session.getRecovery()

	for n < MaxBatchFramesInWriter {
		// 1. Always drain control frames first (bypass CWND).
		select {
		case cf := <-ws.ctrlQueue:
			b.frames[n] = cf
			n++
			continue
		default:
		}

		// 2. Drain recovery retransmits (PTO probes bypass CWND; lock-free fast path when empty).
		if lr != nil && lr.retransmitLen.Load() > 0 {
			canRetx := allowData && (availCWND <= 0 || dataBytes < availCWND)
			if rf, _, ok := lr.popRetransmit(canRetx); ok {
				b.frames[n] = rf
				if rf.flag == FLG_DATA {
					dataBytes += int(rf.length)
				}
				n++
				continue
			}
		}

		// 3. Drain fresh application data if allowed by CC/pacing and CWND headroom.
		if !allowData || (availCWND > 0 && dataBytes >= availCWND) {
			return n
		}
		select {
		case f := <-ws.writes:
			b.frames[n] = f
			if f.flag == FLG_DATA {
				dataBytes += int(f.length)
			}
			n++
		default:
			return n
		}
	}
	return n
}

func (ws *writeScheduler) writeLoop() {
	defer close(ws.exited)
	b := batchStatePool.Get().(*batchState)
	defer batchStatePool.Put(b)

	var paceTimer *time.Timer
	defer func() {
		if paceTimer != nil {
			paceTimer.Stop()
		}
	}()

	for {
		var firstFrame writeFrame
		haveFirst := false
		lr := ws.session.getRecovery()

		// Fast priority checks: die -> ctrlQueue -> retransmitQ
		select {
		case <-ws.die:
			ws.finalFlush(b)
			return
		case cf := <-ws.ctrlQueue:
			firstFrame = cf
			haveFirst = true
		default:
		}

		canSend := true
		var paceWait time.Duration
		availCWND := 0
		var batchNow time.Time
		if lr != nil {
			batchNow = time.Now()
			var rf writeFrame
			var hasRetx bool
			canSend, availCWND, paceWait, rf, hasRetx = lr.acquireTxState(batchNow, !haveFirst)
			if hasRetx {
				firstFrame = rf
				haveFirst = true
			}
		}

		if !haveFirst {
			if canSend && paceWait == 0 {
				select {
				case <-ws.die:
					ws.finalFlush(b)
					return
				case cf := <-ws.ctrlQueue:
					firstFrame = cf
					haveFirst = true
				case f := <-ws.writes:
					firstFrame = f
					haveFirst = true
				default:
					if lr != nil {
						lr.markAppLimited()
					}
					batchNow = time.Time{} // refresh timestamp after blocking idle wait
					select {
					case <-ws.die:
						ws.finalFlush(b)
						return
					case cf := <-ws.ctrlQueue:
						firstFrame = cf
						haveFirst = true
					case f := <-ws.writes:
						firstFrame = f
						haveFirst = true
					case <-ws.wakeCh:
						continue
					}
				}
			} else if canSend && paceWait > 0 {
				if paceTimer == nil {
					paceTimer = time.NewTimer(paceWait)
				} else {
					if !paceTimer.Stop() {
						select {
						case <-paceTimer.C:
						default:
						}
					}
					paceTimer.Reset(paceWait)
				}
				batchNow = time.Time{}
				select {
				case <-ws.die:
					ws.finalFlush(b)
					return
				case cf := <-ws.ctrlQueue:
					firstFrame = cf
					haveFirst = true
				case <-ws.wakeCh:
					continue
				case <-paceTimer.C:
					continue
				}
			} else {
				// CWND full: still immediately send control frames & PTO probes; block data.
				batchNow = time.Time{}
				select {
				case <-ws.die:
					ws.finalFlush(b)
					return
				case cf := <-ws.ctrlQueue:
					firstFrame = cf
					haveFirst = true
				case <-ws.wakeCh:
					continue
				}
			}
		}

		b.frames[0] = firstFrame
		batchCount := ws.collect(b, 1, canSend && paceWait == 0, availCWND)

		var writer io.Writer
		for {
			writer = ws.currentConn()
			if writer != nil {
				break
			}
			batchNow = time.Time{}
			select {
			case <-ws.die:
				for i := 0; i < batchCount; i++ {
					releaseFrame(&b.frames[i])
				}
				ws.drainAndCleanup()
				return
			case <-ws.connReady:
			}
		}

		if err := ws.writeBatch(b, writer, batchCount, batchNow); err != nil {
			if rwc, ok := writer.(io.ReadWriteCloser); ok {
				ws.session.handleDisconnect(rwc)
			} else {
				ws.session.handleDisconnect(nil)
			}
			if ws.currentConn() == writer {
				ws.alterConnIfSame(writer)
			}
		}
	}
}

const gracefulFlushTimeout = 500 * time.Millisecond

func (ws *writeScheduler) finalFlush(b *batchState) {
	defer ws.drainAndCleanup()
	writer := ws.currentConn()
	if writer == nil {
		return
	}
	if d, ok := writer.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = d.SetWriteDeadline(time.Now().Add(gracefulFlushTimeout))
	}
	deadline := time.Now().Add(gracefulFlushTimeout)
	for time.Now().Before(deadline) {
		n := ws.collect(b, 0, true, 0)
		if n == 0 {
			break
		}
		if err := ws.writeBatch(b, writer, n, time.Time{}); err != nil {
			return
		}
	}
	if ws.session.goAwayRecv.Load() {
		return
	}
	b.frames[0] = writeFrame{flag: FLG_GOAWAY}
	_ = ws.writeBatch(b, writer, 1, time.Time{})
}

func (ws *writeScheduler) alterConnIfSame(w io.Writer) {
	ws.connMu.Lock()
	if ws.conn == w {
		ws.conn = nil
	}
	ws.connMu.Unlock()
}

func (ws *writeScheduler) drainAndCleanup() {
	clear(ws.batchPkts[:])
	if ws.pktBuf != nil {
		_ = defaultAllocator.Put(ws.pktBuf)
		ws.pktBuf = nil
	}
	for {
		select {
		case f := <-ws.writes:
			releaseFrame(&f)
		case cf := <-ws.ctrlQueue:
			releaseFrame(&cf)
		default:
			return
		}
	}
}

func (ws *writeScheduler) Close() {
	if ws.closed.CompareAndSwap(false, true) {
		close(ws.die)
	}
}
