package muxocket

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type writeFrame struct {
	pBuf   *[]byte
	meta   any // *unackedFrame | *Channel | *StreamFlow | *SessionFlow
	offset uint64
	length uint32
	chID   uint32
	flag   uint8
}

type unackedFrame struct {
	pBuf        *[]byte
	offset      uint64
	length      uint32
	sentAt      time.Time
	retransmits int
	refs        atomic.Int32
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
	f.retransmits = 0
	f.sentAt = time.Now()
	f.refs.Store(refs)
	return f
}

func (f *unackedFrame) release() {
	if f.refs.Add(-1) != 0 {
		return
	}
	if f.pBuf != nil {
		_ = defaultAllocator.Put(f.pBuf)
	}
	*f = unackedFrame{}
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
	die       chan struct{}
	exited    chan struct{}
	dgramBuf  *[]byte
	closed    atomic.Bool
}

func newWriteScheduler(s *Session, conn io.Writer, queueDepth int) *writeScheduler {
	if queueDepth <= 0 {
		queueDepth = 32
	}
	ctrlDepth := queueDepth
	if ctrlDepth < 32 {
		ctrlDepth = 32
	}

	ws := &writeScheduler{
		session:   s,
		conn:      conn,
		connReady: make(chan struct{}, 1),
		writes:    make(chan writeFrame, queueDepth),
		ctrlQueue: make(chan writeFrame, ctrlDepth),
		die:       make(chan struct{}),
		exited:    make(chan struct{}),
	}

	go ws.writeLoop()
	return ws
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

func (ws *writeScheduler) compactAndResolveControlFrames(b *batchState, n int) int {
	outIdx := 0

	for i := 0; i < n; i++ {
		f := &b.frames[i]

		switch m := f.meta.(type) {
		case *Channel:
			m.ackPending.Store(false)
			f.offset = m.ackOffset.Load()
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
			for j := 0; j < outIdx; j++ {
				if b.frames[j].flag == FLG_ACK && b.frames[j].chID == f.chID {
					if f.offset > b.frames[j].offset {
						b.frames[j].offset = f.offset
					}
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

type batchState struct {
	hdrs   [MaxBatchFramesInWriter + 1][FrameHeaderLen]byte
	raw    [(MaxBatchFramesInWriter + 1) * 2][]byte
	frames [MaxBatchFramesInWriter + 1]writeFrame
	bufs   net.Buffers
}

var batchStatePool = sync.Pool{
	New: func() any { return new(batchState) },
}

func (ws *writeScheduler) writeBatch(b *batchState, writer io.Writer, n int) error {
	outCount := ws.compactAndResolveControlFrames(b, n)
	if outCount == 0 {
		return nil
	}
	frames := b.frames[:outCount]
	sid := ws.session.id

	defer func() {
		for i := 0; i < outCount; i++ {
			releaseFrame(&frames[i])
		}
	}()

	var err error
	if dw, ok := writer.(datagramWriter); ok {
		err = ws.flushDatagrams(writer, sid, frames, dw.maxDatagramSize())
	} else {
		bufSlice := b.raw[:0]
		for i := range frames {
			f := &frames[i]
			h := &b.hdrs[i]
			putHeader(h, sid, f)
			bufSlice = append(bufSlice, h[:FrameHeaderLen])
			if f.length > 0 && f.pBuf != nil {
				bufSlice = append(bufSlice, (*f.pBuf)[:f.length])
			}
		}
		b.bufs = bufSlice
		_, err = b.bufs.WriteTo(writer)
		b.bufs = nil
		for i := range bufSlice {
			b.raw[i] = nil
		}
	}
	return err
}

func (ws *writeScheduler) collect(b *batchState, start int) int {
	n := start
	for n < MaxBatchFramesInWriter {
		select {
		case cf := <-ws.ctrlQueue:
			b.frames[n] = cf
		case f := <-ws.writes:
			b.frames[n] = f
		default:
			return n
		}
		n++
	}
	return n
}

func (ws *writeScheduler) writeLoop() {
	defer close(ws.exited)
	b := batchStatePool.Get().(*batchState)
	defer batchStatePool.Put(b)

	for {
		var firstFrame writeFrame

		select {
		case <-ws.die:
			ws.finalFlush(b)
			return
		case cf := <-ws.ctrlQueue:
			firstFrame = cf
		default:
			select {
			case <-ws.die:
				ws.finalFlush(b)
				return
			case cf := <-ws.ctrlQueue:
				firstFrame = cf
			case f := <-ws.writes:
				firstFrame = f
			}
		}

		b.frames[0] = firstFrame
		batchCount := ws.collect(b, 1)

		var writer io.Writer
		for {
			writer = ws.currentConn()
			if writer != nil {
				break
			}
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

		if err := ws.writeBatch(b, writer, batchCount); err != nil {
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
		n := ws.collect(b, 0)
		if n == 0 {
			break
		}
		if err := ws.writeBatch(b, writer, n); err != nil {
			return
		}
	}
	if ws.session.goAwayRecv.Load() {
		return
	}
	b.frames[0] = writeFrame{flag: FLG_GOAWAY, offset: ws.session.auth.txGoAway}
	_ = ws.writeBatch(b, writer, 1)
}

func (ws *writeScheduler) alterConnIfSame(w io.Writer) {
	ws.connMu.Lock()
	if ws.conn == w {
		ws.conn = nil
	}
	ws.connMu.Unlock()
}

func putHeader(h *[FrameHeaderLen]byte, sessionID uint64, f *writeFrame) {
	binary.BigEndian.PutUint32(h[0:4], f.length)
	binary.BigEndian.PutUint64(h[4:12], sessionID)
	h[12] = f.flag
	binary.BigEndian.PutUint32(h[13:17], f.chID)
	binary.BigEndian.PutUint64(h[17:25], f.offset)
}

func (ws *writeScheduler) flushDatagrams(w io.Writer, sid uint64, frames []writeFrame, max int) error {
	if max < FrameHeaderLen {
		max = FrameHeaderLen
	}
	if ws.dgramBuf == nil || cap(*ws.dgramBuf) < max {
		if ws.dgramBuf != nil {
			_ = defaultAllocator.Put(ws.dgramBuf)
		}
		if max <= MaxAllocSize {
			ws.dgramBuf = defaultAllocator.Get(max)
		} else {
			b := make([]byte, max)
			ws.dgramBuf = &b
		}
	}
	buf := (*ws.dgramBuf)[:0]
	var h [FrameHeaderLen]byte

	for i := range frames {
		f := &frames[i]
		var payload []byte
		if f.length > 0 && f.pBuf != nil {
			payload = (*f.pBuf)[:f.length]
		}
		need := FrameHeaderLen + len(payload)
		if len(buf)+need > max && len(buf) > 0 {
			if _, err := w.Write(buf); err != nil {
				return err
			}
			buf = buf[:0]
		}
		putHeader(&h, sid, f)
		if need > max {
			var pTmp *[]byte
			var tmp []byte
			if need <= MaxAllocSize {
				pTmp = defaultAllocator.Get(need)
				tmp = (*pTmp)[:0]
			} else {
				tmp = make([]byte, 0, need)
			}
			tmp = append(append(tmp, h[:]...), payload...)
			_, err := w.Write(tmp)
			if pTmp != nil {
				_ = defaultAllocator.Put(pTmp)
			}
			if err != nil {
				return err
			}
			continue
		}
		buf = append(buf, h[:]...)
		buf = append(buf, payload...)
	}
	if len(buf) > 0 {
		_, err := w.Write(buf)
		return err
	}
	return nil
}

func (ws *writeScheduler) drainAndCleanup() {
	if ws.dgramBuf != nil {
		_ = defaultAllocator.Put(ws.dgramBuf)
		ws.dgramBuf = nil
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
