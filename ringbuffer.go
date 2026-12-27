package muxocket

import (
	"math/bits"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"
)

const (
	MinChunkCap     = 8        // minimum slots per chunk
	MaxChunkCap     = 64 << 10 // max slots in a chunk
	MaxRecycleSlots = 1 << 10  // max slots allowed in free-list

	ringClosed int32 = -1 << 30
)

type cacheLinePad struct {
	_ [64]byte
}

type RingBuffer struct {
	// Consumer Private Cacheline
	cChunk      *chunk
	cHead       uint64
	cachedTail  uint64
	popped      uint64
	totalPopped uint64 // atomic; written only by consumer
	_           cacheLinePad

	// Recycled Chunk Free-List (shared between consumer & producer)
	freeChunk unsafe.Pointer // *chunk
	_         cacheLinePad

	// Producer Private Cacheline
	pChunk      *chunk
	pushed      uint64
	totalPushed uint64       // atomic; written only by producer
	state       atomic.Int32 // >= 0: active Push count; < 0: closed (ringClosed + active)
	_           cacheLinePad
}

// slot is exactly 32 bytes
type slot struct {
	buf  []byte  // 24B
	head *[]byte //  8B
}

type chunk struct {
	slots []slot
	cap   uint64
	_     cacheLinePad

	tail uint64
	next unsafe.Pointer // *chunk
}

// Power-of-2 chunk pools covering MinChunkCap (8) through MaxRecycleSlots (1024):
// idx 0=8, 1=16, 2=32, 3=64, 4=128, 5=256, 6=512, 7=1024.
const chunkPoolCount = 8

var chunkPools [chunkPoolCount]sync.Pool

func init() {
	for i := 0; i < chunkPoolCount; i++ {
		sz := MinChunkCap << uint(i)
		chunkPools[i].New = func() any {
			return &chunk{
				slots: make([]slot, sz),
				cap:   uint64(sz),
			}
		}
	}
}

func chunkPoolIdx(cap int) int {
	// cap is a power of 2 in [MinChunkCap(8), MaxRecycleSlots(1024)].
	// bits.Len32(8) == 4 -> idx 0; bits.Len32(1024) == 11 -> idx 7.
	return bits.Len32(uint32(cap)) - 4
}

func newChunk(capacity int) *chunk {
	if capacity > MaxChunkCap {
		capacity = MaxChunkCap
	}
	c := MinChunkCap
	if capacity > MinChunkCap {
		c = 1 << bits.Len32(uint32(capacity-1))
	}
	if c <= MaxRecycleSlots {
		ch := chunkPools[chunkPoolIdx(c)].Get().(*chunk)
		ch.tail = 0
		ch.next = nil
		return ch
	}
	return &chunk{
		slots: make([]slot, c),
		cap:   uint64(c),
	}
}

func recycleChunk(c *chunk) {
	if c == nil {
		return
	}
	if c.cap >= MinChunkCap && c.cap <= MaxRecycleSlots && (c.cap&(c.cap-1)) == 0 {
		clear(c.slots)
		c.tail = 0
		c.next = nil
		chunkPools[chunkPoolIdx(int(c.cap))].Put(c)
	}
}

// Close safely synchronizes with any concurrent Push(), drains any remaining
// unconsumed buffers back to defaultAllocator, and recycles chunks to chunkPool.
// Must be called with consumer exclusivity (e.g. under readMu).
func (r *RingBuffer) Close() {
	for {
		s := r.state.Load()
		if s < 0 {
			return // already closed
		}
		if r.state.CompareAndSwap(s, s+ringClosed) {
			break
		}
	}
	// Wait for any in-flight Push() that entered before Close() to finish.
	for r.state.Load() != ringClosed {
		runtime.Gosched()
	}

	// Drain any remaining unpopped buffers so no pooled slabs are leaked.
	for {
		_, head, ok := r.Pop()
		if !ok {
			break
		}
		if head != nil {
			_ = defaultAllocator.Put(head)
		}
	}

	freePtr := atomic.SwapPointer(&r.freeChunk, nil)
	if freePtr != nil {
		recycleChunk((*chunk)(freePtr))
	}
	cur := r.cChunk
	r.cChunk = nil
	r.pChunk = nil
	for cur != nil {
		next := (*chunk)(atomic.LoadPointer(&cur.next))
		recycleChunk(cur)
		cur = next
	}
}

func NewBufferRing(initialCapacity int) RingBuffer {
	initChunk := newChunk(initialCapacity)
	return RingBuffer{
		cChunk: initChunk,
		pChunk: initChunk,
	}
}

func (r *RingBuffer) Length() int {
	pushed := atomic.LoadUint64(&r.totalPushed)
	popped := atomic.LoadUint64(&r.totalPopped)
	if pushed >= popped {
		return int(pushed - popped)
	}
	return 0
}

func (r *RingBuffer) Push(buf []byte, head *[]byte) {
	if !r.TryPush(buf, head, 0) && head != nil {
		_ = defaultAllocator.Put(head)
	}
}

// TryPush pushes an item if the ring is open and (when maxItems > 0) below
// maxItems. Returns false without taking ownership of head on failure.
func (r *RingBuffer) TryPush(buf []byte, head *[]byte, maxItems int) bool {
	if r.state.Add(1) < 0 {
		r.state.Add(-1)
		return false
	}

	pc := r.pChunk
	if pc == nil || (maxItems > 0 && r.Length() >= maxItems) {
		r.state.Add(-1)
		return false
	}

	if pc.tail >= pc.cap {
		var next *chunk
		currentLag := r.Length()

		if currentLag == 0 {
			freePtr := atomic.SwapPointer(&r.freeChunk, nil)
			if freePtr != nil {
				recycleChunk((*chunk)(freePtr))
			}
			next = newChunk(MinChunkCap)
		} else {
			freePtr := atomic.SwapPointer(&r.freeChunk, nil)
			if freePtr != nil {
				next = (*chunk)(freePtr)
				next.tail = 0
				next.next = nil
			} else {
				nextCap := pc.cap
				if currentLag >= int(pc.cap) {
					nextCap = pc.cap * 2
					if nextCap > MaxChunkCap {
						nextCap = MaxChunkCap
					}
				}
				next = newChunk(int(nextCap))
			}
		}

		atomic.StorePointer(&pc.next, unsafe.Pointer(next))
		r.pChunk = next
		pc = next
	}

	idx := pc.tail
	s := &pc.slots[idx]
	s.buf = buf
	s.head = head

	atomic.StoreUint64(&pc.tail, idx+1)

	r.pushed++
	atomic.StoreUint64(&r.totalPushed, r.pushed)

	r.state.Add(-1)
	return true
}

// Pop is called ONLY by the Consumer goroutine.
func (r *RingBuffer) Pop() (buf []byte, head *[]byte, ok bool) {
	cc := r.cChunk
	if cc == nil {
		return nil, nil, false
	}

	for {
		if r.cHead >= r.cachedTail {
			r.cachedTail = atomic.LoadUint64(&cc.tail)
			if r.cHead >= r.cachedTail {
				if r.cHead >= cc.cap {
					nextPtr := atomic.LoadPointer(&cc.next)
					if nextPtr != nil {
						if cc.cap <= MaxRecycleSlots {
							prev := atomic.SwapPointer(&r.freeChunk, unsafe.Pointer(cc))
							if prev != nil {
								recycleChunk((*chunk)(prev))
							}
						}

						cc = (*chunk)(nextPtr)
						r.cChunk = cc
						r.cHead = 0
						r.cachedTail = 0
						continue
					}
				}
				return nil, nil, false
			}
		}
		break
	}

	s := &cc.slots[r.cHead]
	buf = s.buf
	head = s.head
	s.buf = nil
	s.head = nil

	r.cHead++
	r.popped++
	atomic.StoreUint64(&r.totalPopped, r.popped)
	return buf, head, true
}

func (r *RingBuffer) PartialRead(b []byte) (n int, drainedBuf *[]byte) {
	cc := r.cChunk
	if cc == nil {
		return 0, nil
	}

	for {
		if r.cHead >= r.cachedTail {
			r.cachedTail = atomic.LoadUint64(&cc.tail)
			if r.cHead >= r.cachedTail {
				if r.cHead >= cc.cap {
					nextPtr := atomic.LoadPointer(&cc.next)
					if nextPtr != nil {
						if cc.cap <= MaxRecycleSlots {
							prev := atomic.SwapPointer(&r.freeChunk, unsafe.Pointer(cc))
							if prev != nil {
								recycleChunk((*chunk)(prev))
							}
						}

						cc = (*chunk)(nextPtr)
						r.cChunk = cc
						r.cHead = 0
						r.cachedTail = 0
						continue
					}
				}
				return 0, nil
			}
		}
		break
	}

	s := &cc.slots[r.cHead]
	buf := s.buf
	if buf == nil {
		drainedBuf = s.head
		s.buf = nil
		s.head = nil
		r.cHead++
		r.popped++
		atomic.StoreUint64(&r.totalPopped, r.popped)
		return 0, drainedBuf
	}

	n = copy(b, buf)
	s.buf = buf[n:]

	if len(s.buf) == 0 {
		drainedBuf = s.head
		s.buf = nil
		s.head = nil

		r.cHead++
		r.popped++
		atomic.StoreUint64(&r.totalPopped, r.popped)
	}

	return n, drainedBuf
}

func (r *RingBuffer) peekSlot() *slot {
	cc := r.cChunk
	if cc == nil {
		return nil
	}
	for {
		if r.cHead >= r.cachedTail {
			r.cachedTail = atomic.LoadUint64(&cc.tail)
			if r.cHead >= r.cachedTail {
				if r.cHead >= cc.cap {
					nextPtr := atomic.LoadPointer(&cc.next)
					if nextPtr != nil {
						if cc.cap <= MaxRecycleSlots {
							prev := atomic.SwapPointer(&r.freeChunk, unsafe.Pointer(cc))
							if prev != nil {
								recycleChunk((*chunk)(prev))
							}
						}
						cc = (*chunk)(nextPtr)
						r.cChunk = cc
						r.cHead = 0
						r.cachedTail = 0
						continue
					}
				}
				return nil
			}
		}
		return &cc.slots[r.cHead]
	}
}

func (r *RingBuffer) popSlot(s *slot) *[]byte {
	head := s.head
	s.buf = nil
	s.head = nil
	r.cHead++
	r.popped++
	atomic.StoreUint64(&r.totalPopped, r.popped)
	return head
}

func (r *RingBuffer) Peek() (buf []byte, drained *[]byte, ok bool) {
	s := r.peekSlot()
	if s == nil {
		return nil, nil, false
	}
	if len(s.buf) == 0 {
		return nil, r.popSlot(s), true
	}
	return s.buf, nil, true
}

func (r *RingBuffer) Advance(n int) (drained *[]byte) {
	s := r.peekSlot()
	if s == nil {
		return nil
	}
	s.buf = s.buf[n:]
	if len(s.buf) == 0 {
		return r.popSlot(s)
	}
	return nil
}
