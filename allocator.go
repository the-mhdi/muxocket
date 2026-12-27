package muxocket

import (
	"errors"
	"math/bits"
	"sync"
)

const (
	// MaxAllocSize defines the maximum buffer size supported (256 KB = 262,144 bytes = 2^18)
	MaxAllocSize = 256 * 1024
)

var (
	defaultAllocator *Allocator
	errInvalidBuf    = errors.New("allocator Put() incorrect buffer size")
)

func init() {
	defaultAllocator = NewAllocator()
}

// Allocator for incoming frames, optimized to prevent overwriting after zeroing
type Allocator struct {
	buffers []sync.Pool
}

// NewAllocator initiates a []byte allocator for frames up to 262,144 bytes (256 KB),
// the waste (memory fragmentation) of space allocation is guaranteed to be
// no more than 50%.
func NewAllocator() *Allocator {
	alloc := new(Allocator)
	// 19 pools: 2^0 (1B) through 2^18 (256KB)
	alloc.buffers = make([]sync.Pool, 19)
	for k := range alloc.buffers {
		i := k
		alloc.buffers[k].New = func() any {
			b := make([]byte, 1<<uint32(i))
			return &b
		}
	}
	return alloc
}

// Get returns a []byte from the smallest power-of-2 pool >= size (up to 256 KB).
func (alloc *Allocator) Get(size int) *[]byte {
	if size <= 0 || size > MaxAllocSize {
		return nil
	}
	idx := bits.Len32(uint32(size - 1))
	p := alloc.buffers[idx].Get().(*[]byte)
	*p = (*p)[:size]
	return p
}

// Put returns a []byte to pool for future use, where cap(*p) must be an exact 2^n.
func (alloc *Allocator) Put(p *[]byte) error {
	if p == nil {
		return errInvalidBuf
	}
	c := cap(*p)
	if c == 0 || c > MaxAllocSize || (c&(c-1)) != 0 {
		return errInvalidBuf
	}
	idx := bits.Len32(uint32(c - 1))
	alloc.buffers[idx].Put(p)
	return nil
}
