package muxocket

import (
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
)

const (
	maxVarint1 = (1 << 6) - 1
	maxVarint2 = (1 << 14) - 1
	maxVarint4 = (1 << 30) - 1
	maxVarint8 = (1 << 62) - 1
)

var errVarintTooShort = errors.New("varint truncated")

// varintLen returns the RFC 9000 Section 16 encoded byte length for v.
func varintLen(v uint64) int {
	switch {
	case v <= maxVarint1:
		return 1
	case v <= maxVarint2:
		return 2
	case v <= maxVarint4:
		return 4
	default:
		return 8
	}
}

// putVarint writes v as a QUIC varint into dst (which must have capacity >= varintLen(v))
// and returns the number of bytes written.
func putVarint(dst []byte, v uint64) int {
	switch {
	case v <= maxVarint1:
		dst[0] = byte(v)
		return 1
	case v <= maxVarint2:
		binary.BigEndian.PutUint16(dst[:2], uint16(v)|0x4000)
		return 2
	case v <= maxVarint4:
		binary.BigEndian.PutUint32(dst[:4], uint32(v)|0x80000000)
		return 4
	default:
		if v > maxVarint8 {
			v = maxVarint8
		}
		binary.BigEndian.PutUint64(dst[:8], v|0xC000000000000000)
		return 8
	}
}

// appendVarint appends v as a QUIC varint to dst.
func appendVarint(dst []byte, v uint64) []byte {
	switch {
	case v <= maxVarint1:
		return append(dst, byte(v))
	case v <= maxVarint2:
		return append(dst, byte(v>>8)|0x40, byte(v))
	case v <= maxVarint4:
		return append(dst, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v))
	default:
		if v > maxVarint8 {
			v = maxVarint8
		}
		return append(dst,
			byte(v>>56)|0xC0, byte(v>>48), byte(v>>40), byte(v>>32),
			byte(v>>24), byte(v>>16), byte(v>>8), byte(v),
		)
	}
}

// readVarint parses one QUIC varint from b. Returns (value, bytesRead, ok).
func readVarint(b []byte) (uint64, int, bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	first := b[0]
	switch first >> 6 {
	case 0:
		return uint64(first & 0x3F), 1, true
	case 1:
		if len(b) < 2 {
			return 0, 0, false
		}
		v := uint64(first&0x3F)<<8 | uint64(b[1])
		return v, 2, true
	case 2:
		if len(b) < 4 {
			return 0, 0, false
		}
		v := uint64(first&0x3F)<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
		return v, 4, true
	default:
		if len(b) < 8 {
			return 0, 0, false
		}
		v := uint64(first&0x3F)<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
			uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
		return v, 8, true
	}
}

// readVarintInto reads a QUIC varint from a byte stream directly into buf[off:off+n]
// (caller guarantees len(buf)-off >= 8), avoiding per-packet heap escapes on streams.
func readVarintInto(r io.Reader, buf []byte, off int) (uint64, int, error) {
	if _, err := io.ReadFull(r, buf[off:off+1]); err != nil {
		return 0, 0, err
	}
	n := 1 << (buf[off] >> 6)
	if n > 1 {
		if _, err := io.ReadFull(r, buf[off+1:off+n]); err != nil {
			return 0, 0, err
		}
	}
	val, _, ok := readVarint(buf[off : off+n])
	if !ok {
		return 0, 0, errVarintTooShort
	}
	return val, n, nil
}

// packetNumberLen chooses the minimal 1..4 byte truncated packet number width
// per RFC 9000 Appendix A.2.
func packetNumberLen(pn, largestAcked uint64, hasAcked bool) int {
	var numUnacked uint64
	if !hasAcked {
		numUnacked = pn + 1
	} else if pn >= largestAcked {
		numUnacked = pn - largestAcked
	} else {
		numUnacked = 1
	}
	minBits := bits.Len64(numUnacked) + 1
	n := (minBits + 7) / 8
	if n < 1 {
		return 1
	}
	if n > 4 {
		return 4
	}
	return n
}

func putPacketNumber(dst []byte, pn uint64, pnLen int) {
	switch pnLen {
	case 1:
		dst[0] = byte(pn)
	case 2:
		dst[0] = byte(pn >> 8)
		dst[1] = byte(pn)
	case 3:
		dst[0] = byte(pn >> 16)
		dst[1] = byte(pn >> 8)
		dst[2] = byte(pn)
	case 4:
		binary.BigEndian.PutUint32(dst[:4], uint32(pn))
	}
}

func readTruncatedPN(b []byte, pnLen int) uint64 {
	switch pnLen {
	case 1:
		return uint64(b[0])
	case 2:
		return uint64(b[0])<<8 | uint64(b[1])
	case 3:
		return uint64(b[0])<<16 | uint64(b[1])<<8 | uint64(b[2])
	default:
		return uint64(binary.BigEndian.Uint32(b[:4]))
	}
}

// decodePacketNumber reconstructs a full 62-bit packet number from a truncated
// 1..4 byte wire representation per RFC 9000 Appendix A.3.
func decodePacketNumber(largestPN uint64, hasRx bool, truncated uint64, pnLen int) uint64 {
	if !hasRx {
		return truncated
	}
	expectedPN := largestPN + 1
	pnNBits := uint(pnLen * 8)
	pnWin := uint64(1) << pnNBits
	pnHwin := pnWin / 2
	pnMask := pnWin - 1

	candidatePN := (expectedPN &^ pnMask) | truncated
	if candidatePN+pnHwin <= expectedPN && candidatePN < (uint64(1)<<62)-pnWin {
		return candidatePN + pnWin
	}
	if candidatePN > expectedPN+pnHwin && candidatePN >= pnWin {
		return candidatePN - pnWin
	}
	return candidatePN
}
