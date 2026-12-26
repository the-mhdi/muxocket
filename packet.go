package muxocket

import (
	"encoding/binary"
)

// Short Header (1-RTT data/control packet) bit layout.
const (
	shortFlagHeaderMask uint8 = 0xC0
	shortFlagBase       uint8 = 0x40 // Bit7=0 (Short Header), Bit6=1 (Fixed Bit)
	shortFlagHasLength  uint8 = 0x20 // Bit5=1 -> varint PacketLength follows SessionID
	shortFlagKeyPhase   uint8 = 0x04 // Bit2 (Header-Protected) -> RFC 9001 Key Phase
	shortFlagPNLenMask  uint8 = 0x03 // Bits1..0 (Header-Protected) -> pnLen - 1 (0..3 -> 1..4B)
	shortFlagHPMask     uint8 = 0x1F // Lower 5 bits protected by Header Protection

	ShortHeaderBaseLen       = 9  // 1-byte flags + 8-byte SessionID
	MaxShortHeaderLen        = 17 // 1 flags + 8 SID + 4 varint length + 4 PN
	MaxDatagramFrameOverhead = 48 // 13 short hdr + 16 AEAD tag + 19 worst-case STREAM frame header

	// Long Header (Handshake & Stateless Retry) layout:
	//   Byte 0: flags (0xC0 Init | 0xD0 Resp | 0xE0 Retry)
	//   Byte 1: protocol version (3)
	//   Bytes 2..3: big-endian uint16 payload length
	longHeaderLen        = 4
	longFlagMask         = 0xF0
	longPktHandshakeInit = 0xC0
	longPktHandshakeResp = 0xD0
	longPktRetry         = 0xE0
)

// Varint-encoded frame types inside a v3 packet payload.
const (
	frameTypePadding         uint8 = 0x00
	frameTypePing            uint8 = 0x01
	frameTypePong            uint8 = 0x02
	frameTypeAck             uint8 = 0x03
	frameTypeStreamBase      uint8 = 0x08 // 0x08..0x0F (bit0=FIN, bit1=OFF, bit2=LEN)
	frameStreamBitFin        uint8 = 0x01
	frameStreamBitOff        uint8 = 0x02
	frameStreamBitLen        uint8 = 0x04
	frameTypeResetStream     uint8 = 0x10
	frameTypeMaxData         uint8 = 0x11
	frameTypeMaxStreamData   uint8 = 0x12
	frameTypeGoAway          uint8 = 0x13
	frameTypeNewSessionID    uint8 = 0x14
	frameTypeRetireSessionID uint8 = 0x15
)

const maxAckRanges = 32

// ackRange is an inclusive packet-number range [low, high].
type ackRange struct {
	low  uint64
	high uint64
}

// ackFrame is a stack-allocatable RFC 9000 Section 19.3 SACK frame.
type ackFrame struct {
	largestAcked uint64
	ackDelayUs   uint64
	rangeCount   int
	ranges       [maxAckRanges]ackRange // descending order: ranges[0].high == largestAcked
}

func isShortHeader(firstByte uint8) bool {
	return (firstByte & shortFlagHeaderMask) == shortFlagBase
}

func isLongHeader(firstByte uint8) bool {
	return (firstByte & shortFlagHeaderMask) == 0xC0
}

func encodedAckFrameSize(af *ackFrame) int {
	if af == nil || af.rangeCount <= 0 {
		return 0
	}
	firstRange := af.ranges[0].high - af.ranges[0].low
	n := 1 + // type
		varintLen(af.largestAcked) +
		varintLen(af.ackDelayUs) +
		varintLen(uint64(af.rangeCount-1)) +
		varintLen(firstRange)
	prevLow := af.ranges[0].low
	for i := 1; i < af.rangeCount; i++ {
		r := af.ranges[i]
		// RFC 9000: gap = prevLow - r.high - 2
		gap := prevLow - r.high - 2
		rlen := r.high - r.low
		n += varintLen(gap) + varintLen(rlen)
		prevLow = r.low
	}
	return n
}

func appendAckFrame(dst []byte, af *ackFrame) []byte {
	if af == nil || af.rangeCount <= 0 {
		return dst
	}
	firstRange := af.ranges[0].high - af.ranges[0].low
	dst = append(dst, frameTypeAck)
	dst = appendVarint(dst, af.largestAcked)
	dst = appendVarint(dst, af.ackDelayUs)
	dst = appendVarint(dst, uint64(af.rangeCount-1))
	dst = appendVarint(dst, firstRange)
	prevLow := af.ranges[0].low
	for i := 1; i < af.rangeCount; i++ {
		r := af.ranges[i]
		gap := prevLow - r.high - 2
		rlen := r.high - r.low
		dst = appendVarint(dst, gap)
		dst = appendVarint(dst, rlen)
		prevLow = r.low
	}
	return dst
}

// parseAckFrame decodes an RFC 9000 ACK frame starting AFTER the frameTypeAck byte.
func parseAckFrame(b []byte, af *ackFrame) (int, bool) {
	pos := 0
	largest, n, ok := readVarint(b[pos:])
	if !ok {
		return 0, false
	}
	pos += n

	delayUs, n, ok := readVarint(b[pos:])
	if !ok {
		return 0, false
	}
	pos += n

	extraRanges, n, ok := readVarint(b[pos:])
	if !ok || extraRanges > 1024 {
		return 0, false
	}
	pos += n

	firstRange, n, ok := readVarint(b[pos:])
	if !ok || firstRange > largest {
		return 0, false
	}
	pos += n

	af.largestAcked = largest
	af.ackDelayUs = delayUs
	af.rangeCount = 1
	smallest := largest - firstRange
	af.ranges[0] = ackRange{low: smallest, high: largest}

	for i := uint64(0); i < extraRanges; i++ {
		gap, n, ok := readVarint(b[pos:])
		if !ok {
			return 0, false
		}
		pos += n
		rlen, n, ok := readVarint(b[pos:])
		if !ok {
			return 0, false
		}
		pos += n

		// RFC 9000 Section 19.3.1: smallest_next_high = smallest - gap - 2
		if smallest < gap+2 {
			return 0, false
		}
		high := smallest - gap - 2
		if rlen > high {
			return 0, false
		}
		low := high - rlen
		if af.rangeCount < maxAckRanges {
			af.ranges[af.rangeCount] = ackRange{low: low, high: high}
			af.rangeCount++
		}
		smallest = low
	}
	return pos, true
}

func encodedStreamFrameSize(chID uint32, offset uint64, payloadLen int, isFin, omitLen bool) int {
	n := 1 + varintLen(uint64(chID))
	if offset > 0 {
		n += varintLen(offset)
	}
	if !omitLen {
		n += varintLen(uint64(payloadLen))
	}
	return n + payloadLen
}

func appendStreamFrame(dst []byte, chID uint32, offset uint64, payload []byte, isFin, omitLen bool) []byte {
	ft := frameTypeStreamBase
	if isFin {
		ft |= frameStreamBitFin
	}
	if offset > 0 {
		ft |= frameStreamBitOff
	}
	if !omitLen {
		ft |= frameStreamBitLen
	}
	dst = append(dst, ft)
	dst = appendVarint(dst, uint64(chID))
	if offset > 0 {
		dst = appendVarint(dst, offset)
	}
	if !omitLen {
		dst = appendVarint(dst, uint64(len(payload)))
	}
	if len(payload) > 0 {
		dst = append(dst, payload...)
	}
	return dst
}

func encodedWriteFrameSize(f *writeFrame, af *ackFrame, omitLen bool) int {
	switch f.flag {
	case FLG_DATA:
		return encodedStreamFrameSize(f.chID, f.offset, int(f.length), false, omitLen)
	case FLG_FIN:
		return encodedStreamFrameSize(f.chID, f.offset, 0, true, omitLen)
	case FLG_ACK:
		return encodedAckFrameSize(af)
	case FLG_UPD:
		if f.chID == 0 {
			return 1 + varintLen(uint64(f.length)) + varintLen(f.offset)
		}
		return 1 + varintLen(uint64(f.chID)) + varintLen(uint64(f.length)) + varintLen(f.offset)
	case FLG_RST:
		return 1 + varintLen(uint64(f.chID))
	case FLG_PING:
		return 1 + varintLen(uint64(f.chID))
	case FLG_PONG:
		return 1 + varintLen(uint64(f.chID))
	case FLG_GOAWAY:
		return 1
	case FLG_NEW_SID:
		return 1 + varintLen(f.seq) + varintLen(f.retirePrior) + 8
	case FLG_RETIRE_SID:
		return 1 + varintLen(f.seq)
	default:
		return 0
	}
}

func appendWriteFrame(dst []byte, f *writeFrame, af *ackFrame, omitLen bool) []byte {
	switch f.flag {
	case FLG_DATA:
		var payload []byte
		if f.length > 0 && f.pBuf != nil {
			payload = (*f.pBuf)[:f.length]
		}
		return appendStreamFrame(dst, f.chID, f.offset, payload, false, omitLen)
	case FLG_FIN:
		return appendStreamFrame(dst, f.chID, f.offset, nil, true, omitLen)
	case FLG_ACK:
		return appendAckFrame(dst, af)
	case FLG_UPD:
		if f.chID == 0 {
			dst = append(dst, frameTypeMaxData)
			dst = appendVarint(dst, uint64(f.length))
			return appendVarint(dst, f.offset)
		}
		dst = append(dst, frameTypeMaxStreamData)
		dst = appendVarint(dst, uint64(f.chID))
		dst = appendVarint(dst, uint64(f.length))
		return appendVarint(dst, f.offset)
	case FLG_RST:
		dst = append(dst, frameTypeResetStream)
		return appendVarint(dst, uint64(f.chID))
	case FLG_PING:
		dst = append(dst, frameTypePing)
		return appendVarint(dst, uint64(f.chID))
	case FLG_PONG:
		dst = append(dst, frameTypePong)
		return appendVarint(dst, uint64(f.chID))
	case FLG_GOAWAY:
		return append(dst, frameTypeGoAway)
	case FLG_NEW_SID:
		dst = append(dst, frameTypeNewSessionID)
		dst = appendVarint(dst, f.seq)
		dst = appendVarint(dst, f.retirePrior)
		var sidBuf [8]byte
		binary.BigEndian.PutUint64(sidBuf[:], f.sid)
		return append(dst, sidBuf[:]...)
	case FLG_RETIRE_SID:
		dst = append(dst, frameTypeRetireSessionID)
		return appendVarint(dst, f.seq)
	default:
		return dst
	}
}
