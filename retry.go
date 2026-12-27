package muxocket

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// StatelessRetryMode controls when ListenPacket requires a stateless HMAC
// Retry cookie challenge before running handshake cryptography or allocating
// session state.
type StatelessRetryMode uint8

const (
	// RetryAuto keeps new handshakes at 1-RTT under normal load and activates
	// stateless Retry cookies automatically under session or burst pressure.
	RetryAuto StatelessRetryMode = 0
	// RetryAlways requires a valid Retry cookie for every new datagram session.
	RetryAlways StatelessRetryMode = 1
	// RetryNever disables Retry cookies (MaxSessions cap is still enforced).
	RetryNever StatelessRetryMode = 2
)

const (
	retryTokenLen          = 32
	retryPayloadLen        = 8 + 1 + retryTokenLen // 41 bytes (+ 4B long header = 45B wire)
	retryTokenTTLSec       = 15
	retrySecretRotateAfter = 5 * time.Minute
	maxSpentRetrySalts     = 65536

	DefaultMaxSessions           = 65536
	DefaultRetryTriggerThreshold = 128
)

type retryManager struct {
	mode      StatelessRetryMode
	threshold int

	mu          sync.RWMutex
	curSecret   [32]byte
	prevSecret  [32]byte
	hasPrev     bool
	lastRotated time.Time

	// Two-generation bounded single-use token tracker with FIFO eviction on saturation
	// (prevents Retry token replay within TTL without allowing global saturation lockout).
	spentMu         sync.Mutex
	curSpent        map[uint64]struct{}
	curRing         []uint64
	curRingPos      int
	prevSpent       map[uint64]struct{}
	lastSpentRotate int64

	// Lock-free 1-second sliding handshake arrival counter for RetryAuto burst detection.
	windowSec   atomic.Int64
	windowCount atomic.Int64
}

func newRetryManager(mode StatelessRetryMode, threshold int) *retryManager {
	if threshold <= 0 {
		threshold = DefaultRetryTriggerThreshold
	}
	now := time.Now()
	rm := &retryManager{
		mode:            mode,
		threshold:       threshold,
		lastRotated:     now,
		lastSpentRotate: now.Unix(),
	}
	_, _ = rand.Read(rm.curSecret[:])
	return rm
}

// shouldChallenge returns true if a new (non-resumption) datagram handshake
// should be answered with a stateless PKT_RETRY before doing Ed25519/X25519 work.
func (rm *retryManager) shouldChallenge(activeSessions, acceptQueueLen, acceptQueueCap int) bool {
	if rm == nil {
		return false
	}
	switch rm.mode {
	case RetryNever:
		return false
	case RetryAlways:
		return true
	default: // RetryAuto
		nowSec := time.Now().Unix()
		prevSec := rm.windowSec.Load()
		var rate int64
		if prevSec != nowSec && rm.windowSec.CompareAndSwap(prevSec, nowSec) {
			rm.windowCount.Store(1)
			rate = 1
		} else {
			rate = rm.windowCount.Add(1)
		}

		if activeSessions >= rm.threshold {
			return true
		}
		if acceptQueueCap > 0 && acceptQueueLen >= acceptQueueCap/2 {
			return true
		}
		if int(rate) > rm.threshold {
			return true
		}
		return false
	}
}

func (rm *retryManager) maybeRotateSecret(now time.Time) {
	rm.mu.RLock()
	need := now.Sub(rm.lastRotated) >= retrySecretRotateAfter
	rm.mu.RUnlock()
	if !need {
		return
	}

	rm.mu.Lock()
	if now.Sub(rm.lastRotated) >= retrySecretRotateAfter {
		rm.prevSecret = rm.curSecret
		rm.hasPrev = true
		_, _ = rand.Read(rm.curSecret[:])
		rm.lastRotated = now
	}
	rm.mu.Unlock()
}

// computeAddrDigest hashes any transport address (UDP AddrPort, Raw IP, Unix, Ethernet MAC, etc.)
// into a fixed 32-byte digest with 0 allocs on the UDP fast path.
func computeAddrDigest(raddr net.Addr, uap netip.AddrPort) [32]byte {
	if uap.IsValid() {
		var raw [18]byte
		ip16 := uap.Addr().As16()
		copy(raw[0:16], ip16[:])
		binary.BigEndian.PutUint16(raw[16:18], uap.Port())
		return sha256.Sum256(raw[:])
	}
	if raddr == nil {
		return sha256.Sum256(nil)
	}
	h := sha256.New()
	h.Write([]byte(raddr.Network()))
	h.Write([]byte{0})
	h.Write([]byte(raddr.String()))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func computeRetryMAC(secret *[32]byte, issuedAt []byte, salt []byte, addrDigest *[32]byte) [16]byte {
	mac := hmac.New(sha256.New, secret[:])
	mac.Write([]byte("muxocket/v3 retry\x00"))
	mac.Write(issuedAt)
	mac.Write(salt)
	mac.Write(addrDigest[:])
	var full [32]byte
	mac.Sum(full[:0])
	var out [16]byte
	copy(out[:], full[:16])
	return out
}

// issueToken creates a 32-byte stateless HMAC Retry token bound to (raddr/uap, timestamp).
func (rm *retryManager) issueToken(raddr net.Addr, uap netip.AddrPort) [retryTokenLen]byte {
	now := time.Now()
	rm.maybeRotateSecret(now)

	var tok [retryTokenLen]byte
	binary.BigEndian.PutUint64(tok[0:8], uint64(now.Unix()))
	_, _ = rand.Read(tok[8:16])

	addrDigest := computeAddrDigest(raddr, uap)
	rm.mu.RLock()
	secret := rm.curSecret
	rm.mu.RUnlock()

	tag := computeRetryMAC(&secret, tok[0:8], tok[8:16], &addrDigest)
	copy(tok[16:32], tag[:])
	return tok
}

// verifyToken validates a 32-byte stateless Retry token and consumes it so it
// cannot be replayed to bypass single-use address validation within the TTL window.
func (rm *retryManager) verifyToken(token []byte, raddr net.Addr, uap netip.AddrPort) bool {
	if rm == nil || len(token) != retryTokenLen {
		return false
	}
	issuedAt := int64(binary.BigEndian.Uint64(token[0:8]))
	nowSec := time.Now().Unix()
	age := nowSec - issuedAt
	if age < -2 || age > retryTokenTTLSec {
		return false
	}

	addrDigest := computeAddrDigest(raddr, uap)
	rm.mu.RLock()
	cur := rm.curSecret
	prev := rm.prevSecret
	hasPrev := rm.hasPrev
	rm.mu.RUnlock()

	valid := false
	expected := computeRetryMAC(&cur, token[0:8], token[8:16], &addrDigest)
	if subtle.ConstantTimeCompare(token[16:32], expected[:]) == 1 {
		valid = true
	} else if hasPrev {
		expectedPrev := computeRetryMAC(&prev, token[0:8], token[8:16], &addrDigest)
		if subtle.ConstantTimeCompare(token[16:32], expectedPrev[:]) == 1 {
			valid = true
		}
	}
	if !valid {
		return false
	}

	return rm.consumeSpentToken(token, nowSec)
}

func (rm *retryManager) consumeSpentToken(token []byte, nowSec int64) bool {
	// Combine 64-bit random salt and first 64 bits of MAC tag into a 64-bit token ID.
	key := binary.BigEndian.Uint64(token[8:16]) ^ binary.BigEndian.Uint64(token[16:24])

	rm.spentMu.Lock()
	defer rm.spentMu.Unlock()

	if nowSec-rm.lastSpentRotate >= retryTokenTTLSec+2 {
		rm.prevSpent = rm.curSpent
		rm.curSpent = nil
		rm.curRing = nil
		rm.curRingPos = 0
		rm.lastSpentRotate = nowSec
	}
	if rm.curSpent != nil {
		if _, used := rm.curSpent[key]; used {
			return false
		}
	}
	if rm.prevSpent != nil {
		if _, used := rm.prevSpent[key]; used {
			return false
		}
	}
	if rm.curSpent == nil {
		rm.curSpent = make(map[uint64]struct{}, 64)
	}
	if len(rm.curSpent) >= maxSpentRetrySalts {
		// Evict oldest spent salt (FIFO) instead of locking out all legitimate clients globally.
		oldest := rm.curRing[rm.curRingPos]
		delete(rm.curSpent, oldest)
		rm.curRing[rm.curRingPos] = key
		rm.curRingPos++
		if rm.curRingPos >= len(rm.curRing) {
			rm.curRingPos = 0
		}
		rm.curSpent[key] = struct{}{}
		return true
	}
	rm.curSpent[key] = struct{}{}
	rm.curRing = append(rm.curRing, key)
	return true
}

// buildRetryPacket constructs the 45-byte Long Header PKT_RETRY datagram.
func buildRetryPacket(echoRandom []byte, token *[retryTokenLen]byte) [longHeaderLen + retryPayloadLen]byte {
	var pkt [longHeaderLen + retryPayloadLen]byte
	pkt[0] = longPktRetry
	pkt[1] = PROTOCOL_VERSION
	binary.BigEndian.PutUint16(pkt[2:4], retryPayloadLen)
	copy(pkt[4:12], echoRandom[:8])
	pkt[12] = retryTokenLen
	copy(pkt[13:45], token[:])
	return pkt
}

// parseRetryPacket parses a PKT_RETRY payload (after the 4-byte Long Header).
func parseRetryPacket(payload []byte) (echoRandom [8]byte, token []byte, ok bool) {
	if len(payload) != retryPayloadLen {
		return echoRandom, nil, false
	}
	if payload[8] != retryTokenLen {
		return echoRandom, nil, false
	}
	copy(echoRandom[:], payload[0:8])
	return echoRandom, payload[9 : 9+retryTokenLen], true
}
