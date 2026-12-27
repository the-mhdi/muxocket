package muxocket

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/bits"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// CipherSuite selects the AEAD and Header Protection algorithm for Protocol v3.
type CipherSuite uint8

const (
	// CipherAuto lets the listener pick the cipher suite (prefers AES-128-GCM if mutually supported).
	CipherAuto CipherSuite = 0
	// CipherAES128GCM uses AES-128-GCM AEAD + AES-128-ECB Header Protection (RFC 9001).
	CipherAES128GCM CipherSuite = 1
	// CipherChaCha20Poly1305 uses ChaCha20-Poly1305 AEAD + ChaCha20 Header Protection (RFC 9001).
	CipherChaCha20Poly1305 CipherSuite = 2
)

const (
	cipherMaskAES128GCM        uint8 = 1 << 0
	cipherMaskChaCha20Poly1305 uint8 = 1 << 1
	cipherMaskAll              uint8 = cipherMaskAES128GCM | cipherMaskChaCha20Poly1305

	AEADTagSize    = 16
	hpSampleLen    = 16
	hpSampleOffset = 4 // RFC 9001 Section 5.4.2: sample starts 4 bytes after start of PN field

	// Default automatic key-update interval (well below RFC 9001 Section 6.6 2^23 AES-GCM limit).
	defaultKeyUpdatePackets uint64 = 1 << 22
	// RFC 9001 Section 6.6 AEAD integrity failure limits (forged packets across all keys).
	// Kept at RFC bounds so an off-path observer of cleartext SessionID cannot DoS-kill a session.
	integrityLimitAES128GCM        uint64 = 1 << 52
	integrityLimitChaCha20Poly1305 uint64 = 1 << 36
	// Peer-initiated Key Phase update rate limit (prevents per-packet HKDF CPU DoS).
	maxKeyUpdatesPerSec = 4
)

var (
	ErrCipherNegotiationFailed = errors.New("no mutually supported cipher suite")
	ErrDecryptFailed           = errors.New("packet authentication failed")
	ErrReplayPacket            = errors.New("replayed or stale packet number")
	ErrIntegrityLimitExceeded  = errors.New("AEAD decryption failure limit exceeded")
	ErrKeyUpdateRateLimit      = errors.New("peer key phase update rate limit exceeded")
)

func (c CipherSuite) String() string {
	switch c {
	case CipherAES128GCM:
		return "AES-128-GCM"
	case CipherChaCha20Poly1305:
		return "ChaCha20-Poly1305"
	default:
		return "Auto"
	}
}

func (c CipherSuite) maskBit() uint8 {
	switch c {
	case CipherAES128GCM:
		return cipherMaskAES128GCM
	case CipherChaCha20Poly1305:
		return cipherMaskChaCha20Poly1305
	default:
		return cipherMaskAll
	}
}

func selectCipherSuite(localPref CipherSuite, peerMask uint8, peerPref CipherSuite) (CipherSuite, error) {
	if localPref == CipherAES128GCM {
		if peerMask&cipherMaskAES128GCM != 0 {
			return CipherAES128GCM, nil
		}
		return 0, ErrCipherNegotiationFailed
	}
	if localPref == CipherChaCha20Poly1305 {
		if peerMask&cipherMaskChaCha20Poly1305 != 0 {
			return CipherChaCha20Poly1305, nil
		}
		return 0, ErrCipherNegotiationFailed
	}
	// CipherAuto: honor peer's explicit preference if valid, otherwise default to AES-128-GCM.
	if peerPref == CipherChaCha20Poly1305 && peerMask&cipherMaskChaCha20Poly1305 != 0 {
		return CipherChaCha20Poly1305, nil
	}
	if peerMask&cipherMaskAES128GCM != 0 {
		return CipherAES128GCM, nil
	}
	if peerMask&cipherMaskChaCha20Poly1305 != 0 {
		return CipherChaCha20Poly1305, nil
	}
	return 0, ErrCipherNegotiationFailed
}

// generateEphemeralX25519 creates a fresh Curve25519 keypair for PFS handshakes.
func generateEphemeralX25519() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

// headerProtector computes the 5-byte RFC 9001 header protection mask with 0 allocations.
type headerProtector struct {
	suite    CipherSuite
	aesBlock cipher.Block
	aesBuf   [16]byte  // single-goroutine scratch avoids interface escape on Encrypt
	chachaK  [8]uint32 // pre-decoded little-endian 32-byte ChaCha20 HP key
}

func newHeaderProtector(suite CipherSuite, hpKey []byte) (headerProtector, error) {
	hp := headerProtector{suite: suite}
	switch suite {
	case CipherAES128GCM:
		blk, err := aes.NewCipher(hpKey[:16])
		if err != nil {
			return hp, err
		}
		hp.aesBlock = blk
	case CipherChaCha20Poly1305:
		for i := 0; i < 8; i++ {
			hp.chachaK[i] = binary.LittleEndian.Uint32(hpKey[i*4 : i*4+4])
		}
	default:
		return hp, ErrCipherNegotiationFailed
	}
	return hp, nil
}

// mask computes the 5-byte RFC 9001 HP mask from a 16-byte ciphertext sample (0 allocs).
func (hp *headerProtector) mask(sample []byte) [5]byte {
	var out [5]byte
	if hp.suite == CipherAES128GCM {
		hp.aesBlock.Encrypt(hp.aesBuf[:], sample[:16])
		copy(out[:], hp.aesBuf[:5])
		return out
	}
	// RFC 9001 Section 5.4.4: ChaCha20 block with counter = LE32(sample[0:4]), nonce = sample[4:16].
	return chacha20HPMask(&hp.chachaK, sample[:16])
}

// chacha20HPMask computes the first 5 bytes of RFC 8439 ChaCha20 block(key, counter, nonce)
// with zero heap allocations.
func chacha20HPMask(k *[8]uint32, sample []byte) [5]byte {
	c0 := uint32(0x61707865)
	c1 := uint32(0x3320646e)
	c2 := uint32(0x79622d32)
	c3 := uint32(0x6b206574)

	k0, k1, k2, k3 := k[0], k[1], k[2], k[3]
	k4, k5, k6, k7 := k[4], k[5], k[6], k[7]

	ctr := binary.LittleEndian.Uint32(sample[0:4])
	n0 := binary.LittleEndian.Uint32(sample[4:8])
	n1 := binary.LittleEndian.Uint32(sample[8:12])
	n2 := binary.LittleEndian.Uint32(sample[12:16])

	x0, x1, x2, x3 := c0, c1, c2, c3
	x4, x5, x6, x7 := k0, k1, k2, k3
	x8, x9, x10, x11 := k4, k5, k6, k7
	x12, x13, x14, x15 := ctr, n0, n1, n2

	for i := 0; i < 10; i++ {
		// Column rounds
		x0 += x4
		x12 = bits.RotateLeft32(x12^x0, 16)
		x8 += x12
		x4 = bits.RotateLeft32(x4^x8, 12)
		x0 += x4
		x12 = bits.RotateLeft32(x12^x0, 8)
		x8 += x12
		x4 = bits.RotateLeft32(x4^x8, 7)

		x1 += x5
		x13 = bits.RotateLeft32(x13^x1, 16)
		x9 += x13
		x5 = bits.RotateLeft32(x5^x9, 12)
		x1 += x5
		x13 = bits.RotateLeft32(x13^x1, 8)
		x9 += x13
		x5 = bits.RotateLeft32(x5^x9, 7)

		x2 += x6
		x14 = bits.RotateLeft32(x14^x2, 16)
		x10 += x14
		x6 = bits.RotateLeft32(x6^x10, 12)
		x2 += x6
		x14 = bits.RotateLeft32(x14^x2, 8)
		x10 += x14
		x6 = bits.RotateLeft32(x6^x10, 7)

		x3 += x7
		x15 = bits.RotateLeft32(x15^x3, 16)
		x11 += x15
		x7 = bits.RotateLeft32(x7^x11, 12)
		x3 += x7
		x15 = bits.RotateLeft32(x15^x3, 8)
		x11 += x15
		x7 = bits.RotateLeft32(x7^x11, 7)

		// Diagonal rounds
		x0 += x5
		x15 = bits.RotateLeft32(x15^x0, 16)
		x10 += x15
		x5 = bits.RotateLeft32(x5^x10, 12)
		x0 += x5
		x15 = bits.RotateLeft32(x15^x0, 8)
		x10 += x15
		x5 = bits.RotateLeft32(x5^x10, 7)

		x1 += x6
		x12 = bits.RotateLeft32(x12^x1, 16)
		x11 += x12
		x6 = bits.RotateLeft32(x6^x11, 12)
		x1 += x6
		x12 = bits.RotateLeft32(x12^x1, 8)
		x11 += x12
		x6 = bits.RotateLeft32(x6^x11, 7)

		x2 += x7
		x13 = bits.RotateLeft32(x13^x2, 16)
		x8 += x13
		x7 = bits.RotateLeft32(x7^x8, 12)
		x2 += x7
		x13 = bits.RotateLeft32(x13^x2, 8)
		x8 += x13
		x7 = bits.RotateLeft32(x7^x8, 7)

		x3 += x4
		x14 = bits.RotateLeft32(x14^x3, 16)
		x9 += x14
		x4 = bits.RotateLeft32(x4^x9, 12)
		x3 += x4
		x14 = bits.RotateLeft32(x14^x3, 8)
		x9 += x14
		x4 = bits.RotateLeft32(x4^x9, 7)
	}

	w0 := x0 + c0
	w1 := x1 + c1
	var out [5]byte
	binary.LittleEndian.PutUint32(out[0:4], w0)
	out[4] = byte(w1)
	return out
}

// hmacSHA256Stack computes RFC 2104 HMAC-SHA256 strictly on the stack (0 allocs)
// for messages up to 96 bytes (all Protocol v3 HKDF Extract/Expand inputs are <= 64B).
func hmacSHA256Stack(key, msg []byte) [sha256.Size]byte {
	var kBlock [64]byte
	if len(key) > len(kBlock) {
		kh := sha256.Sum256(key)
		copy(kBlock[:], kh[:])
		wipeBytes(kh[:])
	} else {
		copy(kBlock[:], key)
	}

	var innerBuf [64 + 96]byte
	for i := 0; i < 64; i++ {
		innerBuf[i] = kBlock[i] ^ 0x36
	}
	var innerSum [sha256.Size]byte
	if len(msg) <= 96 {
		copy(innerBuf[64:], msg)
		innerSum = sha256.Sum256(innerBuf[:64+len(msg)])
	} else {
		h := sha256.New()
		h.Write(innerBuf[:64])
		h.Write(msg)
		h.Sum(innerSum[:0])
	}

	var outerBuf [64 + sha256.Size]byte
	for i := 0; i < 64; i++ {
		outerBuf[i] = kBlock[i] ^ 0x5c
	}
	copy(outerBuf[64:], innerSum[:])
	out := sha256.Sum256(outerBuf[:])

	wipeBytes(kBlock[:])
	wipeBytes(innerBuf[:])
	wipeBytes(innerSum[:])
	wipeBytes(outerBuf[:])
	return out
}

// hkdfExtractSHA256 computes RFC 5869 HKDF-Extract(salt, ikm) with 0 heap allocations.
func hkdfExtractSHA256(ikm, salt []byte) [sha256.Size]byte {
	if len(salt) == 0 {
		var zeroSalt [sha256.Size]byte
		return hmacSHA256Stack(zeroSalt[:], ikm)
	}
	return hmacSHA256Stack(salt, ikm)
}

// hkdfExpandSHA256 computes single-block RFC 5869 HKDF-Expand(prk, info, L)
// for L <= 32 with 0 heap allocations.
func hkdfExpandSHA256(prk []byte, info string) [sha256.Size]byte {
	var msg [64]byte
	n := copy(msg[:], info)
	msg[n] = 0x01
	out := hmacSHA256Stack(prk, msg[:n+1])
	wipeBytes(msg[:n+1])
	return out
}

// aeadKeyGen holds one immutable directional AEAD key generation (RFC 9001 Key Phase).
type aeadKeyGen struct {
	aead   cipher.AEAD
	iv     [12]byte
	secret [32]byte
	phase  bool
	gen    uint64
}

func deriveAEADKeyGen(suite CipherSuite, secret []byte, phase bool, gen uint64) (*aeadKeyGen, error) {
	keyLen := 16
	if suite == CipherChaCha20Poly1305 {
		keyLen = 32
	}
	keyBuf := hkdfExpandSHA256(secret, "muxocket v3 key")
	ivBuf := hkdfExpandSHA256(secret, "muxocket v3 iv")
	defer wipeBytes(keyBuf[:])
	defer wipeBytes(ivBuf[:])

	var aead cipher.AEAD
	switch suite {
	case CipherAES128GCM:
		blk, err := aes.NewCipher(keyBuf[:keyLen])
		if err != nil {
			return nil, err
		}
		aead, err = cipher.NewGCM(blk)
		if err != nil {
			return nil, err
		}
	case CipherChaCha20Poly1305:
		var err error
		aead, err = chacha20poly1305.New(keyBuf[:keyLen])
		if err != nil {
			return nil, err
		}
	default:
		return nil, ErrCipherNegotiationFailed
	}

	kg := &aeadKeyGen{
		aead:  aead,
		phase: phase,
		gen:   gen,
	}
	copy(kg.iv[:], ivBuf[:12])
	copy(kg.secret[:], secret)
	return kg, nil
}

func (kg *aeadKeyGen) nextKeyGen(suite CipherSuite) (*aeadKeyGen, error) {
	nextSecret := hkdfExpandSHA256(kg.secret[:], "muxocket v3 ku")
	defer wipeBytes(nextSecret[:])
	return deriveAEADKeyGen(suite, nextSecret[:], !kg.phase, kg.gen+1)
}

func writePacketNonce(dst *[12]byte, iv *[12]byte, pn uint64) {
	*dst = *iv
	var pnBuf [8]byte
	binary.BigEndian.PutUint64(pnBuf[:], pn)
	for i := 0; i < 8; i++ {
		dst[4+i] ^= pnBuf[i]
	}
}

// replayWindow is a 4096-packet sliding bitmap rejecting duplicate and stale packets (0 allocs).
type replayWindow struct {
	initialized bool
	largest     uint64
	bits        [64]uint64 // 64 * 64 = 4096 packets
}

const replayWindowSize = 4096

func (w *replayWindow) check(pn uint64) bool {
	if !w.initialized {
		return true
	}
	if pn > w.largest {
		return true
	}
	diff := w.largest - pn
	if diff >= replayWindowSize {
		return false
	}
	word := diff >> 6
	bit := diff & 63
	return (w.bits[word] & (uint64(1) << bit)) == 0
}

func (w *replayWindow) record(pn uint64) {
	if !w.initialized {
		w.initialized = true
		w.largest = pn
		w.bits[0] = 1
		return
	}
	if pn > w.largest {
		shift := pn - w.largest
		if shift >= replayWindowSize {
			w.bits = [64]uint64{}
		} else {
			wordShift := int(shift >> 6)
			bitShift := uint(shift & 63)
			if wordShift > 0 {
				for i := len(w.bits) - 1; i >= wordShift; i-- {
					w.bits[i] = w.bits[i-wordShift]
				}
				for i := 0; i < wordShift; i++ {
					w.bits[i] = 0
				}
			}
			if bitShift > 0 {
				for i := len(w.bits) - 1; i > 0; i-- {
					w.bits[i] = (w.bits[i] << bitShift) | (w.bits[i-1] >> (64 - bitShift))
				}
				w.bits[0] <<= bitShift
			}
		}
		w.largest = pn
		w.bits[0] |= 1
		return
	}
	diff := w.largest - pn
	if diff >= replayWindowSize {
		return
	}
	w.bits[diff>>6] |= uint64(1) << (diff & 63)
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// zeroize wipes the HKDF chaining secret. Note: iv, phase, and aead remain
// immutable so lock-free readers (sealAndProtect / unprotectAndOpen) never race.
func (kg *aeadKeyGen) zeroize() {
	if kg != nil {
		wipeBytes(kg.secret[:])
	}
}

// rxKeyState is an immutable snapshot of receive key generations published via
// atomic.Pointer so steady-state unprotectAndOpen is completely lock-free.
type rxKeyState struct {
	cur        *aeadKeyGen
	prev       *aeadKeyGen
	next       *aeadKeyGen
	curStartPN uint64
	closed     bool
}

// closedRxKeyState is an immutable zero-secret sentinel stored on zeroize() to avoid
// allocating a new rxKeyState during Session.Close().
var closedRxKeyState = &rxKeyState{
	cur:    &aeadKeyGen{},
	next:   &aeadKeyGen{},
	closed: true,
}

// packetCrypto manages per-session RFC 9001 AEAD + Header Protection + Key Phase + Anti-Replay.
type packetCrypto struct {
	suite            CipherSuite
	baseMasterSecret [32]byte
	txHP             headerProtector
	rxHP             headerProtector

	txMu             sync.Mutex
	txCur            atomic.Pointer[aeadKeyGen] // lock-free read on hot TX path
	txPacketsInPhase atomic.Uint64
	keyUpdateLimit   uint64
	txNonce          [12]byte // single-writer scratch avoids cipher.AEAD interface escape
	closed           bool

	rxMu              sync.Mutex
	rxState           atomic.Pointer[rxKeyState] // lock-free read on hot RX path
	rxKeyUpdateWinSec int64
	rxKeyUpdateWinCnt int
	rxReplay          replayWindow  // owned exclusively by single Session.readLoop goroutine
	rxReplayLargest   atomic.Uint64 // atomic mirror for rekeyOnResumption
	rxNonce           [12]byte      // single-reader scratch avoids cipher.AEAD interface escape
	rxDecryptFailures atomic.Uint64
	integrityLimit    uint64

	// Tracked atomically for read-only stats / tests.
	txKeyPhase atomic.Uint64
}

func newPacketCrypto(
	suite CipherSuite,
	myEphPriv *ecdh.PrivateKey,
	peerEphPubBytes []byte,
	transcriptHash []byte,
	isClient bool,
) (*packetCrypto, error) {
	peerEphPub, err := ecdh.X25519().NewPublicKey(peerEphPubBytes)
	if err != nil {
		return nil, err
	}
	shared, err := myEphPriv.ECDH(peerEphPub)
	if err != nil {
		return nil, err
	}
	defer wipeBytes(shared)

	master := hkdfExtractSHA256(shared, transcriptHash)
	defer wipeBytes(master[:])
	c2sSecret := hkdfExpandSHA256(master[:], "muxocket v3 c2s")
	defer wipeBytes(c2sSecret[:])
	s2cSecret := hkdfExpandSHA256(master[:], "muxocket v3 s2c")
	defer wipeBytes(s2cSecret[:])

	txSec, rxSec := s2cSecret[:], c2sSecret[:]
	if isClient {
		txSec, rxSec = c2sSecret[:], s2cSecret[:]
	}

	hpKeyLen := 16
	if suite == CipherChaCha20Poly1305 {
		hpKeyLen = 32
	}
	txHPKey := hkdfExpandSHA256(txSec, "muxocket v3 hp")
	defer wipeBytes(txHPKey[:])
	rxHPKey := hkdfExpandSHA256(rxSec, "muxocket v3 hp")
	defer wipeBytes(rxHPKey[:])

	txHP, err := newHeaderProtector(suite, txHPKey[:hpKeyLen])
	if err != nil {
		return nil, err
	}
	rxHP, err := newHeaderProtector(suite, rxHPKey[:hpKeyLen])
	if err != nil {
		return nil, err
	}

	txCur, err := deriveAEADKeyGen(suite, txSec, false, 0)
	if err != nil {
		return nil, err
	}
	rxCur, err := deriveAEADKeyGen(suite, rxSec, false, 0)
	if err != nil {
		return nil, err
	}

	intLim := integrityLimitAES128GCM
	if suite == CipherChaCha20Poly1305 {
		intLim = integrityLimitChaCha20Poly1305
	}
	pc := &packetCrypto{
		suite:          suite,
		txHP:           txHP,
		rxHP:           rxHP,
		keyUpdateLimit: defaultKeyUpdatePackets,
		integrityLimit: intLim,
	}
	pc.txCur.Store(txCur)
	pc.rxState.Store(&rxKeyState{cur: rxCur})
	copy(pc.baseMasterSecret[:], master[:])
	return pc, nil
}

// zeroize wipes retained key secrets from memory on session shutdown.
func (pc *packetCrypto) zeroize() {
	if pc == nil {
		return
	}
	pc.txMu.Lock()
	pc.rxMu.Lock()
	pc.closed = true
	wipeBytes(pc.baseMasterSecret[:])
	if cur := pc.txCur.Load(); cur != nil {
		cur.zeroize()
	}
	if st := pc.rxState.Load(); st != nil {
		st.cur.zeroize()
		st.prev.zeroize()
		st.next.zeroize()
		pc.rxState.Store(closedRxKeyState)
	}
	pc.rxMu.Unlock()
	pc.txMu.Unlock()
}

// computeX25519Shared parses a peer's 32-byte X25519 public key and computes the
// ECDH shared secret, rejecting low-order points (all-zero output) per RFC 7748.
func computeX25519Shared(myEphPriv *ecdh.PrivateKey, peerEphPubBytes []byte) ([]byte, error) {
	peerEphPub, err := ecdh.X25519().NewPublicKey(peerEphPubBytes)
	if err != nil {
		return nil, err
	}
	return myEphPriv.ECDH(peerEphPub)
}

// rekeyOnResumption ratchets both TX and RX traffic keys (and baseMasterSecret)
// with fresh ephemeral X25519 PFS material bound to the handshake transcript,
// keeping header protection keys and monotonic packet numbers.
func (pc *packetCrypto) rekeyOnResumption(
	myEphPriv *ecdh.PrivateKey,
	peerEphPubBytes []byte,
	transcriptHash []byte,
	resumeNonce uint16,
	isClient bool,
) error {
	if pc == nil {
		return nil
	}
	shared, err := computeX25519Shared(myEphPriv, peerEphPubBytes)
	if err != nil {
		return err
	}
	defer wipeBytes(shared)
	return pc.rekeyOnResumptionShared(shared, transcriptHash, resumeNonce, isClient)
}

func (pc *packetCrypto) rekeyOnResumptionShared(
	shared []byte,
	transcriptHash []byte,
	resumeNonce uint16,
	isClient bool,
) error {
	if pc == nil {
		return nil
	}

	pc.txMu.Lock()
	pc.rxMu.Lock()
	defer pc.rxMu.Unlock()
	defer pc.txMu.Unlock()
	if pc.closed {
		return ErrSessionClosed
	}

	var salt [32 + 32]byte
	copy(salt[0:32], pc.baseMasterSecret[:])
	copy(salt[32:64], transcriptHash[:32])
	defer wipeBytes(salt[:])

	master := hkdfExtractSHA256(shared, salt[:])
	defer wipeBytes(master[:])
	c2sSec := hkdfExpandSHA256(master[:], "muxocket v3 resume c2s")
	defer wipeBytes(c2sSec[:])
	s2cSec := hkdfExpandSHA256(master[:], "muxocket v3 resume s2c")
	defer wipeBytes(s2cSec[:])
	nextBase := hkdfExpandSHA256(master[:], "muxocket v3 next base")
	defer wipeBytes(nextBase[:])

	txSec, rxSec := s2cSec[:], c2sSec[:]
	if isClient {
		txSec, rxSec = c2sSec[:], s2cSec[:]
	}

	// Deterministic phase bit from resumeNonce guarantees TX/RX phase alignment
	// even if an earlier automatic key-update packet was lost before disconnect.
	phase := (resumeNonce & 1) == 1
	oldTX := pc.txCur.Load()
	oldRX := pc.rxState.Load()
	newTX, err := deriveAEADKeyGen(pc.suite, txSec, phase, oldTX.gen+1)
	if err != nil {
		return err
	}
	newRX, err := deriveAEADKeyGen(pc.suite, rxSec, phase, oldRX.cur.gen+1)
	if err != nil {
		return err
	}

	// Ratchet baseMasterSecret forward for post-compromise security and wipe discarded secrets.
	copy(pc.baseMasterSecret[:], nextBase[:])
	pc.txCur.Store(newTX)
	pc.txPacketsInPhase.Store(0)
	pc.txKeyPhase.Store(newTX.gen)
	oldTX.zeroize()

	oldRX.prev.zeroize()
	oldRX.next.zeroize()
	pc.rxState.Store(&rxKeyState{
		cur:        newRX,
		prev:       oldRX.cur,
		curStartPN: pc.rxReplayLargest.Load(),
	})
	return nil
}

// initiateKeyUpdate performs an RFC 9001 Section 6.1 TX key phase update.
func (pc *packetCrypto) initiateKeyUpdate() error {
	if pc == nil {
		return nil
	}
	pc.txMu.Lock()
	defer pc.txMu.Unlock()
	if pc.closed {
		return ErrSessionClosed
	}
	cur := pc.txCur.Load()
	next, err := cur.nextKeyGen(pc.suite)
	if err != nil {
		return err
	}
	pc.txCur.Store(next)
	pc.txPacketsInPhase.Store(0)
	pc.txKeyPhase.Store(next.gen)
	cur.zeroize()
	return nil
}

// sealAndProtect encrypts plaintext in-place inside pktBuf and applies RFC 9001 Header Protection.
// Lock-free on the hot TX path; acquires txMu only on rare key phase rotation.
func (pc *packetCrypto) sealAndProtect(pktBuf []byte, pnOffset, pnLen, plainLen int, pn uint64) []byte {
	kg := pc.txCur.Load()
	if pc.keyUpdateLimit > 0 && pc.txPacketsInPhase.Add(1) > pc.keyUpdateLimit {
		pc.txMu.Lock()
		cur := pc.txCur.Load()
		if !pc.closed && pc.txPacketsInPhase.Load() > pc.keyUpdateLimit {
			if next, err := cur.nextKeyGen(pc.suite); err == nil {
				pc.txCur.Store(next)
				pc.txPacketsInPhase.Store(1)
				pc.txKeyPhase.Store(next.gen)
				cur.zeroize()
				cur = next
			}
		}
		kg = cur
		pc.txMu.Unlock()
	}

	if kg.phase {
		pktBuf[0] |= shortFlagKeyPhase
	} else {
		pktBuf[0] &^= shortFlagKeyPhase
	}

	hdrLen := pnOffset + pnLen
	aad := pktBuf[:hdrLen]
	plaintext := pktBuf[hdrLen : hdrLen+plainLen]
	writePacketNonce(&pc.txNonce, &kg.iv, pn)

	// In-place AEAD Seal (Go crypto/cipher explicitly supports dst == plaintext[:0]).
	sealed := kg.aead.Seal(plaintext[:0], pc.txNonce[:], plaintext, aad)
	totalLen := hdrLen + len(sealed)

	// RFC 9001 Section 5.4: sample starts at pnOffset + 4 (16 bytes).
	sample := pktBuf[pnOffset+hpSampleOffset : pnOffset+hpSampleOffset+hpSampleLen]
	mask := pc.txHP.mask(sample)
	pktBuf[0] ^= mask[0] & shortFlagHPMask
	for i := 0; i < pnLen; i++ {
		pktBuf[pnOffset+i] ^= mask[1+i]
	}

	return pktBuf[:totalLen]
}

// unprotectAndOpen removes Header Protection, reconstructs PN, checks anti-replay,
// and decrypts/authenticates the packet in-place.
func (pc *packetCrypto) unprotectAndOpen(pkt []byte, pnOffset int) ([]byte, uint64, error) {
	if len(pkt) < pnOffset+hpSampleOffset+hpSampleLen {
		return nil, 0, ErrDecryptFailed
	}

	sample := pkt[pnOffset+hpSampleOffset : pnOffset+hpSampleOffset+hpSampleLen]
	mask := pc.rxHP.mask(sample)

	firstByte := pkt[0] ^ (mask[0] & shortFlagHPMask)
	if (firstByte & 0x18) != 0 { // RFC 9000 Section 17.3.1: reserved bits must be 0
		return nil, 0, ErrDecryptFailed
	}
	pnLen := int(firstByte&shortFlagPNLenMask) + 1
	keyPhase := (firstByte & shortFlagKeyPhase) != 0
	hdrLen := pnOffset + pnLen
	if len(pkt) < hdrLen+AEADTagSize {
		return nil, 0, ErrDecryptFailed
	}

	pkt[0] = firstByte
	for i := 0; i < pnLen; i++ {
		pkt[pnOffset+i] ^= mask[1+i]
	}
	truncatedPN := readTruncatedPN(pkt[pnOffset:hdrLen], pnLen)

	// Lock-free hot RX path: rxReplay is owned exclusively by the single Session.readLoop
	// goroutine, and rxState is published atomically on rare key updates / resumption / close.
	st := pc.rxState.Load()
	if st == nil || st.closed {
		return nil, 0, ErrSessionClosed
	}

	pn := decodePacketNumber(pc.rxReplay.largest, pc.rxReplay.initialized, truncatedPN, pnLen)
	if !pc.rxReplay.check(pn) {
		return nil, 0, ErrReplayPacket
	}

	// RFC 9001 Section 6.1: Only a packet strictly newer than largest received PN may promote keys.
	allowPromote := !pc.rxReplay.initialized || pn > pc.rxReplay.largest
	cur := st.cur
	prev := st.prev
	next := st.next

	aad := pkt[:hdrLen]
	ct := pkt[hdrLen:]

	// Select candidate key generation based on KeyPhase bit.
	var primary, fallback *aeadKeyGen
	var usedNext bool
	if keyPhase == cur.phase {
		primary = cur
		if prev != nil && prev.phase == keyPhase {
			fallback = prev
		}
	} else {
		// KeyPhase differs from current: either a newly initiated key update (next, only for newer PNs)
		// or a delayed out-of-order packet from the previous phase (prev).
		if allowPromote {
			if next == nil {
				// Lazily derive and cache the next key generation at most once per current generation:
				// avoids speculative HKDF + AEAD setup on every handshake while staying DoS-safe.
				pc.rxMu.Lock()
				curSt := pc.rxState.Load()
				if pc.closed || curSt == nil || curSt.closed {
					pc.rxMu.Unlock()
					return nil, 0, ErrSessionClosed
				}
				if curSt.cur == cur {
					if curSt.next == nil {
						if derived, derr := curSt.cur.nextKeyGen(pc.suite); derr == nil {
							next = derived
							pc.rxState.Store(&rxKeyState{
								cur:        curSt.cur,
								prev:       curSt.prev,
								next:       derived,
								curStartPN: curSt.curStartPN,
							})
						}
					} else {
						next = curSt.next
					}
				}
				pc.rxMu.Unlock()
			}
			if next != nil && next.phase == keyPhase {
				primary = next
				usedNext = true
				if prev != nil && prev.phase == keyPhase {
					fallback = prev
				}
			}
		}
		if primary == nil && prev != nil && prev.phase == keyPhase {
			primary = prev
		}
	}

	if primary == nil {
		return nil, 0, pc.recordDecryptFailure()
	}

	var plain []byte
	var err error
	if fallback == nil {
		writePacketNonce(&pc.rxNonce, &primary.iv, pn)
		plain, err = primary.aead.Open(ct[:0], pc.rxNonce[:], ct, aad)
	} else {
		plainCap := len(ct) - AEADTagSize
		if plainCap < 1 {
			plainCap = 1
		}
		var tmpSlab *[]byte
		var dst []byte
		if plainCap <= MaxAllocSize {
			tmpSlab = defaultAllocator.Get(plainCap)
			dst = (*tmpSlab)[:0]
		} else {
			dst = make([]byte, 0, plainCap)
		}
		writePacketNonce(&pc.rxNonce, &primary.iv, pn)
		dec, err1 := primary.aead.Open(dst, pc.rxNonce[:], ct, aad)
		if err1 == nil {
			copy(ct, dec)
			plain = ct[:len(dec)]
		} else {
			usedNext = false
			writePacketNonce(&pc.rxNonce, &fallback.iv, pn)
			plain, err = fallback.aead.Open(ct[:0], pc.rxNonce[:], ct, aad)
		}
		if tmpSlab != nil {
			_ = defaultAllocator.Put(tmpSlab)
		}
	}
	if err != nil {
		return nil, 0, pc.recordDecryptFailure()
	}

	// Authentication succeeded: commit replay window; acquire rxMu ONLY on rare Key Phase
	// promotion or one-time expiry of obsolete rxPrev keys (RFC 9001 Section 6.5).
	if usedNext {
		pc.rxMu.Lock()
		curSt := pc.rxState.Load()
		if pc.closed || curSt == nil || curSt.closed {
			pc.rxMu.Unlock()
			return nil, 0, ErrSessionClosed
		}
		if curSt.next == primary {
			nowSec := time.Now().Unix()
			if pc.rxKeyUpdateWinSec != nowSec {
				pc.rxKeyUpdateWinSec = nowSec
				pc.rxKeyUpdateWinCnt = 1
			} else {
				pc.rxKeyUpdateWinCnt++
				if pc.rxKeyUpdateWinCnt > maxKeyUpdatesPerSec {
					pc.rxMu.Unlock()
					return nil, 0, ErrKeyUpdateRateLimit
				}
			}
			pc.rxReplay.record(pn)
			pc.rxReplayLargest.Store(pc.rxReplay.largest)
			curSt.prev.zeroize()
			pc.rxState.Store(&rxKeyState{
				cur:        primary,
				prev:       curSt.cur,
				curStartPN: pn,
			})
		} else {
			pc.rxReplay.record(pn)
			pc.rxReplayLargest.Store(pc.rxReplay.largest)
		}
		pc.rxMu.Unlock()
		return plain, pn, nil
	}

	pc.rxReplay.record(pn)
	pc.rxReplayLargest.Store(pc.rxReplay.largest)

	if prev != nil && pc.rxReplay.largest > st.curStartPN+replayWindowSize {
		pc.rxMu.Lock()
		curSt := pc.rxState.Load()
		if !pc.closed && curSt != nil && !curSt.closed && curSt.prev != nil && pc.rxReplay.largest > curSt.curStartPN+replayWindowSize {
			curSt.prev.zeroize()
			pc.rxState.Store(&rxKeyState{
				cur:        curSt.cur,
				prev:       nil,
				next:       curSt.next,
				curStartPN: curSt.curStartPN,
			})
		}
		pc.rxMu.Unlock()
	}

	return plain, pn, nil
}

func (pc *packetCrypto) recordDecryptFailure() error {
	if pc.rxDecryptFailures.Add(1) > pc.integrityLimit {
		return ErrIntegrityLimitExceeded
	}
	return ErrDecryptFailed
}
