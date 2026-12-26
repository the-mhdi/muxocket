package muxocket

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"math/big"
)

// p25519 = 2^255 - 19, the prime field of Curve25519 / Ed25519.
var p25519 = func() *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), 255)
	return p.Sub(p, big.NewInt(19))
}()

var bigOne = big.NewInt(1)

// sessionAuth holds per-session directional keys derived via X25519 ECDH from
// the Ed25519 handshake keypairs. It authenticates session-level control frames
// (GOAWAY, RST, PING/PONG) purely at the protocol layer, independent of the
// underlying transport (TCP, UDP, Raw IP, Ethernet, etc.).
type sessionAuth struct {
	txGoAway uint64
	rxGoAway uint64
	txKey    [16]byte
	rxKey    [16]byte
	enabled  bool
}

// ed25519PrivateToX25519 derives the RFC 8032 / RFC 7748 Curve25519 private key
// from an Ed25519 private key seed.
func ed25519PrivateToX25519(priv ed25519.PrivateKey) (*ecdh.PrivateKey, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid ed25519 private key length")
	}
	h := sha512.Sum512(priv[:32])
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	return ecdh.X25519().NewPrivateKey(h[:32])
}

// ed25519PublicToX25519 maps an Ed25519 public key (Edwards y-coordinate) to
// its Curve25519 Montgomery u-coordinate: u = (1 + y) / (1 - y) mod (2^255 - 19).
func ed25519PublicToX25519(pub ed25519.PublicKey) (*ecdh.PublicKey, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid ed25519 public key length")
	}

	// Decode little-endian y (clearing the x-sign bit in byte 31).
	var be [32]byte
	for i := 0; i < 32; i++ {
		be[31-i] = pub[i]
	}
	be[0] &= 0x7F

	y := new(big.Int).SetBytes(be[:])
	if y.Cmp(p25519) >= 0 || y.Cmp(bigOne) == 0 {
		return nil, errors.New("invalid ed25519 public key point")
	}

	// num = (1 + y) mod p
	num := new(big.Int).Add(bigOne, y)
	num.Mod(num, p25519)

	// den = (1 - y) mod p
	den := new(big.Int).Sub(bigOne, y)
	den.Mod(den, p25519)

	denInv := new(big.Int).ModInverse(den, p25519)
	if denInv == nil {
		return nil, errors.New("non-invertible ed25519 public key point")
	}

	u := new(big.Int).Mul(num, denInv)
	u.Mod(u, p25519)

	u.FillBytes(be[:])
	var le [32]byte
	for i := 0; i < 32; i++ {
		le[i] = be[31-i]
	}
	return ecdh.X25519().NewPublicKey(le[:])
}

func deriveSessionAuth(myPriv ed25519.PrivateKey, peerPub ed25519.PublicKey, sid uint64, isClient bool) (sessionAuth, error) {
	xPriv, err := ed25519PrivateToX25519(myPriv)
	if err != nil {
		return sessionAuth{}, err
	}
	xPub, err := ed25519PublicToX25519(peerPub)
	if err != nil {
		return sessionAuth{}, err
	}
	shared, err := xPriv.ECDH(xPub)
	if err != nil {
		return sessionAuth{}, err
	}

	// Derive directional material: SHA-256("muxocket/v2 auth" || shared || sid || dir)
	var buf [16 + 32 + 8 + 1]byte
	copy(buf[0:16], "muxocket/v2 auth")
	copy(buf[16:48], shared)
	binary.BigEndian.PutUint64(buf[48:56], sid)

	buf[56] = 0 // client -> server
	c2s := sha256.Sum256(buf[:])

	buf[56] = 1 // server -> client
	s2c := sha256.Sum256(buf[:])

	var a sessionAuth
	a.enabled = true
	if isClient {
		a.txGoAway = binary.BigEndian.Uint64(c2s[0:8])
		a.rxGoAway = binary.BigEndian.Uint64(s2c[0:8])
		copy(a.txKey[:], c2s[8:24])
		copy(a.rxKey[:], s2c[8:24])
	} else {
		a.txGoAway = binary.BigEndian.Uint64(s2c[0:8])
		a.rxGoAway = binary.BigEndian.Uint64(c2s[0:8])
		copy(a.txKey[:], s2c[8:24])
		copy(a.rxKey[:], c2s[8:24])
	}
	return a, nil
}

// tag64 computes a stack-only, 0-alloc 64-bit keyed control tag.
func tag64(key *[16]byte, kind byte, val uint32) uint64 {
	var in [21]byte
	copy(in[0:16], key[:])
	in[16] = kind
	binary.BigEndian.PutUint32(in[17:21], val)
	sum := sha256.Sum256(in[:])
	return binary.BigEndian.Uint64(sum[:8])
}

func (a *sessionAuth) txRstTag(chID uint32) uint64 {
	if !a.enabled {
		return 0
	}
	return tag64(&a.txKey, 'R', chID)
}

func (a *sessionAuth) verifyRstTag(chID uint32, offset uint64) bool {
	if !a.enabled {
		return true
	}
	return offset == tag64(&a.rxKey, 'R', chID)
}

func (a *sessionAuth) txPingTag(seq uint32) uint64 {
	if !a.enabled {
		return 0
	}
	return tag64(&a.txKey, 'P', seq)
}

func (a *sessionAuth) verifyPingTag(seq uint32, offset uint64) bool {
	if !a.enabled {
		return true
	}
	return offset == tag64(&a.rxKey, 'P', seq)
}

func (a *sessionAuth) txPongTag(seq uint32) uint64 {
	if !a.enabled {
		return 0
	}
	return tag64(&a.txKey, 'O', seq)
}

func (a *sessionAuth) verifyPongTag(seq uint32, offset uint64) bool {
	if !a.enabled {
		return true
	}
	return offset == tag64(&a.rxKey, 'O', seq)
}

func (a *sessionAuth) verifyGoAway(offset uint64) bool {
	if !a.enabled {
		return true
	}
	return offset == a.rxGoAway
}
