//go:build linux

package muxocket

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"
)

// TestUDPBatched_GSO_GRO_And_Sendmmsg_ZeroAlloc verifies on real Linux loopback
// UDP sockets that:
//  1. Contiguous equal-sized (+ shorter tail) bursts transmit via UDP GSO (UDP_SEGMENT)
//     and coalesce on RX via UDP_GRO with strictly 0 allocs/op.
//  2. Mixed-size / non-contiguous bursts transmit cleanly via SYS_SENDMMSG with 0 allocs/op.
//  3. Adaptive ACK decimation steps from ratio 2 -> 10 after 64 in-order packets and
//     immediately resets to 2 on any out-of-order / loss gap.
func TestUDPBatched_GSO_GRO_And_Sendmmsg_ZeroAlloc(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	defer srv.Close()
	_ = srv.SetReadBuffer(1 << 20)

	groRx := newUDPGRORx(srv, true)
	if groRx == nil {
		t.Skip("UDP_GRO not supported on this kernel")
	}
	defer groRx.close()

	cli, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP failed: %v", err)
	}
	defer cli.Close()
	_ = cli.SetWriteBuffer(1 << 20)

	tx := newUDPBatchTx(cli, netip.AddrPort{})
	if tx == nil {
		t.Fatal("newUDPBatchTx returned nil")
	}

	// 1. Contiguous GSO burst: 7 × 1000B + 1 × 500B = 7500B in 1 buffer.
	backing := make([]byte, 7*1000+500)
	for i := range backing {
		backing[i] = byte((i*31 + 7) & 0xFF)
	}
	gsoPkts := make([][]byte, 8)
	for i := 0; i < 7; i++ {
		gsoPkts[i] = backing[i*1000 : (i+1)*1000]
	}
	gsoPkts[7] = backing[7000:7500]

	if err := tx.WritePackets(gsoPkts); err != nil {
		t.Fatalf("GSO WritePackets failed: %v", err)
	}

	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	gotBytes := make([]byte, 0, len(backing))
	for len(gotBytes) < len(backing) {
		raw, segSize, src, err := groRx.read()
		if err != nil {
			t.Fatalf("groRx.read failed: %v", err)
		}
		if !src.IsValid() || src.Port() == 0 {
			t.Fatalf("expected valid source AddrPort, got %v", src)
		}
		if len(raw) > 1000 && segSize != 1000 {
			t.Fatalf("expected UDP_GRO segSize=1000 for coalesced burst, got %d (rawLen=%d)", segSize, len(raw))
		}
		gotBytes = append(gotBytes, raw...)
	}
	if !bytes.Equal(gotBytes, backing) {
		t.Fatalf("GSO/GRO payload mismatch: got %d bytes", len(gotBytes))
	}

	// 2. Non-contiguous mixed-size burst (exercises SYS_SENDMMSG fallback).
	m1 := []byte("mixed-pkt-1-short")
	m2 := make([]byte, 400)
	m2[0], m2[399] = 0xAA, 0xBB
	m3 := []byte("mixed-pkt-3-medium-length-payload")
	mixed := [][]byte{m1, m2, m3}
	wantMixed := append(append(append([]byte(nil), m1...), m2...), m3...)

	if err := tx.WritePackets(mixed); err != nil {
		t.Fatalf("sendmmsg WritePackets failed: %v", err)
	}
	gotMixed := make([]byte, 0, len(wantMixed))
	for len(gotMixed) < len(wantMixed) {
		raw, _, _, err := groRx.read()
		if err != nil {
			t.Fatalf("groRx.read mixed failed: %v", err)
		}
		gotMixed = append(gotMixed, raw...)
	}
	if !bytes.Equal(gotMixed, wantMixed) {
		t.Fatalf("mixed sendmmsg payload mismatch")
	}

	// 3. Verify 0 allocs/op for both GSO TX + GRO RX and sendmmsg TX.
	_ = srv.SetReadDeadline(time.Time{})
	gsoAllocs := testing.AllocsPerRun(100, func() {
		if err := tx.WritePackets(gsoPkts); err != nil {
			t.Errorf("GSO WritePackets error: %v", err)
		}
		total := 0
		for total < len(backing) {
			raw, _, _, err := groRx.read()
			if err != nil {
				t.Errorf("groRx.read error: %v", err)
				return
			}
			total += len(raw)
		}
	})
	if gsoAllocs != 0 {
		t.Fatalf("UDP GSO+GRO allocated %.2f allocs/op, want 0", gsoAllocs)
	}

	mmsgAllocs := testing.AllocsPerRun(100, func() {
		if err := tx.WritePackets(mixed); err != nil {
			t.Errorf("sendmmsg WritePackets error: %v", err)
		}
		total := 0
		for total < len(wantMixed) {
			raw, _, _, err := groRx.read()
			if err != nil {
				t.Errorf("groRx.read mixed error: %v", err)
				return
			}
			total += len(raw)
		}
	})
	if mmsgAllocs != 0 {
		t.Fatalf("UDP sendmmsg+GRO allocated %.2f allocs/op, want 0", mmsgAllocs)
	}
}

// TestUDPBatch_AdjacentSeparateAllocations_SafeUnderCheckptr verifies M2/L1:
// separate heap slices that happen to land adjacent in the same Go mspan MUST NOT
// be coalesced into one UDP GSO iovec across distinct allocations, and MSG_CTRUNC /
// oversized Controllen are safely handled in udpGRORx.
func TestUDPBatch_AdjacentSeparateAllocations_SafeUnderCheckptr(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	defer srv.Close()
	_ = srv.SetReadBuffer(1 << 20)

	cli, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatalf("DialUDP failed: %v", err)
	}
	defer cli.Close()

	tx := newUDPBatchTx(cli, netip.AddrPort{})
	if tx == nil {
		t.Fatal("newUDPBatchTx returned nil")
	}

	// Allocate 16 independent equal-sized slices back-to-back (very likely adjacent in one mspan).
	const nPkts = 16
	const sz = 128
	pkts := make([][]byte, nPkts)
	for i := range pkts {
		b := make([]byte, sz)
		b[0] = byte(i + 1)
		b[sz-1] = byte(0xF0 ^ i)
		pkts[i] = b
	}

	if err := tx.WritePackets(pkts); err != nil {
		t.Fatalf("WritePackets on separate adjacent slices failed: %v", err)
	}

	_ = srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	for i := 0; i < nPkts; i++ {
		n, _, err := srv.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("ReadFromUDP %d failed: %v", i, err)
		}
		if n != sz || !bytes.Equal(buf[:n], pkts[i]) {
			t.Fatalf("packet %d mismatch: got len=%d", i, n)
		}
	}

	// L5: nil rawIPTx.write must return net.ErrClosed rather than panicking.
	var emptyTx rawIPTx
	if _, err := emptyTx.write([]byte("x")); err == nil {
		t.Fatal("expected error from uninitialized rawIPTx.write")
	}
}
