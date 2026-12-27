package muxocket

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
	"golang.org/x/crypto/chacha20"
)

// ============================================================================
// PILLAR 1: CUBIC / BBR CONGESTION CONTROL & PACKET PACING (RFC 9002)
// ============================================================================

func TestV3_CUBIC_SlowStart_Loss_Recovery_And_PersistentCongestion(t *testing.T) {
	cc := newCubicCC(1200)
	rtt := newRTTStats(50*time.Millisecond, 10*time.Millisecond)
	now := time.Now()
	rtt.update(20*time.Millisecond, 2*time.Millisecond)

	initCWND := cc.CongestionWindow()
	if initCWND < 12000 {
		t.Fatalf("unexpected small initial cwnd: %d", initCWND)
	}

	// Slow start: cwnd grows by ackedBytes
	cc.OnAck(now, &rtt, 4800, now.Add(-20*time.Millisecond), nil, 4800)
	if cc.CongestionWindow() != initCWND+4800 {
		t.Fatalf("slow start cwnd=%d, want %d", cc.CongestionWindow(), initCWND+4800)
	}
	if rate := cc.PacingRate(&rtt); rate == 0 {
		t.Fatal("expected non-zero pacing rate on 20ms RTT link")
	}

	// Loss triggers 0.7x multiplicative decrease once per RTT epoch
	beforeLoss := cc.CongestionWindow()
	lossTime := now.Add(5 * time.Millisecond)
	cc.OnCongestionEvent(lossTime, 1200, lossTime.Add(-10*time.Millisecond))
	afterLoss := cc.CongestionWindow()
	wantAfterLoss := int(float64(beforeLoss) * cubicBeta)
	if afterLoss != wantAfterLoss {
		t.Fatalf("post-loss cwnd=%d, want %d", afterLoss, wantAfterLoss)
	}

	// Second loss in the SAME recovery epoch (sent before recoveryStartTime) must NOT reduce again
	cc.OnCongestionEvent(lossTime.Add(2*time.Millisecond), 1200, lossTime.Add(-5*time.Millisecond))
	if cc.CongestionWindow() != afterLoss {
		t.Fatalf("duplicate reduction in same recovery epoch: got %d want %d", cc.CongestionWindow(), afterLoss)
	}

	// Congestion avoidance growth after recovery epoch
	caTime := lossTime.Add(50 * time.Millisecond)
	for i := 0; i < 40; i++ {
		caTime = caTime.Add(10 * time.Millisecond)
		cc.OnAck(caTime, &rtt, 1200, caTime.Add(-20*time.Millisecond), nil, afterLoss)
	}
	if cc.CongestionWindow() <= afterLoss {
		t.Fatalf("CUBIC CA failed to grow cwnd: stayed at %d", cc.CongestionWindow())
	}

	// Persistent congestion collapses to minWindow
	cc.OnPersistentCongestion(caTime.Add(time.Second))
	if cc.CongestionWindow() != cc.minWindow {
		t.Fatalf("persistent congestion cwnd=%d, want minWindow=%d", cc.CongestionWindow(), cc.minWindow)
	}
}

func TestV3_BBR_Startup_Drain_ProbeBW_ProbeRTT(t *testing.T) {
	bbr := newBBRCC(1200)
	rtt := newRTTStats(50*time.Millisecond, 10*time.Millisecond)
	now := time.Now()
	rtt.update(20*time.Millisecond, 0)

	if bbr.mode != bbrStartup {
		t.Fatalf("initial BBR mode=%v, want Startup", bbr.mode)
	}

	// Simulate steady 10 MB/s bottleneck over multiple RTT rounds (~200 KB/round at 20ms RTT)
	// -> Startup should detect bandwidth plateau after 3 rounds and transition to Drain.
	rs := &rateSample{
		deliveryRate: 10 * 1024 * 1024,
		ackedBytes:   200 * 1024,
		rtt:          20 * time.Millisecond,
	}
	for i := 0; i < 8; i++ {
		now = now.Add(20 * time.Millisecond)
		bbr.OnAck(now, &rtt, 200*1024, now.Add(-20*time.Millisecond), rs, 250*1024)
		if bbr.mode == bbrDrain {
			break
		}
	}
	if bbr.mode != bbrDrain {
		t.Fatalf("expected BBR to transition Startup -> Drain on plateau, got mode=%v", bbr.mode)
	}

	// Once bytesInFlight drains below BDP, BBR enters ProbeBW
	now = now.Add(20 * time.Millisecond)
	bbr.OnAck(now, &rtt, 1200, now.Add(-20*time.Millisecond), rs, 10*1024)
	if bbr.mode != bbrProbeBW {
		t.Fatalf("expected BBR Drain -> ProbeBW, got mode=%v", bbr.mode)
	}

	// ProbeBW cycles pacing gains every minRTT
	g0 := bbr.pacingGain
	now = now.Add(25 * time.Millisecond)
	bbr.OnAck(now, &rtt, 1200, now.Add(-20*time.Millisecond), rs, 100*1024)
	if bbr.pacingGain == g0 {
		t.Fatalf("expected ProbeBW gain cycle to advance from %v", g0)
	}

	// After 10s without lower minRTT, BBR enters ProbeRTT and drops cwnd to minWindow
	now = now.Add(bbrMinRTTExpiry + time.Second)
	rsHigher := &rateSample{deliveryRate: 10 * 1024 * 1024, ackedBytes: 1200, rtt: 30 * time.Millisecond}
	bbr.OnAck(now, &rtt, 1200, now.Add(-30*time.Millisecond), rsHigher, 4800)
	if bbr.mode != bbrProbeRTT {
		t.Fatalf("expected ProbeRTT after minRTT expiry, got mode=%v", bbr.mode)
	}
	if bbr.CongestionWindow() != bbr.minWindow {
		t.Fatalf("expected cwnd=%d in ProbeRTT, got %d", bbr.minWindow, bbr.CongestionWindow())
	}

	// First ACK in ProbeRTT observes bytesInFlight <= minWindow and arms the 200ms timer.
	now = now.Add(20 * time.Millisecond)
	bbr.OnAck(now, &rtt, 4800, now.Add(-20*time.Millisecond), rs, 2400)
	// After 200ms + 1 full round in ProbeRTT, BBR exits back to ProbeBW.
	now = now.Add(bbrProbeRTTDuration + 20*time.Millisecond)
	bbr.OnAck(now, &rtt, 4800, now.Add(-20*time.Millisecond), rs, 2400)
	now = now.Add(20 * time.Millisecond)
	bbr.OnAck(now, &rtt, 4800, now.Add(-20*time.Millisecond), rs, 2400)
	if bbr.mode != bbrProbeBW {
		t.Fatalf("expected ProbeRTT -> ProbeBW exit, got mode=%v", bbr.mode)
	}
}

func TestV3_PacketPacer_RateAndBurst(t *testing.T) {
	p := newPacketPacer(1200)
	now := time.Now()
	rate := uint64(120_000) // 120 KB/s (100 pkt/s -> 10ms/pkt)

	// Burst allowance lets initial packets through immediately
	for i := 0; i < 10; i++ {
		if wait := p.timeUntilSend(now, rate); wait != 0 {
			t.Fatalf("burst packet %d unexpectedly paced for %v", i, wait)
		}
		p.onPacketSent(now, 1200, rate)
	}
	// Burst exhausted: must pace next packet
	// Send one more to go negative
	p.onPacketSent(now, 12000, rate)
	wait := p.timeUntilSend(now, rate)
	if wait <= 0 {
		t.Fatalf("expected positive pacing delay after exhausting burst, got %v", wait)
	}
	// Advancing time by wait restores sendability
	if wait2 := p.timeUntilSend(now.Add(wait+time.Millisecond), rate); wait2 != 0 {
		t.Fatalf("expected 0 wait after sleeping pacing interval, got %v", wait2)
	}
}

func TestV3_UDP_CUBIC_And_BBR_LossyTransfer(t *testing.T) {
	for _, alg := range []CongestionAlgorithm{CongestionCUBIC, CongestionBBR} {
		t.Run(alg.String(), func(t *testing.T) {
			rawPconn, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer rawPconn.Close()

			lossy := &lossyUDPConn{PacketConn: rawPconn, dropMod: 8} // ~12.5% loss

			cfg := DefaultConfig()
			cfg.Reliability = true
			cfg.CongestionControl = alg
			cfg.RetransmitTimeout = 30 * time.Millisecond
			cfg.MaxRetransmit = 20

			ln, err := ListenPacket(lossy, 1400, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			const totalBytes = 128 * 1024
			want := make([]byte, totalBytes)
			_, _ = rand.Read(want)
			wantHash := sha256.Sum256(want)

			srvDone := make(chan error, 1)
			go func() {
				s, err := ln.Accept()
				if err != nil {
					srvDone <- err
					return
				}
				defer s.Close()
				ch, _ := s.OpenChannel("cc")
				buf := make([]byte, totalBytes)
				if _, err := io.ReadFull(ch, buf); err != nil {
					srvDone <- err
					return
				}
				if sha256.Sum256(buf) != wantHash {
					srvDone <- errors.New("sha256 mismatch")
					return
				}
				srvDone <- nil
			}()

			uconn, err := net.Dial("udp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			cli, err := DialConfig(uconn, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()

			ch, _ := cli.OpenChannel("cc")
			if _, err := ch.Write(want); err != nil {
				t.Fatalf("Write failed: %v", err)
			}
			_ = ch.CloseWrite()

			select {
			case err := <-srvDone:
				if err != nil {
					t.Fatalf("server transfer failed: %v", err)
				}
			case <-time.After(15 * time.Second):
				t.Fatalf("%s lossy transfer timed out", alg)
			}

			if cli.RTT() <= 0 {
				t.Fatalf("%s expected positive RTT estimate", alg)
			}
			if cli.CongestionWindow() <= 0 {
				t.Fatalf("%s expected positive CWND", alg)
			}
		})
	}
}

// ============================================================================
// PILLAR 2: RTT ESTIMATION (SRTT/RTTVAR), SACK & FAST RETRANSMIT
// ============================================================================

func TestV3_RTT_SRTT_RTTVAR_And_DynamicPTO(t *testing.T) {
	r := newRTTStats(333*time.Millisecond, 10*time.Millisecond)

	// First sample initializes SRTT = latest, RTTVAR = latest/2
	r.update(20*time.Millisecond, 5*time.Millisecond)
	if r.smoothedRTT != 20*time.Millisecond || r.rttVar != 10*time.Millisecond || r.minRTT != 20*time.Millisecond {
		t.Fatalf("unexpected first RTT sample: srtt=%v var=%v min=%v", r.smoothedRTT, r.rttVar, r.minRTT)
	}

	// Converge on a fast 4ms link -> dynamic PTO should drop well below initial 333ms
	for i := 0; i < 30; i++ {
		r.update(4*time.Millisecond, 1*time.Millisecond)
	}
	if r.smoothedRTT > 6*time.Millisecond {
		t.Fatalf("SRTT failed to converge downward: %v", r.smoothedRTT)
	}
	if r.pto() > 30*time.Millisecond {
		t.Fatalf("dynamic PTO failed to shrink on fast link: %v", r.pto())
	}

	// Switch to a slow 120ms WAN link -> dynamic PTO should adapt upward
	for i := 0; i < 30; i++ {
		r.update(120*time.Millisecond, 5*time.Millisecond)
	}
	if r.smoothedRTT < 90*time.Millisecond {
		t.Fatalf("SRTT failed to converge upward: %v", r.smoothedRTT)
	}
	if r.pto() < 110*time.Millisecond {
		t.Fatalf("dynamic PTO too low for 120ms link: %v", r.pto())
	}
}

func TestV3_SACK_AckTracker_And_WireRoundTrip(t *testing.T) {
	at := newAckTracker(2)
	now := time.Now()

	// Receive 0, 1, 2, [gap 3], 4, 5, [gap 6,7], 8, 9, 10
	for _, pn := range []uint64{0, 1, 2, 4, 5, 8, 9, 10} {
		at.record(pn, now, true)
	}
	// Out-of-order fill of 7 merges [8,10] -> [7,10]
	imm := at.record(7, now, true)
	if !imm {
		t.Fatal("expected immediate ACK on out-of-order packet")
	}

	var af ackFrame
	if !at.buildAckFrame(now.Add(500*time.Microsecond), &af) {
		t.Fatal("buildAckFrame returned false")
	}
	if af.rangeCount != 3 {
		t.Fatalf("rangeCount=%d, want 3 (ranges: %v)", af.rangeCount, af.ranges[:af.rangeCount])
	}
	wantRanges := []ackRange{{7, 10}, {4, 5}, {0, 2}}
	for i, w := range wantRanges {
		if af.ranges[i] != w {
			t.Fatalf("range[%d]=%v, want %v", i, af.ranges[i], w)
		}
	}

	// Wire round-trip via appendAckFrame / parseAckFrame
	encoded := appendAckFrame(nil, &af)
	if len(encoded) != encodedAckFrameSize(&af) {
		t.Fatalf("encoded len %d != estimated %d", len(encoded), encodedAckFrameSize(&af))
	}
	var decoded ackFrame
	n, ok := parseAckFrame(encoded[1:], &decoded)
	if !ok || n != len(encoded)-1 {
		t.Fatalf("parseAckFrame failed: ok=%v n=%d want=%d", ok, n, len(encoded)-1)
	}
	if decoded.largestAcked != af.largestAcked || decoded.rangeCount != af.rangeCount {
		t.Fatalf("decoded mismatch: %+v vs %+v", decoded, af)
	}
	for i := 0; i < af.rangeCount; i++ {
		if decoded.ranges[i] != af.ranges[i] {
			t.Fatalf("decoded range[%d]=%v, want %v", i, decoded.ranges[i], af.ranges[i])
		}
	}
}

// dropSpecificPacketConn drops exactly the Nth client->server data packet once,
// proving RFC 9002 3-packet fast retransmit recovers without waiting for a huge RTO.
type dropNthConn struct {
	net.Conn
	dropAt  int32
	counter atomic.Int32
}

func (c *dropNthConn) Write(b []byte) (int, error) {
	if len(b) > ShortHeaderBaseLen && isShortHeader(b[0]) {
		if c.counter.Add(1) == c.dropAt {
			return len(b), nil // drop this single packet!
		}
	}
	return c.Conn.Write(b)
}

func TestV3_FastRetransmit_3PacketThreshold_WithoutWaitingForRTO(t *testing.T) {
	pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pconn.Close()

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.RetransmitTimeout = 5 * time.Second // HUGE RTO so only 3-packet fast retransmit can recover quickly!
	cfg.AckInterval = 2 * time.Millisecond
	cfg.StreamingAckRatio = 1

	ln, err := ListenPacket(pconn, 1400, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	const numChunks = 8
	const chunkSize = 1000 // ~1 datagram each

	srvDone := make(chan []byte, 1)
	go func() {
		s, err := ln.Accept()
		if err != nil {
			srvDone <- nil
			return
		}
		defer s.Close()
		ch, _ := s.OpenChannel("fast")
		out := make([]byte, numChunks*chunkSize)
		if _, err := io.ReadFull(ch, out); err != nil {
			srvDone <- nil
			return
		}
		srvDone <- out
	}()

	rawUConn, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// Drop the 2nd data packet; packets 3, 4, 5, 6 will arrive and trigger SACK fast retransmit!
	dropper := &dropNthConn{Conn: rawUConn, dropAt: 2}
	cli, err := DialConfig(dropper, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	ch, _ := cli.OpenChannel("fast")
	payload := make([]byte, numChunks*chunkSize)
	_, _ = rand.Read(payload)

	// Give server a moment to open "fast" so early packets are accepted cleanly.
	time.Sleep(30 * time.Millisecond)

	start := time.Now()
	for i := 0; i < numChunks; i++ {
		if _, err := ch.Write(payload[i*chunkSize : (i+1)*chunkSize]); err != nil {
			t.Fatalf("write chunk %d: %v", i, err)
		}
		time.Sleep(2 * time.Millisecond) // separate packets on wire
	}

	select {
	case got := <-srvDone:
		elapsed := time.Since(start)
		if !bytes.Equal(got, payload) {
			t.Fatal("fast-retransmitted data corrupted")
		}
		if elapsed > 1*time.Second {
			t.Fatalf("took %v (waited for RTO instead of fast retransmit!)", elapsed)
		}
		if lr := cli.getRecovery(); lr == nil || lr.fastRetransmits.Load() == 0 {
			t.Fatalf("expected fastRetransmits > 0, got %d", lr.fastRetransmits.Load())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("fast retransmit did not recover dropped packet well before 5s RTO")
	}
}

// ============================================================================
// PILLAR 3: VARINT-ENCODED FRAMES BEHIND ONE SHORT HEADER
// ============================================================================

func TestV3_Varint_AllWidths_And_PacketNumberReconstruction(t *testing.T) {
	vals := []uint64{
		0, 1, 63, // 1-byte
		64, 16383, // 2-byte
		16384, (1 << 30) - 1, // 4-byte
		1 << 30, (1 << 62) - 1, // 8-byte
	}
	wantLens := []int{1, 1, 1, 2, 2, 4, 4, 8, 8}

	for i, v := range vals {
		if got := varintLen(v); got != wantLens[i] {
			t.Fatalf("varintLen(%d)=%d, want %d", v, got, wantLens[i])
		}
		enc := appendVarint(nil, v)
		if len(enc) != wantLens[i] {
			t.Fatalf("appendVarint(%d) len=%d, want %d", v, len(enc), wantLens[i])
		}
		dec, n, ok := readVarint(enc)
		if !ok || n != len(enc) || dec != v {
			t.Fatalf("readVarint(%d) got (%d,%d,%v)", v, dec, n, ok)
		}
	}

	// RFC 9000 Appendix A.3 example: largest=0xa82f30ea, truncated=0x9b32 (2B) -> 0xa82f9b32
	if got := decodePacketNumber(0xa82f30ea, true, 0x9b32, 2); got != 0xa82f9b32 {
		t.Fatalf("RFC 9000 PN decode got 0x%x, want 0xa82f9b32", got)
	}
	// Wrap-around check across 256 boundary with 1-byte PN
	if got := decodePacketNumber(255, true, 0, 1); got != 256 {
		t.Fatalf("PN 1-byte wrap got %d, want 256", got)
	}
	if got := decodePacketNumber(256, true, 255, 1); got != 255 {
		t.Fatalf("PN 1-byte out-of-order wrap got %d, want 255", got)
	}
}

// ============================================================================
// PILLAR 4 & 5: AEAD ENCRYPTION, HEADER PROTECTION & AUTHENTICATED FRAMES
// ============================================================================

func TestV3_ChaCha20_HP_MatchesXCrypto(t *testing.T) {
	for i := 0; i < 100; i++ {
		var key [32]byte
		var sample [16]byte
		_, _ = rand.Read(key[:])
		_, _ = rand.Read(sample[:])

		hp, err := newHeaderProtector(CipherChaCha20Poly1305, key[:])
		if err != nil {
			t.Fatal(err)
		}
		got := hp.mask(sample[:])

		// Reference via golang.org/x/crypto/chacha20 (RFC 9001 Section 5.4.4)
		ctr := binary.LittleEndian.Uint32(sample[0:4])
		c, err := chacha20.NewUnauthenticatedCipher(key[:], sample[4:16])
		if err != nil {
			t.Fatal(err)
		}
		c.SetCounter(ctr)
		var want [5]byte
		c.XORKeyStream(want[:], want[:])

		if got != want {
			t.Fatalf("iter %d: chacha20 HP mask mismatch: got %x want %x", i, got, want)
		}
	}
}

func TestV3_CipherNegotiation_AES128GCM_And_ChaCha20Poly1305(t *testing.T) {
	cases := []struct {
		name      string
		srvCipher CipherSuite
		cliCipher CipherSuite
		want      CipherSuite
		wantErr   bool
	}{
		{"Auto_Auto", CipherAuto, CipherAuto, CipherAES128GCM, false},
		{"Auto_ChaCha", CipherAuto, CipherChaCha20Poly1305, CipherChaCha20Poly1305, false},
		{"ChaCha_Auto", CipherChaCha20Poly1305, CipherAuto, CipherChaCha20Poly1305, false},
		{"AES_AES", CipherAES128GCM, CipherAES128GCM, CipherAES128GCM, false},
		{"ChaCha_ChaCha", CipherChaCha20Poly1305, CipherChaCha20Poly1305, CipherChaCha20Poly1305, false},
		{"Mismatch_AES_ChaCha", CipherAES128GCM, CipherChaCha20Poly1305, 0, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer tcpLn.Close()

			srvCfg := DefaultConfig()
			srvCfg.CipherSuite = tc.srvCipher
			ln, err := Listen(tcpLn, srvCfg)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			srvCh := make(chan *Session, 1)
			go func() {
				s, err := ln.Accept()
				if err == nil {
					srvCh <- s
				}
			}()

			conn, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			cliCfg := DefaultConfig()
			cliCfg.CipherSuite = tc.cliCipher
			cli, err := DialConfig(conn, cliCfg)
			if tc.wantErr {
				if err == nil {
					cli.Close()
					t.Fatal("expected cipher negotiation failure, succeeded")
				}
				_ = conn.Close()
				return
			}
			if err != nil {
				t.Fatalf("DialConfig failed: %v", err)
			}
			defer cli.Close()

			srv := <-srvCh
			defer srv.Close()

			if cli.CipherSuite() != tc.want || srv.CipherSuite() != tc.want {
				t.Fatalf("negotiated cipher cli=%v srv=%v, want %v", cli.CipherSuite(), srv.CipherSuite(), tc.want)
			}

			// Verify encrypted traffic + manual RFC 9001 Key Phase update mid-stream!
			c1, _ := cli.OpenChannel("enc")
			c2, _ := srv.OpenChannel("enc")

			msg1 := []byte("before-key-phase-update")
			go c1.Write(msg1)
			got1 := make([]byte, len(msg1))
			if _, err := io.ReadFull(c2, got1); err != nil || !bytes.Equal(got1, msg1) {
				t.Fatalf("msg1 failed: %q err=%v", got1, err)
			}

			// Trigger RFC 9001 TX key phase update on client
			if err := cli.crypto.initiateKeyUpdate(); err != nil {
				t.Fatal(err)
			}
			msg2 := []byte("after-key-phase-update-secret")
			go c1.Write(msg2)
			got2 := make([]byte, len(msg2))
			if _, err := io.ReadFull(c2, got2); err != nil || !bytes.Equal(got2, msg2) {
				t.Fatalf("msg2 after key update failed: %q err=%v", got2, err)
			}
			if cli.crypto.txKeyPhase.Load() == 0 {
				t.Fatal("expected txKeyPhase generation > 0")
			}
		})
	}
}

// wireTapConn records every datagram written/read on the wire for confidentiality & HP assertions.
type wireTapConn struct {
	net.Conn
	mu       sync.Mutex
	sentPkts [][]byte
}

func (w *wireTapConn) Write(b []byte) (int, error) {
	cp := append([]byte(nil), b...)
	w.mu.Lock()
	w.sentPkts = append(w.sentPkts, cp)
	w.mu.Unlock()
	return w.Conn.Write(b)
}

func TestV3_WireConfidentiality_HeaderProtection_And_AuthenticatedFrames(t *testing.T) {
	for _, suite := range []CipherSuite{CipherAES128GCM, CipherChaCha20Poly1305} {
		t.Run(suite.String(), func(t *testing.T) {
			pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pconn.Close()

			cfg := DefaultConfig()
			cfg.Reliability = true
			cfg.CipherSuite = suite
			cfg.RetransmitTimeout = 30 * time.Millisecond

			ln, err := ListenPacket(pconn, 1400, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			srvReady := make(chan *Session, 1)
			go func() {
				s, err := ln.Accept()
				if err == nil {
					srvReady <- s
				}
			}()

			rawUConn, err := net.Dial("udp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			tap := &wireTapConn{Conn: rawUConn}
			cli, err := DialConfig(tap, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer cli.Close()

			srv := <-srvReady
			defer srv.Close()

			chCli, _ := cli.OpenChannel("auth")
			chSrv, _ := srv.OpenChannel("auth")

			secret := []byte("SUPER-SECRET-MARKER-DO-NOT-APPEAR-IN-CLEARTEXT-123456")
			if _, err := chCli.Write(secret); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(secret))
			if _, err := io.ReadFull(chSrv, got); err != nil || !bytes.Equal(got, secret) {
				t.Fatalf("read secret failed: %q err=%v", got, err)
			}

			// 1. Verify ciphertext confidentiality & capture a real 1-RTT packet for replay test
			tap.mu.Lock()
			var capturedDataPkt []byte
			for _, p := range tap.sentPkts {
				if bytes.Contains(p, secret) {
					tap.mu.Unlock()
					t.Fatal("CONFIDENTIALITY BREACH: plaintext secret appeared on the wire!")
				}
				if len(p) > ShortHeaderBaseLen+20 && isShortHeader(p[0]) {
					capturedDataPkt = append([]byte(nil), p...)
				}
			}
			tap.mu.Unlock()
			if capturedDataPkt == nil {
				t.Fatal("failed to capture a 1-RTT encrypted packet on wire")
			}

			// 2. Attacker injects forged DATA, FIN, ACK, UPD, RST, GOAWAY AND replays captured packet
			attacker, err := net.Dial("udp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer attacker.Close()

			// Replay exact captured packet (must be rejected by anti-replay window)
			_, _ = attacker.Write(capturedDataPkt)

			// Tamper 1 bit of ciphertext in captured packet (must fail AEAD)
			tampered := append([]byte(nil), capturedDataPkt...)
			tampered[len(tampered)-1] ^= 0x80
			_, _ = attacker.Write(tampered)

			// Forge unencrypted ACK with huge largestAcked=999999
			sid := cli.ID()
			forgedAck := make([]byte, ShortHeaderBaseLen+1+32)
			forgedAck[0] = shortFlagBase
			binary.BigEndian.PutUint64(forgedAck[1:9], sid)
			forgedAck[9] = 99
			af := ackFrame{largestAcked: 999999, rangeCount: 1}
			af.ranges[0] = ackRange{low: 0, high: 999999}
			copy(forgedAck[10:], appendAckFrame(nil, &af))
			_, _ = attacker.Write(forgedAck)

			time.Sleep(40 * time.Millisecond)

			// 3. Verify channel is completely uncorrupted and alive
			msg2 := []byte("clean-after-attacks")
			if _, err := chCli.Write(msg2); err != nil {
				t.Fatal(err)
			}
			got2 := make([]byte, len(msg2))
			if _, err := io.ReadFull(chSrv, got2); err != nil || !bytes.Equal(got2, msg2) {
				t.Fatalf("post-attack read corrupted: got %q want %q err=%v", got2, msg2, err)
			}
		})
	}
}

func TestV3_VerifyPeerKey_Pinning(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	allowedPub, allowedPriv, _ := ed25519.GenerateKey(rand.Reader)
	_, roguePriv, _ := ed25519.GenerateKey(rand.Reader)

	srvCfg := DefaultConfig()
	srvCfg.VerifyPeerKey = func(pub ed25519.PublicKey) error {
		if !bytes.Equal(pub, allowedPub) {
			return ErrPeerKeyRejected
		}
		return nil
	}
	ln, err := Listen(tcpLn, srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			s.Close()
		}
	}()

	// Rogue key must be rejected
	cBad, _ := net.Dial("tcp", ln.Addr().String())
	dBad := &Dialer{PrivateKey: roguePriv, HandshakeTimeout: 500 * time.Millisecond}
	if s, err := dBad.Dial(cBad); err == nil {
		s.Close()
		t.Fatal("rogue client key was accepted despite VerifyPeerKey")
	}
	cBad.Close()

	// Pinned allowed key succeeds
	cGood, _ := net.Dial("tcp", ln.Addr().String())
	dGood := &Dialer{PrivateKey: allowedPriv, HandshakeTimeout: time.Second}
	sGood, err := dGood.Dial(cGood)
	if err != nil {
		t.Fatalf("allowed client key rejected: %v", err)
	}
	sGood.Close()
}

// ============================================================================
// PILLAR 6: STATELESS DoS / RETRY COOKIE & SESSION-TABLE EXHAUSTION PREVENTION
// ============================================================================

type retrySpyConn struct {
	net.Conn
	retrySeen atomic.Int32
	retrySize atomic.Int32
	initSize  atomic.Int32
}

func (c *retrySpyConn) Write(b []byte) (int, error) {
	if len(b) >= longHeaderLen && b[0] == longPktHandshakeInit && c.initSize.Load() == 0 {
		c.initSize.Store(int32(len(b)))
	}
	return c.Conn.Write(b)
}

func (c *retrySpyConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err == nil && n >= longHeaderLen && b[0] == longPktRetry {
		c.retrySeen.Add(1)
		c.retrySize.Store(int32(n))
	}
	return n, err
}

func TestV3_StatelessRetry_AlwaysMode_CookieFlow_And_SpoofDefense(t *testing.T) {
	pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pconn.Close()

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.StatelessRetry = RetryAlways

	ln, err := ListenPacket(pconn, 1400, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// 1. Flood 100 spoofed Init packets (no cookie & forged cookies) -> ZERO sessions allocated!
	attacker, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()

	_, atkPriv, _ := ed25519.GenerateKey(rand.Reader)
	var fakeTok [retryTokenLen]byte
	_, _ = rand.Read(fakeTok[:])
	for i := 0; i < 50; i++ {
		pktNoTok, _ := BuildInitiatorHandshake(0, 0, atkPriv)
		_, _ = attacker.Write(pktNoTok)
		pktBadTok, _, _, _ := buildInitiatorHandshakeWithKey(0, 0, atkPriv, CipherAuto, fakeTok[:])
		_, _ = attacker.Write(pktBadTok)
	}
	time.Sleep(50 * time.Millisecond)

	if n := ln.activeSessionCount(); n != 0 {
		t.Fatalf("stateless Retry flood allocated %d sessions (want 0)", n)
	}
	if pcCount := ln.peerConnCount(); pcCount != 0 {
		t.Fatalf("stateless Retry flood allocated %d peerConns (want 0)", pcCount)
	}

	// 2. Legitimate client transparently completes Retry cookie challenge
	srvReady := make(chan *Session, 1)
	go func() {
		s, err := ln.Accept()
		if err == nil {
			srvReady <- s
		}
	}()

	rawConn, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	spy := &retrySpyConn{Conn: rawConn}
	cli, err := DialConfig(spy, cfg)
	if err != nil {
		t.Fatalf("Dial with RetryAlways failed: %v", err)
	}
	defer cli.Close()
	srv := <-srvReady
	defer srv.Close()

	if spy.retrySeen.Load() != 1 {
		t.Fatalf("expected exactly 1 PKT_RETRY challenge, saw %d", spy.retrySeen.Load())
	}
	if spy.retrySize.Load() >= spy.initSize.Load() {
		t.Fatalf("anti-amplification violated: retry=%dB >= init=%dB", spy.retrySize.Load(), spy.initSize.Load())
	}

	// Verify data transfer works normally post-Retry
	c1, _ := cli.OpenChannel("rty")
	c2, _ := srv.OpenChannel("rty")
	go c1.Write([]byte("after-retry-ok"))
	got := make([]byte, 14)
	if _, err := io.ReadFull(c2, got); err != nil || string(got) != "after-retry-ok" {
		t.Fatalf("post-retry transfer failed: %q err=%v", got, err)
	}
}

func TestV3_StatelessRetry_AutoMode_And_MaxSessionsCap(t *testing.T) {
	pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pconn.Close()

	cfg := DefaultConfig()
	cfg.StatelessRetry = RetryAuto
	cfg.RetryTriggerThreshold = 2
	cfg.MaxSessions = 4

	ln, err := ListenPacket(pconn, 1400, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var srvMu sync.Mutex
	var srvSessions []*Session
	go func() {
		for {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			srvMu.Lock()
			srvSessions = append(srvSessions, s)
			srvMu.Unlock()
		}
	}()
	defer func() {
		srvMu.Lock()
		for _, s := range srvSessions {
			s.Close()
		}
		srvMu.Unlock()
	}()

	dialOne := func(timeout time.Duration) (*Session, *retrySpyConn, error) {
		raw, err := net.Dial("udp", ln.Addr().String())
		if err != nil {
			return nil, nil, err
		}
		spy := &retrySpyConn{Conn: raw}
		d := &Dialer{Config: cfg, HandshakeTimeout: timeout}
		s, err := d.Dial(spy)
		if err != nil {
			raw.Close()
			return nil, spy, err
		}
		return s, spy, nil
	}

	// Clients 1 and 2: below RetryTriggerThreshold -> 1-RTT (0 Retry packets!)
	s1, spy1, err := dialOne(time.Second)
	if err != nil {
		t.Fatalf("client 1 failed: %v", err)
	}
	defer s1.Close()
	s2, spy2, err := dialOne(time.Second)
	if err != nil {
		t.Fatalf("client 2 failed: %v", err)
	}
	defer s2.Close()

	if spy1.retrySeen.Load() != 0 || spy2.retrySeen.Load() != 0 {
		t.Fatalf("expected 1-RTT below threshold: retries=(%d,%d)", spy1.retrySeen.Load(), spy2.retrySeen.Load())
	}

	// Client 3: at threshold (active=2 >= 2) -> Adaptive Retry kicks in automatically!
	s3, spy3, err := dialOne(time.Second)
	if err != nil {
		t.Fatalf("client 3 failed: %v", err)
	}
	defer s3.Close()
	if spy3.retrySeen.Load() != 1 {
		t.Fatalf("expected RetryAuto to trigger at threshold, saw %d retries", spy3.retrySeen.Load())
	}

	// Client 4: reaches MaxSessions = 4
	s4, _, err := dialOne(time.Second)
	if err != nil {
		t.Fatalf("client 4 failed: %v", err)
	}
	defer s4.Close()

	// Client 5: exceeds MaxSessions = 4 -> must be rejected!
	if s5, _, err := dialOne(250 * time.Millisecond); err == nil {
		s5.Close()
		t.Fatal("client 5 succeeded despite MaxSessions=4")
	}
	if n := ln.activeSessionCount(); n > 4 {
		t.Fatalf("active sessions=%d exceeded MaxSessions=4", n)
	}

	// Closing one session frees a slot for a new client
	s1.Close()
	time.Sleep(100 * time.Millisecond)
	s6, _, err := dialOne(time.Second)
	if err != nil {
		t.Fatalf("client 6 failed after freeing slot: %v", err)
	}
	s6.Close()
}

// ============================================================================
// PILLAR 7: ROTATING SESSION IDs (MANUAL, AUTOMATIC, AND ON-RESUMPTION)
// ============================================================================

func TestV3_RotatingSessionIDs_ManualAndAutoRotation(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.RetransmitTimeout = 30 * time.Millisecond
	cfg.SessionIDPoolSize = 4

	ln, srv, cli, cleanup := createUDPSessionPair(t, 1400, cfg)
	defer cleanup()

	chCli, _ := cli.OpenChannel("rot")
	chSrv, _ := srv.OpenChannel("rot")

	// Wait briefly for server's initial NEW_SESSION_ID pool frames to arrive at client.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cli.sidMgr.mu.RLock()
		n := cli.sidMgr.activeCount
		cli.sidMgr.mu.RUnlock()
		if n >= 4 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	seenIDs := map[uint64]bool{cli.ID(): true}
	oldID := cli.ID()

	// Perform 5 consecutive rotations (> initial pool size 4 -> verifies server replenishment too!)
	for i := 0; i < 5; i++ {
		if err := cli.RotateSessionID(); err != nil {
			t.Fatalf("rotation %d failed: %v", i, err)
		}
		newID := cli.ID()
		if seenIDs[newID] {
			t.Fatalf("rotation %d reused SessionID %x", i, newID)
		}
		seenIDs[newID] = true

		// Send & echo data on the newly rotated SessionID
		msg := []byte("rotation-payload-check")
		if _, err := chCli.Write(msg); err != nil {
			t.Fatalf("rotation %d write: %v", i, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(chSrv, got); err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("rotation %d srv read: %q err=%v", i, got, err)
		}
		if _, err := chSrv.Write(msg); err != nil {
			t.Fatalf("rotation %d srv write: %v", i, err)
		}
		got2 := make([]byte, len(msg))
		if _, err := io.ReadFull(chCli, got2); err != nil || !bytes.Equal(got2, msg) {
			t.Fatalf("rotation %d cli read: %q err=%v", i, got2, err)
		}

		// Wait briefly for RETIRE_SESSION_ID & replenishment to complete
		time.Sleep(25 * time.Millisecond)
		if srv.ID() != newID {
			t.Fatalf("rotation %d: server did not follow rotated SID (srv=%x cli=%x)", i, srv.ID(), newID)
		}
	}

	// Verify the very first retired SessionID was purged from Listener maps
	ln.mu.RLock()
	_, stillInSessions := ln.sessions[oldID]
	ln.mu.RUnlock()
	stillInPeers := ln.hasPeerConn(oldID)
	if stillInSessions || stillInPeers {
		t.Fatalf("retired SessionID %x still present: sessions=%v peerConns=%v", oldID, stillInSessions, stillInPeers)
	}
}

func TestV3_RotatingSessionIDs_UnlinkableOnResumption(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.AllowConnectionResumption = true
	cfg.ConnectionResumeTimeout = 3 * time.Second
	cfg.RetransmitTimeout = 30 * time.Millisecond
	cfg.SessionIDPoolSize = 4

	pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pconn.Close()

	ln, err := ListenPacket(pconn, 1400, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvCh := make(chan *Session, 1)
	go func() {
		s, err := ln.Accept()
		if err == nil {
			srvCh <- s
		}
	}()

	uconn1, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cli, err := DialConfig(uconn1, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv := <-srvCh
	defer srv.Close()

	chCli, _ := cli.OpenChannel("mig")
	chSrv, _ := srv.OpenChannel("mig")

	// Wait for spare SID pool to arrive
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cli.sidMgr.mu.RLock()
		n := cli.sidMgr.activeCount
		cli.sidMgr.mu.RUnlock()
		if n >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	oldSID := cli.ID()
	oldKeyGen := cli.crypto.txKeyPhase.Load()

	// Send pre-migration data
	if _, err := chCli.Write([]byte("before-mig")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 10)
	if _, err := io.ReadFull(chSrv, buf); err != nil || string(buf) != "before-mig" {
		t.Fatalf("pre-mig read: %q err=%v", buf, err)
	}

	// Simulate NAT rebind / network switch -> Resume on a brand new UDP socket
	uconn2, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Resume(uconn2); err != nil {
		t.Fatalf("Resume failed: %v", err)
	}

	newSID := cli.ID()
	if newSID == oldSID {
		t.Fatalf("expected SessionID to rotate to an uncorrelated ID on resumption, stayed %x", oldSID)
	}
	if cli.crypto.txKeyPhase.Load() <= oldKeyGen {
		t.Fatal("expected PFS rekeying to advance key generation on resumption")
	}

	// Send post-migration data bidirectionally
	if _, err := chCli.Write([]byte("after-mig!")); err != nil {
		t.Fatal(err)
	}
	buf2 := make([]byte, 10)
	if _, err := io.ReadFull(chSrv, buf2); err != nil || string(buf2) != "after-mig!" {
		t.Fatalf("post-mig srv read: %q err=%v", buf2, err)
	}
	if _, err := chSrv.Write([]byte("reply-mig!")); err != nil {
		t.Fatal(err)
	}
	buf3 := make([]byte, 10)
	if _, err := io.ReadFull(chCli, buf3); err != nil || string(buf3) != "reply-mig!" {
		t.Fatalf("post-mig cli read: %q err=%v", buf3, err)
	}

	// Confirm old SID was retired from Listener after resumption
	time.Sleep(50 * time.Millisecond)
	ln.mu.RLock()
	_, oldStillPresent := ln.sessions[oldSID]
	ln.mu.RUnlock()
	if oldStillPresent {
		t.Fatalf("old SessionID %x was not retired after migration", oldSID)
	}
}

func TestV3_RotatingSessionIDs_AutomaticPacketRotation(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.RetransmitTimeout = 30 * time.Millisecond
	cfg.SessionIDPoolSize = 4
	cfg.SessionIDRotatePackets = 15

	_, srv, cli, cleanup := createUDPSessionPair(t, 1400, cfg)
	defer cleanup()

	chCli, _ := cli.OpenChannel("auto")
	chSrv, _ := srv.OpenChannel("auto")

	// Wait briefly for initial spare SIDs to arrive
	time.Sleep(30 * time.Millisecond)
	initialSID := cli.ID()

	// Send 64 KB (~50+ datagrams -> triggers multiple automatic SID rotations mid-stream!)
	payload := make([]byte, 64*1024)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(chSrv, buf); err != nil {
			done <- err
			return
		}
		if sha256.Sum256(buf) != wantHash {
			done <- errors.New("sha256 mismatch")
			return
		}
		done <- nil
	}()

	if _, err := chCli.Write(payload); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("auto-rotation transfer timed out")
	}

	if cli.ID() == initialSID {
		t.Fatalf("expected automatic SessionID rotation after >15 packets, stayed %x", initialSID)
	}
}

func BenchmarkV3_Crypto_SealOpen(b *testing.B) {
	for _, suite := range []CipherSuite{CipherAES128GCM, CipherChaCha20Poly1305} {
		b.Run(suite.String(), func(b *testing.B) {
			cEph, _ := generateEphemeralX25519()
			sEph, _ := generateEphemeralX25519()
			th := sha256.Sum256([]byte("bench-v3"))
			tx, _ := newPacketCrypto(suite, cEph, sEph.PublicKey().Bytes(), th[:], true)
			rx, _ := newPacketCrypto(suite, sEph, cEph.PublicKey().Bytes(), th[:], false)

			const payloadSize = 1200
			buf := make([]byte, ShortHeaderBaseLen+2+payloadSize+AEADTagSize)
			payload := make([]byte, payloadSize)
			b.SetBytes(payloadSize)
			b.ReportAllocs()
			b.ResetTimer()

			for i := 0; i < b.N; i++ {
				pn := uint64(i)
				buf[0] = shortFlagBase | 1
				binary.BigEndian.PutUint64(buf[1:9], 0x1122334455667788)
				putPacketNumber(buf[9:], pn, 2)
				copy(buf[11:11+payloadSize], payload)

				wire := tx.sealAndProtect(buf, ShortHeaderBaseLen, 2, payloadSize, pn)
				if _, _, err := rx.unprotectAndOpen(wire, ShortHeaderBaseLen); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Verifies that an out-of-order delayed packet from the previous Key Phase still
// decrypts cleanly via fallback AFTER the receiver has already promoted to the next phase.
func TestV3_KeyPhase_OutOfOrderFallback_DoesNotClobberCiphertext(t *testing.T) {
	for _, suite := range []CipherSuite{CipherAES128GCM, CipherChaCha20Poly1305} {
		t.Run(suite.String(), func(t *testing.T) {
			cEph, _ := generateEphemeralX25519()
			sEph, _ := generateEphemeralX25519()
			th := sha256.Sum256([]byte("keyphase-fallback-test"))

			tx, err := newPacketCrypto(suite, cEph, sEph.PublicKey().Bytes(), th[:], true)
			if err != nil {
				t.Fatal(err)
			}
			rx, err := newPacketCrypto(suite, sEph, cEph.PublicKey().Bytes(), th[:], false)
			if err != nil {
				t.Fatal(err)
			}

			makePkt := func(pn uint64, msg string) []byte {
				b := make([]byte, ShortHeaderBaseLen+2+len(msg)+AEADTagSize)
				b[0] = shortFlagBase | 1
				binary.BigEndian.PutUint64(b[1:9], 0xAABBCCDDEEFF0011)
				putPacketNumber(b[9:], pn, 2)
				copy(b[11:], msg)
				return append([]byte(nil), tx.sealAndProtect(b, ShortHeaderBaseLen, 2, len(msg), pn)...)
			}

			// 1. Packet pn=1 sent in phase 0 (delayed in network!)
			delayedPhase0 := makePkt(1, "delayed-phase0-payload")

			// 2. Sender updates to phase 1 and sends pn=2
			if err := tx.initiateKeyUpdate(); err != nil {
				t.Fatal(err)
			}
			pktPhase1 := makePkt(2, "phase1-payload")

			// 3. Receiver receives pn=2 FIRST -> promotes rxCur to phase 1, rxPrev = phase 0, rxNext = phase 2 (phase bit == false == phase 0!)
			p1, pn1, err := rx.unprotectAndOpen(pktPhase1, ShortHeaderBaseLen)
			if err != nil || pn1 != 2 || string(p1) != "phase1-payload" {
				t.Fatalf("phase1 decrypt failed: pn=%d plain=%q err=%v", pn1, p1, err)
			}

			// 4. Now delayed pn=1 arrives (phase bit == false, matching BOTH rxNext(gen2) and rxPrev(gen0)!).
			// Primary tries rxNext(gen2) -> fails -> MUST NOT clobber ct so fallback rxPrev(gen0) succeeds!
			p0, pn0, err := rx.unprotectAndOpen(delayedPhase0, ShortHeaderBaseLen)
			if err != nil || pn0 != 1 || string(p0) != "delayed-phase0-payload" {
				t.Fatalf("delayed phase0 fallback decrypt failed: pn=%d plain=%q err=%v", pn0, p0, err)
			}
		})
	}
}

// Stress-tests encrypted UDP session churn (RetryAlways + BBR + Rotating SIDs + data transfer)
// and verifies zero goroutine leaks, zero Listener map leaks, and bounded heap retention.
func TestV3_SessionChurn_NoMemoryOrGoroutineLeak(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pconn.Close()

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.CongestionControl = CongestionBBR
	cfg.CipherSuite = CipherChaCha20Poly1305
	cfg.StatelessRetry = RetryAlways
	cfg.RetransmitTimeout = 30 * time.Millisecond
	cfg.SessionIDPoolSize = 4
	cfg.KeepAliveInterval = 2 * time.Second

	ln, err := ListenPacket(pconn, 1400, cfg)
	if err != nil {
		t.Fatal(err)
	}

	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		for {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			srvWG.Add(1)
			go func(sess *Session) {
				defer srvWG.Done()
				defer sess.Close()
				ch, err := sess.OpenChannel("ch")
				if err != nil {
					return
				}
				buf := make([]byte, 4096)
				if _, err := io.ReadFull(ch, buf); err == nil {
					_, _ = ch.Write(buf)
					_ = ch.CloseWrite()
				}
				_ = ch.Close()
			}(s)
		}
	}()

	payload := make([]byte, 4096)
	_, _ = rand.Read(payload)
	reply := make([]byte, 4096)

	// Warm up pools
	runOne := func() {
		uconn, err := net.Dial("udp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		cli, err := DialConfig(uconn, cfg)
		if err != nil {
			uconn.Close()
			t.Fatal(err)
		}
		ch, err := cli.OpenChannel("ch")
		if err != nil {
			cli.Close()
			t.Fatal(err)
		}
		if _, err := ch.Write(payload); err != nil {
			cli.Close()
			t.Fatal(err)
		}
		if _, err := io.ReadFull(ch, reply); err != nil || !bytes.Equal(reply, payload) {
			cli.Close()
			t.Fatalf("echo mismatch err=%v", err)
		}
		_ = cli.RotateSessionID()
		_ = ch.Close()
		_ = cli.Close()
	}

	for i := 0; i < 5; i++ {
		runOne()
	}
	runtime.GC()
	var mBefore runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	for i := 0; i < 35; i++ {
		runOne()
	}

	// Wait briefly for server close hooks to clean maps
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ln.mu.RLock()
		sLen := len(ln.sessions)
		sCnt := ln.sessionCount
		ln.mu.RUnlock()
		pLen := ln.peerConnCount()
		if sLen == 0 && sCnt == 0 && pLen == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	ln.mu.RLock()
	sLen := len(ln.sessions)
	sCnt := ln.sessionCount
	ln.mu.RUnlock()
	pLen := ln.peerConnCount()
	if sLen != 0 || sCnt != 0 || pLen != 0 {
		t.Fatalf("Listener leak after churn: sessions=%d sessionCount=%d peerConns=%d", sLen, sCnt, pLen)
	}

	_ = ln.Close()
	srvWG.Wait()

	runtime.GC()
	runtime.GC()
	var mAfter runtime.MemStats
	runtime.ReadMemStats(&mAfter)
	// Heap growth after 35 encrypted sessions must stay modest (< 4 MiB).
	if mAfter.HeapAlloc > mBefore.HeapAlloc+4*1024*1024 {
		t.Fatalf("heap grew excessively across 35 sessions: before=%d after=%d", mBefore.HeapAlloc, mAfter.HeapAlloc)
	}
}

// ============================================================================
// SECURITY & PERFORMANCE AUDIT REMEDIATION TESTS (S1-S11, P1-P3, P5)
// ============================================================================

// sealTestPacket encrypts & header-protects a short-header test packet using a
// session's current TX key generation without racing against writeLoop's scratch buffers.
func sealTestPacket(pc *packetCrypto, sid, pn uint64, payload []byte) []byte {
	pnLen := 4
	if len(payload) < hpSampleOffset {
		padded := make([]byte, hpSampleOffset)
		copy(padded, payload)
		payload = padded
	}
	pkt := make([]byte, ShortHeaderBaseLen+pnLen+len(payload)+AEADTagSize)
	pkt[0] = shortFlagBase | uint8(pnLen-1)
	binary.BigEndian.PutUint64(pkt[1:9], sid)
	putPacketNumber(pkt[ShortHeaderBaseLen:], pn, pnLen)
	copy(pkt[ShortHeaderBaseLen+pnLen:], payload)

	kg := pc.txCur.Load()
	if kg.phase {
		pkt[0] |= shortFlagKeyPhase
	}
	hdrLen := ShortHeaderBaseLen + pnLen
	var nonce [12]byte
	writePacketNonce(&nonce, &kg.iv, pn)
	sealed := kg.aead.Seal(pkt[hdrLen:hdrLen], nonce[:], pkt[hdrLen:hdrLen+len(payload)], pkt[:hdrLen])
	totalLen := hdrLen + len(sealed)

	hp := pc.txHP // local value copy with private aesBuf
	sample := pkt[ShortHeaderBaseLen+hpSampleOffset : ShortHeaderBaseLen+hpSampleOffset+hpSampleLen]
	mask := hp.mask(sample)
	pkt[0] ^= mask[0] & shortFlagHPMask
	for i := 0; i < pnLen; i++ {
		pkt[ShortHeaderBaseLen+i] ^= mask[1+i]
	}
	return pkt[:totalLen]
}

// S1: Malicious ACK acknowledging an unsent future packet number must be rejected
// as a protocol violation without triggering false loss detection or CWND collapse.
func TestV3_Audit_S1_UnsentFutureAckRejected(t *testing.T) {
	defer goleak.VerifyNone(t)

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.RetransmitTimeout = 40 * time.Millisecond

	_, srv, cli, cleanup := createUDPSessionPair(t, 1400, cfg)
	defer cleanup()

	lr := srv.getRecovery()
	if lr == nil {
		t.Fatal("expected lossRecovery on reliable session")
	}

	// Unit-level verification: future largestAcked >= maxSentPN returns protocolViolation=true
	badAck := ackFrame{
		largestAcked: 50000,
		rangeCount:   1,
	}
	badAck.ranges[0] = ackRange{low: 50000, high: 50000}
	if !lr.onAckReceived(&badAck, time.Now(), srv.writer.txPN.Load()) {
		t.Fatal("expected protocolViolation=true for ACK of unsent future PN")
	}
	if lr.fastRetransmits.Load() != 0 {
		t.Fatalf("future ACK triggered false fast retransmits: %d", lr.fastRetransmits.Load())
	}

	// End-to-end authenticated packet carrying an unsent-PN ACK must close peer session.
	var payload []byte
	payload = appendAckFrame(payload, &badAck)
	pn := cli.writer.txPN.Add(1) - 1
	wire := sealTestPacket(cli.crypto, cli.ID(), pn, payload)
	if _, err := cli.getConn().Write(wire); err != nil {
		t.Fatalf("failed sending test ACK packet: %v", err)
	}

	select {
	case <-srv.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("peer did not close session after authenticated future-PN ACK violation")
	}
}

type blackholeConn struct {
	die  chan struct{}
	once sync.Once
}

func (b *blackholeConn) Read(p []byte) (int, error)  { <-b.die; return 0, io.EOF }
func (b *blackholeConn) Write(p []byte) (int, error) { return len(p), nil }
func (b *blackholeConn) Close() error                { b.once.Do(func() { close(b.die) }); return nil }

// S2: Control frames (NEW_SID, RST) on a blackholed link with KeepAlive=false
// must obey MaxRetransmit and prune sentPacket history instead of leaking unboundedly.
func TestV3_Audit_S2_BlackholedControlFrameBounded(t *testing.T) {
	defer goleak.VerifyNone(t)

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.KeepAlive = false
	cfg.RetransmitTimeout = 10 * time.Millisecond
	cfg.AckInterval = 5 * time.Millisecond
	cfg.MaxRetransmit = 3

	bh := &blackholeConn{die: make(chan struct{})}
	s := NewSessionWithID(bh, cfg, 0xCAFE)
	defer s.Close()

	s.writeControlFrameNonBlocking(writeFrame{flag: FLG_NEW_SID, seq: 1, sid: 0xBEEF})
	s.writeControlFrameNonBlocking(writeFrame{flag: FLG_RST, chID: 7})

	deadline := time.Now().Add(3 * time.Second)
	lr := s.getRecovery()
	for time.Now().Before(deadline) {
		lr.mu.Lock()
		sentLen := len(lr.sent) - lr.sentHead
		unacked := lr.unackedCount
		inFlight := lr.bytesInFlight
		ptoCnt := lr.ptoCount
		lr.mu.Unlock()
		if ptoCnt > uint(cfg.MaxRetransmit) && sentLen == 0 && unacked == 0 && inFlight == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	lr.mu.Lock()
	defer lr.mu.Unlock()
	t.Fatalf("blackholed control frames were not bounded/pruned: sent=%d unacked=%d inFlight=%d ptoCount=%d",
		len(lr.sent)-lr.sentHead, lr.unackedCount, lr.bytesInFlight, lr.ptoCount)
}

// S3: UDP resumption from a changed source address must require a stateless Retry
// cookie (anti-amplification / path validation) while legitimate clients resume cleanly.
func TestV3_Audit_S3_UDPResumption_ChangedAddrRequiresRetry(t *testing.T) {
	defer goleak.VerifyNone(t)

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.AllowConnectionResumption = true
	cfg.ConnectionResumeTimeout = 3 * time.Second
	cfg.StatelessRetry = RetryAuto
	cfg.RetransmitTimeout = 30 * time.Millisecond

	pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ListenPacket(pconn, 1400, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvCh := make(chan *Session, 1)
	go func() {
		if s, err := ln.Accept(); err == nil {
			srvCh <- s
		}
	}()

	_, cliPriv, _ := ed25519.GenerateKey(rand.Reader)
	raw1, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	d := Dialer{Config: cfg, PrivateKey: cliPriv}
	cli, err := d.Dial(raw1)
	if err != nil {
		raw1.Close()
		t.Fatal(err)
	}
	defer cli.Close()
	srv := <-srvCh
	defer srv.Close()

	origRemote := srv.RemoteAddr().String()

	// Different UDP socket (simulating spoofed victim address) sends validly signed
	// resumption Init WITHOUT a Retry token: server must respond ONLY with 45B PKT_RETRY
	// and MUST NOT switch the active session's peer address.
	spoofSock, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer spoofSock.Close()

	resumeInit, err := BuildInitiatorHandshake(cli.ID(), 1, cliPriv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spoofSock.Write(resumeInit); err != nil {
		t.Fatal(err)
	}

	_ = spoofSock.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	reply := make([]byte, 512)
	n, err := spoofSock.Read(reply)
	if err != nil {
		t.Fatalf("expected 45-byte PKT_RETRY on changed-address resumption, got err=%v", err)
	}
	if n != longHeaderLen+retryPayloadLen || reply[0] != longPktRetry {
		t.Fatalf("expected 45B PKT_RETRY, got %d bytes type=0x%02x", n, reply[0])
	}
	if gotRemote := srv.RemoteAddr().String(); gotRemote != origRemote {
		t.Fatalf("unvalidated resumption hijacked peer address: got %s want %s", gotRemote, origRemote)
	}

	// Legitimate client resuming from a new UDP port transparently completes the Retry
	// challenge and exchanges data on the new path.
	raw2, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Resume(raw2); err != nil {
		raw2.Close()
		t.Fatalf("legitimate changed-addr UDP Resume failed: %v", err)
	}

	chCli, _ := cli.OpenChannel("s3ok")
	chSrv, _ := srv.OpenChannel("s3ok")
	msg := []byte("resumed-after-path-validation")
	go func() { _, _ = chCli.Write(msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(chSrv, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("post-resume data transfer failed: got=%q err=%v", got, err)
	}
}

// S4a: Each Retry token must be strictly single-use; replaying a valid Retry token
// within its TTL window must be rejected without allocating a second session.
func TestV3_Audit_S4a_RetryTokenSingleUse(t *testing.T) {
	defer goleak.VerifyNone(t)

	cfg := DefaultConfig()
	cfg.StatelessRetry = RetryAlways
	cfg.MaxSessions = 16

	pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ListenPacket(pconn, 1400, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var accepted []*Session
	var mu sync.Mutex
	doneAcc := make(chan struct{})
	go func() {
		defer close(doneAcc)
		for {
			s, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			accepted = append(accepted, s)
			mu.Unlock()
		}
	}()
	defer func() {
		_ = ln.Close()
		<-doneAcc
		mu.Lock()
		for _, s := range accepted {
			_ = s.Close()
		}
		mu.Unlock()
	}()

	sock, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	init0, _, rnd0, err := buildInitiatorHandshakeWithKey(0, 0, priv, CipherAuto, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sock.Write(init0); err != nil {
		t.Fatal(err)
	}

	_ = sock.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 512)
	n, err := sock.Read(buf)
	if err != nil || n != longHeaderLen+retryPayloadLen || buf[0] != longPktRetry {
		t.Fatalf("expected PKT_RETRY, got n=%d type=0x%02x err=%v", n, buf[0], err)
	}
	echoRnd, tok, ok := parseRetryPacket(buf[longHeaderLen:n])
	if !ok || !bytes.Equal(echoRnd[:], rnd0[:8]) {
		t.Fatal("invalid PKT_RETRY payload")
	}
	tokCopy := append([]byte(nil), tok...)

	// First use of token: must succeed and establish 1 session.
	init1, _, _, err := buildInitiatorHandshakeWithKey(0, 0, priv, CipherAuto, tokCopy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sock.Write(init1); err != nil {
		t.Fatal(err)
	}
	n, err = sock.Read(buf)
	if err != nil || n != longHeaderLen+ResponderPayloadLen || buf[0] != longPktHandshakeResp {
		t.Fatalf("first Retry token use failed: n=%d type=0x%02x err=%v", n, buf[0], err)
	}

	// Second use (replay) of the exact same token: must be rejected!
	initReplay, _, _, err := buildInitiatorHandshakeWithKey(0, 0, priv, CipherAuto, tokCopy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sock.Write(initReplay); err != nil {
		t.Fatal(err)
	}
	_ = sock.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
	for {
		n, err = sock.Read(buf)
		if err != nil {
			break // expected timeout
		}
		if n >= longHeaderLen && buf[0] == longPktHandshakeResp {
			t.Fatal("replayed Retry token unexpectedly produced a second PKT_HANDSHAKE_RESP")
		}
	}

	if cnt := ln.activeSessionCount(); cnt != 1 {
		t.Fatalf("replayed Retry token allocated extra session: active=%d want 1", cnt)
	}
}

// S5: Peer RETIRE_SESSION_ID floods must be rate-limited without goroutine explosion.
func TestV3_Audit_S5_RetireSIDFloodRateLimited(t *testing.T) {
	defer goleak.VerifyNone(t)

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.SessionIDPoolSize = 4

	_, srv, cli, cleanup := createUDPSessionPair(t, 1400, cfg)
	defer cleanup()
	_ = cli

	baseG := runtime.NumGoroutine()
	for i := 0; i < 300; i++ {
		srv.onRetireSessionID(uint64(i))
	}

	srv.sidMgr.mu.RLock()
	cnt := srv.sidMgr.retireWinCnt
	srv.sidMgr.mu.RUnlock()
	if cnt > maxSIDRetiresPerSec {
		t.Fatalf("RETIRE_SESSION_ID rate limit exceeded: count=%d max=%d", cnt, maxSIDRetiresPerSec)
	}
	if fb := srv.ctrlFallbackActive.Load(); fb > maxCtrlFallbackGoroutines {
		t.Fatalf("ctrlFallbackActive exceeded cap: %d > %d", fb, maxCtrlFallbackGoroutines)
	}
	if curG := runtime.NumGoroutine(); curG > baseG+maxCtrlFallbackGoroutines+8 {
		t.Fatalf("goroutine spike during RETIRE_SESSION_ID flood: base=%d now=%d", baseG, curG)
	}
}

// S6: Key Phase monotonicity (out-of-order PN cannot promote keys), peer Key Phase
// rate limiting, and AEAD decryption failure limit enforcement.
func TestV3_Audit_S6_KeyPhaseFloodAndMonotonicity(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1. Unit check: out-of-order PN with flipped KeyPhase cannot promote rxCur
	cPriv, _ := generateEphemeralX25519()
	sPriv, _ := generateEphemeralX25519()
	transcript := sha256.Sum256([]byte("s6-test"))
	cCrypto, err := newPacketCrypto(CipherAES128GCM, cPriv, sPriv.PublicKey().Bytes(), transcript[:], true)
	if err != nil {
		t.Fatal(err)
	}
	sCrypto, err := newPacketCrypto(CipherAES128GCM, sPriv, cPriv.PublicKey().Bytes(), transcript[:], false)
	if err != nil {
		t.Fatal(err)
	}

	makePkt := func(pc *packetCrypto, pn uint64) []byte {
		plain := []byte{frameTypePing, 1, 2, 3, 4}
		buf := make([]byte, ShortHeaderBaseLen+4+len(plain)+AEADTagSize)
		buf[0] = shortFlagBase | 3
		binary.BigEndian.PutUint64(buf[1:9], 0x1234)
		putPacketNumber(buf[ShortHeaderBaseLen:], pn, 4)
		copy(buf[ShortHeaderBaseLen+4:], plain)
		return pc.sealAndProtect(buf, ShortHeaderBaseLen, 4, len(plain), pn)
	}

	// Deliver PN=10 first so largest=10
	if _, _, err := sCrypto.unprotectAndOpen(makePkt(cCrypto, 10), ShortHeaderBaseLen); err != nil {
		t.Fatalf("PN=10 open failed: %v", err)
	}
	// Client updates key phase and sends stale out-of-order PN=5
	if err := cCrypto.initiateKeyUpdate(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sCrypto.unprotectAndOpen(makePkt(cCrypto, 5), ShortHeaderBaseLen); err == nil {
		t.Fatal("stale PN=5 should NOT be allowed to promote Key Phase")
	}
	genAfterStale := sCrypto.rxState.Load().cur.gen
	if genAfterStale != 0 {
		t.Fatalf("stale PN promoted rxCur.gen to %d", genAfterStale)
	}

	// 2. Unit check: rapid Key Phase flood (> maxKeyUpdatesPerSec in 1s) hits ErrKeyUpdateRateLimit
	pn := uint64(11)
	hitLimit := false
	for i := 0; i < maxKeyUpdatesPerSec+2; i++ {
		if i > 0 {
			if err := cCrypto.initiateKeyUpdate(); err != nil {
				t.Fatal(err)
			}
		}
		_, _, err := sCrypto.unprotectAndOpen(makePkt(cCrypto, pn), ShortHeaderBaseLen)
		pn++
		if errors.Is(err, ErrKeyUpdateRateLimit) {
			hitLimit = true
			break
		}
		if err != nil {
			t.Fatalf("unexpected error at key update %d: %v", i, err)
		}
	}
	if !hitLimit {
		t.Fatal("expected ErrKeyUpdateRateLimit on rapid peer key phase flood")
	}

	// 3. Unit check: AEAD integrity failure limit triggers ErrIntegrityLimitExceeded
	if sCrypto.integrityLimit != integrityLimitAES128GCM {
		t.Fatalf("AES-128-GCM integrity limit = %d, want RFC 9001 2^52", sCrypto.integrityLimit)
	}
	sCrypto.rxDecryptFailures.Store(sCrypto.integrityLimit)
	tampered := makePkt(cCrypto, pn+100)
	tampered[len(tampered)-1] ^= 0xFF
	if _, _, err := sCrypto.unprotectAndOpen(tampered, ShortHeaderBaseLen); !errors.Is(err, ErrIntegrityLimitExceeded) {
		t.Fatalf("expected ErrIntegrityLimitExceeded, got %v", err)
	}

	// 4. End-to-end: rapid Key Phase flood closes receiver session immediately
	cfg := DefaultConfig()
	cfg.Reliability = true
	_, srv, cli, cleanup := createUDPSessionPair(t, 1400, cfg)
	defer cleanup()

	for i := 0; i < maxKeyUpdatesPerSec+3; i++ {
		_ = cli.crypto.initiateKeyUpdate()
		cli.writeControlFrameNonBlocking(writeFrame{flag: FLG_PING, chID: uint32(i + 1)})
		time.Sleep(8 * time.Millisecond)
	}
	select {
	case <-srv.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("receiver session did not close on peer Key Phase flood")
	}
}

// S7: Static server Ed25519 PrivateKey enables strict client-side VerifyPeerKey server pinning
// across both TCP (Listen) and UDP (ListenPacket).
func TestV3_Audit_S7_StaticServerKeyPinning(t *testing.T) {
	defer goleak.VerifyNone(t)

	srvPub, srvPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wrongPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	pinCheck := func(expected ed25519.PublicKey) func(ed25519.PublicKey) error {
		return func(got ed25519.PublicKey) error {
			if !bytes.Equal(got, expected) {
				return ErrPeerKeyRejected
			}
			return nil
		}
	}

	// Test TCP Listen
	rawTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpCfg := DefaultConfig()
	tcpCfg.PrivateKey = srvPriv
	tcpLn, err := Listen(rawTCP, tcpCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	go func() {
		for {
			s, err := tcpLn.Accept()
			if err != nil {
				return
			}
			_ = s.Close()
		}
	}()

	// Matching pinned key succeeds
	c1, err := net.Dial("tcp", tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cfgGood := DefaultConfig()
	cfgGood.VerifyPeerKey = pinCheck(srvPub)
	s1, err := DialConfig(c1, cfgGood)
	if err != nil {
		c1.Close()
		t.Fatalf("TCP pinned server key failed: %v", err)
	}
	_ = s1.Close()

	// Mismatched pinned key fails with ErrPeerKeyRejected
	c2, err := net.Dial("tcp", tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cfgBad := DefaultConfig()
	cfgBad.VerifyPeerKey = pinCheck(wrongPub)
	if s2, err := DialConfig(c2, cfgBad); !errors.Is(err, ErrPeerKeyRejected) {
		if s2 != nil {
			_ = s2.Close()
		}
		c2.Close()
		t.Fatalf("TCP mismatched key expected ErrPeerKeyRejected, got %v", err)
	}
	c2.Close()

	// Test UDP ListenPacket
	rawUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpCfg := DefaultConfig()
	udpCfg.PrivateKey = srvPriv
	udpLn, err := ListenPacket(rawUDP, 1400, udpCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer udpLn.Close()

	go func() {
		for {
			s, err := udpLn.Accept()
			if err != nil {
				return
			}
			_ = s.Close()
		}
	}()

	u1, err := net.Dial("udp", udpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	su1, err := DialConfig(u1, cfgGood)
	if err != nil {
		u1.Close()
		t.Fatalf("UDP pinned server key failed: %v", err)
	}
	_ = su1.Close()

	u2, err := net.Dial("udp", udpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if su2, err := DialConfig(u2, cfgBad); !errors.Is(err, ErrPeerKeyRejected) {
		if su2 != nil {
			_ = su2.Close()
		}
		u2.Close()
		t.Fatalf("UDP mismatched key expected ErrPeerKeyRejected, got %v", err)
	}
	u2.Close()
}

// S8: Stray, corrupted, or forged UDP datagrams arriving during client handshake
// must be ignored rather than aborting Dial().
func TestV3_Audit_S8_StrayUDPDatagramsDuringHandshake(t *testing.T) {
	defer goleak.VerifyNone(t)

	pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ListenPacket(pconn, 1400, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvReady := make(chan *Session, 1)
	go func() {
		if s, err := ln.Accept(); err == nil {
			srvReady <- s
		}
	}()

	// Local UDP relay that injects stray/garbage/forged packets right before forwarding
	// the real server PKT_HANDSHAKE_RESP to the client.
	relay, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	srvSock, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		buf := make([]byte, 2048)
		n, cliAddr, err := relay.ReadFrom(buf)
		if err != nil {
			return
		}
		// 1. Inject random garbage datagram
		_, _ = relay.WriteTo([]byte("STRAY-GARBAGE-PACKET"), cliAddr)
		// 2. Inject stray short-header datagram
		shortPkt := make([]byte, 48)
		shortPkt[0] = shortFlagBase
		_, _ = relay.WriteTo(shortPkt, cliAddr)
		// 3. Inject forged PKT_RETRY with wrong echoRandom
		var fakeTok [retryTokenLen]byte
		badRetry := buildRetryPacket([]byte{1, 2, 3, 4, 5, 6, 7, 8}, &fakeTok)
		_, _ = relay.WriteTo(badRetry[:], cliAddr)

		// Forward real Init to server and get real Resp
		if _, err := srvSock.Write(buf[:n]); err != nil {
			return
		}
		rn, err := srvSock.Read(buf)
		if err != nil {
			return
		}
		// 4. Inject a tampered PKT_HANDSHAKE_RESP (bad Ed25519 signature) right before real one
		tampered := append([]byte(nil), buf[:rn]...)
		tampered[len(tampered)-1] ^= 0xFF
		_, _ = relay.WriteTo(tampered, cliAddr)

		// 5. Deliver the authentic PKT_HANDSHAKE_RESP
		_, _ = relay.WriteTo(buf[:rn], cliAddr)
	}()

	cliConn, err := net.Dial("udp", relay.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	cli, err := Dial(cliConn)
	if err != nil {
		cliConn.Close()
		t.Fatalf("Dial failed despite valid response following stray UDP datagrams: %v", err)
	}
	<-relayDone
	srv := <-srvReady
	_ = cli.Close()
	_ = srv.Close()
}

// S9: Multi-channel receive flood must obey the session-wide recvBuffered cap
// and return recvBuffered back to exactly 0 once channels are read or closed.
func TestV3_Audit_S9_SessionWideRecvBufferCap(t *testing.T) {
	defer goleak.VerifyNone(t)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cfg := DefaultConfig()
	cfg.KeepAlive = false
	cfg.InitialStreamWindow = 32 * 1024
	cfg.InitialSessionWindow = 64 * 1024 // maxSessionRecvBytes = 128 KiB
	cfg.MaxFrameDataSize = 8 * 1024

	s := NewSession(c1, cfg)
	defer s.Close()

	capBytes := s.maxSessionRecvBytes()
	if capBytes != 128*1024 {
		t.Fatalf("unexpected maxSessionRecvBytes=%d want 131072", capBytes)
	}

	const numCh = 20
	chans := make([]*Channel, numCh)
	for i := 0; i < numCh; i++ {
		lbl := string([]byte{'c', 'h', byte('a' + i)})
		ch, err := s.OpenChannel(lbl)
		if err != nil {
			t.Fatal(err)
		}
		chans[i] = ch
	}

	// Attempt to feed 20 * 16 KiB = 320 KiB without reading: cap must reject past 128 KiB!
	rejected := 0
	for _, ch := range chans {
		for k := 0; k < 2; k++ {
			p := defaultAllocator.Get(8 * 1024)
			if err := ch.feed(p); err != nil {
				_ = defaultAllocator.Put(p)
				rejected++
			}
		}
	}
	if rejected == 0 {
		t.Fatal("expected session-wide receive cap to reject excess frames across channels")
	}
	if got := s.recvBuffered.Load(); got > capBytes {
		t.Fatalf("session recvBuffered exceeded cap: got=%d cap=%d", got, capBytes)
	}

	// Drain half by reading, close the rest: recvBuffered must drop to EXACTLY 0.
	readBuf := make([]byte, 8*1024)
	for i := 0; i < numCh; i++ {
		if i < 4 && chans[i].ringBytes.Load() > 0 {
			for chans[i].ringBytes.Load() > 0 {
				if _, err := chans[i].Read(readBuf); err != nil {
					break
				}
			}
		}
		_ = chans[i].Close()
	}
	_ = s.Close()

	if rem := s.recvBuffered.Load(); rem != 0 {
		t.Fatalf("session recvBuffered leaked after drain/close: %d", rem)
	}
}

// S10: Non-cumulative window updates (cumOffset==0 && delta>0) must not inflate credits,
// and varint delta > MaxUint32 in an authenticated frame must close the session.
func TestV3_Audit_S10_WindowUpdateCumOffsetAndOverflow(t *testing.T) {
	defer goleak.VerifyNone(t)

	cfg := DefaultConfig()
	cfg.Reliability = true
	_, srv, cli, cleanup := createUDPSessionPair(t, 1400, cfg)
	defer cleanup()

	chCli, _ := cli.OpenChannel("s10")
	// Drain half the credits
	if !chCli.flow.TryDeduct(16384) {
		t.Fatal("TryDeduct failed")
	}
	if !cli.flow.TryDeduct(16384) {
		t.Fatal("session TryDeduct failed")
	}
	beforeStream := chCli.flow.sendCredits.Load()
	beforeSess := cli.flow.sendCredits.Load()

	// Legacy credit-only (cumOffset == 0, delta > 0) must be ignored
	chCli.flow.OnWindowUpdate(16384, 0)
	cli.flow.OnWindowUpdate(16384, 0)
	if chCli.flow.sendCredits.Load() != beforeStream || cli.flow.sendCredits.Load() != beforeSess {
		t.Fatalf("cumOffset==0 update inflated credits: stream %d->%d sess %d->%d",
			beforeStream, chCli.flow.sendCredits.Load(), beforeSess, cli.flow.sendCredits.Load())
	}

	// Authenticated frameTypeMaxData with delta > math.MaxUint32 must close peer session
	var payload []byte
	payload = append(payload, frameTypeMaxData)
	payload = appendVarint(payload, uint64(math.MaxUint32)+1)
	payload = appendVarint(payload, 1024)
	pn := cli.writer.txPN.Add(1) - 1
	wire := sealTestPacket(cli.crypto, cli.ID(), pn, payload)
	if _, err := cli.getConn().Write(wire); err != nil {
		t.Fatal(err)
	}

	select {
	case <-srv.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("peer did not close on authenticated MAX_DATA delta > MaxUint32")
	}
}

// S11: Replay window spans 4096 packets, baseMasterSecret ratchets forward on resumption,
// and Session.Close() zeroizes retained secrets.
func TestV3_Audit_S11_ReplayWindow4096_And_Zeroize(t *testing.T) {
	defer goleak.VerifyNone(t)

	var rw replayWindow
	rw.record(5000)
	if !rw.check(5000 - 4095) {
		t.Fatal("PN 4095 packets behind largest should be accepted in 4096-bit window")
	}
	rw.record(5000 - 4095)
	if rw.check(5000 - 4095) {
		t.Fatal("duplicate PN inside 4096-bit window should be rejected")
	}
	if rw.check(5000 - 4096) {
		t.Fatal("PN 4096 packets behind largest should be rejected")
	}

	// Verify baseMasterSecret ratchets on resumption and zeroes on Close()
	cPriv, _ := generateEphemeralX25519()
	sPriv, _ := generateEphemeralX25519()
	tHash := sha256.Sum256([]byte("s11-init"))
	pc, err := newPacketCrypto(CipherAES128GCM, cPriv, sPriv.PublicKey().Bytes(), tHash[:], true)
	if err != nil {
		t.Fatal(err)
	}
	origBase := pc.baseMasterSecret

	cPriv2, _ := generateEphemeralX25519()
	sPriv2, _ := generateEphemeralX25519()
	rHash := sha256.Sum256([]byte("s11-resume"))
	if err := pc.rekeyOnResumption(cPriv2, sPriv2.PublicKey().Bytes(), rHash[:], 1, true); err != nil {
		t.Fatal(err)
	}
	if pc.baseMasterSecret == origBase {
		t.Fatal("baseMasterSecret did not ratchet forward on rekeyOnResumption")
	}

	pc.zeroize()
	var zeros [32]byte
	if pc.baseMasterSecret != zeros {
		t.Fatal("baseMasterSecret not zeroized")
	}
	if pc.txCur.Load().secret != zeros {
		t.Fatal("txCur.secret not zeroized")
	}
	if pc.rxState.Load().cur.secret != zeros {
		t.Fatal("rxCur.secret not zeroized")
	}
}

// Regression test: transferring already-accepted segments from reorderMap to ring
// when ringBytes or session.recvBuffered is right at its cap must never silently drop
// segments or deadlock subsequent reads.
func TestV3_Audit_ReorderToRing_NoDropOrDeadlockAtSessionCap(t *testing.T) {
	defer goleak.VerifyNone(t)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.KeepAlive = false
	cfg.InitialStreamWindow = 16 * 1024  // maxRecvBytes = 32 KiB
	cfg.InitialSessionWindow = 32 * 1024 // maxSessionRecvBytes = 64 KiB
	cfg.MaxFrameDataSize = 8 * 1024

	s := NewSession(c1, cfg)
	defer s.Close()

	chA, err := s.OpenChannel("chA")
	if err != nil {
		t.Fatal(err)
	}
	chB, err := s.OpenChannel("chB")
	if err != nil {
		t.Fatal(err)
	}

	// Fill chA ring to 32 KiB (exact per-stream cap) -> session recvBuffered = 32 KiB.
	for off := uint64(0); off < 32*1024; off += 8 * 1024 {
		p := defaultAllocator.Get(8 * 1024)
		for i := range *p {
			(*p)[i] = byte('A')
		}
		if !chA.feedReliable(off, p, 8*1024) {
			t.Fatalf("chA in-order feed failed at offset %d", off)
		}
	}

	// On chB, buffer three out-of-order 8 KiB segments at offsets 8K, 16K, 24K (total 24 KiB in reorderMap).
	// Session recvBuffered is now 56 KiB (leaving exactly 8 KiB before the 64 KiB cap!).
	for idx := uint64(1); idx <= 3; idx++ {
		p := defaultAllocator.Get(8 * 1024)
		for i := range *p {
			(*p)[i] = byte('0' + idx)
		}
		if !chB.feedReliable(idx*8*1024, p, 8*1024) {
			t.Fatalf("chB out-of-order feed failed at idx %d", idx)
		}
	}
	chB.handleFinReliable(32 * 1024)

	// Now deliver the missing 8 KiB segment at offset 0: session.recvBuffered hits exact 64 KiB cap!
	// All three reorderMap segments (24 KiB) MUST drain contiguously into chB.ring without loss or stall.
	p0 := defaultAllocator.Get(8 * 1024)
	for i := range *p0 {
		(*p0)[i] = '0'
	}
	if !chB.feedReliable(0, p0, 8*1024) {
		t.Fatal("chB missing offset-0 segment was unexpectedly rejected")
	}

	// Read all 32 KiB + EOF from chB: every single byte must match '0', '1', '2', '3'.
	got, err := io.ReadAll(chB)
	if err != nil {
		t.Fatalf("chB ReadAll failed: %v", err)
	}
	if len(got) != 32*1024 {
		t.Fatalf("chB lost data during reorder->ring transfer: got %d bytes, want 32768", len(got))
	}
	for idx := 0; idx < 4; idx++ {
		want := byte('0' + idx)
		for i := 0; i < 8*1024; i++ {
			if got[idx*8*1024+i] != want {
				t.Fatalf("byte mismatch in segment %d at %d: got %c want %c", idx, i, got[idx*8*1024+i], want)
			}
		}
	}

	_ = chA.Close()
	_ = chB.Close()
	_ = s.Close()
	if rem := s.recvBuffered.Load(); rem != 0 {
		t.Fatalf("recvBuffered leaked: %d", rem)
	}
}

// ============================================================================
// FINAL AUDIT REMEDIATION TESTS (SEC-1..SEC-7, MEM-1..MEM-3, PERF-1..PERF-4)
// ============================================================================

// SEC-1: RFC 9001 Section 6.6 integrity limits (2^52 AES-128-GCM, 2^36 ChaCha20-Poly1305)
// prevent off-path forged-packet sprays from killing active datagram sessions.
func TestV3_FinalAudit_SEC1_RFC9001IntegrityLimits(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		name  string
		suite CipherSuite
		want  uint64
	}{
		{"AES-128-GCM", CipherAES128GCM, integrityLimitAES128GCM},
		{"ChaCha20-Poly1305", CipherChaCha20Poly1305, integrityLimitChaCha20Poly1305},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cPriv, _ := generateEphemeralX25519()
			sPriv, _ := generateEphemeralX25519()
			h := sha256.Sum256([]byte(tc.name))
			pc, err := newPacketCrypto(tc.suite, sPriv, cPriv.PublicKey().Bytes(), h[:], false)
			if err != nil {
				t.Fatal(err)
			}
			if pc.integrityLimit != tc.want {
				t.Fatalf("integrityLimit=%d, want %d", pc.integrityLimit, tc.want)
			}
			// Simulate 2000 forged packets: must return ErrDecryptFailed, never ErrIntegrityLimitExceeded.
			for i := 0; i < 2000; i++ {
				if err := pc.recordDecryptFailure(); !errors.Is(err, ErrDecryptFailed) {
					t.Fatalf("premature integrity limit at %d: %v", i, err)
				}
			}
			// Only crossing RFC limit triggers ErrIntegrityLimitExceeded.
			pc.rxDecryptFailures.Store(tc.want)
			if err := pc.recordDecryptFailure(); !errors.Is(err, ErrIntegrityLimitExceeded) {
				t.Fatalf("expected ErrIntegrityLimitExceeded at RFC limit, got %v", err)
			}
		})
	}
}

// SEC-2: Saturating retryManager.curSpent must evict FIFO instead of globally
// locking out legitimate clients for 17s, while still rejecting replays.
func TestV3_FinalAudit_SEC2_RetrySpentTableNoGlobalLockout(t *testing.T) {
	defer goleak.VerifyNone(t)

	rm := newRetryManager(RetryAlways, 1)
	addr := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345}
	uap := addr.AddrPort()

	// Pre-fill curSpent to exact saturation cap using synthetic spent keys.
	rm.spentMu.Lock()
	rm.curSpent = make(map[uint64]struct{}, maxSpentRetrySalts)
	rm.curRing = make([]uint64, maxSpentRetrySalts)
	for i := 0; i < maxSpentRetrySalts; i++ {
		k := uint64(i + 1)
		rm.curSpent[k] = struct{}{}
		rm.curRing[i] = k
	}
	rm.spentMu.Unlock()

	// A legitimate client with a fresh valid Retry token MUST still succeed!
	tok := rm.issueToken(addr, uap)
	if !rm.verifyToken(tok[:], addr, uap) {
		t.Fatal("saturated curSpent globally locked out legitimate Retry token")
	}
	// Immediate replay of that same fresh token MUST still be rejected!
	if rm.verifyToken(tok[:], addr, uap) {
		t.Fatal("replayed Retry token succeeded after FIFO eviction")
	}
	// Table size MUST remain strictly bounded at maxSpentRetrySalts.
	rm.spentMu.Lock()
	n := len(rm.curSpent)
	rm.spentMu.Unlock()
	if n > maxSpentRetrySalts {
		t.Fatalf("curSpent grew beyond cap: %d > %d", n, maxSpentRetrySalts)
	}
}

// SEC-3: On datagram Resume(), self-signed attacker PKT_HANDSHAKE_RESP packets
// must be ignored rather than aborting Resume(), and forged floods must be capped.
func TestV3_FinalAudit_SEC3_DatagramResumeIgnoresSelfSignedAttacker(t *testing.T) {
	defer goleak.VerifyNone(t)

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.AllowConnectionResumption = true
	cfg.ConnectionResumeTimeout = 3 * time.Second
	cfg.StatelessRetry = RetryNever // isolate responder-race check from Retry RTT
	cfg.RetransmitTimeout = 30 * time.Millisecond

	pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ListenPacket(pconn, 1400, cfg)
	if err != nil {
		pconn.Close()
		t.Fatal(err)
	}
	defer ln.Close()

	srvCh := make(chan *Session, 1)
	go func() {
		if s, err := ln.Accept(); err == nil {
			srvCh <- s
		}
	}()

	raw1, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cli, err := DialConfig(raw1, cfg)
	if err != nil {
		raw1.Close()
		t.Fatal(err)
	}
	defer cli.Close()
	srv := <-srvCh
	defer srv.Close()

	// Relay for Resume() that injects a validly self-signed attacker PKT_HANDSHAKE_RESP
	// right before forwarding the real server response.
	relay, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	srvSock, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer srvSock.Close()

	relayDone := make(chan struct{})
	go func() {
		defer close(relayDone)
		buf := make([]byte, 2048)
		n, cliAddr, err := relay.ReadFrom(buf)
		if err != nil {
			return
		}
		initPayload := buf[longHeaderLen:n]
		parsed, err := parseInitiatorHandshakeMessage(initPayload)
		if err != nil {
			return
		}
		// Attacker generates their own Ed25519 + X25519 keys and signs a valid Resp over client's exact Init!
		_, atkPriv, _ := ed25519.GenerateKey(rand.Reader)
		atkEph, _ := generateEphemeralX25519()
		fakeResp, _ := ln.buildResponderHandshake(parsed.SessionID, parsed.Nonce, cli.CipherSuite(), atkEph.PublicKey().Bytes(), atkPriv, initPayload)
		_, _ = relay.WriteTo(fakeResp, cliAddr)

		// Now forward real Init to server and relay authentic Resp.
		if _, err := srvSock.Write(buf[:n]); err != nil {
			return
		}
		rn, err := srvSock.Read(buf)
		if err != nil {
			return
		}
		_, _ = relay.WriteTo(buf[:rn], cliAddr)
	}()

	resumeConn, err := net.Dial("udp", relay.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Resume(resumeConn); err != nil {
		resumeConn.Close()
		t.Fatalf("Resume aborted by self-signed attacker Resp instead of ignoring it: %v", err)
	}
	<-relayDone
}

// SEC-4: Resumption PKT_HANDSHAKE_INIT must omit the static client Ed25519 PublicKey
// from the wire so passive observers cannot correlate sessions across IP/MAC migrations.
func TestV3_FinalAudit_SEC4_ResumptionOmitsCleartextPublicKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	freshPkt, err := BuildInitiatorHandshake(0, 0, priv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(freshPkt, pub) {
		t.Fatal("fresh handshake should include initiator PublicKey")
	}

	resumePkt, err := BuildInitiatorHandshake(0x123456789ABCDEF0, 1, priv)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(resumePkt, pub) {
		t.Fatal("resumption handshake leaked static client PublicKey in cleartext")
	}
	if gotLen := len(resumePkt) - longHeaderLen; gotLen != MinResumptionHandshakeLen {
		t.Fatalf("resumption payload len=%d, want %d", gotLen, MinResumptionHandshakeLen)
	}
}

// SEC-7: Jumbo MTU subConn queue depth scales by 4 MiB byte cap, and >MaxInt32 windows clamp safely.
func TestV3_FinalAudit_SEC7_JumboQueueDepthAndWindowClamp(t *testing.T) {
	defer goleak.VerifyNone(t)

	lnStd := &Listener{mtu: 1500}
	lnJumbo := &Listener{mtu: 9000}
	if d := packetSubConnQueueDepth(lnStd); d != 2048 {
		t.Fatalf("1500B MTU queue depth=%d, want 2048 (4 MiB / 2 KiB)", d)
	}
	if d := packetSubConnQueueDepth(lnJumbo); d != 256 {
		t.Fatalf("9000B Jumbo MTU queue depth=%d, want 256 (4 MiB / 16 KiB)", d)
	}

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	cfg := DefaultConfig()
	cfg.KeepAlive = false
	cfg.InitialStreamWindow = 0xFFFFFFFF
	cfg.InitialSessionWindow = 0xFFFFFFFF
	s := NewSession(c1, cfg)
	defer s.Close()

	if !s.flow.enabled || s.flow.initialWindow != math.MaxInt32 {
		t.Fatalf("overflowing InitialSessionWindow broke SessionFlow: enabled=%v win=%d", s.flow.enabled, s.flow.initialWindow)
	}
}

type closeTrackTCPConn struct {
	*net.TCPConn
	closed atomic.Bool
}

func (c *closeTrackTCPConn) Close() error {
	c.closed.Store(true)
	return c.TCPConn.Close()
}

// MEM-1: With LingerOnCloseSession=true, receiving peer GOAWAY on streamReadLoop must
// still drain and close the underlying TCP socket rather than leaking the FD.
func TestV3_FinalAudit_MEM1_LingerOnClose_PeerGoAwayClosesSocket(t *testing.T) {
	defer goleak.VerifyNone(t)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	accepted := make(chan *net.TCPConn, 1)
	go func() {
		c, err := rawLn.Accept()
		if err == nil {
			accepted <- c.(*net.TCPConn)
		}
	}()

	cliRaw, err := net.Dial("tcp", rawLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srvRaw := <-accepted

	trackedSrv := &closeTrackTCPConn{TCPConn: srvRaw}
	cfg := DefaultConfig()
	cfg.KeepAlive = false
	cfg.LingerOnCloseSession = true
	cfg.LingerCloseTimeout = 200 * time.Millisecond

	sSrv := NewSession(trackedSrv, cfg)
	sCli := NewSession(cliRaw, cfg)

	// Client gracefully closes -> sends GOAWAY to server's streamReadLoop.
	_ = sCli.Close()

	select {
	case <-sSrv.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("server session did not close on peer GOAWAY")
	}

	// Underlying TCP socket on server MUST be closed promptly after linger drain!
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if trackedSrv.closed.Load() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("FD leak: LingerOnCloseSession + peer GOAWAY exited streamReadLoop without closing TCP socket")
}

// MEM-2: After pc.zeroize(), unprotectAndOpen must return ErrSessionClosed and
// never derive fresh non-zero keys from zeroed secrets.
func TestV3_FinalAudit_MEM2_PostZeroizeNoKeyDerivation(t *testing.T) {
	cPriv, _ := generateEphemeralX25519()
	sPriv, _ := generateEphemeralX25519()
	h := sha256.Sum256([]byte("mem2"))
	cCrypto, _ := newPacketCrypto(CipherAES128GCM, cPriv, sPriv.PublicKey().Bytes(), h[:], true)
	sCrypto, _ := newPacketCrypto(CipherAES128GCM, sPriv, cPriv.PublicKey().Bytes(), h[:], false)

	_ = cCrypto.initiateKeyUpdate()
	wire := sealTestPacket(cCrypto, 0x1234, 1, []byte{frameTypePing, 1, 2, 3, 4})

	sCrypto.zeroize()
	if _, _, err := sCrypto.unprotectAndOpen(wire, ShortHeaderBaseLen); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("expected ErrSessionClosed after zeroize, got %v", err)
	}
	var zeros [32]byte
	if st := sCrypto.rxState.Load(); st.next.secret != zeros {
		t.Fatal("rxNext.secret non-zero after zeroize")
	}
}

// MEM-3: In unreliable mode, dropping an incoming frame due to ErrShortBuffer
// must still credit SessionFlow so session send credits are never permanently lost.
func TestV3_FinalAudit_MEM3_UnreliableShortBufferCreditsSession(t *testing.T) {
	defer goleak.VerifyNone(t)

	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	cfg := DefaultConfig()
	cfg.Reliability = false
	cfg.KeepAlive = false
	cfg.InitialStreamWindow = 16 * 1024
	cfg.InitialSessionWindow = 64 * 1024
	cfg.MaxFrameDataSize = 8 * 1024

	s := NewSession(c1, cfg)
	defer s.Close()

	ch, _ := s.OpenChannel("unrel")
	// Fill ch.ring to maxRecvBytes (32 KiB)
	for i := 0; i < 4; i++ {
		p := defaultAllocator.Get(8 * 1024)
		if err := ch.feed(p); err != nil {
			_ = defaultAllocator.Put(p)
			t.Fatal(err)
		}
	}

	beforeRead := s.flow.totalRead.Load()
	// Feed one more STREAM frame via processPacketFrames -> hits ErrShortBuffer and must credit session!
	framePayload := appendStreamFrame(nil, ch.id, 0, make([]byte, 4096), false, false)
	s.processPacketFrames(framePayload, nil, 1)

	if got := s.flow.totalRead.Load(); got != beforeRead+4096 {
		t.Fatalf("unreliable ErrShortBuffer did not credit SessionFlow: totalRead=%d want %d", got, beforeRead+4096)
	}
}

// PERF-1: Default TCP frame payload (16320B) + v3 Short Header + AEAD tag fits inside
// a 16 KiB allocator slab (not 32 KiB), cutting default TCP receive-ring RAM in half.
func TestV3_FinalAudit_PERF1_DefaultTCPFrameFits16KiBSlab(t *testing.T) {
	if DEFAULT_MAX_FRAME_DATA_LEN != 16320 {
		t.Fatalf("DEFAULT_MAX_FRAME_DATA_LEN=%d, want 16320", DEFAULT_MAX_FRAME_DATA_LEN)
	}
	// Worst-case TCP packet size for a single default DATA frame:
	// MaxShortHeaderLen (17) + STREAM frame hdr (~10B) + 16320 + AEADTagSize (16) = 16363 <= 16384.
	worstWire := MaxShortHeaderLen + encodedStreamFrameSize(0xFFFFFFFF, 0, int(DEFAULT_MAX_FRAME_DATA_LEN), false, true) + AEADTagSize
	p := defaultAllocator.Get(worstWire)
	defer defaultAllocator.Put(p)
	if cap(*p) != 16*1024 {
		t.Fatalf("default TCP packet (%dB) spilled into %dB slab instead of 16 KiB", worstWire, cap(*p))
	}
}

// TestAdaptiveAckDecimation verifies that ackTracker uses base ratio (2) during
// slow start, decimates to 10 once steady-state in-order streaming is reached,
// immediately drops back on loss/reordering, and never decimates explicit ratio 1.
func TestAdaptiveAckDecimation(t *testing.T) {
	now := time.Now()
	var af ackFrame

	// 1. Default ratio=2: first 63 in-order packets ACK every 2 packets.
	at := newAckTracker(2)
	acksBeforeRamp := 0
	for pn := uint64(0); pn < 62; pn++ {
		if at.record(pn, now, true) {
			acksBeforeRamp++
			at.buildAckFrame(now, &af)
		}
	}
	if acksBeforeRamp != 31 {
		t.Fatalf("slow-start phase expected 31 ACKs for 62 packets (ratio 2), got %d", acksBeforeRamp)
	}

	// Cross threshold (64 in-order packets) and flush any pending ACK, then send 16
	// consecutive in-order packets -> steady-state ratio 8 produces exactly 2 ACKs.
	for pn := uint64(62); pn < 64; pn++ {
		at.record(pn, now, true)
	}
	at.buildAckFrame(now, &af)
	acksSteady := 0
	for pn := uint64(64); pn < 80; pn++ {
		if at.record(pn, now, true) {
			acksSteady++
			at.buildAckFrame(now, &af)
		}
	}
	if acksSteady != 2 {
		t.Fatalf("steady-state phase expected 2 ACKs for 16 in-order packets (ratio 8), got %d", acksSteady)
	}

	// Delayed-ACK timer expiry (e.g. small CWND / BBR ProbeRTT) sends the delayed ACK
	// and immediately resets decimation back to base ratio 2.
	if !at.onDelayedAckTimeout() {
		t.Fatal("onDelayedAckTimeout unexpectedly reported closed")
	}
	at.buildAckFrame(now, &af)
	if at.record(80, now, true) {
		t.Fatal("expected delayed ACK on 1st packet after timeout reset")
	}
	if !at.record(81, now, true) {
		t.Fatal("expected immediate ACK on 2nd packet after timeout reset (base ratio 2)")
	}
	at.buildAckFrame(now, &af)

	// Introduce a gap (skip pn=82, receive pn=83): must ACK immediately and reset inOrderPackets!
	if !at.record(83, now, true) {
		t.Fatal("expected immediate ACK on out-of-order gap")
	}
	at.buildAckFrame(now, &af)
	// Fill gap pn=82: still out-of-order -> immediate ACK, and subsequent in-order resumes ratio 2.
	if !at.record(82, now, true) {
		t.Fatal("expected immediate ACK when filling gap")
	}
	at.buildAckFrame(now, &af)
	if at.record(84, now, true) {
		t.Fatal("expected delayed ACK on 1st post-recovery packet")
	}
	if !at.record(85, now, true) {
		t.Fatal("expected immediate ACK on 2nd post-recovery packet (back to base ratio 2)")
	}

	// 2. Explicit ratio=1 must never decimate.
	at1 := newAckTracker(1)
	for pn := uint64(0); pn < 100; pn++ {
		if !at1.record(pn, now, true) {
			t.Fatalf("ratio=1 unexpectedly delayed ACK at pn=%d", pn)
		}
		at1.buildAckFrame(now, &af)
	}
}
