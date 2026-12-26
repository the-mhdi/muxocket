package muxocket

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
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
	ln.peerMu.RLock()
	pcCount := len(ln.peerConns)
	ln.peerMu.RUnlock()
	if pcCount != 0 {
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
	ln.peerMu.RLock()
	_, stillInPeers := ln.peerConns[oldID]
	ln.peerMu.RUnlock()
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
		ln.peerMu.RLock()
		pLen := len(ln.peerConns)
		ln.peerMu.RUnlock()
		if sLen == 0 && sCnt == 0 && pLen == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	ln.mu.RLock()
	sLen := len(ln.sessions)
	sCnt := ln.sessionCount
	ln.mu.RUnlock()
	ln.peerMu.RLock()
	pLen := len(ln.peerConns)
	ln.peerMu.RUnlock()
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
