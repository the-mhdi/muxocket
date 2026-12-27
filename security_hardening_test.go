package muxocket

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
)

func TestCryptoV3_EphemeralX25519_AEAD_And_HP_Agreement(t *testing.T) {
	for _, suite := range []CipherSuite{CipherAES128GCM, CipherChaCha20Poly1305} {
		t.Run(suite.String(), func(t *testing.T) {
			cEph, err := generateEphemeralX25519()
			if err != nil {
				t.Fatal(err)
			}
			sEph, err := generateEphemeralX25519()
			if err != nil {
				t.Fatal(err)
			}
			th := sha256.Sum256([]byte("test-transcript-v3"))

			cliCrypto, err := newPacketCrypto(suite, cEph, sEph.PublicKey().Bytes(), th[:], true)
			if err != nil {
				t.Fatalf("client newPacketCrypto: %v", err)
			}
			srvCrypto, err := newPacketCrypto(suite, sEph, cEph.PublicKey().Bytes(), th[:], false)
			if err != nil {
				t.Fatalf("server newPacketCrypto: %v", err)
			}

			// Protect a short-header packet from client -> server
			msg := []byte("secret-v3-payload-bytes")
			buf := make([]byte, ShortHeaderBaseLen+2+len(msg)+AEADTagSize)
			buf[0] = shortFlagBase | 1 // 2-byte PN
			binary.BigEndian.PutUint64(buf[1:9], 0x1122334455667788)
			putPacketNumber(buf[9:], 7, 2)
			copy(buf[11:], msg)

			wire := cliCrypto.sealAndProtect(buf, ShortHeaderBaseLen, 2, len(msg), 7)
			if bytes.Contains(wire, msg) {
				t.Fatal("plaintext leaked into encrypted packet")
			}

			// Tampering with SessionID (AAD) must fail decryption
			tampered := append([]byte(nil), wire...)
			tampered[8] ^= 0x01
			if _, _, err := srvCrypto.unprotectAndOpen(tampered, ShortHeaderBaseLen); err == nil {
				t.Fatal("tampered SessionID in AAD passed authentication")
			}

			// Valid decrypt succeeds
			valid := append([]byte(nil), wire...)
			plain, pn, err := srvCrypto.unprotectAndOpen(valid, ShortHeaderBaseLen)
			if err != nil {
				t.Fatalf("valid unprotectAndOpen failed: %v", err)
			}
			if pn != 7 || !bytes.Equal(plain, msg) {
				t.Fatalf("got pn=%d plain=%q, want 7 %q", pn, plain, msg)
			}

			// Replay of the exact same wire packet must be rejected
			replay := append([]byte(nil), wire...)
			if _, _, err := srvCrypto.unprotectAndOpen(replay, ShortHeaderBaseLen); err == nil {
				t.Fatal("replayed packet was accepted")
			}
		})
	}
}

// Verifies transport-independent protocol-layer hardening against unauthenticated
// spoofing (GOAWAY, RST, unknown flags, FLG_UPD overflow, 32-bit overflow lengths).
func TestPacketListener_SpoofedControlFrames_Ignored(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.RetransmitTimeout = 30 * time.Millisecond

	ln, srv, cli, cleanup := createUDPSessionPair(t, 1400, cfg)
	defer cleanup()

	chSrv, _ := srv.OpenChannel("sec")
	chCli, _ := cli.OpenChannel("sec")

	// Attacker socket knows victim's SessionID and channel ID (transport-independent attack).
	attacker, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()

	sid := cli.ID()
	makeSpoofPkt := func(payload []byte) []byte {
		pkt := make([]byte, ShortHeaderBaseLen+1+len(payload)+AEADTagSize)
		pkt[0] = shortFlagBase
		binary.BigEndian.PutUint64(pkt[1:9], sid)
		pkt[9] = 42
		copy(pkt[10:], payload)
		return pkt
	}

	// 1. Spoofed GOAWAY (must fail AEAD and NOT close server session)
	_, _ = attacker.Write(makeSpoofPkt([]byte{frameTypeGoAway, 0, 0, 0}))

	// 2. Spoofed unknown frame type (must fail AEAD and NOT disconnect datagram session)
	_, _ = attacker.Write(makeSpoofPkt([]byte{0x7F, 1, 2, 3}))

	// 3. Spoofed RST on active channel (must fail AEAD and NOT reset channel)
	rstPayload := appendVarint([]byte{frameTypeResetStream}, uint64(chSrv.id))
	_, _ = attacker.Write(makeSpoofPkt(rstPayload))

	// 4. Spoofed MAX_DATA / MAX_STREAM_DATA UPD overflow (must fail AEAD and NOT touch credits)
	updSess := appendVarint(appendVarint([]byte{frameTypeMaxData}, 0x7FFFFFFF), 0x7FFFFFFF)
	_, _ = attacker.Write(makeSpoofPkt(updSess))
	updCh := appendVarint(appendVarint(appendVarint([]byte{frameTypeMaxStreamData}, uint64(chSrv.id)), 0x7FFFFFFF), 0x7FFFFFFF)
	_, _ = attacker.Write(makeSpoofPkt(updCh))

	// 5. Spoofed DATA and FIN injection (must fail AEAD and NOT corrupt or close channel!)
	dataPayload := appendStreamFrame(nil, chSrv.id, 0, []byte("INJECTED-GARBAGE"), false, false)
	_, _ = attacker.Write(makeSpoofPkt(dataPayload))
	finPayload := appendStreamFrame(nil, chSrv.id, 0, nil, true, true)
	_, _ = attacker.Write(makeSpoofPkt(finPayload))

	time.Sleep(40 * time.Millisecond)

	if srv.IsClosed() || cli.IsClosed() {
		t.Fatal("spoofed packets killed the session")
	}
	if srv.flow.sendCredits.Load() <= 0 || chSrv.flow.sendCredits.Load() <= 0 {
		t.Fatalf("FLG_UPD overflow corrupted credits: sess=%d ch=%d",
			srv.flow.sendCredits.Load(), chSrv.flow.sendCredits.Load())
	}

	// Verify bidirectional communication still works cleanly.
	msg := []byte("still-alive-and-uncorrupted")
	go func() { _, _ = chCli.Write(msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(chSrv, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("post-spoof client->server read failed: %q err=%v", got, err)
	}
	go func() { _, _ = chSrv.Write(msg) }()
	got2 := make([]byte, len(msg))
	if _, err := io.ReadFull(chCli, got2); err != nil || !bytes.Equal(got2, msg) {
		t.Fatalf("post-spoof server->client read failed: %q err=%v", got2, err)
	}

	// Legitimate graceful close sends authenticated GOAWAY and closes peer promptly.
	_ = srv.Close()
	select {
	case <-cli.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("authenticated GOAWAY did not close peer")
	}
}

// Verifies cumulative FLG_UPD + zero-window probes prevent permanent deadlock
// when FLG_UPD packets are dropped on a lossy UDP transport.
func TestPacketListener_LossyUDP_MultiWindow_NoFlowDeadlock(t *testing.T) {
	rawPconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawPconn.Close()

	// Drop every 4th packet sent by server (25% loss, guaranteed to drop multiple FLG_UPD frames)
	lossy := &lossyUDPConn{PacketConn: rawPconn, dropMod: 4}

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.RetransmitTimeout = 30 * time.Millisecond
	cfg.MaxRetransmit = 16
	cfg.InitialStreamWindow = 32 * 1024
	cfg.InitialSessionWindow = 64 * 1024

	ln, err := ListenPacket(lossy, 1400, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	const totalBytes = 256 * 1024 // 8x InitialStreamWindow
	want := make([]byte, totalBytes)
	_, _ = rand.Read(want)

	srvDone := make(chan error, 1)
	go func() {
		s, err := ln.Accept()
		if err != nil {
			srvDone <- err
			return
		}
		defer s.Close()
		ch, err := s.OpenChannel("winlos")
		if err != nil {
			srvDone <- err
			return
		}
		got := make([]byte, totalBytes)
		if _, err := io.ReadFull(ch, got); err != nil {
			srvDone <- err
			return
		}
		if !bytes.Equal(got, want) {
			srvDone <- io.ErrUnexpectedEOF
			return
		}
		srvDone <- nil
	}()

	cliConn, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cliConn.Close()

	cli, err := DialConfig(cliConn, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	chCli, err := cli.OpenChannel("winlos")
	if err != nil {
		t.Fatal(err)
	}

	writeDone := make(chan error, 1)
	go func() {
		_, err := chCli.Write(want)
		writeDone <- err
	}()

	select {
	case err := <-srvDone:
		if err != nil {
			t.Fatalf("server failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock: lost FLG_UPD stalled multi-window transfer")
	}
	if err := <-writeDone; err != nil {
		t.Fatalf("client write failed: %v", err)
	}
}

func TestRingBuffer_CloseRaceWithConcurrentPush(t *testing.T) {
	for iter := 0; iter < 200; iter++ {
		rb := NewBufferRing(MinChunkCap)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)

		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 64; i++ {
				p := defaultAllocator.Get(32)
				rb.Push(*p, p)
			}
		}()

		go func() {
			defer wg.Done()
			<-start
			rb.Close()
		}()

		close(start)
		wg.Wait()
		rb.Close()
	}
}

func TestSession_OpenChannelRaceClose(t *testing.T) {
	for iter := 0; iter < 100; iter++ {
		s1, s2 := createSessionPair(t)
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)

		go func() {
			defer wg.Done()
			<-start
			for i := 0; i < 16; i++ {
				_, _ = s1.OpenChannel("race")
			}
		}()
		go func() {
			defer wg.Done()
			<-start
			_ = s1.Close()
		}()

		close(start)
		wg.Wait()
		_ = s2.Close()
	}
}

func TestPacketListener_ExternalPacketConnClose_NoBusySpin(t *testing.T) {
	defer goleak.VerifyNone(t)

	pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ln, err := ListenPacket(pconn, 1400, DefaultConfig())
	if err != nil {
		_ = pconn.Close()
		t.Fatal(err)
	}

	acceptErr := make(chan error, 1)
	go func() {
		_, err := ln.Accept()
		acceptErr <- err
	}()

	time.Sleep(20 * time.Millisecond)
	// Close underlying PacketConn directly without calling ln.Close().
	_ = pconn.Close()

	select {
	case err := <-acceptErr:
		if err == nil {
			t.Fatal("expected error from Accept after underlying PacketConn closed")
		}
	case <-time.After(2 * time.Second):
		_ = ln.Close()
		t.Fatal("Accept hung after external PacketConn.Close()")
	}
	_ = ln.Close()
}

func TestChannel_CloseAfterPeerFIN_RespectsCloseTimeout(t *testing.T) {
	c1, c2 := net.Pipe()
	go io.Copy(io.Discard, c2) // blackhole ACKs

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.MaxRetransmit = 1000
	cfg.ChannelCloseTimeout = 150 * time.Millisecond

	s := NewSession(c1, cfg)
	defer s.Close()
	defer c2.Close()

	ch, _ := s.OpenChannel("finack")
	ch.remoteClose() // simulate peer FIN already arrived (readDone == true)
	_, _ = ch.Write([]byte("unacked-data"))

	start := time.Now()
	_ = ch.Close()
	select {
	case <-ch.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("channel lingered past ChannelCloseTimeout when readDone was already true")
	}
	if el := time.Since(start); el < 100*time.Millisecond {
		t.Fatalf("finalized too early: %v", el)
	}
}

func TestChannel_ReorderMap_BoundedEntries(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.InitialStreamWindow = 64 * 1024
	cfg.MaxFrameDataSize = 1024

	c1, c2 := net.Pipe()
	s := NewSession(c1, cfg)
	go io.Copy(io.Discard, c2)
	defer s.Close()
	defer c2.Close()

	ch, _ := s.OpenChannel("reord")
	capLimit := ch.maxReorderEntries()

	// Blast 2x capLimit 1-byte out-of-order frames starting at offset 1.
	for i := 1; i <= capLimit*2; i++ {
		p := defaultAllocator.Get(1)
		(*p)[0] = 'x'
		ch.feedReliable(uint64(i), p, 1)
	}

	ch.reorderMu.Lock()
	n := len(ch.reorderMap)
	ch.reorderMu.Unlock()
	if n > capLimit {
		t.Fatalf("reorderMap exceeded entry cap: got %d, max %d", n, capLimit)
	}
}

func TestSession_LingerClose_NoConcurrentReadRace(t *testing.T) {
	defer goleak.VerifyNone(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	cfg := DefaultConfig()
	cfg.LingerOnCloseSession = true
	cfg.LingerCloseTimeout = 100 * time.Millisecond

	var s2 *Session
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		c2, err := ln.Accept()
		if err != nil {
			return
		}
		s2 = NewSession(c2, cfg)
	}()

	c1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s1 := NewSession(c1, cfg)
	wg.Wait()

	ch1, _ := s1.OpenChannel("lng")
	ch2, _ := s2.OpenChannel("lng")
	_, _ = ch1.Write([]byte("bye"))
	buf := make([]byte, 3)
	if _, err := io.ReadFull(ch2, buf); err != nil {
		t.Fatal(err)
	}

	_ = s1.Close()
	<-s1.Done()
	select {
	case <-s2.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("peer did not close on GOAWAY")
	}
	_ = s2.Close()
	// Give lingerClose drain a moment to finish cleanly
	time.Sleep(50 * time.Millisecond)
}

func TestListener_DefaultConfig_ResumptionSynced(t *testing.T) {
	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	// Listen with DefaultConfig() (AllowConnectionResumption=false in Config,
	// enabled by Listener): server Session must inherit Listener.AllowConnectionResumption.
	ln, err := Listen(tcpLn, DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	accepted := acceptOne(t, ln)

	cliCfg := DefaultConfig()
	cliCfg.AllowConnectionResumption = true
	conn1, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cli, err := DialConfig(conn1, cliCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv := waitSess(t, accepted)
	defer srv.Close()

	if !srv.config.AllowConnectionResumption {
		t.Fatal("server session did not inherit Listener.AllowConnectionResumption")
	}

	_ = conn1.Close()
	time.Sleep(50 * time.Millisecond)
	if srv.IsClosed() {
		t.Fatal("server session closed instead of suspending for resumption")
	}

	conn2, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Resume(conn2); err != nil {
		t.Fatalf("Resume failed: %v", err)
	}
}

// ============================================================================
// FINAL SECURITY AUDIT REGRESSION TESTS (H1, H2, M1, M3, M4, L2, L3, L4, L5)
// ============================================================================

// H1: Servers must reject client-sent NEW_SESSION_ID (preventing SID-table OOM and
// txSessionID poisoning), clients must reject RETIRE_SESSION_ID and retirePrior > seq,
// client NEW_SESSION_ID must evict before inserting when full, and Listener must cap sids.
func TestSecurityAudit_H1_SessionIDRoleEnforcementAndCap(t *testing.T) {
	defer goleak.VerifyNone(t)

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.SessionIDPoolSize = 4
	ln, srv, cli, cleanup := createUDPSessionPair(t, 1400, cfg)
	defer cleanup()

	origSrvSID := srv.ID()

	// 1. Server receiving NEW_SESSION_ID from client MUST return malformed=true and leave state intact.
	newSIDFrame := appendWriteFrame(nil, &writeFrame{
		flag:        FLG_NEW_SID,
		seq:         10,
		retirePrior: 10,
		sid:         0x1337,
	}, nil, false)
	if _, malformed := srv.processPacketFrames(newSIDFrame, nil, 100); !malformed {
		t.Fatal("server accepted client-sent NEW_SESSION_ID instead of rejecting as malformed")
	}
	if srv.ID() != origSrvSID {
		t.Fatalf("server txSessionID poisoned: got %x want %x", srv.ID(), origSrvSID)
	}

	// 2. Client receiving RETIRE_SESSION_ID from server MUST return malformed=true.
	retireFrame := appendWriteFrame(nil, &writeFrame{flag: FLG_RETIRE_SID, seq: 0}, nil, false)
	if _, malformed := cli.processPacketFrames(retireFrame, nil, 100); !malformed {
		t.Fatal("client accepted server-sent RETIRE_SESSION_ID instead of rejecting as malformed")
	}

	// 3. Client receiving NEW_SESSION_ID with retirePrior > seq MUST return malformed=true.
	badOrder := appendWriteFrame(nil, &writeFrame{
		flag:        FLG_NEW_SID,
		seq:         5,
		retirePrior: 6,
		sid:         0xCAFE,
	}, nil, false)
	if _, malformed := cli.processPacketFrames(badOrder, nil, 101); !malformed {
		t.Fatal("client accepted NEW_SESSION_ID with retirePrior > seq")
	}

	// 4. Client with a full active SID table (8 entries) must evict < retirePrior BEFORE
	// inserting a fresh SID so the newly issued SID is never dropped.
	cli.sidMgr.mu.Lock()
	cli.sidMgr.activeCount = maxActiveSessionIDs
	for i := 0; i < maxActiveSessionIDs; i++ {
		cli.sidMgr.active[i] = sessionIDEntry{seq: uint64(i), id: uint64(0x100 + i)}
	}
	cli.sidMgr.txSeq = 0
	cli.sidMgr.retirePriorTo = 0
	cli.txSessionID.Store(0x100)
	cli.sidMgr.mu.Unlock()

	cli.onNewSessionID(10, 8, 0x9999)
	if cli.ID() != 0x9999 {
		t.Fatalf("client failed to switch to fresh SID when evicting full table: got %x want 9999", cli.ID())
	}
	if !cli.isValidRxSessionID(0x9999) {
		t.Fatal("fresh SID 0x9999 was dropped instead of inserted after eviction")
	}

	// 5. Listener.allocateExtraSessionID must enforce maxActiveSessionIDs hard cap.
	ln.mu.RLock()
	as := ln.sessions[origSrvSID]
	ln.mu.RUnlock()
	if as == nil {
		t.Fatal("activeSession missing")
	}
	for i := 0; i < maxActiveSessionIDs*3; i++ {
		_ = ln.allocateExtraSessionID(as)
	}
	ln.mu.RLock()
	sidLen := len(as.sids)
	ln.mu.RUnlock()
	if sidLen > maxActiveSessionIDs {
		t.Fatalf("activeSession.sids exceeded hard cap: got %d max %d", sidLen, maxActiveSessionIDs)
	}
}

// H2: Zero-window probe responses must be rate-limited, and lossRecovery.sent must stay
// strictly bounded when a peer never ACKs control-only or data packets.
func TestSecurityAudit_H2_ZeroWindowProbeRateLimitAndSentCap(t *testing.T) {
	defer goleak.VerifyNone(t)

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.KeepAlive = false

	bh := &blackholeConn{die: make(chan struct{})}
	s := NewSessionWithID(bh, cfg, 0xABCD)
	defer s.Close()

	ch, err := s.OpenChannel("h2ch")
	if err != nil {
		t.Fatal(err)
	}

	// Simulate 1 byte already read so SendCurrentUpdate is eligible.
	s.flow.totalRead.Store(1)
	ch.flow.totalRead.Store(1)

	// Drain any pending frames and blast 50 zero-window probes within < 1ms.
	for i := 0; i < 50; i++ {
		s.flow.OnWindowUpdate(0, 0)
		ch.flow.OnWindowUpdate(0, 0)
	}
	time.Sleep(25 * time.Millisecond)

	lr := s.getRecovery()
	lr.mu.Lock()
	initialSent := len(lr.sent) - lr.sentHead
	lr.mu.Unlock()
	if initialSent > 4 {
		t.Fatalf("zero-window probe flood was not rate-limited: sent=%d (want <= 4)", initialSent)
	}

	// Flood control-only (frameCount == 0) packets past maxTrackedSentPackets:
	// lr.sent must shed & compact without growing past maxTrackedSentPackets, keeping PN order.
	now := time.Now()
	for i := uint64(0); i < maxTrackedSentPackets+500; i++ {
		sp := acquireSentPacket(1000+i, now, 64, true, true)
		lr.onPacketSent(sp)
	}
	lr.mu.Lock()
	afterCtrlLen := len(lr.sent) - lr.sentHead
	afterCtrlUnacked := lr.unackedCount
	sorted := true
	for i := lr.sentHead + 1; i < len(lr.sent); i++ {
		if lr.sent[i].pn <= lr.sent[i-1].pn {
			sorted = false
			break
		}
	}
	lr.mu.Unlock()
	if afterCtrlLen > maxTrackedSentPackets || afterCtrlUnacked > maxTrackedSentPackets {
		t.Fatalf("lr.sent exceeded cap on control-only flood: len=%d unacked=%d max=%d",
			afterCtrlLen, afterCtrlUnacked, maxTrackedSentPackets)
	}
	if !sorted {
		t.Fatal("lr.sent lost ascending PN order after control-only compaction")
	}

	// Now flood data-bearing (frameCount > 0) packets past maxTrackedSentPackets on a fresh session:
	// session must close cleanly instead of growing memory unboundedly.
	bh2 := &blackholeConn{die: make(chan struct{})}
	s2 := NewSessionWithID(bh2, cfg, 0xABCE)
	defer s2.Close()
	lr2 := s2.getRecovery()
	for i := uint64(0); i <= maxTrackedSentPackets+10; i++ {
		sp := acquireSentPacket(i, now, 64, true, true)
		sp.addFrame(sentFrameRef{kind: sentFrameRst, chID: 1})
		lr2.onPacketSent(sp)
	}
	select {
	case <-s2.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("session did not close when unacked data/control-retx packets exceeded maxTrackedSentPackets")
	}
}

// M1: Malicious 62-bit ackDelayUs varints that overflow int64 nanoseconds to negative
// must never poison SRTT, RTTVAR, PTO, or lossDelay.
func TestSecurityAudit_M1_AckDelayOverflowClamped(t *testing.T) {
	defer goleak.VerifyNone(t)

	// Direct unit check on rttStats.update with negative ackDelay.
	r := newRTTStats(50*time.Millisecond, 10*time.Millisecond)
	r.update(10*time.Millisecond, 0)
	r.update(10*time.Millisecond, -100*time.Hour)
	if r.smoothedRTT > 50*time.Millisecond || r.smoothedRTT < 0 {
		t.Fatalf("negative ackDelay poisoned smoothedRTT: %v", r.smoothedRTT)
	}
	if r.pto() > 200*time.Millisecond || r.pto() < 0 {
		t.Fatalf("negative ackDelay poisoned PTO: %v", r.pto())
	}

	// End-to-end onAckReceived check with crafted overflowing ackDelayUs values.
	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.KeepAlive = false
	bh := &blackholeConn{die: make(chan struct{})}
	s := NewSessionWithID(bh, cfg, 0x1111)
	defer s.Close()

	lr := s.getRecovery()
	t0 := time.Now()
	lr.onPacketSent(acquireSentPacket(0, t0, 1200, true, true))
	lr.onPacketSent(acquireSentPacket(1, t0.Add(5*time.Millisecond), 1200, true, true))

	af0 := ackFrame{largestAcked: 0, ackDelayUs: 0, rangeCount: 1, ranges: [maxAckRanges]ackRange{{low: 0, high: 0}}}
	lr.onAckReceived(&af0, t0.Add(10*time.Millisecond), 2)

	// 18_446_744_072_709_551 * 1000 wraps int64 to ~ -1 second!
	af1 := ackFrame{
		largestAcked: 1,
		ackDelayUs:   18_446_744_072_709_551,
		rangeCount:   1,
		ranges:       [maxAckRanges]ackRange{{low: 1, high: 1}},
	}
	lr.onAckReceived(&af1, t0.Add(15*time.Millisecond), 2)

	lr.mu.Lock()
	srtt := lr.rtt.smoothedRTT
	pto := lr.rtt.pto()
	lossD := lr.rtt.lossDelay()
	lr.mu.Unlock()

	if srtt <= 0 || srtt > 50*time.Millisecond {
		t.Fatalf("overflowing ackDelayUs poisoned srtt: %v", srtt)
	}
	if pto <= 0 || pto > 200*time.Millisecond {
		t.Fatalf("overflowing ackDelayUs poisoned pto: %v", pto)
	}
	if lossD <= 0 || lossD > 100*time.Millisecond {
		t.Fatalf("overflowing ackDelayUs poisoned lossDelay: %v", lossD)
	}
}

// M3: negotiatedConfig must reject tiny frames and extreme server-advertised windows,
// and maxReorderEntries must be capped against memory amplification / 32-bit overflow.
func TestSecurityAudit_M3_NegotiatedConfigBoundsAndReorderCap(t *testing.T) {
	local := DefaultConfig()

	badCases := []struct {
		name string
		resp responderHandshakeMessage
	}{
		{
			name: "tiny_frame_1B",
			resp: responderHandshakeMessage{
				MaxFrameDataLen:      1,
				InitialStreamWindow:  64 * 1024,
				InitialSessionWindow: 128 * 1024,
				ChosenCipher:         CipherAES128GCM,
			},
		},
		{
			name: "huge_stream_window_2GiB",
			resp: responderHandshakeMessage{
				MaxFrameDataLen:      1400,
				InitialStreamWindow:  math.MaxInt32,
				InitialSessionWindow: 1024 * 1024,
				ChosenCipher:         CipherAES128GCM,
			},
		},
		{
			name: "huge_session_window_2GiB",
			resp: responderHandshakeMessage{
				MaxFrameDataLen:      1400,
				InitialStreamWindow:  1024 * 1024,
				InitialSessionWindow: math.MaxInt32,
				ChosenCipher:         CipherAES128GCM,
			},
		},
	}
	for _, tc := range badCases {
		if _, err := negotiatedConfig(local, &tc.resp); !errors.Is(err, ErrInvalidHandshake) {
			t.Fatalf("%s: expected ErrInvalidHandshake, got %v", tc.name, err)
		}
	}

	// Valid config within bounds succeeds.
	okResp := responderHandshakeMessage{
		MaxFrameDataLen:      1352,
		InitialStreamWindow:  4 * 1024 * 1024,
		InitialSessionWindow: 16 * 1024 * 1024,
		ChosenCipher:         CipherAES128GCM,
	}
	if _, err := negotiatedConfig(local, &okResp); err != nil {
		t.Fatalf("valid negotiatedConfig failed: %v", err)
	}

	// Channel.maxReorderEntries hard cap even under extreme local window + tiny frame size.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	cfg := DefaultConfig()
	cfg.KeepAlive = false
	cfg.InitialStreamWindow = math.MaxInt32
	cfg.MaxFrameDataSize = 1
	s := NewSession(c1, cfg)
	defer s.Close()
	ch, _ := s.OpenChannel("cap")
	if got := ch.maxReorderEntries(); got != maxReorderEntriesHardCap {
		t.Fatalf("maxReorderEntries=%d, want hard cap %d", got, maxReorderEntriesHardCap)
	}
}

// M4 + L4: Forged changed-address resumption packets must hit the stateless Retry gate
// BEFORE Ed25519 verification, and low-order X25519 keys on resumption must reject
// atomically without disrupting the live session subConn.
func TestSecurityAudit_M4_L4_ResumptionRetryBeforeVerifyAndLowOrderX25519(t *testing.T) {
	defer goleak.VerifyNone(t)

	_, cliPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.AllowConnectionResumption = true
	cfg.StatelessRetry = RetryAuto

	pconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := ListenPacket(pconn, 1400, cfg)
	if err != nil {
		_ = pconn.Close()
		t.Fatal(err)
	}
	defer ln.Close()

	srvCh := make(chan *Session, 1)
	go func() {
		if s, err := ln.Accept(); err == nil {
			srvCh <- s
		}
	}()

	rawCli, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer rawCli.Close()

	d := Dialer{Config: cfg, PrivateKey: cliPriv}
	cli, err := d.Dial(rawCli)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer cli.Close()
	srv := <-srvCh
	defer srv.Close()

	// 1. M4: From a changed UDP port, send a resumption Init with a FORGED signature and NO token.
	// Server must issue 45B PKT_RETRY in Step 2b BEFORE running Ed25519 verification.
	spoof, err := net.Dial("udp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer spoof.Close()

	forgedInit, err := BuildInitiatorHandshake(cli.ID(), 1, cliPriv)
	if err != nil {
		t.Fatal(err)
	}
	forgedInit[len(forgedInit)-1] ^= 0xFF // corrupt Ed25519 signature

	if _, err := spoof.Write(forgedInit); err != nil {
		t.Fatal(err)
	}
	_ = spoof.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	reply := make([]byte, 256)
	n, err := spoof.Read(reply)
	if err != nil || n != longHeaderLen+retryPayloadLen || reply[0] != longPktRetry {
		t.Fatalf("expected 45B PKT_RETRY before Ed25519 verify on changed-addr forged resume, got n=%d type=0x%02x err=%v", n, reply[0], err)
	}

	// 2. L4: Complete Retry with a valid client signature but an ALL-ZERO (low-order) X25519 key.
	// Server must reject ECDH atomically without swapping subConn or sending PKT_HANDSHAKE_RESP.
	_, tok, ok := parseRetryPacket(reply[longHeaderLen:n])
	if !ok {
		t.Fatal("failed to parse Retry token")
	}
	var zeroX25519 [32]byte
	lowOrderInit, _, err := buildInitiatorHandshakeFull(cli.ID(), 2, cliPriv, zeroX25519[:], CipherAES128GCM, tok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spoof.Write(lowOrderInit); err != nil {
		t.Fatal(err)
	}
	_ = spoof.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if rn, rerr := spoof.Read(reply); rerr == nil {
		t.Fatalf("expected no PKT_HANDSHAKE_RESP for low-order X25519 resumption, got %d bytes", rn)
	}

	// Original session must still transfer data cleanly on its untouched subConn.
	chCli, _ := cli.OpenChannel("alive")
	chSrv, _ := srv.OpenChannel("alive")
	msg := []byte("untouched-by-low-order-resume")
	go func() { _, _ = chCli.Write(msg) }()
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(chSrv, got); err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("original session disrupted: got %q err=%v", got, err)
	}
}

type buggyCountBatchReader struct {
	net.PacketConn
	calls atomic.Int32
}

func (b *buggyCountBatchReader) ResolveSourceAddr(_ []byte) net.Addr { return nil }
func (b *buggyCountBatchReader) ReadPacketsRaw(_ []RawPacketSlot) (int, error) {
	switch b.calls.Add(1) {
	case 1:
		return 9999, nil // out-of-bounds positive count
	case 2:
		return -5, nil // negative count
	default:
		return 0, net.ErrClosed
	}
}

// L2 + L3 + L5: NewBufferRing huge capacity clamp, FIN final-size immutability,
// listener private-key zeroization on Close, and buggy BatchPacketReader count clamping.
func TestSecurityAudit_L2_L3_L5_MiscHardening(t *testing.T) {
	defer goleak.VerifyNone(t)

	// L3: NewBufferRing with capacity overflowing uint32 (on 64-bit) must not panic.
	hugeCap := math.MaxInt
	if u := uint64(1)<<32 + 1; uint64(hugeCap) > u {
		hugeCap = int(u)
	}
	rb := NewBufferRing(hugeCap)
	if rb.pChunk == nil || rb.pChunk.cap != MaxChunkCap {
		t.Fatalf("unexpected chunk cap for huge NewBufferRing: %+v", rb.pChunk)
	}
	rb.Close()

	// L5a: FIN final-size immutability (RFC 9000 Section 4.5).
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.KeepAlive = false
	s := NewSession(c1, cfg)
	defer s.Close()
	ch, _ := s.OpenChannel("fin")

	if !ch.handleFinReliable(100) {
		t.Fatal("initial FIN at offset 100 failed")
	}
	if !ch.handleFinReliable(100) {
		t.Fatal("duplicate FIN at same offset 100 failed")
	}
	if ch.handleFinReliable(99) || ch.handleFinReliable(101) {
		t.Fatal("conflicting FIN offset was accepted (FINAL_SIZE_ERROR violated)")
	}
	p := defaultAllocator.Get(10)
	if ch.feedReliable(95, p, 10) {
		t.Fatal("data extending past finOffset was accepted")
	}

	// L5b: Listener.Close() wipes serverPrivKey.
	_, srvPriv, _ := ed25519.GenerateKey(rand.Reader)
	lnCfg := DefaultConfig()
	lnCfg.PrivateKey = srvPriv
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := Listen(rawLn, lnCfg)
	if err != nil {
		_ = rawLn.Close()
		t.Fatal(err)
	}
	keyRef := ln.serverPrivKey
	_ = ln.Close()
	for i, b := range keyRef {
		if b != 0 {
			t.Fatalf("Listener.serverPrivKey byte %d was not zeroized on Close", i)
		}
	}

	// L2: Buggy BatchPacketReader returning out-of-bounds count must NOT panic Listener.
	udpPconn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	buggy := &buggyCountBatchReader{PacketConn: udpPconn}
	pln, err := ListenPacket(buggy, 1400, DefaultConfig())
	if err != nil {
		_ = udpPconn.Close()
		t.Fatal(err)
	}
	_, _ = pln.Accept() // waits until buggy returns net.ErrClosed without panicking
	_ = pln.Close()
}

// Verifies stack HKDF-SHA256 matches stdlib crypto/hkdf bit-for-bit with 0 allocs/op,
// and lazy rxNext caches at most once under forged flipped-phase floods.
func TestCryptoV3_StackHKDF_Equivalence_And_LazyRxNext(t *testing.T) {
	ikm := make([]byte, 32)
	_, _ = rand.Read(ikm)

	salts := [][]byte{
		nil,
		make([]byte, 32),
		make([]byte, 64),
		make([]byte, 100), // > SHA-256 block size
	}
	for _, s := range salts {
		_, _ = rand.Read(s)
		wantPRK, err := hkdf.Extract(sha256.New, ikm, s)
		if err != nil {
			t.Fatal(err)
		}
		gotPRK := hkdfExtractSHA256(ikm, s)
		if !bytes.Equal(gotPRK[:], wantPRK) {
			t.Fatalf("hkdfExtractSHA256 mismatch for saltLen=%d", len(s))
		}

		for _, label := range []string{
			"muxocket v3 c2s",
			"muxocket v3 s2c",
			"muxocket v3 hp",
			"muxocket v3 key",
			"muxocket v3 iv",
			"muxocket v3 ku",
			"muxocket v3 resume c2s",
			"muxocket v3 resume s2c",
			"muxocket v3 next base",
		} {
			for _, outLen := range []int{12, 16, 32} {
				wantOut, err := hkdf.Expand(sha256.New, wantPRK, label, outLen)
				if err != nil {
					t.Fatal(err)
				}
				gotOut := hkdfExpandSHA256(gotPRK[:], label)
				if !bytes.Equal(gotOut[:outLen], wantOut) {
					t.Fatalf("hkdfExpandSHA256 mismatch for label=%q len=%d", label, outLen)
				}
			}
		}
	}

	// Verify strictly 0 allocs/op for HKDF Extract + Expand on 32B/64B salts.
	salt64 := salts[2]
	allocs := testing.AllocsPerRun(200, func() {
		prk := hkdfExtractSHA256(ikm, salt64)
		_ = hkdfExpandSHA256(prk[:], "muxocket v3 key")
	})
	if allocs != 0 {
		t.Fatalf("stack HKDF allocated %.2f allocs/op, want 0", allocs)
	}

	// Verify lazy rxNext is nil initially, caches once under forged flipped-phase packets,
	// and promotes cleanly on a genuine key update.
	cPriv, _ := generateEphemeralX25519()
	sPriv, _ := generateEphemeralX25519()
	th := sha256.Sum256([]byte("lazy-rxnext-test"))
	cCrypto, err := newPacketCrypto(CipherAES128GCM, cPriv, sPriv.PublicKey().Bytes(), th[:], true)
	if err != nil {
		t.Fatal(err)
	}
	sCrypto, err := newPacketCrypto(CipherAES128GCM, sPriv, cPriv.PublicKey().Bytes(), th[:], false)
	if err != nil {
		t.Fatal(err)
	}
	if sCrypto.rxState.Load().next != nil {
		t.Fatal("expected lazy rxNext == nil right after handshake")
	}

	// Send a forged packet with flipped key phase (valid HP, corrupted ciphertext tag).
	_ = cCrypto.initiateKeyUpdate()
	validUpdated := sealTestPacket(cCrypto, 0x5555, 1, []byte{frameTypePing, 1, 2, 3, 4})
	forged := append([]byte(nil), validUpdated...)
	forged[len(forged)-1] ^= 0xFF
	if _, _, err := sCrypto.unprotectAndOpen(forged, ShortHeaderBaseLen); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on forged flipped-phase packet, got %v", err)
	}
	cachedNext := sCrypto.rxState.Load().next
	if cachedNext == nil {
		t.Fatal("expected rxNext to be cached after first flipped-phase probe")
	}
	// Subsequent forged packets reuse cachedNext without re-deriving.
	forged2 := append([]byte(nil), validUpdated...)
	forged2[len(forged2)-2] ^= 0xAA
	if _, _, err := sCrypto.unprotectAndOpen(forged2, ShortHeaderBaseLen); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on 2nd forged packet, got %v", err)
	}
	if sCrypto.rxState.Load().next != cachedNext {
		t.Fatal("rxNext was re-derived on repeated forged flipped-phase packet")
	}

	// Genuine key-updated packet promotes cleanly.
	if _, pn, err := sCrypto.unprotectAndOpen(validUpdated, ShortHeaderBaseLen); err != nil || pn != 1 {
		t.Fatalf("genuine key-updated packet failed after forged probe: pn=%d err=%v", pn, err)
	}
	if sCrypto.rxState.Load().cur.gen != 1 || sCrypto.rxState.Load().next != nil {
		t.Fatalf("unexpected rxState after promotion: gen=%d next=%v",
			sCrypto.rxState.Load().cur.gen, sCrypto.rxState.Load().next)
	}
}
