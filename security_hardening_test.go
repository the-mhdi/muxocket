package muxocket

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"sync"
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
