package muxocket

import (
	"io"
	"testing"
	"time"
)

func readN(t *testing.T, ch *Channel, n int) string {
	t.Helper()
	buf := make([]byte, n)
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(ch, buf); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read timed out")
	}
	return string(buf)
}

// Protocol v2 has no pending channels or pending packet buffers: frames
// arriving before the local OpenChannel are immediately dropped and session
// flow-control credit is returned so the session never stalls.
func TestSession_NoPending_EarlyFramesDropped(t *testing.T) {
	s1, s2, cleanup := createTCPSessionPair(t)
	defer cleanup()

	a, _ := s1.OpenChannel("early")
	if _, err := a.Write([]byte("stale")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	if e := s2.unknownChannelErrors.Load(); e != 1 {
		t.Fatalf("expected 1 unknownChannelError for dropped early frame, got %d", e)
	}

	b, _ := s2.OpenChannel("early")
	if _, err := a.Write([]byte("fresh")); err != nil {
		t.Fatal(err)
	}
	if got := readN(t, b, 5); got != "fresh" {
		t.Fatalf("got %q, want only post-open data", got)
	}
}

// A retransmit arriving after a reliable channel is fully closed must be
// dropped without counting as an unknown-channel error and must never leak
// into a later channel that reuses the same label.
func TestReliable_LateFrames_NotDeliveredToReopenedChannel(t *testing.T) {
	s1, s2, cleanup := createReliableTCPSessionPair(t)
	defer cleanup()

	a, _ := s1.OpenChannel("late")
	b, _ := s2.OpenChannel("late")
	a.Write([]byte("hello"))
	if got := readN(t, b, 5); got != "hello" {
		t.Fatalf("got %q", got)
	}
	a.Close()
	b.Close()
	for _, ch := range []*Channel{a, b} {
		select {
		case <-ch.done:
		case <-time.After(2 * time.Second):
			t.Fatal("channel not finalized")
		}
	}

	// Simulate a delayed ARQ retransmit of the old channel's first bytes.
	id, _ := stringToUint32("late")
	stale := defaultAllocator.Get(5)
	copy(*stale, "stale")
	if !s1.writeControlFrameNonBlocking(writeFrame{flag: FLG_DATA, chID: id, offset: 0, pBuf: stale, length: 5}) {
		t.Fatal("could not inject frame")
	}
	time.Sleep(100 * time.Millisecond)

	if e := s2.unknownChannelErrors.Load(); e != 0 {
		t.Fatalf("late reliable frame counted as unknown-channel error (%d)", e)
	}

	a2, _ := s1.OpenChannel("late")
	b2, _ := s2.OpenChannel("late")
	a2.Write([]byte("fresh"))
	if got := readN(t, b2, 5); got != "fresh" {
		t.Fatalf("reopened channel got %q, want %q", got, "fresh")
	}
}
