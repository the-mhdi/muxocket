//go:build linux

package muxocket

import (
	"bytes"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestRawIPTx_ZeroAlloc verifies on a real Linux AF_INET socket (unprivileged UDP
// loopback) that rawIPTx.write delivers datagrams accurately with strictly 0 allocs/op.
func TestRawIPTx_ZeroAlloc(t *testing.T) {
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP rx failed: %v", err)
	}
	defer rx.Close()

	txConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP tx failed: %v", err)
	}
	defer txConn.Close()

	rc, err := txConn.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn failed: %v", err)
	}

	dstAddr := rx.LocalAddr().(*net.UDPAddr)
	var sa unix.SockaddrInet4
	sa.Port = dstAddr.Port
	copy(sa.Addr[:], dstAddr.IP.To4())

	tx := &rawIPTx{
		rc: rc,
		sa: &sa,
	}
	tx.writeFn = tx.doSend

	payload := []byte("rawIPTx-zero-alloc-verification-payload")
	n, err := tx.write(payload)
	if err != nil || n != len(payload) {
		t.Fatalf("rawIPTx.write failed: n=%d err=%v", n, err)
	}

	_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	rn, _, err := rx.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("rx ReadFromUDP failed: %v", err)
	}
	if !bytes.Equal(buf[:rn], payload) {
		t.Fatalf("payload mismatch: got %q, want %q", buf[:rn], payload)
	}

	_ = rx.SetReadBuffer(1 << 20)

	allocs := testing.AllocsPerRun(200, func() {
		if _, err := tx.write(payload); err != nil {
			t.Errorf("tx.write error: %v", err)
		}
	})

	if allocs != 0 {
		t.Fatalf("rawIPTx.write allocated %.2f allocs/op, want 0", allocs)
	}
}
