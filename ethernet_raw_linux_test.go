//go:build linux

package muxocket

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Real Linux AF_PACKET (SOCK_RAW) Ethernet tests & benchmarks.
// Requires root or CAP_NET_RAW (automatically skipped without privileges):
//
//	sudo $(which go) test -v -run=TestRawEthernet_ .
//	sudo $(which go) test -run='^$' -bench=BenchmarkRawEthernet_ -benchmem .
//
// Set MUXOCKET_ETH_IFACE (default "lo") to target a veth pair or physical NIC.

func htons16(v uint16) uint16 {
	return (v&0x00FF)<<8 | (v&0xFF00)>>8
}

// rawEthSocket wraps a Linux AF_PACKET SOCK_RAW socket integrated with Go's
// netpoller (non-blocking fd via os.NewFile + SyscallConn) for real Layer-2
// IEEE 802.3 Ethernet II frames carrying EtherType 0x88B5.
type rawEthSocket struct {
	file    *os.File
	rawConn syscall.RawConn
	ifIndex int
	mtu     int
	mac     [6]byte
	addr    *ethAddr

	rxMu   sync.Mutex
	rxBuf  []byte
	txMu   sync.Mutex
	txBuf  []byte
	closed atomic.Bool
}

func openRawEthSocket(ifaceName string, mac net.HardwareAddr, mtu int) (*rawEthSocket, error) {
	iface, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil, err
	}
	protoBE := htons16(ethEtherTypeMuxocket)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, int(protoBE))
	if err != nil {
		return nil, err
	}

	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4*1024*1024)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_SNDBUF, 4*1024*1024)

	bindAddr := &unix.SockaddrLinklayer{
		Protocol: protoBE,
		Ifindex:  iface.Index,
	}
	if err := unix.Bind(fd, bindAddr); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}

	f := os.NewFile(uintptr(fd), "af_packet:"+ifaceName)
	rc, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	bufCap := ethHeaderLen + ethLenFieldSize + mtu + 64
	if bufCap < 2048 {
		bufCap = 2048
	}
	return &rawEthSocket{
		file:    f,
		rawConn: rc,
		ifIndex: iface.Index,
		mtu:     mtu,
		mac:     macKey(mac),
		addr:    newEthAddr(mac),
		rxBuf:   make([]byte, bufCap),
		txBuf:   make([]byte, bufCap),
	}, nil
}

func (s *rawEthSocket) ReadFrom(b []byte) (int, net.Addr, error) {
	if s.closed.Load() {
		return 0, nil, net.ErrClosed
	}
	s.rxMu.Lock()
	defer s.rxMu.Unlock()

	for {
		var n int
		var recvErr error
		err := s.rawConn.Read(func(fd uintptr) bool {
			n, _, recvErr = unix.Recvfrom(int(fd), s.rxBuf, 0)
			if recvErr == unix.EAGAIN || recvErr == unix.EWOULDBLOCK {
				return false
			}
			return true
		})
		if err != nil {
			return 0, nil, err
		}
		if recvErr != nil {
			if recvErr == unix.EINTR {
				continue
			}
			return 0, nil, recvErr
		}
		if n < ethMinWireFrame {
			continue
		}
		if binary.BigEndian.Uint16(s.rxBuf[12:14]) != ethEtherTypeMuxocket {
			continue
		}
		var dstKey, srcKey [6]byte
		copy(dstKey[:], s.rxBuf[0:6])
		copy(srcKey[:], s.rxBuf[6:12])
		if dstKey != s.mac {
			continue // ignore frames destined to other MACs or our own loopback TX echo
		}
		payLen := int(binary.BigEndian.Uint16(s.rxBuf[14:16]))
		if ethHeaderLen+ethLenFieldSize+payLen > n {
			continue
		}
		copied := copy(b, s.rxBuf[16:16+payLen])
		return copied, newEthAddr(srcKey[:]), nil
	}
}

func (s *rawEthSocket) WriteTo(b []byte, addr net.Addr) (int, error) {
	if s.closed.Load() {
		return 0, net.ErrClosed
	}
	ea, ok := addr.(*ethAddr)
	if !ok {
		return 0, errors.New("raw ethernet WriteTo requires *ethAddr")
	}
	if len(b) > s.mtu {
		return 0, syscall.EMSGSIZE
	}

	s.txMu.Lock()
	defer s.txMu.Unlock()

	wireLen := ethHeaderLen + ethLenFieldSize + len(b)
	padded := false
	if wireLen < ethMinWireFrame {
		wireLen = ethMinWireFrame
		padded = true
	}
	frame := s.txBuf[:wireLen]
	copy(frame[0:6], ea.mac[:6])
	copy(frame[6:12], s.mac[:])
	binary.BigEndian.PutUint16(frame[12:14], ethEtherTypeMuxocket)
	binary.BigEndian.PutUint16(frame[14:16], uint16(len(b)))
	copy(frame[16:16+len(b)], b)
	if padded {
		clear(frame[16+len(b) : wireLen])
	}

	dstSA := &unix.SockaddrLinklayer{
		Protocol: htons16(ethEtherTypeMuxocket),
		Ifindex:  s.ifIndex,
		Halen:    6,
	}
	copy(dstSA.Addr[:6], ea.mac[:6])

	var sendErr error
	err := s.rawConn.Write(func(fd uintptr) bool {
		sendErr = unix.Sendto(int(fd), frame, 0, dstSA)
		if sendErr == unix.EAGAIN || sendErr == unix.EWOULDBLOCK {
			return false
		}
		return true
	})
	if err != nil {
		return 0, err
	}
	if sendErr != nil {
		return 0, sendErr
	}
	return len(b), nil
}

func (s *rawEthSocket) Close() error {
	if s.closed.CompareAndSwap(false, true) {
		return s.file.Close()
	}
	return nil
}

func (s *rawEthSocket) LocalAddr() net.Addr                { return s.addr }
func (s *rawEthSocket) SetDeadline(t time.Time) error      { return s.file.SetDeadline(t) }
func (s *rawEthSocket) SetReadDeadline(t time.Time) error  { return s.file.SetReadDeadline(t) }
func (s *rawEthSocket) SetWriteDeadline(t time.Time) error { return s.file.SetWriteDeadline(t) }

type rawEthConn struct {
	*rawEthSocket
	remote *ethAddr
}

func (c *rawEthConn) MaxDatagramSize() int { return c.mtu }
func (c *rawEthConn) Read(b []byte) (int, error) {
	n, _, err := c.rawEthSocket.ReadFrom(b)
	return n, err
}
func (c *rawEthConn) Write(b []byte) (int, error) { return c.rawEthSocket.WriteTo(b, c.remote) }
func (c *rawEthConn) RemoteAddr() net.Addr        { return c.remote }

func rawEthIface() string {
	if v := os.Getenv("MUXOCKET_ETH_IFACE"); v != "" {
		return v
	}
	return "lo"
}

func skipUnlessRawEthernet(tb testing.TB) {
	tb.Helper()
	sock, err := openRawEthSocket(rawEthIface(), makeTestMAC(0xFE), ethStandardMTU)
	if err != nil {
		tb.Skipf("skipping real Linux AF_PACKET Ethernet test: %v (requires root or CAP_NET_RAW)", err)
	}
	_ = sock.Close()
}

func createRawEthernetSessionPair(tb testing.TB, mtu int, cfg *Config) (*Listener, *Session, *Session, func()) {
	tb.Helper()
	skipUnlessRawEthernet(tb)

	iface := rawEthIface()
	srvMAC := makeTestMAC(0xA1)
	cliMAC := makeTestMAC(0xA2)

	srvSock, err := openRawEthSocket(iface, srvMAC, mtu)
	if err != nil {
		tb.Fatalf("openRawEthSocket server failed: %v", err)
	}
	ln, err := ListenPacket(srvSock, mtu, cfg)
	if err != nil {
		_ = srvSock.Close()
		tb.Fatalf("ListenPacket over AF_PACKET failed: %v", err)
	}

	cliSock, err := openRawEthSocket(iface, cliMAC, mtu)
	if err != nil {
		_ = ln.Close()
		tb.Fatalf("openRawEthSocket client failed: %v", err)
	}
	cliConn := &rawEthConn{rawEthSocket: cliSock, remote: newEthAddr(srvMAC)}

	cli, err := DialConfig(cliConn, cfg)
	if err != nil {
		_ = cliConn.Close()
		_ = ln.Close()
		tb.Fatalf("DialConfig over AF_PACKET Ethernet failed: %v", err)
	}

	srv, err := ln.Accept()
	if err != nil {
		_ = cli.Close()
		_ = cliConn.Close()
		_ = ln.Close()
		tb.Fatalf("Accept over AF_PACKET Ethernet failed: %v", err)
	}

	cleanup := func() {
		_ = cli.Close()
		_ = srv.Close()
		_ = cliConn.Close()
		_ = ln.Close()
	}
	return ln, srv, cli, cleanup
}

func TestRawEthernet_SingleChannel_Echo(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.RetransmitTimeout = 30 * time.Millisecond

	_, srv, cli, cleanup := createRawEthernetSessionPair(t, ethStandardMTU, cfg)
	defer cleanup()

	chSrv, _ := srv.OpenChannel("raweth")
	chCli, _ := cli.OpenChannel("raweth")

	msg := []byte("hello over real Linux AF_PACKET SOCK_RAW Ethernet!")
	go func() { _, _ = chCli.Write(msg) }()

	got := make([]byte, len(msg))
	if _, err := io.ReadFull(chSrv, got); err != nil {
		t.Fatalf("server ReadFull over AF_PACKET failed: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("got %q want %q", got, msg)
	}

	go func() { _, _ = chSrv.Write(got) }()
	echo := make([]byte, len(msg))
	if _, err := io.ReadFull(chCli, echo); err != nil {
		t.Fatalf("client echo ReadFull over AF_PACKET failed: %v", err)
	}
	if !bytes.Equal(echo, msg) {
		t.Fatalf("echo mismatch: got %q want %q", echo, msg)
	}
}

func TestRawEthernet_LargeTransfer_Reliable(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.RetransmitTimeout = 30 * time.Millisecond

	_, srv, cli, cleanup := createRawEthernetSessionPair(t, ethStandardMTU, cfg)
	defer cleanup()

	chSrv, _ := srv.OpenChannel("ethbig")
	chCli, _ := cli.OpenChannel("ethbig")

	const payloadSize = 256 * 1024
	payload := make([]byte, payloadSize)
	_, _ = rand.Read(payload)
	wantHash := sha256.Sum256(payload)

	done := make(chan error, 1)
	go func() {
		recv := make([]byte, payloadSize)
		if _, err := io.ReadFull(chSrv, recv); err != nil {
			done <- err
			return
		}
		if sha256.Sum256(recv) != wantHash {
			done <- errors.New("sha256 mismatch over AF_PACKET Ethernet")
			return
		}
		done <- nil
	}()

	if _, err := chCli.Write(payload); err != nil {
		t.Fatalf("Write over AF_PACKET failed: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timeout transferring 256 KiB over AF_PACKET Ethernet")
	}
}

func BenchmarkRawEthernet_Throughput(b *testing.B) {
	skipUnlessRawEthernet(b)

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.KeepAlive = false

	_, srv, cli, cleanup := createRawEthernetSessionPair(b, ethStandardMTU, cfg)
	defer cleanup()

	chCli, _ := cli.OpenChannel("ethb")
	chSrv, _ := srv.OpenChannel("ethb")

	const chunkSize = 64 * 1024
	payload := make([]byte, chunkSize)
	_, _ = rand.Read(payload)

	b.SetBytes(chunkSize)
	b.ReportAllocs()
	b.ResetTimer()

	done := make(chan error, 1)
	go func() {
		recv := make([]byte, chunkSize)
		for i := 0; i < b.N; i++ {
			if _, err := io.ReadFull(chSrv, recv); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()

	for i := 0; i < b.N; i++ {
		if _, err := chCli.Write(payload); err != nil {
			b.Fatalf("Write error: %v", err)
		}
	}
	if err := <-done; err != nil {
		b.Fatalf("Read error: %v", err)
	}
	b.StopTimer()
}

func BenchmarkRawEthernet_Latency_PingPong(b *testing.B) {
	skipUnlessRawEthernet(b)

	cfg := DefaultConfig()
	cfg.Reliability = true
	cfg.KeepAlive = false

	_, srv, cli, cleanup := createRawEthernetSessionPair(b, ethStandardMTU, cfg)
	defer cleanup()

	chCli, _ := cli.OpenChannel("epng")
	chSrv, _ := srv.OpenChannel("epng")

	msg := []byte("ping")
	recv := make([]byte, len(msg))

	go func() {
		echoBuf := make([]byte, len(msg))
		for {
			if _, err := io.ReadFull(chSrv, echoBuf); err != nil {
				return
			}
			if _, err := chSrv.Write(echoBuf); err != nil {
				return
			}
		}
	}()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := chCli.Write(msg); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(chCli, recv); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}
