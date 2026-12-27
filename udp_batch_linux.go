//go:build linux

package muxocket

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	maxTxBatchSize = MaxBatchFramesInWriter
	maxRxBatchSize = 32
	maxUDPGSOBytes = 64*1024 - 1024 // 64512 B (safely below IPv4 UDP 65507 B cap)
	maxUDPGSOCount = 64
	udpGROBufSize  = 65536
)

// mmsghdr matches Linux C struct mmsghdr on both 32-bit and 64-bit targets.
type mmsghdr struct {
	hdr unix.Msghdr
	len uint32
}

func sendmmsgSyscall(fd int, msgs []mmsghdr) (int, error) {
	if len(msgs) == 0 {
		return 0, nil
	}
	n, _, errno := unix.Syscall6(
		unix.SYS_SENDMMSG,
		uintptr(fd),
		uintptr(unsafe.Pointer(&msgs[0])),
		uintptr(len(msgs)),
		0, 0, 0,
	)
	if errno != 0 {
		return int(n), errno
	}
	return int(n), nil
}

func recvmmsgSyscall(fd int, msgs []mmsghdr) (int, error) {
	if len(msgs) == 0 {
		return 0, nil
	}
	n, _, errno := unix.Syscall6(
		unix.SYS_RECVMMSG,
		uintptr(fd),
		uintptr(unsafe.Pointer(&msgs[0])),
		uintptr(len(msgs)),
		unix.MSG_DONTWAIT,
		0, 0,
	)
	if errno != 0 {
		return int(n), errno
	}
	return int(n), nil
}

func sendmsgSyscall(fd int, hdr *unix.Msghdr) (int, error) {
	n, _, errno := unix.Syscall(
		unix.SYS_SENDMSG,
		uintptr(fd),
		uintptr(unsafe.Pointer(hdr)),
		0,
	)
	if errno != 0 {
		return int(n), errno
	}
	return int(n), nil
}

func recvmsgSyscall(fd int, hdr *unix.Msghdr) (int, error) {
	n, _, errno := unix.Syscall(
		unix.SYS_RECVMSG,
		uintptr(fd),
		uintptr(unsafe.Pointer(hdr)),
		unix.MSG_DONTWAIT,
	)
	if errno != 0 {
		return int(n), errno
	}
	return int(n), nil
}

func putPortBE(dst *uint16, port uint16) {
	p := (*[2]byte)(unsafe.Pointer(dst))
	p[0] = byte(port >> 8)
	p[1] = byte(port)
}

func getPortBE(src *uint16) uint16 {
	p := (*[2]byte)(unsafe.Pointer(src))
	return uint16(p[0])<<8 | uint16(p[1])
}

func socketDomain(rc syscall.RawConn) (int, bool) {
	var fam int
	var sockErr error
	if ctrlErr := rc.Control(func(fd uintptr) {
		fam, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN)
	}); ctrlErr != nil || sockErr != nil {
		return 0, false
	}
	return fam, true
}

// parseUDPGROSize extracts the SOL_UDP/UDP_GRO segment size from recvmsg OOB bytes with 0 allocs.
func parseUDPGROSize(oob []byte) int {
	hdrSize := unix.CmsgLen(0)
	for len(oob) >= hdrSize {
		hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
		cmsgLen := int(hdr.Len)
		if cmsgLen < hdrSize || cmsgLen > len(oob) {
			break
		}
		if hdr.Level == unix.SOL_UDP && hdr.Type == unix.UDP_GRO {
			data := oob[hdrSize:cmsgLen]
			if len(data) >= 4 {
				return int(binary.NativeEndian.Uint32(data[:4]))
			}
			if len(data) >= 2 {
				return int(binary.NativeEndian.Uint16(data[:2]))
			}
		}
		step := unix.CmsgSpace(cmsgLen - hdrSize)
		if step <= 0 || step > len(oob) {
			break
		}
		oob = oob[step:]
	}
	return 0
}

func rawSockaddrToAddrPort(sa *unix.RawSockaddrAny) netip.AddrPort {
	switch sa.Addr.Family {
	case unix.AF_INET:
		sa4 := (*unix.RawSockaddrInet4)(unsafe.Pointer(sa))
		return netip.AddrPortFrom(netip.AddrFrom4(sa4.Addr), getPortBE(&sa4.Port))
	case unix.AF_INET6:
		sa6 := (*unix.RawSockaddrInet6)(unsafe.Pointer(sa))
		addr := netip.AddrFrom16(sa6.Addr).Unmap()
		if sa6.Scope_id != 0 && addr.Is6() {
			if ifi, err := net.InterfaceByIndex(int(sa6.Scope_id)); err == nil {
				addr = addr.WithZone(ifi.Name)
			}
		}
		return netip.AddrPortFrom(addr, getPortBE(&sa6.Port))
	}
	return netip.AddrPort{}
}

// udpBatchTx transmits bursts of UDP datagrams on Linux using UDP GSO
// (SOL_UDP/UDP_SEGMENT, 1 sendmsg for up to 64 contiguous equal-sized packets)
// with automatic zero-alloc fallback to SYS_SENDMMSG for mixed-size batches or
// kernels/NICs without GSO support.
type udpBatchTx struct {
	rc          syscall.RawConn
	sa4         unix.RawSockaddrInet4
	sa6         unix.RawSockaddrInet6
	namePtr     *byte
	nameLen     uint32
	gsoDisabled atomic.Bool

	mu sync.Mutex

	// UDP GSO single-sendmsg state (0 allocs)
	gsoIov unix.Iovec
	gsoHdr unix.Msghdr
	gsoOOB [32]byte // >= unix.CmsgSpace(2)
	gsoErr error
	gsoFn  func(uintptr) bool

	// SYS_SENDMMSG state (0 allocs)
	iovs    [maxTxBatchSize]unix.Iovec
	msgs    [maxTxBatchSize]mmsghdr
	curMsgs []mmsghdr
	sent    int
	mmsgErr error
	mmsgFn  func(uintptr) bool
}

// newUDPBatchTx constructs a zero-alloc batch TX engine for a Linux *net.UDPConn.
// Pass a valid dst for an unconnected server socket, or zero AddrPort for a
// connected client *net.UDPConn.
func newUDPBatchTx(u *net.UDPConn, dst netip.AddrPort) *udpBatchTx {
	if u == nil {
		return nil
	}
	rc, err := u.SyscallConn()
	if err != nil {
		return nil
	}

	tx := &udpBatchTx{rc: rc}

	if dst.IsValid() {
		fam, famOK := socketDomain(rc)
		addr := dst.Addr()
		port := dst.Port()
		switch {
		case (!famOK || fam == unix.AF_INET) && (addr.Is4() || addr.Is4In6()):
			tx.sa4.Family = unix.AF_INET
			putPortBE(&tx.sa4.Port, port)
			tx.sa4.Addr = addr.Unmap().As4()
			tx.namePtr = (*byte)(unsafe.Pointer(&tx.sa4))
			tx.nameLen = unix.SizeofSockaddrInet4
		case !famOK || fam == unix.AF_INET6:
			tx.sa6.Family = unix.AF_INET6
			putPortBE(&tx.sa6.Port, port)
			tx.sa6.Addr = addr.As16()
			if z := addr.Zone(); z != "" {
				if ifi, err := net.InterfaceByName(z); err == nil {
					tx.sa6.Scope_id = uint32(ifi.Index)
				}
			}
			tx.namePtr = (*byte)(unsafe.Pointer(&tx.sa6))
			tx.nameLen = unix.SizeofSockaddrInet6
		default:
			return nil
		}
	}

	cmsgSpace := unix.CmsgSpace(2)
	if cmsgSpace > len(tx.gsoOOB) {
		tx.gsoDisabled.Store(true)
	} else {
		cmsg := (*unix.Cmsghdr)(unsafe.Pointer(&tx.gsoOOB[0]))
		cmsg.Level = unix.SOL_UDP
		cmsg.Type = unix.UDP_SEGMENT
		cmsg.SetLen(unix.CmsgLen(2))

		tx.gsoHdr.Name = tx.namePtr
		tx.gsoHdr.Namelen = tx.nameLen
		tx.gsoHdr.Iov = &tx.gsoIov
		tx.gsoHdr.SetIovlen(1)
		tx.gsoHdr.Control = &tx.gsoOOB[0]
		tx.gsoHdr.SetControllen(cmsgSpace)
	}

	for i := range tx.msgs {
		tx.msgs[i].hdr.Name = tx.namePtr
		tx.msgs[i].hdr.Namelen = tx.nameLen
		tx.msgs[i].hdr.Iov = &tx.iovs[i]
		tx.msgs[i].hdr.SetIovlen(1)
	}

	tx.gsoFn = tx.doSendGSO
	tx.mmsgFn = tx.doSendMmsg
	return tx
}

func (tx *udpBatchTx) doSendGSO(fd uintptr) bool {
	for {
		_, err := sendmsgSyscall(int(fd), &tx.gsoHdr)
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return false
		}
		tx.gsoErr = err
		return true
	}
}

func (tx *udpBatchTx) doSendMmsg(fd uintptr) bool {
	for {
		n, err := sendmmsgSyscall(int(fd), tx.curMsgs)
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return false
		}
		tx.sent = n
		tx.mmsgErr = err
		return true
	}
}

func (tx *udpBatchTx) WritePackets(pkts [][]byte) error {
	if len(pkts) == 0 {
		return nil
	}
	tx.mu.Lock()
	defer tx.mu.Unlock()

	cmsgDataOff := unix.CmsgLen(0)

	for len(pkts) > 0 {
		// Fast path: Linux UDP GSO (UDP_SEGMENT) when >= 2 contiguous packets share a
		// uniform segment size (with optional shorter final segment).
		if !tx.gsoDisabled.Load() && len(pkts) >= 2 && len(pkts[0]) > 0 && len(pkts[0]) <= 0xFFFF {
			segSize := len(pkts[0])
			total := segSize
			k := 1
			baseCap := cap(pkts[0])
			baseFull := pkts[0][:baseCap]

			for k < len(pkts) && k < maxUDPGSOCount {
				p := pkts[k]
				if len(p) == 0 || len(p) > segSize || total+len(p) > maxUDPGSOBytes || total+len(p) > baseCap {
					break
				}
				if &p[0] != &baseFull[total] {
					break
				}
				total += len(p)
				k++
				if len(p) < segSize {
					// Shorter trailing segment MUST be the final segment of the GSO train.
					break
				}
			}

			if k >= 2 {
				tx.gsoIov.Base = &pkts[0][0]
				tx.gsoIov.SetLen(total)
				binary.NativeEndian.PutUint16(tx.gsoOOB[cmsgDataOff:], uint16(segSize))
				tx.gsoErr = nil
				rcErr := tx.rc.Write(tx.gsoFn)
				sendErr := tx.gsoErr
				tx.gsoIov.Base = nil

				if rcErr != nil {
					return rcErr
				}
				if sendErr == nil {
					pkts = pkts[k:]
					continue
				}
				// Kernel/NIC rejected UDP_SEGMENT: disable GSO and fall through to sendmmsg.
				if sendErr == unix.EINVAL || sendErr == unix.EIO ||
					sendErr == unix.ENOPROTOOPT || sendErr == unix.EOPNOTSUPP {
					tx.gsoDisabled.Store(true)
				} else if sendErr != unix.EMSGSIZE {
					if isTransientDatagramErr(sendErr) {
						return nil
					}
					return sendErr
				}
			}
		}

		// Fallback / mixed-size batch path: SYS_SENDMMSG (1 syscall for up to maxTxBatchSize packets).
		batch := len(pkts)
		if batch > maxTxBatchSize {
			batch = maxTxBatchSize
		}
		for i := 0; i < batch; i++ {
			p := pkts[i]
			if len(p) > 0 {
				tx.iovs[i].Base = &p[0]
				tx.iovs[i].SetLen(len(p))
			} else {
				tx.iovs[i].Base = nil
				tx.iovs[i].SetLen(0)
			}
			tx.msgs[i].len = 0
		}

		rem := tx.msgs[:batch]
		for len(rem) > 0 {
			tx.curMsgs = rem
			tx.sent = 0
			tx.mmsgErr = nil
			rcErr := tx.rc.Write(tx.mmsgFn)
			sent := tx.sent
			sendErr := tx.mmsgErr
			tx.curMsgs = nil

			if rcErr != nil {
				for i := 0; i < batch; i++ {
					tx.iovs[i].Base = nil
				}
				return rcErr
			}
			if sendErr != nil {
				for i := 0; i < batch; i++ {
					tx.iovs[i].Base = nil
				}
				if isTransientDatagramErr(sendErr) {
					return nil
				}
				return sendErr
			}
			if sent <= 0 {
				break
			}
			rem = rem[sent:]
		}
		for i := 0; i < batch; i++ {
			tx.iovs[i].Base = nil
		}
		pkts = pkts[batch:]
	}
	return nil
}

// udpGRORx receives coalesced UDP_GRO super-packets via zero-alloc SYS_RECVMSG.
// Owned exclusively by a single reader goroutine (packetReadLoop or datagramReadLoop).
type udpGRORx struct {
	rc       syscall.RawConn
	wantAddr bool
	buf      *[]byte
	oob      [128]byte
	rawName  unix.RawSockaddrAny
	iov      unix.Iovec
	hdr      unix.Msghdr
	n        int
	err      error
	readFn   func(uintptr) bool
}

func newUDPGRORx(u *net.UDPConn, wantAddr bool) *udpGRORx {
	if u == nil {
		return nil
	}
	rc, err := u.SyscallConn()
	if err != nil {
		return nil
	}
	var groErr error
	if ctrlErr := rc.Control(func(fd uintptr) {
		groErr = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1)
	}); ctrlErr != nil || groErr != nil {
		return nil
	}

	buf := defaultAllocator.Get(udpGROBufSize)
	if buf == nil {
		return nil
	}
	*buf = (*buf)[:udpGROBufSize]

	rx := &udpGRORx{
		rc:       rc,
		wantAddr: wantAddr,
		buf:      buf,
	}
	rx.iov.Base = &(*buf)[0]
	rx.iov.SetLen(udpGROBufSize)
	rx.hdr.Iov = &rx.iov
	rx.hdr.SetIovlen(1)
	rx.hdr.Control = &rx.oob[0]
	if wantAddr {
		rx.hdr.Name = (*byte)(unsafe.Pointer(&rx.rawName))
	}
	rx.readFn = rx.doRecv
	return rx
}

func (rx *udpGRORx) doRecv(fd uintptr) bool {
	for {
		n, err := recvmsgSyscall(int(fd), &rx.hdr)
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return false
		}
		rx.n = n
		rx.err = err
		return true
	}
}

func (rx *udpGRORx) read() (data []byte, segSize int, src netip.AddrPort, err error) {
	rx.hdr.SetControllen(len(rx.oob))
	rx.hdr.Flags = 0
	if rx.wantAddr {
		rx.hdr.Namelen = unix.SizeofSockaddrAny
	}
	rx.n = 0
	rx.err = nil

	if rcErr := rx.rc.Read(rx.readFn); rcErr != nil {
		return nil, 0, netip.AddrPort{}, rcErr
	}
	if rx.err != nil {
		return nil, 0, netip.AddrPort{}, rx.err
	}
	if rx.n <= 0 || (rx.hdr.Flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC)) != 0 {
		return nil, 0, netip.AddrPort{}, nil
	}

	cLen := int(rx.hdr.Controllen)
	if cLen < 0 {
		cLen = 0
	} else if cLen > len(rx.oob) {
		cLen = len(rx.oob)
	}
	gsoSize := parseUDPGROSize(rx.oob[:cLen])
	if gsoSize <= 0 || gsoSize >= rx.n {
		segSize = rx.n
	} else {
		segSize = gsoSize
	}
	if rx.wantAddr && rx.hdr.Namelen > 0 {
		src = rawSockaddrToAddrPort(&rx.rawName)
	}
	return (*rx.buf)[:rx.n], segSize, src, nil
}

func (rx *udpGRORx) close() {
	if rx != nil && rx.buf != nil {
		rx.iov.Base = nil
		_ = defaultAllocator.Put(rx.buf)
		rx.buf = nil
	}
}

// setupClientBatchTx binds a zero-alloc BatchPacketWriter for connected *net.UDPConn
// or *net.IPConn client sockets on Linux.
func setupClientBatchTx(conn net.Conn) BatchPacketWriter {
	if bw, ok := conn.(BatchPacketWriter); ok {
		return bw
	}
	if u, ok := conn.(*net.UDPConn); ok {
		if tx := newUDPBatchTx(u, netip.AddrPort{}); tx != nil {
			return tx
		}
	}
	if ic, ok := conn.(*net.IPConn); ok {
		if tx := newConnectedRawIPTx(ic); tx != nil {
			return tx
		}
	}
	return nil
}

func setupClientUDPGRORx(conn net.Conn) *udpGRORx {
	if u, ok := conn.(*net.UDPConn); ok {
		return newUDPGRORx(u, false)
	}
	return nil
}

func setupClientRawIPBatchRx(conn net.Conn) BatchPacketReader {
	if ic, ok := conn.(*net.IPConn); ok {
		if fam, ok := rawIPSocketFamily(ic); ok && fam == unix.AF_INET {
			return newRawIPv4BatchRx(ic)
		}
	}
	return nil
}
