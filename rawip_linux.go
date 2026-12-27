//go:build linux

package muxocket

import (
	"net"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// rawIPTx provides zero-allocation single-packet and batched (SYS_SENDMMSG)
// datagram transmission over a Linux *net.IPConn by caching the destination
// raw sockaddr and pre-bound SyscallConn callbacks once per peer/session.
type rawIPTx struct {
	rc      syscall.RawConn
	sa      unix.Sockaddr
	sa4     unix.RawSockaddrInet4
	sa6     unix.RawSockaddrInet6
	namePtr *byte
	nameLen uint32

	writeFn func(uintptr) bool
	mmsgFn  func(uintptr) bool

	mu      sync.Mutex
	buf     []byte
	err     error
	iovs    [maxTxBatchSize]unix.Iovec
	msgs    [maxTxBatchSize]mmsghdr
	curMsgs []mmsghdr
	sent    int
	mmsgErr error
}

const afInetFamily = unix.AF_INET

func rawIPSocketFamily(ipConn *net.IPConn) (int, bool) {
	if ipConn == nil {
		return 0, false
	}
	rc, err := ipConn.SyscallConn()
	if err != nil {
		return 0, false
	}
	return socketDomain(rc)
}

func setupRawIPListener(pconn net.PacketConn) (ipConn *net.IPConn, fastIPv4Read bool) {
	ic, ok := pconn.(*net.IPConn)
	if !ok || ic == nil {
		return nil, false
	}
	if fam, ok := rawIPSocketFamily(ic); ok {
		return ic, fam == unix.AF_INET
	}
	la, ok := ic.LocalAddr().(*net.IPAddr)
	isIPv4 := ok && la != nil && la.IP != nil && la.IP.To4() != nil
	return ic, isIPv4
}

func newRawIPTx(ipConn *net.IPConn, raddr net.Addr) *rawIPTx {
	if ipConn == nil {
		return nil
	}
	ia, ok := raddr.(*net.IPAddr)
	if !ok || ia == nil || len(ia.IP) == 0 {
		return nil
	}
	rc, err := ipConn.SyscallConn()
	if err != nil {
		return nil
	}
	fam, famOK := socketDomain(rc)

	tx := &rawIPTx{rc: rc}

	switch {
	case (!famOK || fam == unix.AF_INET) && ia.IP.To4() != nil:
		var s unix.SockaddrInet4
		copy(s.Addr[:], ia.IP.To4())
		tx.sa = &s
		tx.sa4.Family = unix.AF_INET
		tx.sa4.Addr = s.Addr
		tx.namePtr = (*byte)(unsafe.Pointer(&tx.sa4))
		tx.nameLen = unix.SizeofSockaddrInet4
	case (!famOK || fam == unix.AF_INET6) && ia.IP.To16() != nil:
		var s unix.SockaddrInet6
		copy(s.Addr[:], ia.IP.To16())
		if ia.Zone != "" {
			if ifi, err := net.InterfaceByName(ia.Zone); err == nil {
				s.ZoneId = uint32(ifi.Index)
			}
		}
		tx.sa = &s
		tx.sa6.Family = unix.AF_INET6
		tx.sa6.Addr = s.Addr
		tx.sa6.Scope_id = s.ZoneId
		tx.namePtr = (*byte)(unsafe.Pointer(&tx.sa6))
		tx.nameLen = unix.SizeofSockaddrInet6
	default:
		return nil
	}

	for i := range tx.msgs {
		tx.msgs[i].hdr.Name = tx.namePtr
		tx.msgs[i].hdr.Namelen = tx.nameLen
		tx.msgs[i].hdr.Iov = &tx.iovs[i]
		tx.msgs[i].hdr.SetIovlen(1)
	}
	tx.writeFn = tx.doSend
	tx.mmsgFn = tx.doSendMmsg
	return tx
}

// newConnectedRawIPTx creates a zero-alloc SYS_SENDMMSG batch writer for a
// connected client *net.IPConn (Name == nil).
func newConnectedRawIPTx(ipConn *net.IPConn) *rawIPTx {
	if ipConn == nil {
		return nil
	}
	rc, err := ipConn.SyscallConn()
	if err != nil {
		return nil
	}
	tx := &rawIPTx{rc: rc}
	for i := range tx.msgs {
		tx.msgs[i].hdr.Iov = &tx.iovs[i]
		tx.msgs[i].hdr.SetIovlen(1)
	}
	tx.writeFn = tx.doSendConnected
	tx.mmsgFn = tx.doSendMmsg
	return tx
}

func (tx *rawIPTx) doSendConnected(fd uintptr) bool {
	for {
		_, err := unix.Write(int(fd), tx.buf)
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return false
		}
		tx.err = err
		return true
	}
}

func (tx *rawIPTx) doSend(fd uintptr) bool {
	for {
		err := unix.Sendto(int(fd), tx.buf, 0, tx.sa)
		if err == unix.EINTR {
			continue
		}
		if err == unix.EAGAIN || err == unix.EWOULDBLOCK {
			return false
		}
		tx.err = err
		return true
	}
}

func (tx *rawIPTx) doSendMmsg(fd uintptr) bool {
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

func (tx *rawIPTx) write(b []byte) (int, error) {
	if tx == nil || tx.writeFn == nil {
		return 0, net.ErrClosed
	}
	tx.mu.Lock()
	tx.buf = b
	tx.err = nil
	rcErr := tx.rc.Write(tx.writeFn)
	sendErr := tx.err
	tx.buf = nil
	tx.mu.Unlock()
	if rcErr != nil {
		return 0, rcErr
	}
	if sendErr != nil {
		return 0, sendErr
	}
	return len(b), nil
}

func (tx *rawIPTx) WritePackets(pkts [][]byte) error {
	if len(pkts) == 0 {
		return nil
	}
	tx.mu.Lock()
	defer tx.mu.Unlock()

	for len(pkts) > 0 {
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

// rawIPv4BatchRx receives up to maxRxBatchSize AF_INET SOCK_RAW packets per
// SYS_RECVMMSG syscall directly into pooled slabs with zero memmove.
type rawIPv4BatchRx struct {
	rc      syscall.RawConn
	iovs    [maxRxBatchSize]unix.Iovec
	msgs    [maxRxBatchSize]mmsghdr
	curMsgs []mmsghdr
	n       int
	err     error
	readFn  func(uintptr) bool
}

func newRawIPv4BatchRx(ipConn *net.IPConn) *rawIPv4BatchRx {
	if ipConn == nil {
		return nil
	}
	rc, err := ipConn.SyscallConn()
	if err != nil {
		return nil
	}
	rx := &rawIPv4BatchRx{rc: rc}
	for i := range rx.msgs {
		rx.msgs[i].hdr.Iov = &rx.iovs[i]
		rx.msgs[i].hdr.SetIovlen(1)
	}
	rx.readFn = rx.doRecv
	return rx
}

func (rx *rawIPv4BatchRx) doRecv(fd uintptr) bool {
	for {
		n, err := recvmmsgSyscall(int(fd), rx.curMsgs)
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

func (rx *rawIPv4BatchRx) ReadPacketsRaw(slots []RawPacketSlot) (int, error) {
	batch := len(slots)
	if batch == 0 {
		return 0, nil
	}
	if batch > maxRxBatchSize {
		batch = maxRxBatchSize
	}

	for {
		for i := 0; i < batch; i++ {
			b := *slots[i].Buf
			rx.iovs[i].Base = &b[0]
			rx.iovs[i].SetLen(len(b))
			rx.msgs[i].hdr.Flags = 0
			rx.msgs[i].len = 0
		}

		rx.curMsgs = rx.msgs[:batch]
		rx.n = 0
		rx.err = nil
		rcErr := rx.rc.Read(rx.readFn)
		count := rx.n
		recvErr := rx.err
		rx.curMsgs = nil
		for i := 0; i < batch; i++ {
			rx.iovs[i].Base = nil
		}

		if rcErr != nil {
			return 0, rcErr
		}
		if recvErr != nil {
			return 0, recvErr
		}

		out := 0
		for i := 0; i < count; i++ {
			if (rx.msgs[i].hdr.Flags & unix.MSG_TRUNC) != 0 {
				continue
			}
			n := int(rx.msgs[i].len)
			b := *slots[i].Buf
			if n <= 0 || n > len(b) {
				continue
			}
			ihl, ok := parseRawIPv4Header(b[:n])
			if !ok || n-ihl <= 0 {
				continue
			}
			if out != i {
				// Swap slabs so every slot retains a unique pooled slab pointer.
				slots[out].Buf, slots[i].Buf = slots[i].Buf, slots[out].Buf
			}
			slots[out].Offset = ihl
			slots[out].Length = n - ihl
			out++
		}
		if out > 0 {
			return out, nil
		}
	}
}
