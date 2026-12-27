//go:build !linux

package muxocket

import "net"

const afInetFamily = 0

type rawIPTx struct{}

func rawIPSocketFamily(_ *net.IPConn) (int, bool) { return 0, false }

func setupRawIPListener(pconn net.PacketConn) (*net.IPConn, bool) {
	ic, _ := pconn.(*net.IPConn)
	return ic, false
}

func newRawIPTx(_ *net.IPConn, _ net.Addr) *rawIPTx { return nil }
func (tx *rawIPTx) write(_ []byte) (int, error)     { return 0, nil }
func (tx *rawIPTx) WritePackets(_ [][]byte) error   { return nil }

type rawIPv4BatchRx struct{}

func newRawIPv4BatchRx(_ *net.IPConn) *rawIPv4BatchRx { return nil }
func (rx *rawIPv4BatchRx) ReadPacketsRaw(_ []RawPacketSlot) (int, error) {
	return 0, nil
}
