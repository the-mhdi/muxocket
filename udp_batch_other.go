//go:build !linux

package muxocket

import (
	"net"
	"net/netip"
)

const (
	maxTxBatchSize = MaxBatchFramesInWriter
	maxRxBatchSize = 32
)

type udpBatchTx struct{}

func newUDPBatchTx(_ *net.UDPConn, _ netip.AddrPort) *udpBatchTx { return nil }
func (tx *udpBatchTx) WritePackets(_ [][]byte) error             { return nil }

type udpGRORx struct{}

func newUDPGRORx(_ *net.UDPConn, _ bool) *udpGRORx { return nil }
func (rx *udpGRORx) read() ([]byte, int, netip.AddrPort, error) {
	return nil, 0, netip.AddrPort{}, nil
}
func (rx *udpGRORx) close() {}

func setupClientBatchTx(conn net.Conn) BatchPacketWriter {
	if bw, ok := conn.(BatchPacketWriter); ok {
		return bw
	}
	return nil
}

func setupClientUDPGRORx(_ net.Conn) *udpGRORx         { return nil }
func setupClientRawIPBatchRx(_ net.Conn) BatchPacketReader { return nil }
