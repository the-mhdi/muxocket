# muxocket

Go package that multiplexes many bidirectional byte streams ("channels") over
one connection: TCP, Unix sockets, UDP, Raw IP, Ethernet, or any `net.Conn` /
`net.PacketConn`. Protocol v3 provides QUIC-class transport and security
semantics while staying completely transport-agnostic:

- **Short-header packet framing with QUIC varint frames** (multiple frames
  coalesced behind one 10–15 byte header)
- **Mandatory AEAD encryption + Header Protection** on every handshaked packet
  (negotiable `AES-128-GCM` or `ChaCha20-Poly1305`, ephemeral X25519 PFS,
  RFC 9001 Key Phase updates with rate limiting & monotonicity, and a
  4096-packet anti-replay window)
- **Full frame authentication:** `DATA`, `FIN`, `ACK`, `UPD`, `RST`, `PING`,
  `PONG`, `GOAWAY`, `NEW_SESSION_ID`, and `RETIRE_SESSION_ID` are all
  encrypted and authenticated by the packet AEAD
- **RFC 9002 reliability & congestion control:** dynamic `SRTT`/`RTTVAR`
  estimation, SACK ranges, 3-packet & time-threshold fast retransmit, PTO
  probes, selectable **CUBIC** (default) or **BBR**, and token-bucket packet
  pacing
- **Stateless DoS & session-table protection:** transport-agnostic adaptive
  single-use HMAC Retry cookies (`RetryAuto` / `RetryAlways` / `RetryNever`)
  with 0.25× anti-amplification, changed-address UDP resumption validation,
  64-shard `SessionID` routing, and a hard `MaxSessions` cap
- **Rotating Session IDs:** server-issued uncorrelated 64-bit Session ID pools
  with automatic unlinkable rotation across resumptions/migrations, manual
  `RotateSessionID()`, and optional packet-count auto-rotation

## Protocol (v3)

### Packet Framing

#### Short Header (1-RTT Data & Control Packets)
Multiple QUIC-style varint-encoded frames are packed behind **one** short header
and encrypted/authenticated in-place as a single AEAD packet:

```
 0         1           9             [opt]           +1..4        +N              +16
 +---------+-----------+--------------+---------------+------------+---------------+
 | flags   | sessionID | pktLength*   | packetNumber  | varint     | AEAD tag      |
 |  u8     |    u64    | (varint)     | 1..4B (HP)    | frames...  | (16 bytes)    |
 +---------+-----------+--------------+---------------+------------+---------------+
  ^ bits 0..4 Header-Protected          * present iff HasLength=1 (stream transports)
```

- **Byte 0 (`flags`):** bit 7 = `0` (Short Header), bit 6 = `1` (Fixed bit),
  bit 5 = `HasLength` (`0` on single-packet datagrams, `1` on byte streams).
  Bits 0..4 (`KeyPhase` + `PNLen-1`) and the truncated `1..4`-byte packet number
  are masked using RFC 9001 Header Protection (AES-128-ECB or ChaCha20).
- **`sessionID` (8 bytes):** unencrypted so `ListenPacket` routes datagrams
  strictly by `SessionID` (never by IP/port), yet bound into the AEAD AAD so
  any modification fails authentication.
- **Varint-encoded frames** inside the decrypted payload:

| type | name | meaning |
|------|------|---------|
| `0x00` | `PADDING` | 1-byte padding (ensures 16-byte HP sample on tiny packets) |
| `0x01` | `PING` | `[varint seq]` keepalive / PTO probe |
| `0x02` | `PONG` | `[varint seq]` keepalive reply |
| `0x03` | `ACK` | RFC 9000 SACK (`largestAcked`, `ackDelayUs`, range count, first range, `(gap, len)` pairs) |
| `0x08..0x0F` | `STREAM` | bits: `0x01=FIN`, `0x02=OFF`, `0x04=LEN`; `[varint chID] [opt offset] [opt len] [data]` |
| `0x10` | `RESET_STREAM` | `[varint chID]` channel reset (`ErrChannelReset`) |
| `0x11` | `MAX_DATA` | `[varint delta] [varint cumRead]` session cumulative flow-control update |
| `0x12` | `MAX_STREAM_DATA` | `[varint chID] [varint delta] [varint cumRead]` channel cumulative flow-control update |
| `0x13` | `GOAWAY` | graceful session close (peer closes immediately instead of suspending) |
| `0x14` | `NEW_SESSION_ID` | `[varint seq] [varint retirePriorTo] [u64 sid]` spare uncorrelated Session ID |
| `0x15` | `RETIRE_SESSION_ID` | `[varint seq]` retire old Session ID after rotation |

#### Long Header (Handshake & Stateless Retry)
All handshake and Retry packets start with a 4-byte Long Header (`flags`,
`version=3`, `uint16 payloadLen`):
- `0xC0` `PKT_HANDSHAKE_INIT` (Initiator → Responder, 179B / 211B with Retry cookie):
  `SessionID`, `Nonce`, supported `CipherMask` + `PreferredCipher`, 32B `Random`,
  32B ephemeral **X25519** public key, optional 32B `RetryToken`, Ed25519 public
  key, and Ed25519 signature.
- `0xE0` `PKT_RETRY` (Responder → Initiator, 45B — 0.25× anti-amplification):
  echoes `Random[:8]` and a stateless 32-byte HMAC-SHA256 cookie bound to the
  peer's transport `net.Addr` digest and timestamp.
- `0xD0` `PKT_HANDSHAKE_RESP` (Responder → Initiator, 163B — <1× anti-amplification):
  assigned `SessionID`, `Nonce`, negotiated `CipherSuite`, listener-chosen
  window/frame/reliability/resumption parameters, 32B ephemeral **X25519** public
  key, responder Ed25519 public key, and transcript-bound Ed25519 signature.

Traffic keys (`aeadKey`, `iv`, `hpKey`) are derived via **HKDF-SHA256** from the
ephemeral X25519 shared secret and the SHA-256 handshake transcript hash.

> **Identity verification:** ephemeral keys provide confidentiality, integrity,
> and forward secrecy by default. To prevent active on-path MITM on the initial
> handshake, configure a static server identity key via `Config.PrivateKey` on
> `Listen`/`ListenPacket` and pin it with `Config.VerifyPeerKey` on `Dialer`
> (and optionally set `Dialer.PrivateKey` + server `VerifyPeerKey` for mutual auth).

### Resumption & Rotating Session IDs

- After handshake establishment, the listener issues a pool of spare uncorrelated
  64-bit Session IDs (`SessionIDPoolSize`, default `4`) via `NEW_SESSION_ID`.
- On transport drop, the session stays suspended for `ConnectionResumeTimeout`.
  When resuming (`Session.Resume` or `Dialer.Redial`), the client automatically
  switches to a fresh spare Session ID, performs a signed resumption handshake
  with fresh ephemeral X25519 PFS rekeying, and retires the old Session ID via
  `RETIRE_SESSION_ID` — preventing passive linkability across IP/network changes.
- Callers can also rotate on demand via `(*Session).RotateSessionID()` or
  automatically every `Config.SessionIDRotatePackets` transmitted packets.

### Channels, Flow Control, Reliability & Congestion Control

- **Channels:** identified by a case-insensitive 1–6 char `[A-Za-z0-9]` label
  encoded into `uint32` `chID` (no open frame or pending-channel buffer; both
  peers call `OpenChannel` with the same label).
- **Flow control:** cumulative self-healing credit-based windows per channel
  (`InitialStreamWindow`, 1 MiB) and per session (`InitialSessionWindow`, 4 MiB)
  with zero-window probes in reliable mode.
- **Reliability & CC (`Config.Reliability = true`, decided by listener):**
  packet-level RFC 9002 recovery with dynamic `SRTT`/`RTTVAR` estimation, SACK
  ranges, 3-packet and `9/8×RTT` fast retransmit, exponential-backoff PTO probes,
  and selectable **CUBIC** (default, RFC 9438) or **BBR** (`CongestionBBR`) with
  token-bucket packet pacing.

## API

| | |
|---|---|
| `Listen(ln net.Listener, cfg *Config) (*Listener, error)` | stream listener (TCP, Unix) |
| `ListenPacket(pc net.PacketConn, mtu int, cfg ...*Config) (*Listener, error)` | datagram listener (UDP, Raw IP, Ethernet) |
| `(*Listener).Accept() (*Session, error)` / `Close()` / `Addr()` | |
| `Dial(conn)`, `DialConfig(conn, cfg)`, `(&Dialer{...}).Dial(conn)` | encrypted client handshake over `net.Conn` |
| `Dialer{Config, PrivateKey, HandshakeTimeout, Redial}` | `Redial` enables automatic resumption |
| `(*Session).Resume(conn net.Conn) error` | manual resumption with PFS rekey + SID rotation |
| `(*Session).RotateSessionID() error` | rotate to a fresh uncorrelated Session ID |
| `(*Session).CipherSuite()`, `RTT()`, `CongestionWindow()` | inspect negotiated cipher, SRTT, and CWND |
| `(*Session).OpenChannel(label string) (*Channel, error)` | |
| `(*Session).Close()` / `Done()` / `IsClosed()` / `ID() uint64` / `RemoteAddr()` | |
| `*Channel`: `Read`, `Write`, `CloseWrite`, `Close`, `Done`, `Label`, `ReadFrom`, `WriteTo` | `io.ReadWriteCloser` with zero-extra-copy `io.Copy` |
| `NewSession(conn, cfg)` / `NewSessionWithID(conn, cfg, id)` | raw unencrypted session (tests, custom pre-encrypted transports) |
| `DefaultConfig() *Config` | |

`Channel` is safe for one reader and one writer at a time.

## Examples

### UDP with Reliability, BBR, ChaCha20-Poly1305 & Adaptive Retry

```go
// server
pc, _ := net.ListenPacket("udp", ":9000")
cfg := muxocket.DefaultConfig()
cfg.Reliability = true
cfg.CongestionControl = muxocket.CongestionBBR
cfg.CipherSuite = muxocket.CipherChaCha20Poly1305
cfg.StatelessRetry = muxocket.RetryAuto
cfg.MaxSessions = 4096
ln, _ := muxocket.ListenPacket(pc, 1400, cfg)

// client
cliCfg := muxocket.DefaultConfig()
cliCfg.CongestionControl = muxocket.CongestionBBR
cliCfg.CipherSuite = muxocket.CipherChaCha20Poly1305
d := &muxocket.Dialer{
	Config: cliCfg,
	Redial: func() (net.Conn, error) { return net.Dial("udp", "server:9000") },
}
conn, _ := net.Dial("udp", "server:9000")
sess, _ := d.Dial(conn)
```

### Server / Client (TCP)

```go
// Server
tcpLn, _ := net.Listen("tcp", ":9000")
ln, _ := muxocket.Listen(tcpLn, muxocket.DefaultConfig())
defer ln.Close()

for {
	sess, err := ln.Accept()
	if err != nil {
		return
	}
	go func(s *muxocket.Session) {
		defer s.Close()
		ch, _ := s.OpenChannel("echo")
		io.Copy(ch, ch)
		ch.CloseWrite()
		<-ch.Done()
	}(sess)
}

// Client
conn, _ := net.Dial("tcp", "server:9000")
sess, _ := muxocket.Dial(conn)
defer sess.Close()
ch, _ := sess.OpenChannel("echo")
ch.Write([]byte("hello"))
ch.CloseWrite()
reply, _ := io.ReadAll(ch)
fmt.Println(string(reply))
```

## Configuration

`DefaultConfig()` values:

| field | default | notes |
|---|---|---|
| `CipherSuite` | `CipherAuto` | `CipherAuto`, `CipherAES128GCM`, `CipherChaCha20Poly1305` |
| `PrivateKey` | `nil` | optional static server Ed25519 key for `Listen`/`ListenPacket` (enables client `VerifyPeerKey` pinning) |
| `VerifyPeerKey` | `nil` | optional `func(ed25519.PublicKey) error` peer identity hook |
| `CongestionControl` | `CongestionDefault` | `CongestionCUBIC` when `Reliability=true`, `CongestionBBR`, or `CongestionNone` |
| `StatelessRetry` | `RetryAuto` | `RetryAuto` (1-RTT normal, stateless HMAC cookie under load), `RetryAlways`, `RetryNever` |
| `RetryTriggerThreshold` | `128` | active sessions / bursts/sec threshold for `RetryAuto` |
| `MaxSessions` | `4096` | hard session-table cap on `Listen` and `ListenPacket` |
| `SessionIDPoolSize` | `4` | spare uncorrelated 64-bit Session IDs issued per session (up to 8) |
| `SessionIDRotatePackets` | `0` | auto-rotate Session ID every N TX packets (`0` = on-resume & manual only) |
| `MaxFrameDataSize` | 16320 B | max payload per frame (fits 16 KiB slab with v3 header+tag; capped to `MTU-48` on datagrams) |
| `InitialStreamWindow` / `InitialSessionWindow` | 1 MiB / 4 MiB | flow-control credit (listener decides) |
| `MaxWriteBufferSize` | `32` | write queue depth, in frames |
| `KeepAlive`, `KeepAliveInterval`, `KeepAliveTimeout` | on, 5 s, 30 s | PING/PONG; dead transports are detected |
| `Reliability` | off | RFC 9002 recovery + CC (listener decides) |
| `RetransmitTimeout`, `MaxRetransmit`, `AckInterval` | 150 ms, 16, 10 ms | initial RTT before first sample, max retries, delayed ACK cap (≤25 ms) |
| `StreamingAckRatio` | `2` | ACK every Nth ack-eliciting packet (immediate on out-of-order/gaps) |
| `AllowConnectionResumption`, `ConnectionResumeTimeout` | off (`Listen*` enable), 5 s | suspended session wait window |
| `ChannelCloseTimeout` | 4 s | max wait for peer FIN/ACKs after `Close` |
| `LingerOnCloseSession`, `LingerCloseTimeout` | off, 3 s | graceful half-close drain on stream transports |
