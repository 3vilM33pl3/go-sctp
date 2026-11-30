# SCTP-over-UDP (RFC 6951) interop

Echo peers that speak one protocol: the client sends 100 messages (message
`i` on stream `i%5`, PPID `0x10000+i`, message 50 is 200 KiB), the server
echoes each on the same stream and PPID, the client checks payload, stream,
PPID and per-stream order, then shuts down gracefully and waits for
SHUTDOWN_COMPLETE.

| Peer | Source | Notes |
|---|---|---|
| Go | `goecho/` | `-transport udp` (SCTPUDPOnly) or `native`; `-lencap`/`-rencap` set encapsulation ports |
| rust-sctp | `rustecho/` | built with a rust-sctp stage1 `rustc` from `sctp-1.100` at or after rust-sctp#51; `BIG=1` at build time uses a 64 KiB big message for older toolchains |
| usrsctp | `usrsctpecho/` | `usrsctp_init(udp_port)` + `SCTP_REMOTE_UDP_ENCAPS_PORT` |
| relay | `udprelay/` | UDP relay that logs every chunk and writes a pcap (for hosts where tcpdump needs root) |

```bash
RUSTC=/path/to/rust-sctp/build/x86_64-unknown-linux-gnu/stage1/bin/rustc \
USRSCTP=/path/to/usrsctp ./run_matrix.sh
```

`d-kernel.sh` tests Linux kernel UDP encapsulation. It needs
`sudo sysctl -w net.sctp.udp_port=9899 net.sctp.encap_port=9900`, which
changes SCTP for the whole host until reverted with `... =0`.

PPIDs follow the kernel convention (raw memory, callers htonl) on Go, rust-sctp
and the Linux kernel alike; usrsctp apps htonl explicitly. The echo protocol
round-trips the value, so all peers agree.

Peer bugs found with this matrix, fixed in rust-sctp#51 (merged into
`sctp-1.100` on 2026-11-30). Rust toolchains built before that still have them:

- rust-sctp's SHUTDOWN carried its own send-side cumulative ack point instead
  of the cumulative TSN it received, so Go aborted with Protocol Violation
  (RFC 9260 section 6.2) and `b-goserver-rustclient` failed about half the time.
- sctp-proto dropped an INIT whose last parameter is 4 bytes long. Go still puts
  Forward-TSN-Supported first so older rust-sctp peers keep working.
- rust-sctp's engine capped messages at 64 KiB and black-holed larger incoming
  ones. It now accepts up to 2 MiB and sends ABORT (Out of Resource) above that.
- rust-sctp reported `Shutdown` but no SHUTDOWN_COMP association change. Both
  rustecho sides now require SHUTDOWN_COMP.

## FreeBSD

goecho reads the kernel ABI values per OS (MSG_EOR, MSG_NOTIFICATION, SCTP_EOF,
notification numbering), so it cross-compiles:

```bash
GOROOT=$PWD GOOS=freebsd GOARCH=amd64 ./bin/go build -o goecho.freebsd ./misc/sctp-interop/udp/goecho/main.go
GOROOT=$PWD GOOS=freebsd GOARCH=amd64 ./bin/go test -c -o net.test.freebsd net
```
