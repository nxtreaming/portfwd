# portfwd

User-space TCP/UDP port forwarding services

## Summary

This project contains four applications: tcpfwd, udpfwd, kcptcp_client and kcptcp_server, providing TCP and UDP port forwarding.
Written in pure C.

## Usage

### tcpfwd

    tcpfwd [options] <local_addr:local_port> <dest_addr:dest_port>

    Options:
      -d                 run in background (daemonize)
      -p <pidfile>       write PID to file
      -b                 base-addr mode (Linux TPROXY/original-dst based address math; expert use only)
      -r                 set SO_REUSEADDR on listener socket
      -R                 set SO_REUSEPORT on listener socket
      -6                 for IPv6 listener, set IPV6_V6ONLY
      -h                 show help

### udpfwd

    udpfwd <local_addr:local_port> <dest_addr:dest_port> [options]

    Options:
      -t <seconds>       proxy session timeout (default: 60)
      -d                 run in background (daemonize)
      -D                 log per-second UDP diagnostics (off by default)
      -F                 send IPv4 datagrams without DF (let smaller-MTU hops fragment them)
      -o                 for IPv6 listener, set IPV6_V6ONLY
      -r                 set SO_REUSEADDR before binding listener
      -R                 set SO_REUSEPORT before binding listener
      -C <max_conns>     maximum tracked UDP sessions (default: 64)
      -H <size>          buckets per hash table (default: 128, independent of -C)
      -i <max_per_ip>    sessions per source IP, across ports (default: unlimited)
      -p <pidfile>       write PID to file
      -h                 show help

### kcptcp-client

    kcptcp-client [options] <local_tcp_addr:port> <remote_udp_addr:port>

    Options:
      -d                 run in background (daemonize)
      -p <pidfile>       write PID to file
      -r                 set SO_REUSEADDR on listener socket
      -R                 set SO_REUSEPORT on listener socket
      -6                 for IPv6 listener, set IPV6_V6ONLY
      -S <bytes>         SO_RCVBUF/SO_SNDBUF size (default build-time)
      -M <mtu>           KCP MTU (default 1350; tune to avoid IP fragmentation)
      -A <0|1>           KCP nodelay (default 1)
      -I <ms>            KCP interval in ms (default 10)
      -X <n>             KCP fast resend (default 2)
      -C <0|1>           KCP no congestion control (default 1)
      -w <sndwnd>        KCP send window in packets (default 1024)
      -W <rcvwnd>        KCP recv window in packets (default 1024)
      -N                 enable TCP_NODELAY on client sockets
      -K <hex>           32-byte PSK in hex (REQUIRED; outer obfuscation + stealth handshake)
      -g <min-max>       aggregate first TCP bytes for min-max ms before first UDP (default 20-80)
      -G <bytes>         max bytes to embed in first UDP packet (default 1024)
      -P off|auto|csv:<ports> per-port aggregation profile
                           off: disable per-port heuristics
                           auto: built-in profiles (SSH/web/RDP/VNC)
                           csv: comma-separated ports with no aggregation
      -h                 show help

Notes:

- Listens on a local TCP address and forwards streams over UDP using KCP.
- PSK `-K` is required. Outer obfuscation (ChaCha20-Poly1305) and stealth handshake are always enabled with the PSK; after handshake, a per-session key is used for the outer layer.
- Stealth handshake: the first UDP packet looks like encrypted data and can embed the first TCP bytes.
- Aggregation (`-g/-G/-P`) adds a small randomized delay to gather initial TCP bytes to mimic normal traffic.
  - Effective embed cap is MTU-aware: the actual first-packet embed size is bounded by a budget computed from the KCP MTU to avoid fragmentation (i.e., `embed <= min(-G, MTU budget)`).
  - If no early TCP bytes arrive within the aggregation window, the client still sends a stealth packet with random padding.

### kcptcp-server

    kcptcp-server [options] <local_udp_addr:port> <target_tcp_addr:port>

    Options:
      -d                 run in background (daemonize)
      -p <pidfile>       write PID to file
      -r                 set SO_REUSEADDR on listener socket
      -R                 set SO_REUSEPORT on listener socket
      -6                 for IPv6 listener, set IPV6_V6ONLY
      -S <bytes>         SO_RCVBUF/SO_SNDBUF size (default build-time)
      -M <mtu>           KCP MTU (default 1350; tune to avoid IP fragmentation)
      -A <0|1>           KCP nodelay (default 1)
      -I <ms>            KCP interval in ms (default 10)
      -X <n>             KCP fast resend (default 2)
      -C <0|1>           KCP no congestion control (default 1)
      -w <sndwnd>        KCP send window in packets (default 1024)
      -W <rcvwnd>        KCP recv window in packets (default 1024)
      -N                 enable TCP_NODELAY on outbound TCP to target
      -K <hex>           32-byte PSK in hex (REQUIRED; outer obfuscation + stealth handshake)
      -j <min-max>       jitter response to first packet by min-max ms (stealth)
      -L, --no-rate-limit  Disable server-side handshake rate limiting
      -Y, --rl-rate <rate> Token bucket rate (tokens/sec)
      -Z, --rl-burst <n>   Token bucket capacity (burst)

      -h                 show help

Notes:

- Listens on a UDP address, accepts KCP sessions, and bridges to a target TCP service.
- PSK must match the client; stealth handshake response can be jittered with `-j` to mimic normal traffic timing.
- Default jitter window is 5–20ms. Set `-j 0-0` to disable jitter.

## Examples

### Map local TCP port 1022 to 192.168.1.77:22

    tcpfwd 0.0.0.0:1022 192.168.1.77:22     # allow access from all hosts
    tcpfwd 127.0.0.1:1022 192.168.1.77:22   # only allow localhost
    tcpfwd [::]:1022 192.168.1.77:22        # allow access to port 1022 via both IPv4 and IPv6

### Map local UDP port 53 to 8.8.8.8:53

    udpfwd 0.0.0.0:53 8.8.8.8:53
    udpfwd [::]:53 8.8.8.8:53

### IPv4-IPv6 transforming

    udpfwd [::]:1701 localhost:1701         # add IPv6 support for a local L2TP service
    tcpfwd 0.0.0.0:80 [2001:db8:3::2]:80    # enable IPv4 access for an IPv6-only web service

### KCP TCP tunneling (encrypted)

Server (on host with SSH at 127.0.0.1:22):

```sh
kcptcp-server 0.0.0.0:4000 127.0.0.1:22 -K 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
```

Client (on your local machine):

#### Server rate limiting examples

- Disable server-side rate limiting (maximize acceptance speed):

```sh
kcptcp-server 0.0.0.0:4000 127.0.0.1:22 -K 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef -L
```

- Tune token bucket parameters (keep limiting but allow higher throughput):

```sh
kcptcp-server 0.0.0.0:4000 127.0.0.1:22 -K 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef --rl-rate 80 --rl-burst 160
```

- Combine with jitter for stealth (server response):

```sh
kcptcp-server 0.0.0.0:4000 127.0.0.1:22 -K 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef -Y 60 -Z 120 -j 5-25
```

```sh
kcptcp-client 127.0.0.1:2022 server.example.com:4000 -K 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ssh -p 2022 localhost
```

Notes:

- The `-K` PSK must be the same 32-byte value (64 hex chars) on both sides; it is now required.
- If you observe IP fragmentation, try `-M 1200` on both client and server.
- Client-side stealth tunables:
  - `-g 30-100 -G 1200` for web-like ports (80/443) to gather HTTP/TLS client hello.
  - `-P off` to disable per-port heuristics and always use `-g/-G` as provided.
  - `-P csv:22,2222` to disable aggregation on specific ports (e.g., SSH).
- Server-side stealth jitter:
  - `-j 5-25` to add small jitter before sending handshake response.

#### Deterministic conv (optional)

By default the server derives the KCP conversation ID (conv) from the PSK and the client token during the stealth handshake. This binds the session identity to the key material and reduces metadata randomness.

- Disable via env var on the server:

```sh
PFWD_DETERMINISTIC_CONV=0 kcptcp-server ...
```

When disabled, the server uses secure random conv IDs with a uniqueness check.

#### Stealth handshake notes

- Client aggregates early TCP bytes (if any) for a short window and embeds up to the MTU-aware cap into the first UDP packet.
- The first UDP packet always looks like encrypted payload (no plaintext headers). If there is nothing to embed, random padding is used.
- Server can jitter the handshake response (`-j`) to avoid an immediate request/response signature.
- Per-port client profiles (`-P`) can turn aggregation off for interactive ports (e.g., `-P csv:22,2222`) or use built-in heuristics (`-P auto`).

### MTU budget for first‑packet embed

- Formula (application payload embedded into the first UDP packet):
  - `embed_budget ≈ KCP_MTU - (nonce 12 + tag 16 + payload 36 + padding)`
  - Payload is the stealth handshake header (36 bytes); padding is random 16–47 bytes.
  - Therefore: `embed_budget ∈ [KCP_MTU - 111, KCP_MTU - 80]`
- Typical ranges (bytes):
  - KCP_MTU=1200 → 1089–1120
  - KCP_MTU=1350 → 1239–1270 (default build)
  - KCP_MTU=1480 → 1369–1400
- The client takes `min(-G, MTU budget)` when embedding early TCP bytes to avoid fragmentation.

### Wire-level overhead, FIN, and MTU budgeting

- Wire shape (outer obfuscation): every UDP datagram on the wire is
  `[nonce 12B | ciphertext(inner) | tag 16B]`. This is a fixed 28-byte overhead per packet.
- KCP segment header is ~24 bytes inside the ciphertext. Application payload is carried in the KCP segment body.
- FIN signaling uses a tiny KCP payload frame: DATA frames carry TCP bytes after a 1-byte type field, while FIN is a distinct control frame. This keeps a one-byte TCP payload such as `0xF1` from being mistaken for EOF.
- Effective KCP MTU: the project configures KCP to use `effective_mtu = configured_mtu - 28` so that the wire-level UDP payload remains within the configured MTU after adding the outer obfuscation. This avoids IP fragmentation on typical paths.
- Stealth handshake padding and response padding are both in the range `0..15` bytes to keep overhead low while preserving length variation.
- First-packet embed budgeting: the client computes a budget from the effective MTU so that the first UDP packet (handshake + optional embedded TCP bytes + padding + outer 28B) does not exceed the MTU.

Implications:
- For large payloads, the fixed 28B overhead is amortized. For small packets, consider tuning KCP aggregation and MTU to improve payload ratio.
- If you still observe fragmentation, reduce `-M` on both client and server (e.g., `-M 1200`).


### Generate a secure PSK

Use a cryptographically secure random 32-byte key (64 hex characters).

Linux/macOS:

```sh
openssl rand -hex 32
# or
head -c 32 /dev/urandom | xxd -p -c 64
# or
python3 - << 'PY'
import secrets; print(secrets.token_hex(32))
PY
```

Windows PowerShell:

```powershell
[Convert]::ToHexString([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).ToLower()
# compatible form:
$b = New-Object byte[] 32; [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); ($b | ForEach-Object { $_.ToString('x2') }) -join ''
```

Validate: ensure exactly 64 hex chars (regex `^[0-9a-fA-F]{64}$`).

Use with CLI:

```sh
kcptcp-server 0.0.0.0:4000 127.0.0.1:22 -K <64-hex-psk>
kcptcp-client 127.0.0.1:2022 server:4000     -K <64-hex-psk>
```

Store securely:

```sh
echo "<64-hex-psk>" > psk.txt && chmod 600 psk.txt
kcptcp-server ... -K "$(cat psk.txt)"
kcptcp-client ... -K "$(cat psk.txt)"
```

Rotate periodically: generate a new PSK and restart client/server with the same new value; existing sessions continue until closed.

## Signals, PID files, and graceful shutdown

Both `tcpfwd` and `udpfwd` support optional PID files via `-p <pidfile>`. The PID file is created exclusively, checks for stale PIDs, and is automatically removed on clean exit. The following signals trigger graceful shutdown and PID cleanup:

- SIGINT, SIGTERM, SIGHUP, SIGQUIT

On receipt, the main loop exits cleanly; registered `atexit` handlers remove the PID file.

## Management Script

A startup script `portfwd-control.sh` is provided in the `src/` directory to manage the daemon. This script handles PID file management, including cleaning up stale PID files to ensure the service can restart reliably after a crash.

### Usage

First, configure the `ARGS` variable inside the script to match your desired forwarding rule.

```sh
cd src/

# Make the script executable
chmod +x portfwd-control.sh

# Start the daemon
./portfwd-control.sh start

# Check the status
./portfwd-control.sh status

# Stop the daemon
./portfwd-control.sh stop

# Restart the daemon
./portfwd-control.sh restart
```

## Epoll behavior and error handling

- Data sockets use edge-triggered epoll (EPOLLET) for high performance.
- Robust events are registered and handled uniformly: `EPOLLRDHUP | EPOLLHUP | EPOLLERR`.
- Listener sockets are level-triggered and also watch `EPOLLERR | EPOLLHUP` to avoid spurious accepts.

## Portability: no-epoll fallback

On non-Linux platforms where epoll is unavailable, the project uses a lightweight compatibility layer in `src/no-epoll.h`:

- Implements the epoll API on top of `poll()` for portability.
- Dynamically allocates handles and file descriptor arrays (no FD_SETSIZE cap, no fixed handle count).
- Supports common flags: `EPOLLIN`, `EPOLLOUT`, `EPOLLERR`, `EPOLLHUP`, `EPOLLRDHUP`. `EPOLLET` is accepted but edge-triggered semantics are not emulated.
- `epoll_event.data` is preserved across `epoll_ctl()`/`epoll_wait()`.

Limitations:

- Behavior is level-triggered; do not rely on edge-triggered wakeups when built with the fallback.
- Performance may differ from native epoll; consider libevent/libuv for advanced cross-platform needs.

## UDP performance tunables (build-time)

The UDP forwarder (`udpfwd`) supports kernel/userspace buffer and batching tunables. Set via CFLAGS at build time:

- UDP_PROXY_SOCKBUF_CAP: kernel SO_RCVBUF/SO_SNDBUF size (default 1048576)
- UDP_PROXY_BATCH_SZ: Linux-only `recvmmsg()` batch size (default 32)
- UDP_PROXY_DGRAM_CAP: per-datagram buffer capacity (default 1472)
- UDP_PROXY_MAX_CONNS: maximum tracked UDP connections (default 64, optimized for ≤32 concurrent users)

Example:

```sh
make -C src CFLAGS='-DUDP_PROXY_SOCKBUF_CAP=524288 -DUDP_PROXY_BATCH_SZ=32 -DUDP_PROXY_DGRAM_CAP=131072'
```

Notes:

- Batching auto-enables on Linux when resources allocate; otherwise falls back to single `recvfrom()`.
- Server->client path drains reads until EAGAIN to reduce wakeups.

## UDP connection tracking and eviction

- `udpfwd` tracks client endpoints in a hash table with idle timeout (`-t <seconds>`, default shown in `-h`).
- `-C` overrides the build-time `UDP_PROXY_MAX_CONNS` capacity. At capacity, a new session evicts the least recently active eligible session.
- Increasing `-C` does not resize the hash tables. Each defaults to 128 buckets. If statistics show frequent collisions, increase `-H` (64 to 1,048,576).
- `-i` enables a separate IP counter table with the same bucket count as the session table. It is not allocated when the limit is disabled. A new session over the IP limit is refused before eviction.

## UDP diagnostics

Run `./udpfwd -d -D -t 200 0.0.0.0:18209 192.0.2.1:17239` with your own upstream
address. Watch `tail -F /var/log/udpfwd_18209.log` (foreground: stderr).
Use for a limited test window: even idle seconds are logged, and session records
include endpoint addresses and ports, not payloads.

- `[DIAG]` aggregates all sessions in this process. `unix_ms` is the interval end
  (Unix epoch milliseconds); `span_ms` and `loop_gap_ms` use the monotonic clock.
  The latter includes normal epoll waits up to 500 ms. `LOOP_STALL` means a gap
  over 1 s, not necessarily a software bug. A clean exit flushes a `final` window.
- Compare `C_RX` (client received) with `S_TX` (submitted upstream), and `S_RX`
  (upstream received) with `C_TX` (submitted to clients). RX includes rejected
  and truncated packets. TX indicates local kernel acceptance, not remote delivery.
- `C_MAX`, `S_MAX` and `C_BYTES`, `S_BYTES` are the largest received UDP payload
  and total received payload bytes per direction, excluding truncated datagrams.
  On Linux with one session, `PMTU` samples the connected upstream socket on the
  first send of each interval. `C_OVER_PMTU` counts attempted datagrams above
  that sample minus base IP and UDP headers. This is an estimate, not a drop
  count. Both are `-1` when unavailable, including windows without a send.
- After a single session has seen replies, `[DIAG-WARN]` flags roughly 10 seconds
  of continued upstream submissions without replies. One empty second is tolerated.
  `[DIAG-RECOVER]` reports a reply; `[DIAG-END]` ends observation without claiming
  recovery (idle, session change, shutdown or loop stall). This is not an error
  verdict: UDP need not be bidirectional. No session is reset by this check.
- `reject`, `trunc`, `send_drop` count application discards. `C_RXQ_DROP` and
  `S_RXQ_DROP` are Linux socket drop deltas sampled via `SO_RXQ_OVFL`; a drop
  can only be reported on a later received packet. Zero does not rule out loss.
- `[DIAG-SESSION]` records creation, timeout, eviction or fatal close with the
  upstream source port. `[DIAG-ERROR]` samples the first error per class per
  interval. Counters include failed batch attempts even if retries succeed;
  normal receive-queue exhaustion is excluded. `attempted_len` is the current
  send attempt, not necessarily the datagram responsible for an asynchronous
  error. `path_mtu` is the connected socket's current MTU on EMSGSIZE. `-1`
  means unknown or not applicable. `SO_ERROR` cannot identify an ICMP sender.

## Troubleshooting UDP Freeze/Hang Issues

The two relay legs can have different path MTUs. `UDP_PROXY_DGRAM_CAP` is a
receive buffer limit, **not** a guarantee that a datagram will fit upstream.
On upstream `EMSGSIZE`, even without `-D`, a rate-limited `[PMTU]` warning
reports the socket's current path MTU when available. Subtract 28 bytes for
ordinary IPv4/UDP or 48 for IPv6/UDP, plus any IP options or extension headers.
The resulting payload budget must also accommodate VPN encapsulation.

For example, an IPv4 PMTU of 1456 allows 1428 bytes of UDP payload, not a
1428-byte inner tunnel packet. A Windows OpenVPN test with a lower tunnel MTU
had no observed `EMSGSIZE` or long reply gaps. The session and traffic also
changed, so this does not prove MTU was the only cause. Compare timestamped
client and relay logs with similar load before and after each change.

### Diagnosis

Run the network quality test script:

```bash
chmod +x test_network_quality.sh
./test_network_quality.sh your_udpfwd_server
```

Or manually test packet loss:

```bash
# Test packet loss rate
ping -c 100 your_server

# Analyze route quality
mtr --report --report-cycles 100 your_server

# Test UDP throughput
iperf3 -c your_server -u -b 10M -t 60
```

**Network Quality Guidelines:**

| Packet Loss | Network Quality | udpfwd Performance | Recommendation |
|-------------|----------------|-------------------|----------------|
| < 0.1% | Excellent | ✅ Perfect | Use as-is |
| 1-5% | Acceptable | ⚠️ May have issues | Optimize OpenVPN config |
| 5-10% | Poor | ❌ Frequent freezes | Improve network or use TCP |
| > 10% | Very Poor | ❌ Unusable | Must improve network |

### Solutions

#### Immediate (Mitigate Symptoms)

1. **Test a smaller tunnel MTU** - Example for OpenVPN Community 2.6+ over UDP,
   not a universal default. Check the effective tunnel MTU on both peers.
   `mssfix` affects tunneled TCP, not every UDP or ICMP packet.
   ```
   tun-mtu 1316
   mssfix 1316 mtu
   ```

   OpenVPN servers usually push `tun-mtu`, which overrides the client's value;
   set it on the server. With AEAD ciphers the outer IPv4 packet is up to
   `tun-mtu + 56` bytes (28 IPv4/UDP + up to 28 OpenVPN), so a 1456-byte path
   MTU allows at most `tun-mtu 1400`.

2. **Fallback: clear DF on forwarded datagrams (`-F`)** - By default Linux sends
   UDP with DF set, so a packet larger than a hop's MTU is dropped until ICMP
   "fragmentation needed" arrives, and this repeats whenever the cached path MTU
   expires (10 minutes by default). With `-F`, udpfwd sends IPv4 datagrams
   without DF in both directions, so such hops fragment them instead. Fragments
   can still be lost, so fix the tunnel MTU as well. No effect on IPv6.
   ```bash
   ./udpfwd -F 0.0.0.0:1194 server:1194
   ```

3. **Disable udpfwd Timeout** - Prevent premature connection recycling:
   ```bash
   ./udpfwd 0.0.0.0:1194 server:1194 -C 100 -t 0
   ```

3. **Increase System UDP Buffers**:
   ```bash
   sudo sysctl -w net.core.rmem_max=26214400
   sudo sysctl -w net.core.wmem_max=26214400
   ```

#### Short-term (Improve Network)

1. **Use wired connection** instead of WiFi (can reduce packet loss by 80%)
2. **Enable router QoS** to prioritize VPN traffic
3. **Test different times** to avoid peak congestion
4. **Upgrade ISP plan** or switch to a better provider

#### Long-term (Architecture)

1. **Switch to TCP mode** - More reliable but slower:
   ```bash
   ./tcpfwd 0.0.0.0:1194 server:1194
   ```
   Configure OpenVPN to use TCP instead of UDP.

2. **Implement Forward Error Correction (FEC)** - Can tolerate 20-30% packet loss
3. **Multi-path transmission** - Use multiple network interfaces simultaneously

### See Also

- `diagnose_hang.md` - Comprehensive troubleshooting guide
- `test_network_quality.sh` - Automated network quality testing script

## TCP performance tunables

`tcpfwd` increases throughput via larger userspace buffers and kernel socket buffers, plus backpressure gating and TCP keepalive.

- TCP_PROXY_USERBUF_CAP: per-direction userspace buffer (default 65536)
- TCP_PROXY_SOCKBUF_CAP: kernel SO_RCVBUF/SO_SNDBUF (default 262144)
- TCP_PROXY_BACKPRESSURE_WM: read gating watermark (default 3/4 of user buffer)
- TCP keepalive defaults (Linux):
  - TCP_PROXY_KEEPALIVE_IDLE (60s)
  - TCP_PROXY_KEEPALIVE_INTVL (10s)
  - TCP_PROXY_KEEPALIVE_CNT (6)

### Linux zero-copy acceleration (splice)

On Linux, `tcpfwd` opportunistically uses `splice()` with a non-blocking pipe to reduce copies and syscalls on the hot path. This is automatic when available, with graceful fallback to userspace buffering. No runtime flag is required.

## KCP + Outer Obfuscation Overview

- Transport: KCP over UDP (for `kcptcp-client`/`kcptcp-server`).
- Outer layer: ChaCha20-Poly1305 obfuscation on the entire KCP datagram.
- Each session derives a 32-byte session key after handshake (PSK is used only before handshake).

## Session key & wire behavior

- PSK is used only to authenticate and encrypt the stealth handshake and the very first messages.
- After handshake, a per-session key is used for the outer layer; KCP payloads use a minimal DATA/FIN frame so control signals cannot collide with TCP bytes.
- All UDP datagrams on the wire share the same obfuscated shape: `[nonce 12B | ciphertext | tag 16B]`.
- To avoid fragmentation, KCP MTU is configured as `effective_mtu = configured_mtu - 28`.
- FIN is a framed KCP control payload; one-byte TCP data is sent in DATA frames.


## Tests

Standalone unit tests live in `src/tests/` (they do not affect the main build):

- `test_handshake`: validates stealth handshake pack/unpack and token/conv checks.
- `test_outer_obfs_handshake`: validates outer obfuscation for handshake packets.
- `test_outer_obfs_kcp`: validates outer obfuscation for KCP-shaped datagrams.

Build example:

```sh
make -C src
make -C src/tests
```

Run:

```sh
src/tests/test_handshake
src/tests/test_outer_obfs_handshake
src/tests/test_outer_obfs_kcp
```

### Integration test: kcptcp tunnel

`src/tests/it_kcp` is a small C harness that launches `tcp_echo` (TCP echo on 127.0.0.1:2323), `kcptcp-server`, and `kcptcp-client`, then sends data through the tunnel to validate normal operation (connectivity, throughput baseline, FIN half‑close).

Usage (run after building `src` and `src/tests`):

```sh
src/tests/it_kcp
```

Parameters:

- `mode`: `normal` | `timeout`
- `send_mb`: total data to send (MB)
- `pause_ms` (timeout mode): SIGSTOP duration for server; set > `REKEY_TIMEOUT_MS`
- `pause_at_mb` (timeout mode): point to inject the pause

Notes:

- Set `IT_PSK` to a 64-hex (32-byte) key; default is built-in if unset.
- Uses POSIX `fork/exec` and signals (`SIGSTOP`/`SIGCONT`); run on Linux/WSL/MSYS2/MinGW.

## Build

```sh
 make -C src
```

Override tunables with `CFLAGS` as shown in the examples above.

Notes:

- On Linux, native epoll is used. On other platforms, `no-epoll.h` is included automatically by the source as a shim.
