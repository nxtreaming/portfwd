#!/usr/bin/env python3
"""Regression tests for udpfwd (Linux only).

Usage (from src/):
    make udpfwd && python3 tests/test_udpfwd_regress.py ./udpfwd
"""
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

BIN = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "./udpfwd")


def free_udp_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Fwd:
    def __init__(self, dst, opts=()):
        self.port = free_udp_port()
        self.log = tempfile.NamedTemporaryFile(prefix="udpfwd_", suffix=".log", delete=False)
        self.proc = subprocess.Popen([BIN, *opts, "127.0.0.1:%d" % self.port, dst],
                                     stdout=self.log, stderr=self.log)
        time.sleep(0.3)
        if self.proc.poll() is not None:
            raise RuntimeError("udpfwd exited early:\n" + self.output())

    def addr(self):
        return ("127.0.0.1", self.port)

    def fd_count(self):
        return len(os.listdir("/proc/%d/fd" % self.proc.pid))

    def output(self):
        with open(self.log.name, errors="replace") as f:
            return f.read()

    def alive(self):
        return self.proc.poll() is None

    def stop(self):
        if self.alive():
            self.proc.send_signal(signal.SIGINT)
            try:
                self.proc.wait(3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        out = self.output()
        os.unlink(self.log.name)
        return out


def client(ip="127.0.0.1"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    return s


def recv_lengths(sock, timeout):
    sock.settimeout(0.1)
    lens, end = [], time.time() + timeout
    while time.time() < end:
        try:
            data, src = sock.recvfrom(65535)
            lens.append((len(data), src))
        except socket.timeout:
            pass
    return lens


def test_fd_leak_on_connect_failure():
    # connect() to the limited broadcast address without SO_BROADCAST fails with EACCES.
    fwd = Fwd("255.255.255.255:9", ["-i", "1"])
    try:
        before = fwd.fd_count()
        c = client()
        for _ in range(300):
            c.sendto(b"x", fwd.addr())
            time.sleep(0.001)
        time.sleep(0.5)
        after = fwd.fd_count()
        c.close()
    finally:
        out = fwd.stop()
    assert after - before <= 2, "fd count grew from %d to %d" % (before, after)
    assert "Active connections: 0/" in out, "failed connect consumed a session slot"
    assert "Sessions refused by per-IP limit: 0" in out, "failed connect consumed IP quota"


def test_icmp_error_keeps_session():
    dead_port = free_udp_port()  # nothing listens here -> ICMP port unreachable
    fwd = Fwd("127.0.0.1:%d" % dead_port, ["-D"])
    try:
        c = client()
        for _ in range(20):
            c.sendto(b"ping", fwd.addr())
            time.sleep(0.05)
        time.sleep(0.3)
        alive = fwd.alive()
        c.close()
    finally:
        out = fwd.stop()
    sessions = out.count("New UDP session")
    assert alive, "udpfwd died"
    assert sessions == 1, "expected 1 session, got %d (session torn down on ICMP error)" % sessions
    assert re.search(r"ECONNREFUSED=[1-9]", out), "missing upstream error count"
    assert re.search(r"\[DIAG-ERROR\].*side=server .*errno=\d+", out), "missing socket error details"


def test_icmp_error_does_not_drop_next_packet():
    # On loopback each upstream datagram to a dead port queues ECONNREFUSED on the
    # connected socket before send() returns; the next send() reports and clears it.
    dead_port = free_udp_port()
    fwd = Fwd("127.0.0.1:%d" % dead_port, ["-D"])
    try:
        c = client()
        for i in range(16):
            c.sendto(b"x%d" % i, fwd.addr())
        time.sleep(0.5)
        c.close()
    finally:
        out = fwd.stop()
    rows = re.findall(r"C_RX=(\d+) S_TX=(\d+)", out)
    c_rx, s_tx = [sum(int(v) for v in col) for col in zip(*rows)]
    assert c_rx == 16, "expected 16 client datagrams, got %d" % c_rx
    assert s_tx == 16, "pending ICMP errors dropped %d upstream datagrams" % (16 - s_tx)
    assert re.search(r"Packets dropped: 0\b", out), "datagram dropped after ICMP error"


def capture_df(opts):
    """Return the IPv4 DF bit of udpfwd's upstream and downstream datagrams, or None
    when packet capture is unavailable (needs root for AF_PACKET)."""
    try:
        sniffer = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))
    except (PermissionError, AttributeError):
        return None
    sniffer.bind(("lo", 0))
    sniffer.settimeout(0.2)
    srv, c = client(), client()
    srv.settimeout(2)
    c.settimeout(2)
    fwd = Fwd("127.0.0.1:%d" % srv.getsockname()[1], opts)
    try:
        c.sendto(b"up", fwd.addr())
        _, peer = srv.recvfrom(64)
        srv.sendto(b"down", peer)
        c.recv(64)
        # Only udpfwd sends to these ports: relay -> server and relay -> client.
        want = {srv.getsockname()[1]: "up", c.getsockname()[1]: "down"}
        df, end = {}, time.time() + 2
        while len(df) < len(want) and time.time() < end:
            try:
                ip = sniffer.recv(65535)[14:]  # skip the loopback Ethernet header
            except socket.timeout:
                continue
            if len(ip) < 20 or ip[9] != 17:
                continue
            ihl = (ip[0] & 0x0F) * 4
            dport = int.from_bytes(ip[ihl + 2:ihl + 4], "big")
            if dport in want:
                df[want[dport]] = bool(int.from_bytes(ip[6:8], "big") & 0x4000)
        return df
    finally:
        fwd.stop()
        sniffer.close()
        srv.close()
        c.close()


def test_clear_df_option():
    default = capture_df([])
    if default is None:
        print("  (skipped test_clear_df_option: AF_PACKET capture needs root)")
        return
    assert default == {"up": True, "down": True}, "expected DF by default, got %s" % default
    cleared = capture_df(["-F"])
    assert cleared == {"up": False, "down": False}, "expected no DF with -F, got %s" % cleared


def test_diagnostic_windows():
    with client() as srv, client() as c:
        srv.settimeout(2)
        c.settimeout(2)
        fwd = Fwd("127.0.0.1:%d" % srv.getsockname()[1], ["-D"])
        try:
            # First observe an idle interval, then a burst with fewer replies.
            deadline = time.monotonic() + 3
            while "[DIAG] unix_ms=" not in fwd.output() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert "C_RX=0 S_TX=0 S_RX=0 C_TX=0" in fwd.output(), "idle window missing"
            for i in range(20):
                c.sendto(bytes([i]) * (i + 1), fwd.addr())
            for i in range(20):
                payload, peer = srv.recvfrom(1024)
                assert payload == bytes([i]) * (i + 1)
            for i in range(7):
                srv.sendto(bytes([i]) * (i + 1), peer)
            for i in range(7):
                assert c.recv(1024) == bytes([i]) * (i + 1)
        finally:
            out = fwd.stop()
    rows = re.findall(r"C_RX=(\d+) S_TX=(\d+) S_RX=(\d+) C_TX=(\d+)", out)
    assert [sum(map(int, col)) for col in zip(*rows)] == [20, 20, 7, 7], out
    sizes = re.findall(r"C_MAX=(\d+) S_MAX=(\d+) C_BYTES=(\d+) S_BYTES=(\d+)", out)
    assert [op(map(int, col)) for op, col in zip((max, max, sum, sum), zip(*sizes))] == [20, 7, 210, 28]
    assert re.search(r" PMTU=[1-9]\d+ C_OVER_PMTU=0\b", out), "missing loopback PMTU"
    assert "upstream_port=%d " % peer[1] in out, "wrong upstream endpoint"
    assert re.search(r"\[DIAG\] unix_ms=\d+ .* final$", out, re.M), "missing final interval"


def test_upstream_silence_and_recovery():
    with client() as srv, client() as c:
        srv.settimeout(2)
        c.settimeout(2)
        fwd = Fwd("127.0.0.1:%d" % srv.getsockname()[1], ["-D"])
        try:
            c.sendto(b"hello", fwd.addr())
            _, peer = srv.recvfrom(1024)
            srv.sendto(b"ok", peer)
            assert c.recv(1024) == b"ok"
            deadline = time.monotonic() + 14
            while time.monotonic() < deadline and "[DIAG-WARN]" not in fwd.output():
                c.sendto(b"ping", fwd.addr())
                assert srv.recvfrom(1024) == (b"ping", peer)
                time.sleep(0.25)
            assert "[DIAG-WARN]" in fwd.output(), "no warning during sustained silence"
            srv.sendto(b"resumed", peer)
            assert c.recv(1024) == b"resumed"
        finally:
            out = fwd.stop()
    assert out.count("[DIAG-WARN]") == out.count("[DIAG-RECOVER]") == 1, out
    assert out.count("event=CREATE") == 1, "diagnosis must not reset the session"


def test_diagnostic_stall():
    fwd = Fwd("127.0.0.1:9", ["-D"])
    try:
        fwd.proc.send_signal(signal.SIGSTOP)
        try:
            time.sleep(1.5)
        finally:
            fwd.proc.send_signal(signal.SIGCONT)
        deadline = time.monotonic() + 3
        while "LOOP_STALL" not in fwd.output() and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        out = fwd.stop()
    gap = re.search(r"loop_gap_ms=(\d+).*LOOP_STALL", out)
    assert gap and int(gap[1]) > 1000, "paused forwarder reported normal event-loop timing"


def test_server_traffic_keeps_lru_order():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    stop = threading.Event()

    def server():
        srv.settimeout(0.1)
        first = None
        while not stop.is_set():
            try:
                _, src = srv.recvfrom(65535)
                if first is None:
                    first = src
            except socket.timeout:
                pass
            if first is not None:
                srv.sendto(b"push", first)
                time.sleep(0.2)

    t = threading.Thread(target=server, daemon=True)
    t.start()
    fwd = Fwd("127.0.0.1:%d" % srv.getsockname()[1], ["-D", "-t", "3"])
    try:
        a, b = client(), client()
        a.sendto(b"A", fwd.addr())  # A becomes LRU head; only the server keeps it busy
        time.sleep(0.2)
        b.sendto(b"B", fwd.addr())  # B goes idle and must expire
        drain = threading.Thread(target=recv_lengths, args=(a, 8), daemon=True)
        drain.start()
        time.sleep(8)
        a_port, b_port = a.getsockname()[1], b.getsockname()[1]
    finally:
        stop.set()
        t.join(timeout=1)
        out = fwd.stop()
        srv.close()
    assert re.search(r"Recycling 127\.0\.0\.1:%d\b" % b_port, out), \
        "idle session B was never recycled (blocked behind server-active session A)"
    assert not re.search(r"Recycling 127\.0\.0\.1:%d\b" % a_port, out), \
        "server-active session A was recycled"
    assert "event=IDLE_TIMEOUT client=[127.0.0.1]:%d " % b_port in out


def test_oversized_datagrams_not_truncated():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    fwd = Fwd("127.0.0.1:%d" % srv.getsockname()[1])
    try:
        c = client()
        c.sendto(b"A" * 2000, fwd.addr())
        c.sendto(b"B" * 100, fwd.addr())
        up = recv_lengths(srv, 1.0)
        assert up, "nothing forwarded upstream"
        up_src = up[-1][1]
        srv.sendto(b"C" * 2000, up_src)
        srv.sendto(b"D" * 50, up_src)
        down = recv_lengths(c, 1.0)
        c.close()
    finally:
        fwd.stop()
        srv.close()
    up_lens = [n for n, _ in up]
    down_lens = [n for n, _ in down]
    assert up_lens == [100], "upstream got %s (expected [100], no truncated copy)" % up_lens
    assert down_lens == [50], "downstream got %s (expected [50], no truncated copy)" % down_lens


def test_hash_bucket_sizing():
    for opts, expected in [([], 128), (["-C", "4096"], 128),
                           (["-H", "257", "-C", "300"], 257),
                           (["-C", "300", "-H", "64"], 64)]:
        fwd = Fwd("127.0.0.1:9", opts)
        out = fwd.stop()
        assert "[DIAG" not in out, "diagnostics enabled by default"
        assert "Hash table size: %d buckets" % expected in out, "wrong bucket count for %s" % opts


def test_per_ip_limit():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    fwd = Fwd("127.0.0.1:%d" % srv.getsockname()[1], ["-i", "2"])
    try:
        clients = [client() for _ in range(3)]
        for c in clients:
            c.sendto(b"x", fwd.addr())
            time.sleep(0.05)
        got = recv_lengths(srv, 0.5)
        for c in clients:
            c.close()
    finally:
        out = fwd.stop()
        srv.close()
    sessions = out.count("New UDP session")
    assert sessions == 2, "expected 2 sessions with -i 2, got %d" % sessions
    assert len(got) == 2, "expected 2 forwarded packets, got %d" % len(got)
    assert re.search(r"Packets dropped: 1\b", out), "refused packet not counted exactly once"
    assert "Local submission rate: 66.67% (2/3)" in out
    assert "Kernel RX drops: not collected" in out


def test_full_pool_evicts_lru():
    srv = client()
    srv.settimeout(2)
    fwd = Fwd("127.0.0.1:%d" % srv.getsockname()[1], ["-C", "64", "-i", "1", "-H", "65"])
    clients = [client("127.0.0.%d" % i) for i in range(1, 66)]
    try:
        # Refresh client 0 so client 1 must be evicted to admit client 64.
        # Re-admit evicted clients 1 and 2; client 0 should still be active.
        for i in [*range(64), 0, 64, 1, 2, 0]:
            payload = str(i).encode()
            clients[i].sendto(payload, fwd.addr())
            assert srv.recvfrom(1024)[0] == payload, "wrong upstream payload"
        victim_port = clients[1].getsockname()[1]
    finally:
        for c in clients:
            c.close()
        out = fwd.stop()
        srv.close()
    assert re.search(r"Evicted LRU 127\.0\.0\.2:%d\b" % victim_port, out), "wrong LRU victim"
    assert out.count("Evicted LRU") == 1, "repeated eviction warnings were not suppressed"
    assert re.search(r"Connections evicted: 3\b", out), "expected all three evictions counted"
    assert "Active connections: 64/64" in out, "pool occupancy changed"
    assert re.search(r"Packets dropped: 0\b", out), "successful admission counted as a drop"


def test_batched_client_bursts_keep_session_and_order():
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))
    fwd = Fwd("127.0.0.1:%d" % srv.getsockname()[1])
    clients = [client(), client()]
    try:
        burst_size = 40
        for client_id, c in enumerate(clients):
            for packet_id in range(burst_size):
                c.sendto(("%d:%d" % (client_id, packet_id)).encode(), fwd.addr())

        srv.settimeout(3)
        received = {}
        for _ in range(burst_size * len(clients)):
            data, peer = srv.recvfrom(65535)
            received.setdefault(peer, []).append(data)
    finally:
        for c in clients:
            c.close()
        fwd.stop()
        srv.close()

    expected = [[("%d:%d" % (client_id, packet_id)).encode()
                 for packet_id in range(burst_size)] for client_id in range(len(clients))]
    actual = list(received.values())
    assert len(actual) == len(clients), "expected one upstream session per client"
    assert sorted(actual) == sorted(expected), "batched packets were lost, reordered, or misrouted"


TESTS = [
    test_diagnostic_windows,
    test_upstream_silence_and_recovery,
    test_diagnostic_stall,
    test_fd_leak_on_connect_failure,
    test_icmp_error_keeps_session,
    test_icmp_error_does_not_drop_next_packet,
    test_clear_df_option,
    test_server_traffic_keeps_lru_order,
    test_oversized_datagrams_not_truncated,
    test_hash_bucket_sizing,
    test_per_ip_limit,
    test_full_pool_evicts_lru,
    test_batched_client_bursts_keep_session_and_order,
]

if __name__ == "__main__":
    if not os.path.exists(BIN):
        sys.exit("udpfwd binary not found: %s" % BIN)
    failed = 0
    for t in TESTS:
        try:
            t()
            print("PASS %s" % t.__name__)
        except Exception as e:  # noqa: BLE001
            failed += 1
            print("FAIL %s: %s" % (t.__name__, e))
    print("%d/%d passed" % (len(TESTS) - failed, len(TESTS)))
    sys.exit(1 if failed else 0)
