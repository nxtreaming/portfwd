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


def client():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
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
    fwd = Fwd("255.255.255.255:9")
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
        fwd.stop()
    assert after - before <= 2, "fd count grew from %d to %d" % (before, after)


def test_icmp_error_keeps_session():
    dead_port = free_udp_port()  # nothing listens here -> ICMP port unreachable
    fwd = Fwd("127.0.0.1:%d" % dead_port)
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
    fwd = Fwd("127.0.0.1:%d" % srv.getsockname()[1], ["-t", "3"])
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
        out = fwd.stop()
        srv.close()
    assert re.search(r"Recycling 127\.0\.0\.1:%d\b" % b_port, out), \
        "idle session B was never recycled (blocked behind server-active session A)"
    assert not re.search(r"Recycling 127\.0\.0\.1:%d\b" % a_port, out), \
        "server-active session A was recycled"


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


TESTS = [
    test_fd_leak_on_connect_failure,
    test_icmp_error_keeps_session,
    test_server_traffic_keeps_lru_order,
    test_oversized_datagrams_not_truncated,
    test_per_ip_limit,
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
