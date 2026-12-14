"""Compare relay implementations with exactly the same offline load.

Run in an isolated container with network disabled. Accept an optional path
to the lib/ directory of the revision under test. This measures just SOCKS
CONNECT and an echo, excluding Tor, health checks and transport bootstrap.
"""
from concurrent.futures import ThreadPoolExecutor
import json
import logging
import math
import os
from pathlib import Path
import socket
import socketserver
import statistics
import sys
import threading
import time

sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().parents[1] / "lib"))
import custom_lb as lb


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        sock = self.request
        sock.settimeout(5)
        if lb._recv_exact(sock, 3) != b"\x05\x01\x00":
            return
        sock.sendall(b"\x05\x00")
        lb._recv_exact(sock, 10)
        sock.sendall(b"\x05\x00\x00\x01" + bytes(6))
        while data := sock.recv(8192):
            sock.sendall(data)


def run_one(_):
    client, server = socket.socketpair()
    client.settimeout(5)
    thread = threading.Thread(target=lb.handle_client_connection, args=(server, None))
    start = time.monotonic()
    thread.start()
    try:
        with client:
            client.sendall(b"\x05\x01\x00")
            if lb._recv_exact(client, 2) != b"\x05\x00":
                return None
            client.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50")
            if lb._recv_exact(client, 10)[1]:
                return None
            client.sendall(bytes(4096))
            if lb._recv_exact(client, 4096) == bytes(4096):
                return round((time.monotonic() - start) * 1000, 3)
    except (EOFError, OSError, TypeError):
        return None
    finally:
        thread.join(5)


def collect(stop, peak):
    while not stop.is_set():
        peak["fds"] = max(peak["fds"], len(os.listdir("/proc/self/fd")))
        peak["threads"] = max(peak["threads"], threading.active_count())
        try:
            with open("/proc/self/smaps_rollup") as stats:
                for line in stats:
                    if line.startswith("Pss:"):
                        peak["pss_kib"] = max(peak.get("pss_kib", 0), int(line.split()[1]))
                        break
        except OSError:
            pass
        stop.wait(0.005)


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    lb.TOP_N_PROXIES = 1
    peak = {"threads": 0, "fds": 0}
    stop = threading.Event()
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo) as echo:
        echo.request_queue_size = 32
        echo.socket.listen(32)
        server = threading.Thread(target=echo.serve_forever, args=(0.01,))
        monitor = threading.Thread(target=collect, args=(stop, peak))
        lb._publish_ranking({echo.server_address: 1})
        server.start()
        monitor.start()
        start = time.monotonic()
        try:
            with ThreadPoolExecutor(max_workers=8) as pool:
                times = sorted(t for t in pool.map(run_one, range(256)) if t is not None)
            elapsed = time.monotonic() - start
            print(json.dumps(dict(requests=256, parallel=8, success=len(times),
                                  elapsed_s=round(elapsed, 3), peak=peak,
                                  p50_ms=statistics.median(times) if times else None,
                                  p95_ms=times[math.ceil(.95 * len(times))-1] if times else None)))
        finally:
            stop.set()
            echo.shutdown()
            monitor.join()
            server.join()
