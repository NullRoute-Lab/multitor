"""Small, strict SOCKS health checks. No proxy bypass or destination logging."""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import threading
import time

from stem import CircStatus, StreamStatus
from stem.control import EventType

# Two independent origins. Restrict the response even for an unexpected error.
READINESS = (("https://connectivitycheck.gstatic.com/generate_204", 204),
             ("https://example.com/", 200))
SAMPLE = "https://speed.cloudflare.com/__down?bytes=32768"
SAMPLE_BYTES = 32768
stopping = threading.Event()


def _curl(command, budget):
    deadline = time.monotonic() + budget
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          text=True) as child:
        while not stopping.is_set() and time.monotonic() < deadline:
            try:
                output, _ = child.communicate(timeout=0.5)
                return child.returncode, output
            except subprocess.TimeoutExpired:
                continue
        child.kill()
        child.communicate()
        return 1, ""


def request(proxy, url, limit, timeout):
    if stopping.is_set():
        return 0, 0, 0, 0
    host, port = proxy
    # Disable curlrc, explicit proxies from the environment, NO_PROXY, redirects
    # and local name resolution. Include handshake and header time in the cap.
    command = [
        "curl", "-q", "--silent", "--proto", "=https", "--noproxy", "",
        "--proxy", f"socks5h://{host}:{port}", "--max-time", str(timeout),
        "--max-filesize", str(limit), "--output", os.devnull,
        "--write-out", "%{http_code} %{size_download} %{time_total} %{local_port}",
        url,
    ]
    try:
        status, output = _curl(command, timeout + 1)
        code, size, duration, port = output.split()
        return (int(code) if status == 0 else 0,
                int(size), float(duration), int(port))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return 0, 0, 0, 0


class StreamObserver:
    """Correlate the curl source port to a built circuit, then to a known bridge.

    Discard ambiguous observations, including circuit changes. Never persist the
    Tor event, target, client address, configured bridge or raw fingerprint.
    """
    def __init__(self):
        self.sources = {}
        self.successes = {}
        self.lock = threading.Lock()

    def __call__(self, event):
        with self.lock:
            if len(self.sources) >= 256:
                return
            if event.source_address == "127.0.0.1" and event.source_port:
                self.sources[event.id] = event.source_port
            if event.status == StreamStatus.SUCCEEDED and event.id in self.sources:
                self.successes[event.id] = event.circ_id

    def identify(self, controller, port, proxy):
        with self.lock:
            ids = [key for key, source in self.sources.items() if source == port]
            if len(ids) != 1:
                return None
            circuit = self.successes.get(ids[0])
        if not circuit:
            return None
        circ = controller.get_circuit(circuit)
        if circ.status != CircStatus.BUILT or not circ.path:
            return None
        guard = circ.path[0][0]
        if not guard or not re.fullmatch("[0-9A-Fa-f]{40}", guard):
            return None
        guard = guard.upper()
        # A vanilla Bridge has an endpoint then fingerprint. A pluggable
        # transport prepends its name. Do not match arbitrary option text.
        socks_port = proxy[1]
        path = Path(f"/var/lib/multitor/{socks_port}/{socks_port}.torrc")
        with path.open(encoding="utf-8") as source:
            for line in source:
                fields = line.split("#", 1)[0].split()
                if len(fields) < 3 or fields[0].lower() != "bridge":
                    continue
                index = 2 if ":" in fields[1] else 3
                if len(fields) > index and fields[index].upper() == guard:
                    return hashlib.sha256(guard.encode("ascii")).hexdigest()
        return None


def readiness(proxy, controller):
    result = dict(ok=False, body_bytes=0, latency_ms=None, guard_sha256=None,
                  speed_bps=None, checked=0)
    observer = StreamObserver()
    try:
        controller.add_event_listener(observer, EventType.STREAM)
    except Exception:
        observer = None
    try:
        for url, expected in READINESS:
            code, size, seconds, port = request(proxy, url, 4096, 10)
            result["body_bytes"] += size
            if code == expected and seconds > 0:
                result.update(ok=True, latency_ms=max(1, round(1000 * seconds)))
                if observer is not None:
                    try:
                        result["guard_sha256"] = observer.identify(controller, port, proxy)
                    except Exception:
                        pass  # Attribution is optional. Never guess on errors.
                break
        result["checked"] = int(time.time())
        return result
    finally:
        if observer is not None:
            controller.remove_event_listener(observer)


def speed(proxy):
    code, size, seconds, _ = request(proxy, SAMPLE, SAMPLE_BYTES, 12)
    valid = code == 200 and size == SAMPLE_BYTES and seconds > 0
    return (round(size / seconds) if valid else None), size
