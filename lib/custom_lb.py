"""Bounded, health-gated SOCKS5 listener for MultiTor."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from functools import partial
import hashlib
import json
import logging
import math
import os
from pathlib import Path
import resource
import select
import signal
import socket
import sys
import tempfile
import threading
import time

import stem
import stem.connection
import stem.control
import stem.socket
from stem.control import EventType

import probes
import reload_idle


logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
# Stem exception messages can include complete control event payloads.
logging.getLogger("stem").disabled = True


def setting(name, default, minimum, maximum):
    value = int(os.getenv(name, default))
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} outside {minimum}..{maximum}")
    return value


TOP_N_PROXIES = 4
CHECK_MODE = 0
STARTUP_COOLDOWN = 1800
MIN_RECHECK_INTERVAL = 60
HEALTH_INTERVAL = setting("LB_HEALTH_INTERVAL", 1800, 60, 86400)
RANKING_INTERVAL = 12 * 3600
MAX_CONCURRENT_CLIENTS = setting("LB_MAX_CLIENTS", 96, 1, 512)
BACKLOG = setting("LB_BACKLOG", 64, 1, 512)
CONNECT_TIMEOUT = setting("LB_CONNECT_TIMEOUT", 25, 1, 180)
IDLE_TIMEOUT = setting("LB_IDLE_TIMEOUT", 900, 1, 86400)
_target_proxies = []
_shared_state_lock = threading.Lock()
_healthy_sorted_proxies = []
_round_robin_index = 0
_in_use = Counter()
_invalidated_during_check = set()
_stopping = threading.Event()
_wake = threading.Event()
bootstrapped_controllers = {}
verified_guards = {}
packet_stats_per_proxy = {}
HEALTH_PATH = Path("/run/multitor-health.json")


def _publish_ranking(scores):
    """Only a completed successful probe may readmit a withdrawn backend."""
    global _healthy_sorted_proxies, _round_robin_index
    with _shared_state_lock:
        healthy = [p for p in sorted(scores, key=scores.get)
                   if p not in _invalidated_during_check and math.isfinite(scores[p])]
        if healthy[:TOP_N_PROXIES] != _healthy_sorted_proxies[:TOP_N_PROXIES]:
            _round_robin_index = 0
        _healthy_sorted_proxies = healthy


def trigger_reactive_removal(proxy, reason):
    with _shared_state_lock:
        _invalidated_during_check.add(proxy)
        if proxy in _healthy_sorted_proxies:
            _healthy_sorted_proxies.remove(proxy)
            logging.warning("Withdrew backend port %d (%s)", proxy[1], reason)
    _wake.set()


def _record_proxy_result(proxy, success, *, confirmed=True):
    with _shared_state_lock:
        stats = packet_stats_per_proxy.setdefault(proxy, Counter())
        stats["Successful" if success else "Failed"] += 1
    if not success and confirmed:
        trigger_reactive_removal(proxy, "backend failed")


def _controller_event(proxy, controller, event):
    if bootstrapped_controllers.get(proxy) is not controller:
        return
    if getattr(event, "action", None) == "BOOTSTRAP":
        if event.arguments.get("PROGRESS") == "100":
            _wake.set()
            return
        trigger_reactive_removal(proxy, "bootstrap restarted")
    elif getattr(event, "endpoint_fingerprint", None):
        fingerprint = hashlib.sha256(event.endpoint_fingerprint.upper().encode("ascii")).hexdigest()
        if event.status in ("DOWN", "BAD") and verified_guards.get(proxy) == fingerprint:
            trigger_reactive_removal(proxy, "verified guard unavailable")
    elif getattr(event, "status", None) == "DOWN":
        trigger_reactive_removal(proxy, "network down")


class LocalControlPort(stem.socket.ControlPort):
    def _make_socket(self):
        return socket.create_connection((self.address, self.port), timeout=3)


class BoundedController(stem.control.Controller):
    # Stem blocks awaiting a reply with an otherwise unbounded Queue.get().
    # Limit the lifetime of each active request, not the idle event listener.
    def msg(self, message):
        sock = self.get_socket()._socket

        def abort():
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except (AttributeError, OSError):
                pass

        timer = threading.Timer(5, abort)
        timer.daemon = True
        timer.start()
        try:
            return super().msg(message)
        finally:
            timer.cancel()


def _connect_controller(proxy, control_port=None):
    host, port = proxy
    control = LocalControlPort(host, control_port or port + 900)
    cookie = reload_idle.config_path(port).parent / "control_auth_cookie"
    try:
        # No arbitrary remote cookie paths, plaintext secrets or orphaned Stem
        # event threads after failed authentication.
        if cookie.is_symlink():
            raise ValueError
        stem.connection.authenticate_safecookie(control, str(cookie))
        control._socket.settimeout(None)
        controller = BoundedController(control, is_authenticated=True)
        try:
            controller.add_event_listener(partial(_controller_event, proxy, controller),
                                          EventType.STATUS_CLIENT, EventType.NETWORK_LIVENESS,
                                          EventType.GUARD)
            return controller
        except BaseException:
            controller.close()
            raise
    except BaseException:
        control.close()
        raise


def _bootstrap(proxy):
    controller = bootstrapped_controllers.get(proxy)
    if controller is None:
        controller = _connect_controller(proxy)
        bootstrapped_controllers[proxy] = controller
    return "PROGRESS=100" in controller.get_info("status/bootstrap-phase").split()


def _disconnect(proxy):
    controller = bootstrapped_controllers.pop(proxy, None)
    if controller is not None:
        try:
            controller.close()
        except Exception:
            logging.warning("Control socket cleanup failed on port %d", proxy[1])


def _write_health(report):
    with tempfile.NamedTemporaryFile("w", dir=HEALTH_PATH.parent, delete=False) as tmp:
        try:
            json.dump(report, tmp)
            tmp.flush()
            os.replace(tmp.name, HEALTH_PATH)
        except BaseException:
            os.unlink(tmp.name)
            raise


class Monitor:
    """One scheduler owns the scores. Each endpoint has at most one job."""
    LIMITS = {"bootstrap": 2, "check": 3, "speed": 1}

    def __init__(self, targets):
        self.targets = targets
        self.started = time.monotonic()
        self.due = dict.fromkeys(targets, self.started)
        self.ready = set()
        self.failures = Counter()
        self.last_check = {}
        self.speed_due = {}
        self.scores = {}
        self.probes = {}
        self.body_bytes = 0
        self.busy = set()
        self.jobs = {}
        self.dirty = True
        self.last_write = -math.inf
        self.changed_templates = set()

    def reload(self, port, name):
        proxy = ("127.0.0.1", port)
        with _shared_state_lock:
            controller = bootstrapped_controllers.get(proxy)
            if proxy not in self.targets or not controller:
                return 1
            if (proxy in self.busy or _in_use[proxy] or
                    proxy in _healthy_sorted_proxies or _stopping.is_set()):
                return 4
            self.busy.add(proxy)
        try:
            result = reload_idle.reload_template(port, controller, name)
            if result == 0:
                with _shared_state_lock:
                    self.changed_templates.add(proxy)
            return result
        finally:
            with _shared_state_lock:
                self.busy.remove(proxy)
            _wake.set()

    def retry(self, proxy, now):
        self.failures[proxy] += 1
        growth = 2 ** min(self.failures[proxy] - 1, 8)
        if proxy in self.ready:
            delay = min(300, MIN_RECHECK_INTERVAL * growth)
        elif now < self.started + STARTUP_COOLDOWN:
            delay = min(10, growth)
        else:
            delay = 60
        self.due[proxy] = now + delay

    def forget(self, proxy, now):
        self.ready.discard(proxy)
        self.scores.pop(proxy, None)
        self.speed_due.pop(proxy, None)
        self.probes.pop(proxy, None)
        verified_guards.pop(proxy, None)
        self.due[proxy] = now
        self.failures[proxy] = 0
        self.dirty = True
        _publish_ranking(self.scores)

    def complete(self, proxy, kind, future, now):
        try:
            result = future.result()
        except Exception:
            failures = self.failures[proxy]
            self.forget(proxy, now)
            self.failures[proxy] = failures
            _disconnect(proxy)
            self.retry(proxy, now)
            return
        if not bootstrapped_controllers[proxy].is_alive():
            self.forget(proxy, now)
            _disconnect(proxy)
            self.retry(proxy, now)
            return
        if kind == "bootstrap":
            if result:
                self.ready.add(proxy)
                self.failures[proxy] = 0
                self.due[proxy] = now
                self.dirty = True
            else:
                self.retry(proxy, now)
            return

        self.dirty = True
        if kind == "speed":
            rate, size = result
            self.body_bytes += size
            self.speed_due[proxy] = now + RANKING_INTERVAL
            # A blocked speed site cannot withdraw a healthy backend.
            if proxy in self.scores:
                self.probes[proxy]["speed_bps"] = rate
                self.scores[proxy] = 1 / rate if rate else self.probes[proxy]["latency_ms"]
        else:
            self.body_bytes += result["body_bytes"]
            self.last_check[proxy] = now
            with _shared_state_lock:
                if proxy in _invalidated_during_check:
                    result.update(ok=False, guard_sha256=None)
            try:
                result["template"] = reload_idle.template_name(proxy[1])
            except (OSError, ValueError):
                result["template"] = None
            verified_guards[proxy] = result.get("guard_sha256")
            previous = self.probes.get(proxy, {})
            self.probes[proxy] = result
            if result["ok"]:
                self.failures[proxy] = 0
                self.due[proxy] = now + HEALTH_INTERVAL
                self.scores[proxy] = result["latency_ms"]
                if CHECK_MODE:
                    self.speed_due.setdefault(proxy, now + 30)
                    rate = previous.get("speed_bps")
                    if rate and self.speed_due[proxy] > now:
                        result["speed_bps"] = rate
                        self.scores[proxy] = 1 / rate
            else:
                self.scores.pop(proxy, None)
                self.retry(proxy, now)
        _publish_ranking(self.scores)

    def submit(self, pool, proxy, kind):
        with _shared_state_lock:
            if proxy in self.busy or proxy in self.changed_templates:
                return False
            self.busy.add(proxy)
            if kind == "check":
                # Exclude a previously withdrawn score from any concurrent
                # publication before allowing a fresh probe to admit it.
                if proxy in _invalidated_during_check:
                    self.scores.pop(proxy, None)
                _invalidated_during_check.discard(proxy)
        if kind == "check":
            job = pool.submit(probes.readiness, proxy, bootstrapped_controllers[proxy])
        elif kind == "speed":
            job = pool.submit(probes.speed, proxy)
        else:
            job = pool.submit(_bootstrap, proxy)
        self.jobs[proxy] = kind, job
        job.add_done_callback(lambda _: _wake.set())
        return True

    def tick(self, pool, now):
        for proxy, (kind, job) in list(self.jobs.items()):
            if job.done():
                self.complete(proxy, kind, job, now)
                del self.jobs[proxy]
                with _shared_state_lock:
                    self.busy.remove(proxy)
        with _shared_state_lock:
            changed, self.changed_templates = self.changed_templates, set()
            withdrawn = _invalidated_during_check.copy()
            busy = self.busy.copy()
        for proxy in changed:
            self.forget(proxy, now)
        for proxy in self.targets:
            if proxy in busy:
                continue
            controller = bootstrapped_controllers.get(proxy)
            if controller is not None and not controller.is_alive():
                with _shared_state_lock:
                    if proxy in self.busy:
                        continue
                    self.busy.add(proxy)
                try:
                    self.forget(proxy, now)
                    _disconnect(proxy)
                finally:
                    with _shared_state_lock:
                        self.busy.remove(proxy)
            if proxy in withdrawn and proxy in self.scores:
                self.forget(proxy, now)
                self.due[proxy] = max(now, self.last_check[proxy] + MIN_RECHECK_INTERVAL)
        active = Counter(kind for kind, _ in self.jobs.values())
        for proxy in sorted(self.targets, key=self.due.get):
            if self.due[proxy] <= now:
                kind = "check" if proxy in self.ready else "bootstrap"
            elif self.speed_due.get(proxy, math.inf) <= now and proxy in self.scores:
                kind = "speed"
            else:
                continue
            if active[kind] < self.LIMITS[kind] and self.submit(pool, proxy, kind):
                active[kind] += 1
        if self.dirty or now >= self.last_write + 60:
            self.snapshot()
            self.last_write = now
            self.dirty = False

    def snapshot(self):
        with _shared_state_lock:
            healthy = [p[1] for p in _healthy_sorted_proxies]
            used = [p[1] for p in _in_use]
        try:
            _write_health({
                "updated": int(time.time()), "body_bytes": self.body_bytes,
                "bootstrapped_ports": sorted(p[1] for p in self.ready),
                "healthy_ports": healthy, "in_use_ports": used,
                "probes": {p[1]: data for p, data in self.probes.items()},
            })
        except OSError:
            logging.warning("Health snapshot unavailable")

    def run(self):
        reload_idle.start(self.reload, _stopping)
        try:
            with ThreadPoolExecutor(max_workers=sum(self.LIMITS.values())) as pool:
                while not _stopping.is_set():
                    _wake.clear()
                    self.tick(pool, time.monotonic())
                    _wake.wait(1 if self.jobs else min(5, max(0.1, min(self.due.values()) - time.monotonic())))
        finally:
            for proxy in list(bootstrapped_controllers):
                _disconnect(proxy)


def get_candidate_proxies():
    """Rotate the first choice among the best N, then try healthy fallbacks."""
    global _round_robin_index
    with _shared_state_lock:
        pool = _healthy_sorted_proxies
        n = min(TOP_N_PROXIES, len(pool))
        if not n:
            return []
        idx = _round_robin_index % n
        _round_robin_index = (idx + 1) % n
        return pool[idx:n] + pool[:idx] + pool[n:]


def _release_proxy(proxy):
    with _shared_state_lock:
        _in_use[proxy] -= 1
        if not _in_use[proxy]:
            del _in_use[proxy]


def _budget(sock, deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    sock.settimeout(left)


def _recv_exact(sock, size, deadline=None):
    data = bytearray()
    while len(data) < size:
        if deadline is not None:
            _budget(sock, deadline)
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return bytes(data)


def _send(sock, data, deadline):
    _budget(sock, deadline)
    sock.sendall(data)


def _address(sock, atyp, deadline):
    if atyp == 3:
        length = _recv_exact(sock, 1, deadline)
        if length[0]:
            return length + _recv_exact(sock, length[0] + 2, deadline)
    if atyp in (1, 4):
        return _recv_exact(sock, 6 if atyp == 1 else 18, deadline)
    raise ValueError


def _error(code):
    return bytes([5, code, 0, 1]) + bytes(6)


def _client_request(client, deadline):
    version, count = _recv_exact(client, 2, deadline)
    if version != 5 or 0 not in _recv_exact(client, count, deadline):
        _send(client, b"\x05\xff", deadline)
        return None
    _send(client, b"\x05\x00", deadline)
    header = _recv_exact(client, 4, deadline)
    if header[:3] != b"\x05\x01\x00":
        _send(client, _error(7), deadline)
        return None
    try:
        return header + _address(client, header[3], deadline)
    except ValueError:
        _send(client, _error(8), deadline)
        return None


def _handshake(sock, proxy, request, deadline):
    _budget(sock, deadline)
    sock.connect(proxy)
    _send(sock, b"\x05\x01\x00", deadline)
    if _recv_exact(sock, 2, deadline) != b"\x05\x00":
        raise ValueError
    _send(sock, request, deadline)
    header = _recv_exact(sock, 4, deadline)
    if header[0] != 5 or header[2] != 0:
        raise ValueError
    if header[1]:
        return _error(header[1])
    return header + _address(sock, header[3], deadline)


def handle_client_connection(client_socket, client_address=None):
    # One budget for negotiation and all attempts. No client, URL or destination
    # is logged. Preserve domain bytes so DNS resolution stays on Tor.
    deadline = time.monotonic() + CONNECT_TIMEOUT
    with client_socket:
        try:
            request = _client_request(client_socket, min(deadline, time.monotonic() + 8))
            if not request:
                return
            reply = _error(1)
            candidates = get_candidate_proxies()
            for i, proxy in enumerate(candidates):
                now = time.monotonic()
                if now >= deadline:
                    break
                attempt = deadline if i == len(candidates) - 1 else min(now + 12, deadline)
                with _shared_state_lock:
                    if proxy not in _healthy_sorted_proxies:
                        continue
                    _in_use[proxy] += 1
                try:
                    with socket.socket() as upstream:
                        try:
                            reply = _handshake(upstream, proxy, request, attempt)
                        except TimeoutError:
                            # A slow destination does not establish backend failure.
                            reply = _error(6)
                            continue
                        except (OSError, EOFError, ValueError):
                            _record_proxy_result(proxy, False)
                            reply = _error(1)
                            continue
                        if reply[1]:
                            # A destination rejection is a valid SOCKS reply.
                            # Try another healthy exit without demoting this one.
                            continue
                        _send(client_socket, reply, deadline)
                        outcome = relay_data(client_socket, upstream)
                        if outcome == "complete":
                            _record_proxy_result(proxy, True)
                        elif outcome == "backend_error":
                            # A reset after CONNECT can come from the remote
                            # application. Record it, without withdrawing Tor.
                            _record_proxy_result(proxy, False, confirmed=False)
                        return
                finally:
                    _release_proxy(proxy)
            _send(client_socket, reply, deadline)
        except (OSError, EOFError):
            return


def relay_data(client, upstream):
    """Full duplex with 64 KiB per direction, backpressure and half-close."""
    sockets = (client, upstream)
    buffers = [bytearray(), bytearray()]
    eof = [False, False]
    sent_eof = [False, False]
    for sock in sockets:
        sock.setblocking(False)
    last = time.monotonic()
    poll = select.poll()
    masks = [0, 0]
    client_fd = client.fileno()
    while True:
        for i, sock in enumerate(sockets):
            other = 1 - i
            if eof[other] and not buffers[i] and not sent_eof[i]:
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    return "client_error" if i == 0 else "backend_error"
                sent_eof[i] = True
            mask = 0
            if not eof[i] and len(buffers[other]) < 65536:
                mask |= select.POLLIN
            if buffers[i]:
                mask |= select.POLLOUT
            if masks[i] != mask:
                if mask:
                    poll.register(sock, mask)
                elif masks[i]:
                    poll.unregister(sock)
                masks[i] = mask
        if all(sent_eof):
            return "complete"
        left = last + IDLE_TIMEOUT - time.monotonic()
        if left <= 0:
            return "idle"
        for fd, events in poll.poll(math.ceil(left * 1000)):
            i = int(fd != client_fd)
            try:
                if events & (select.POLLIN | select.POLLERR | select.POLLHUP) and masks[i] & select.POLLIN:
                    target = buffers[1 - i]
                    data = sockets[i].recv(65536 - len(target))
                    if data:
                        # Fast path for small exchanges. Buffer only the
                        # part a temporarily slow receiver cannot accept.
                        if not target:
                            try:
                                sent = sockets[1 - i].send(data)
                            except BlockingIOError:
                                sent = 0
                            except OSError:
                                return "backend_error" if i == 0 else "client_error"
                            data = data[sent:]
                        target.extend(data)
                    else:
                        eof[i] = True
                if events & (select.POLLOUT | select.POLLERR | select.POLLHUP) and buffers[i]:
                    n = sockets[i].send(buffers[i])
                    if not n:
                        raise BrokenPipeError
                    del buffers[i][:n]
                last = time.monotonic()
            except BlockingIOError:
                continue
            except OSError:
                return "client_error" if i == 0 else "backend_error"


def worker_limit(backends):
    soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft == resource.RLIM_INFINITY:
        return MAX_CONCURRENT_CLIENTS
    # Two sockets and one spare descriptor per worker. Reserve room for
    # Stem, curl subprocess pipes, the listener and diagnostic files.
    available = (soft - 48 - backends * 2) // 3
    if available < 1:
        raise RuntimeError("File descriptor limit too low")
    return min(MAX_CONCURRENT_CLIENTS, available)


def start_server(host, port, ready_file=None):
    limit = worker_limit(len(_target_proxies))
    slots = threading.BoundedSemaphore(limit)

    def worker(client):
        try:
            handle_client_connection(client)
        finally:
            slots.release()

    with socket.create_server((host, port), backlog=BACKLOG) as listener:
        logging.info("SOCKS listener ready, worker cap %d, backlog %d", limit, BACKLOG)
        if ready_file:
            with open(ready_file, "x") as marker:
                marker.write(str(os.getpid()))
        listener.settimeout(1)
        while not _stopping.is_set():
            try:
                client, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                _stopping.wait(0.1)
                continue
            if not slots.acquire(blocking=False):
                client.close()
                continue
            try:
                threading.Thread(target=worker, args=(client,), daemon=True).start()
            except RuntimeError:
                client.close()
                slots.release()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen-host", required=True)
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--tor-proxies", required=True)
    parser.add_argument("--top-n-proxies", type=int, required=True)
    parser.add_argument("--check-mode", type=int, required=True, choices=[0, 1])
    parser.add_argument("--ready-file", choices=["/run/multitor-ready"])
    args = parser.parse_args()
    for item in args.tor_proxies.split(","):
        host, _, port = item.partition(":")
        if host != "127.0.0.1" or not port.isdigit() or not 1024 <= int(port) <= 64635:
            parser.error("Expected loopback Tor SOCKS ports between 1024 and 64635")
        _target_proxies.append((host, int(port)))
    if len(set(_target_proxies)) != len(_target_proxies) or args.top_n_proxies < 1:
        parser.error("Require unique proxies and positive top N")
    TOP_N_PROXIES = min(args.top_n_proxies, len(_target_proxies))
    CHECK_MODE = args.check_mode
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    monitor = Monitor(_target_proxies)
    thread = threading.Thread(target=monitor.run, daemon=True)
    thread.start()
    try:
        start_server(args.listen_host, args.listen_port, args.ready_file)
    finally:
        _stopping.set()
        probes.stopping.set()
        _wake.set()
        thread.join(timeout=5)
