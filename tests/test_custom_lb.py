"""Offline regression fixtures. All networking stays on loopback or socketpairs."""
from collections import Counter
from concurrent.futures import Future
import hashlib
import os
from pathlib import Path
import socket
import socketserver
import sys
import threading
import time
import unittest
from unittest.mock import Mock, patch, mock_open

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
import custom_lb as lb
import probes
import reload_idle


class EchoBackend(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            if lb._recv_exact(self.request, 3) != b"\x05\x01\x00":
                return
            self.request.sendall(b"\x05\x00")
            lb._recv_exact(self.request, 10)
            self.request.sendall(lb._error(self.server.reply))
            if self.server.reply:
                return
            while data := self.request.recv(1024):
                self.request.sendall(data)
            self.request.sendall(b"after eof")
        except (OSError, EOFError):
            pass


class SyncPool:
    def submit(self, fn, *args):
        job = Future()
        try:
            job.set_result(fn(*args))
        except Exception as exc:
            job.set_exception(exc)
        return job


def sample(ok=True, latency=1):
    return dict(ok=ok, body_bytes=100, latency_ms=latency, guard_sha256=None,
                speed_bps=None, checked=123)


class BalancerTests(unittest.TestCase):
    def setUp(self):
        self.proxies = [("127.0.0.1", 9000 + i) for i in range(44)]
        self.p, self.q = self.proxies[:2]
        state = patch.multiple(
            lb, _target_proxies=self.proxies.copy(), TOP_N_PROXIES=4, CHECK_MODE=0,
            _healthy_sorted_proxies=[], _in_use=Counter(), _round_robin_index=0,
            bootstrapped_controllers={}, packet_stats_per_proxy={},
            _invalidated_during_check=set(), _stopping=threading.Event(),
            _wake=threading.Event(), _write_health=Mock(),
        )
        state.start()
        self.addCleanup(state.stop)

    def backend(self, reply=0):
        backend = socketserver.ThreadingTCPServer(("127.0.0.1", 0), EchoBackend)
        backend.reply = reply
        backend.daemon_threads = True
        listener = threading.Thread(target=backend.serve_forever, args=(0.01,))
        listener.start()
        self.addCleanup(backend.server_close)
        self.addCleanup(listener.join, 2)
        self.addCleanup(backend.shutdown)
        return backend.server_address

    def open_client(self):
        client, server = socket.socketpair()
        client.settimeout(3)
        worker = threading.Thread(target=lb.handle_client_connection, args=(server, "fixture"))
        worker.start()
        self.addCleanup(worker.join, 3)
        self.addCleanup(client.close)
        client.sendall(b"\x05\x01\x00")
        self.assertEqual(lb._recv_exact(client, 2), b"\x05\x00")
        client.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x50")
        return client, lb._recv_exact(client, 10)[1], worker

    def test_top_four_rotate_and_all_healthy_fallbacks_stay_warm(self):
        ranked = self.proxies[::-1]
        lb._publish_ranking({p: score for score, p in enumerate(ranked)})
        for first in ranked[:4] * 2:
            candidates = lb.get_candidate_proxies()
            self.assertEqual(candidates[0], first)
            self.assertCountEqual(candidates[:4], ranked[:4])
            self.assertEqual(candidates[4:], ranked[4:])

    def test_partial_outage_empty_pool_and_recovery(self):
        lb._publish_ranking({self.p: 2, self.q: float("inf"), self.proxies[3]: float("nan")})
        self.assertEqual(lb.get_candidate_proxies(), [self.p])
        lb._publish_ranking({})
        self.assertEqual(lb.get_candidate_proxies(), [])
        self.assertEqual(self.open_client()[1], 1)
        lb._publish_ranking({self.q: 2})
        self.assertEqual(lb.get_candidate_proxies(), [self.q])

    def test_one_bad_site_then_success_via_selected_proxy_bounded(self):
        first = (0, "503 25 0.12 3210")
        second = (0, "200 321 1.5 3211")
        env = dict(https_proxy="http://unused.invalid", NO_PROXY="*")
        controller = Mock()
        with (patch.dict(os.environ, env), patch.object(probes, "_curl",
                                                       side_effect=[first, second]) as run):
            result = probes.readiness(self.p, controller)
        self.assertEqual(result["body_bytes"], 346)
        self.assertEqual(result["latency_ms"], 1500)
        self.assertTrue(result["ok"])
        self.assertIsNone(result["guard_sha256"])
        controller.remove_event_listener.assert_called_once()
        for args, kwargs in run.call_args_list:
            command = args[0]
            self.assertEqual(command[command.index("--proxy")+1], "socks5h://127.0.0.1:9000")
            self.assertEqual(command[command.index("--noproxy")+1], "")
            self.assertEqual(command[command.index("--max-filesize")+1], "4096")
            self.assertLessEqual(args[1], 11)
        self.assertNotEqual(run.call_args_list[0].args[0][-1], run.call_args_list[1].args[0][-1])

    def test_stream_attribution_requires_exact_match(self):
        observer = probes.StreamObserver()
        controller = Mock()
        guard = "AB" * 20
        circ = controller.get_circuit.return_value
        circ.path = [(guard, "fixture")]
        circ.status = probes.CircStatus.BUILT
        event = Mock(id="1", source_address="127.0.0.1", source_port=3210,
                     status=probes.StreamStatus.NEW)
        observer(event)
        self.assertIsNone(observer.identify(controller, 3210, self.p))
        observer(Mock(id="1", source_address=None, status=probes.StreamStatus.SUCCEEDED, circ_id="7"))
        self.assertIsNone(observer.identify(controller, 3211, self.p))
        data = f"Bridge obfs4 127.0.0.1:1234 {guard.lower()}\n"
        with patch.object(Path, "open", mock_open(read_data=data)):
            self.assertEqual(observer.identify(controller, 3210, self.p),
                             hashlib.sha256(guard.encode()).hexdigest())
            observer(Mock(id="2", source_address="127.0.0.1", source_port=3210,
                          status=probes.StreamStatus.SUCCEEDED, circ_id="7"))
            self.assertIsNone(observer.identify(controller, 3210, self.p))

    def test_long_outage_without_first_success_and_recovery(self):
        ctrl = Mock()
        ctrl.get_info.return_value = "NOTICE BOOTSTRAP PROGRESS=1 TAG=conn"
        lb.bootstrapped_controllers[self.p] = ctrl
        mon = lb.Monitor([self.p])
        pool = SyncPool()
        with patch.object(probes, "readiness", return_value=sample()) as probe:
            for second in range(0, 2400):
                mon.tick(pool, mon.started + second)
            probe.assert_not_called()
            ctrl.signal.assert_not_called()
            self.assertLess(ctrl.get_info.call_count, 220)
            ctrl.get_info.return_value = "NOTICE BOOTSTRAP PROGRESS=100 TAG=done"
            for second in range(2400, 2465):
                mon.tick(pool, mon.started + second)
            self.assertEqual(lb.get_candidate_proxies(), [self.p])
            probe.assert_called_once()
            self.assertEqual(mon.body_bytes, 100)
            ctrl.close.assert_not_called()

    def test_rejected_auth_closes_socket_before_stem_workers(self):
        with (patch.object(lb, "LocalControlPort") as sock,
              patch.object(lb.stem.connection, "authenticate_safecookie", side_effect=OSError),
              patch.object(lb, "BoundedController") as wrap):
            for _ in range(40):
                self.assertRaises(OSError, lb._connect_controller, self.p)
            self.assertEqual(sock.return_value.close.call_count, 40)
            wrap.assert_not_called()

    def test_lost_controller_reconnects_and_drops_stale_listener(self):
        old, new = Mock(), Mock()
        old.is_alive.return_value = False
        new.get_info.return_value = "PROGRESS=100"
        lb.bootstrapped_controllers[self.p] = old
        mon = lb.Monitor([self.p])
        with (patch.object(lb, "_connect_controller", return_value=new) as connect,
              patch.object(probes, "readiness", return_value=sample())):
            for i in range(5):
                mon.tick(SyncPool(), mon.started + i)
            connect.assert_called_once()
            old.close.assert_called_once()
            lb._controller_event(self.p, old, Mock(status="DOWN"))
            self.assertEqual(lb.get_candidate_proxies(), [self.p])

    def test_first_ready_beats_slow_and_down_race(self):
        mon = lb.Monitor([self.p, self.q])
        for p in mon.targets:
            lb.bootstrapped_controllers[p] = Mock()
            mon.ready.add(p)
        slow, fast = Future(), Future()
        mon.tick(Mock(submit=Mock(side_effect=[slow, fast])), mon.started)
        fast.set_result(sample())
        mon.tick(SyncPool(), mon.started + 1)
        self.assertEqual(lb.get_candidate_proxies(), [self.q])
        lb.trigger_reactive_removal(self.p, "down")
        slow.set_result(sample())
        mon.tick(SyncPool(), mon.started + 2)
        self.assertEqual(lb.get_candidate_proxies(), [self.q])
        self.assertGreaterEqual(mon.due[self.p], mon.started + lb.MIN_RECHECK_INTERVAL)

    def test_reactive_events_are_coalesced_without_reloads(self):
        ctrl = Mock()
        ctrl.get_info.return_value = "PROGRESS=100"
        lb.bootstrapped_controllers[self.p] = ctrl
        mon = lb.Monitor([self.p])
        with patch.object(probes, "readiness", return_value=sample()) as probe:
            for i in range(4):
                mon.tick(SyncPool(), mon.started + i)
            for i in range(4, 60):
                lb.trigger_reactive_removal(self.p, "down")
                mon.tick(SyncPool(), mon.started + i)
            probe.assert_called_once()
            self.assertFalse(lb.get_candidate_proxies())
            for i in range(60, 66):
                mon.tick(SyncPool(), mon.started + i)
            self.assertEqual(probe.call_count, 2)
            self.assertEqual(lb.get_candidate_proxies(), [self.p])
            ctrl.signal.assert_not_called()

    def test_speed_failure_does_not_withdraw_healthy_proxy(self):
        lb.CHECK_MODE = 1
        ctrl = Mock()
        ctrl.get_info.return_value = "PROGRESS=100"
        lb.bootstrapped_controllers[self.p] = ctrl
        mon = lb.Monitor([self.p])
        with (patch.object(probes, "readiness", return_value=sample()),
              patch.object(probes, "speed", return_value=(None, 77)) as rank):
            for i in range(39):
                mon.tick(SyncPool(), mon.started + i)
            self.assertEqual(lb.get_candidate_proxies(), [self.p])
            rank.assert_called_once()
            self.assertEqual(mon.body_bytes, 177)

    def test_live_streams_survive_reranking_and_drain_before_reload(self):
        good = self.backend()
        with socket.socket() as refusing:
            refusing.bind(("127.0.0.1", 0))
            dead = refusing.getsockname()
            lb.TOP_N_PROXIES = 1
            lb._publish_ranking({dead: 1, good: 2})
            lb.bootstrapped_controllers[good] = Mock()
            mon = lb.Monitor([good])
            self.assertEqual(mon.reload(good[1], ""), 4)
            clients = [self.open_client() for _ in range(4)]
            self.assertEqual([status for _, status, _ in clients], [0] * 4)
            self.assertEqual(lb._in_use, {good: 4})
            lb._publish_ranking({})
            self.assertEqual(mon.reload(good[1], ""), 4)
            self.assertEqual(self.open_client()[1], 1)
            for client, _, worker in clients:
                client.sendall(b"still open")
                self.assertEqual(lb._recv_exact(client, 10), b"still open")
                client.shutdown(socket.SHUT_WR)
                self.assertEqual(lb._recv_exact(client, 9), b"after eof")
                client.close()
                worker.join(2)
                self.assertFalse(worker.is_alive())
            self.assertFalse(lb._in_use)
            self.assertEqual(lb.packet_stats_per_proxy[good], {"Successful": 4})
            with patch.object(reload_idle, "reload_template", return_value=0):
                self.assertEqual(mon.reload(good[1], "new.cfg"), 0)

    def test_destination_failure_is_not_backend_failure(self):
        refusal = self.backend(5)
        lb._publish_ranking({refusal: 1})
        self.assertEqual(self.open_client()[1], 5)
        self.assertEqual(lb.get_candidate_proxies(), [refusal])
        self.assertFalse(lb.packet_stats_per_proxy)

    def test_idle_and_client_errors_never_count_as_success(self):
        good = self.backend()
        lb._publish_ranking({good: 1})
        with patch.object(lb, "IDLE_TIMEOUT", 0.04):
            client, _, thread = self.open_client()
            thread.join(1)
            self.assertFalse(thread.is_alive())
            self.assertEqual(client.recv(1), b"")
        with patch.object(lb, "relay_data", return_value="client_error"):
            _, _, thread = self.open_client()
            thread.join(1)
        self.assertFalse(lb.packet_stats_per_proxy)
        self.assertEqual(lb.get_candidate_proxies(), [good])

    def test_relay_failure_is_not_success(self):
        good = self.backend()
        lb._publish_ranking({good: 1})
        with patch.object(lb, "relay_data", return_value="backend_error"):
            _, _, thread = self.open_client()
            thread.join(1)
        self.assertEqual(lb.packet_stats_per_proxy[good], {"Failed": 1})
        self.assertEqual(lb.get_candidate_proxies(), [good])

    def test_backpressure_keeps_reverse_direction_open(self):
        reader, front = socket.socketpair()
        back, remote = socket.socketpair()
        with reader, front, back, remote:
            reader.settimeout(2)
            remote.settimeout(2)
            back.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            data = bytes(512 * 1024)
            relay = threading.Thread(target=lb.relay_data, args=(front, back))
            writer = threading.Thread(target=reader.sendall, args=(data,))
            relay.start()
            writer.start()
            time.sleep(0.03)
            self.assertTrue(writer.is_alive())
            remote.sendall(b"control")
            self.assertEqual(lb._recv_exact(reader, 7), b"control")
            self.assertEqual(lb._recv_exact(remote, len(data)), data)
            writer.join(1)
            remote.shutdown(socket.SHUT_WR)
            reader.shutdown(socket.SHUT_WR)
            relay.join(1)
            self.assertFalse(relay.is_alive())

    def test_total_deadline_includes_retries(self):
        attempts = []
        def stall(sock, proxy, request, deadline):
            attempts.append(deadline)
            time.sleep(0.025)
            raise TimeoutError
        lb._publish_ranking(dict.fromkeys(self.proxies, 1))
        with (patch.object(lb, "_handshake", side_effect=stall),
              patch.object(lb, "CONNECT_TIMEOUT", 0.075)):
            with self.assertRaises(EOFError):
                self.open_client()
        self.assertGreater(len(attempts), 1)
        self.assertLessEqual(len(attempts), 3)
        self.assertEqual(len(set(attempts)), 1)
        self.assertFalse(lb._in_use)

    def test_descriptor_budget_and_slow_client_burst(self):
        with patch.object(lb.resource, "getrlimit", return_value=(58, 58)):
            self.assertEqual(lb.worker_limit(2), 2)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            endpoint = reservation.getsockname()
        with patch.object(lb, "MAX_CONCURRENT_CLIENTS", 2):
            server = threading.Thread(target=lb.start_server, args=endpoint)
            server.start()
            try:
                deadline = time.monotonic() + 2
                while True:
                    try:
                        first = socket.create_connection(endpoint, 1)
                        break
                    except ConnectionRefusedError:
                        if time.monotonic() > deadline:
                            raise
                with first, socket.create_connection(endpoint, 1):
                    for _ in range(8):
                        with socket.create_connection(endpoint, 1) as excess:
                            self.assertEqual(excess.recv(1), b"")
            finally:
                lb._stopping.set()
                server.join(3)
            self.assertFalse(server.is_alive())


if __name__ == "__main__":
    unittest.main()
