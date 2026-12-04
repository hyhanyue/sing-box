import http.client
import queue
import socket
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "subscription"))
from perimeter import FailureLimiter, PublicServer


class FailureLimiterTests(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.limiter = FailureLimiter(clock=lambda: self.now)

    def fill(self, scope, ip):
        for _ in range(12):
            self.limiter.record(scope, ip)

    def test_sliding_minute_and_retry_rounding(self):
        peer = "192.0.2.1"
        self.limiter.record("node", peer)
        self.now = 10.0
        for _ in range(11):
            self.assertEqual(self.limiter.retry_after("node", peer), 0)
            self.limiter.record("node", peer)
        self.assertEqual(self.limiter.retry_after("node", peer), 50)
        self.now = 59.75
        self.assertEqual(self.limiter.retry_after("node", peer), 1)
        self.now = 60.0
        self.assertEqual(self.limiter.retry_after("node", peer), 0)
        self.limiter.record("node", peer)
        self.assertEqual(self.limiter.retry_after("node", peer), 10)

    def test_failures_from_in_flight_requests_count_in_the_next_window(self):
        peer = "192.0.2.1"
        self.fill("register", peer)
        self.now = 15
        self.fill("register", peer)
        self.now = 60
        self.assertEqual(self.limiter.retry_after("register", peer), 15)
        self.now = 75
        self.assertEqual(self.limiter.retry_after("register", peer), 0)

    def test_ip_family_and_scope_isolation(self):
        self.fill("register", "192.0.2.1")
        self.assertEqual(self.limiter.retry_after("register", "::ffff:c000:0201"), 60)
        self.assertEqual(self.limiter.retry_after("register", "192.0.2.2"), 0)
        for scope in ("node", "subscription"):
            self.assertEqual(self.limiter.retry_after(scope, "192.0.2.1"), 0)
        for index in range(12):
            self.limiter.record("subscription", f"2001:db8:1:2::{index:x}")
        self.assertEqual(self.limiter.retry_after("subscription", "2001:0db8:1:2:abcd::1"), 60)
        self.assertEqual(self.limiter.retry_after("subscription", "2001:db8:1:3::1"), 0)
        self.assertEqual(self.limiter.retry_after("node", "2001:db8:1:2::1"), 0)

    def test_bounded_peers_expire_in_last_failure_order(self):
        self.limiter.MAX_PEERS_PER_SCOPE = 2
        first, second, third = "192.0.2.1", "192.0.2.2", "192.0.2.3"
        self.fill("node", second)
        self.fill("register", first)
        self.fill("register", second)
        self.now = 1
        self.limiter.record("register", first)
        self.limiter.record("register", third)
        self.assertEqual(self.limiter.retry_after("register", first), 59)
        self.assertEqual(self.limiter.retry_after("register", second), 0)
        self.assertEqual(self.limiter.retry_after("node", second), 59)
        self.assertEqual(len(self.limiter._peers["register"]), 2)
        self.now = 61
        self.assertEqual(self.limiter.retry_after("register", first), 0)
        self.assertFalse(self.limiter._peers["register"])

    def test_checks_and_invalid_input_do_not_create_buckets(self):
        self.assertEqual(self.limiter.retry_after("subscription", "192.0.2.1"), 0)
        with self.assertRaises(ValueError):
            self.limiter.record("subscription", "not-an-address")
        with self.assertRaises(ValueError):
            self.limiter.record("not-a-scope", "192.0.2.1")
        self.assertFalse(any(self.limiter._peers.values()))


class PublicServerTests(unittest.TestCase):
    def connection(self):
        client, request = socket.socketpair()
        self.addCleanup(client.close)
        self.addCleanup(request.close)
        client.settimeout(3)
        return client, request

    def test_concurrency_limit_rejection_and_recovery(self):
        entered = queue.Queue()
        release = threading.Event()

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                entered.put(threading.current_thread())
                release.wait(10)
                self.send_response_only(204)
                self.end_headers()

        with PublicServer(("127.0.0.1", 0), Handler, bind_and_activate=False) as server:
            self.assertIsInstance(server.failures, FailureLimiter)
            peer = ("127.0.0.1", 12345)

            def dispatch():
                client, request = self.connection()
                client.sendall(b"GET / HTTP/1.0\r\n\r\n")
                server.process_request(request, peer)
                return client

            # Starting a worker may fail before it can take ownership of its slot.
            with patch.object(threading.Thread, "start", side_effect=RuntimeError("thread unavailable")):
                with self.assertRaises(RuntimeError):
                    dispatch()

            workers = []
            try:
                for _ in range(32):
                    dispatch()
                    workers.append(entered.get(timeout=3))
                self.assertTrue(all(worker.daemon for worker in workers))
                with patch.object(threading.Thread, "start", side_effect=AssertionError("extra worker")):
                    for headers in (b"", b"GET / HTTP/1.0\r\n\r\n"):
                        with self.subTest(headers=headers):
                            client, request = self.connection()
                            client.sendall(headers)
                            server.process_request(request, peer)
                            with http.client.HTTPResponse(client) as response:
                                response.begin()
                                self.assertEqual(response.status, 503)
                                self.assertGreaterEqual(int(response.getheader("Retry-After")), 1)
                                self.assertEqual(response.getheader("Connection"), "close")
                                self.assertEqual(response.read(), b"")
                            self.assertEqual(client.recv(1), b"")
                            self.assertEqual(request.fileno(), -1)

                    gone, request = self.connection()
                    gone.close()
                    server.process_request(request, peer)
                    self.assertEqual(request.fileno(), -1)
            finally:
                release.set()
                for worker in workers:
                    worker.join(3)
            self.assertFalse(any(worker.is_alive() for worker in workers))
            with http.client.HTTPResponse(dispatch()) as response:
                response.begin()
                self.assertEqual(response.status, 204)
            entered.get(timeout=3).join(3)


if __name__ == "__main__":
    unittest.main()
