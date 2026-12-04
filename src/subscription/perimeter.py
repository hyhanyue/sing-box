"""Bound concurrent HTTP work and count authentication failures by peer address."""

import ipaddress
import math
import threading
import time
from collections import OrderedDict, deque
from http.server import ThreadingHTTPServer


def _peer_key(peer_ip):
    address = ipaddress.ip_address(peer_ip)
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is None:
            return address.packed[:8]  # One bucket per IPv6 /64.
        address = address.ipv4_mapped
    return address.packed


class FailureLimiter:
    """Count the last 12 failures in a sliding minute for each scope and peer."""

    LIMIT = 12
    WINDOW = 60
    MAX_PEERS_PER_SCOPE = 1024

    def __init__(self, *, clock=time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._peers = {scope: OrderedDict() for scope in ("register", "node", "subscription")}

    def _active_peers(self, scope, now):
        peers = self._peers.get(scope)
        if peers is None:
            raise ValueError("Unknown failure scope")
        # Under the lock, entries stay ordered by their most recent failure.
        while peers and next(iter(peers.values()))[-1] <= now - self.WINDOW:
            peers.popitem(last=False)
        return peers

    def retry_after(self, scope, peer_ip):
        """Return whole seconds until another attempt is allowed, or zero."""
        key = _peer_key(peer_ip)
        with self._lock:
            now = self._clock()
            history = self._active_peers(scope, now).get(key)
            if history is None or len(history) < self.LIMIT:
                return 0
            return max(0, math.ceil(history[0] + self.WINDOW - now))

    def record(self, scope, peer_ip):
        key = _peer_key(peer_ip)
        with self._lock:
            now = self._clock()
            peers = self._active_peers(scope, now)
            history = peers.get(key)
            if history is None:
                if len(peers) >= self.MAX_PEERS_PER_SCOPE:
                    peers.popitem(last=False)
                history = peers[key] = deque(maxlen=self.LIMIT)
            else:
                peers.move_to_end(key)
            history.append(now)


class PublicServer(ThreadingHTTPServer):
    """Admit at most 32 request handlers before starting their threads."""

    _BUSY = (b"HTTP/1.1 503 Service Unavailable\r\n"
             b"Retry-After: 1\r\nConnection: close\r\nContent-Length: 0\r\n"
             b"Cache-Control: no-store\r\n\r\n")

    def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True):
        self.failures = FailureLimiter()
        self._slots = threading.BoundedSemaphore(32)
        super().__init__(server_address, RequestHandlerClass, bind_and_activate)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            # A slow or disconnected peer must not stall the accept loop.
            try:
                request.setblocking(False)
                # Drain an already queued request header. On Linux, closing with
                # unread bytes can reset the peer immediately after sending 503.
                try:
                    request.recv(65536)
                except BlockingIOError:
                    pass
                request.sendall(self._BUSY)
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()
