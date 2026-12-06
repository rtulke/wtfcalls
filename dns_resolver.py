#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
dns_resolver.py – DNS resolution handling
"""
import queue
import socket
import threading
from collections import OrderedDict


class DNSResolver:
    """
    Reverse DNS resolution with caching and non-blocking lookups.

    resolve() never blocks: it returns the cached hostname or, while the
    lookup is still running in a background thread, the IP itself.
    Worker threads are daemons, so a hanging lookup can never delay exit.
    """
    def __init__(self, max_workers: int = 10, enable_resolution: bool = True,
                 max_cache_size: int = 4096):
        self.enable_resolution = enable_resolution
        self.max_workers = max(1, max_workers)
        self.max_cache_size = max(1, max_cache_size)
        self.cache = OrderedDict()  # IP -> hostname (or IP when lookup failed)
        self._pending = set()
        self._queue = queue.Queue()
        self._lock = threading.Lock()
        self._workers = []
        self._closed = False

    def resolve(self, ip: str) -> str:
        """Resolve IP address to hostname, using cache if available"""
        if not self.enable_resolution or not ip:
            return ip

        with self._lock:
            cached = self.cache.get(ip)
            if cached is not None:
                return cached
            if self._closed or ip in self._pending:
                return ip
            self._pending.add(ip)
            self._queue.put(ip)
            if len(self._workers) < self.max_workers and len(self._workers) < len(self._pending):
                worker = threading.Thread(target=self._worker, name="wtfcalls-dns", daemon=True)
                self._workers.append(worker)
                worker.start()
        return ip

    def _worker(self) -> None:
        while True:
            ip = self._queue.get()
            if ip is None:
                return
            hostname = self._resolve_dns(ip)
            with self._lock:
                self._pending.discard(ip)
                if not self._closed:
                    self.cache[ip] = hostname
                    while len(self.cache) > self.max_cache_size:
                        self.cache.popitem(last=False)

    @staticmethod
    def _resolve_dns(ip: str) -> str:
        """Perform actual DNS resolution (blocking)"""
        try:
            return socket.gethostbyaddr(ip)[0] or ip
        except Exception:
            return ip  # failures are cached too

    def update_cache(self) -> None:
        """Kept for API compatibility; workers update the cache themselves."""

    def clear(self) -> None:
        """Forget all cached results"""
        with self._lock:
            self.cache.clear()

    def format_addr(self, ip: str, port: int) -> str:
        """Format an address as hostname:port"""
        return f"{self.resolve(ip)}:{port}"

    def shutdown(self) -> None:
        """Stop accepting lookups and let idle workers exit"""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            workers = len(self._workers)
        for _ in range(workers):
            self._queue.put(None)
