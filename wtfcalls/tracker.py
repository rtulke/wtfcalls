#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tracker.py – Connection state tracking (no UI)

Polls the collector, works out which connections are new or closed and runs
the traffic and security monitors. poll() may run in a worker thread while
view() is called from the UI thread.
"""
import ipaddress
import threading
import time
from typing import Callable, Dict, List, NamedTuple, Optional, Tuple

from .collector import EnhancedConnectionCollector
from .filters import ConnectionFilter, matches_search
from .history import TrafficHistory
from .security import SecurityMonitor
from .traffic import TrafficMonitor

STATUS_NEW = "NEW"
STATUS_ACTIVE = "ACTIVE"
STATUS_CLOSED = "CLOSED"
_STATUS_ORDER = {STATUS_NEW: 0, STATUS_ACTIVE: 1, STATUS_CLOSED: 2}


class Row(NamedTuple):
    key: Tuple
    conn: object
    status: str


class View(NamedTuple):
    rows: List[Row]
    active: int
    new: int
    closed: int
    suspicious: int


class ConnectionTracker:
    def __init__(self, config: dict, collector=None, traffic_monitor=None, security_monitor=None):
        self.config = config or {}
        self.delay_new = max(0.0, float(self.config.get('delay_new', 10) or 0))
        self.delay_closed = max(0.0, float(self.config.get('delay_closed', 10) or 0))

        self.collector = collector or EnhancedConnectionCollector(self.config)
        self.traffic_monitor = traffic_monitor if traffic_monitor is not None else TrafficMonitor()
        self.security_monitor = (security_monitor if security_monitor is not None
                                 else SecurityMonitor(self.config.get('config'), quiet=True))

        self.active_connections: Dict[Tuple, object] = {}
        self.new_connections: Dict[Tuple, float] = {}             # key -> first seen
        self.closed_connections: Dict[Tuple, Tuple[object, float]] = {}  # key -> (conn, closed at)
        self.listening: List[dict] = []   # listening sockets seen by the last poll
        self.history = TrafficHistory()   # traffic over time, in total and per process

        # While True, polls still run but their results are discarded (frozen display)
        self.paused = False
        self._primed = False                    # first poll done (baseline is not "new")
        self._poll_lock = threading.Lock()      # one poll/reset at a time
        self._state_lock = threading.Lock()     # guards the three dicts above

    def poll(self, now: Optional[float] = None) -> List[dict]:
        """
        Collect the current connections and update all state.
        Returns the security alerts raised by this poll.
        """
        with self._poll_lock:
            current = self.collector.get_connections()
            listening = list(getattr(self.collector, 'last_listening', None) or [])
            now = time.time() if now is None else now

            with self._state_lock:
                previous = self.active_connections
                new = dict(self.new_connections)
                closed = dict(self.closed_connections)
                primed = self._primed

            for key, conn in current.items():
                old = previous.get(key)
                if old is not None:
                    # Connection objects are rebuilt every poll: carry identity data over
                    conn.timestamp = old.timestamp
                    conn.first_seen = getattr(old, 'first_seen', old.timestamp)
                else:
                    conn.timestamp = conn.first_seen = now
                    if primed:
                        new[key] = now
                conn.last_seen = now
                closed.pop(key, None)  # same socket tuple is back

            for key, old in previous.items():
                if key not in current:
                    closed[key] = (old, now)
                    new.pop(key, None)

            # Forget entries that are no longer displayed
            new = {k: ts for k, ts in new.items() if now - ts <= self.delay_new}
            closed = {k: v for k, v in closed.items() if now - v[1] <= self.delay_closed}

            if self.traffic_monitor is not None:
                self.traffic_monitor.update(current)

            alerts = []
            if self.security_monitor is not None:
                alerts = self.security_monitor.check_connections(current)

            total, per_process = self._transferred(previous, current, primed)

            with self._state_lock:
                if self.paused:
                    return []
                self.history.record(now, total, per_process)
                self.active_connections = current
                self.listening = listening
                self.new_connections = new
                self.closed_connections = closed
                self._primed = True

            return alerts

    @staticmethod
    def _transferred(previous: Dict, current: Dict, primed: bool):
        """
        Bytes (sent, received) transferred since the previous poll: in total
        and per process {(pid, name): (sent, received)}.

        Counted per socket, so a socket shared by several processes adds to
        the total once (and to each of those processes). A socket seen for the
        first time counts in full; one that was there before without counters
        only sets its baseline.
        """
        def socket_of(conn):
            return (getattr(conn, 'proto', 'tcp'), conn.lip, conn.lp, conn.rip, conn.rp)

        known = set()
        before = {}
        for conn in previous.values():
            known.add(socket_of(conn))
            if getattr(conn, 'traffic_measured', False):
                before[socket_of(conn)] = (conn.bytes_sent, conn.bytes_received)

        sockets = {}
        per_process = {}
        for conn in current.values():
            if not getattr(conn, 'traffic_measured', False):
                continue
            socket = socket_of(conn)
            old = before.get(socket)
            if old is not None:
                delta = (max(0, conn.bytes_sent - old[0]), max(0, conn.bytes_received - old[1]))
            elif primed and socket not in known:
                delta = (conn.bytes_sent, conn.bytes_received)
            else:
                delta = (0, 0)
            sockets[socket] = delta
            process = per_process.setdefault((conn.pid, conn.process_name), [0, 0])
            process[0] += delta[0]
            process[1] += delta[1]

        total = (sum(d[0] for d in sockets.values()), sum(d[1] for d in sockets.values()))
        return total, {key: tuple(value) for key, value in per_process.items()}

    def reset(self) -> None:
        """Forget everything; the next poll establishes a fresh baseline"""
        with self._poll_lock:
            self.history.clear()
            if self.traffic_monitor is not None:
                self.traffic_monitor.reset()
            with self._state_lock:
                self.active_connections = {}
                self.listening = []
                self.new_connections = {}
                self.closed_connections = {}
                self._primed = False
                self.paused = False

    def listening_sockets(self) -> List[dict]:
        """
        Listening sockets with the number of current inbound connections on
        each ('connections'), most exposed first.
        """
        with self._state_lock:
            listening = list(self.listening)
            active = self.active_connections

        inbound = {}
        for conn in active.values():
            if conn.direction == 'in':
                slot = (getattr(conn, 'proto', 'tcp'), conn.lp)
                inbound[slot] = inbound.get(slot, 0) + 1

        def exposure(entry: dict) -> str:
            if entry['ip'] == '*':
                return 'all'
            try:
                return 'local' if ipaddress.ip_address(entry['ip']).is_loopback else 'address'
            except ValueError:
                return 'address'

        result = [dict(entry, exposure=exposure(entry),
                       connections=inbound.get((entry['proto'], entry['port']), 0))
                  for entry in listening]
        order = {'all': 0, 'address': 1, 'local': 2}
        result.sort(key=lambda e: (order[e['exposure']], e['port'], e['proto'], e['ip'], e['pid']))
        return result

    def view(self, now: Optional[float] = None,
             conn_filter: Optional[ConnectionFilter] = None,
             search: str = "",
             resolve: Optional[Callable[[str], str]] = None,
             sort_key: Optional[Callable[[Row], tuple]] = None,
             reverse: bool = False) -> View:
        """
        The connections to display at time `now`, filtered and sorted
        (new first, then active, then recently closed). With sort_key the
        rows are ordered by it instead (descending with reverse); the default
        order breaks ties.
        """
        now = time.time() if now is None else now
        with self._state_lock:
            active = self.active_connections
            new = self.new_connections
            closed = self.closed_connections

        def wanted(conn, status: str) -> bool:
            if conn_filter is not None and not conn_filter.matches(conn):
                return False
            if search:
                hostname = resolve(conn.rip) if resolve else None
                return matches_search(conn, search, status, hostname)
            return True

        rows: List[Row] = []
        counts = {STATUS_NEW: 0, STATUS_ACTIVE: 0, STATUS_CLOSED: 0}
        suspicious = 0

        for key, conn in active.items():
            ts = new.get(key)
            status = STATUS_NEW if ts is not None and now - ts <= self.delay_new else STATUS_ACTIVE
            if wanted(conn, status.lower()):
                rows.append(Row(key, conn, status))
                counts[status] += 1
                if getattr(conn, 'suspicious', False):
                    suspicious += 1

        for key, (conn, ts) in closed.items():
            if key in active or now - ts > self.delay_closed:
                continue
            if wanted(conn, 'closed'):
                rows.append(Row(key, conn, STATUS_CLOSED))
                counts[STATUS_CLOSED] += 1

        rows.sort(key=lambda r: (_STATUS_ORDER[r.status], (r.conn.process_name or '').lower(),
                                 r.conn.pid, r.conn.rip, r.conn.rp, r.conn.lp))
        if sort_key is not None:
            # stable: keeps the default order within ties, also when reversed
            rows.sort(key=sort_key, reverse=reverse)

        return View(rows, counts[STATUS_NEW] + counts[STATUS_ACTIVE],
                    counts[STATUS_NEW], counts[STATUS_CLOSED], suspicious)
