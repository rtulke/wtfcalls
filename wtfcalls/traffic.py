#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
traffic.py – Per-connection traffic monitoring

Only real kernel counters are reported. A connection whose counters cannot be
read keeps traffic_measured == False and 0 bytes; nothing is ever estimated.

  Linux: `ss -tin` (TCP_INFO: bytes_acked / bytes_received per socket)
  macOS: `nettop -L 1 -n -x` (bytes_in / bytes_out per flow)
  other: no per-connection counters available

UDP sockets have no per-socket byte counters on Linux.
"""
import logging
import platform
import re
import subprocess
import time
from typing import Dict, Optional, Tuple

from .connection import normalize_ip

logger = logging.getLogger("wtfcalls.traffic")

# (local_ip, local_port, remote_ip, remote_port)
SocketKey = Tuple[str, int, str, int]
# (bytes_sent, bytes_received)
Counters = Tuple[int, int]

_SS_FIELD = re.compile(r'\b(bytes_sent|bytes_acked|bytes_received):(\d+)')
HISTORY_LENGTH = 60
# Number of polls the displayed bytes/second rate is averaged over
RATE_WINDOW = 5
# Give up on a tool after this many consecutive failures
MAX_FAILURES = 3


def _split_addr(addr: str, sep: str = ':') -> Tuple[str, int]:
    """Split "ip<sep>port" at the last separator. Raises ValueError."""
    host, port = addr.rsplit(sep, 1)
    return normalize_ip(host), int(port)


def parse_ss_output(output: str) -> Dict[SocketKey, Counters]:
    """
    Parse `ss -H -t -i -n` output into {(lip, lp, rip, rp): (sent, received)}.

    Each socket is one line ("STATE RECV-Q SEND-Q LOCAL PEER"), followed by an
    indented line with the TCP_INFO fields (or on the same line with -O).
    """
    stats: Dict[SocketKey, Counters] = {}
    current: Optional[SocketKey] = None

    def read_info(text: str) -> None:
        fields = dict(_SS_FIELD.findall(text))
        if current is None or not fields:
            return
        # bytes_acked exists since Linux 4.1, bytes_sent (incl. retransmits) since 4.19
        sent = fields.get('bytes_acked', fields.get('bytes_sent'))
        received = fields.get('bytes_received')
        if sent is None and received is None:
            return
        stats[current] = (int(sent or 0), int(received or 0))

    for line in output.splitlines():
        if not line.strip():
            continue
        if line[0].isspace():
            read_info(line)
            continue

        current = None
        parts = line.split()
        if len(parts) < 5:
            continue
        try:
            lip, lp = _split_addr(parts[3])
            rip, rp = _split_addr(parts[4])
        except ValueError:
            continue  # e.g. "*:*" peers
        current = (lip, lp, rip, rp)
        if len(parts) > 5:
            read_info(line)

    return stats


def parse_nettop_output(output: str) -> Dict[SocketKey, Counters]:
    """
    Parse `nettop -L 1 -n -x -J bytes_in,bytes_out` CSV output.

    Flow lines look like "tcp4 10.0.0.2:51234<->1.2.3.4:443,1234,567,"
    (IPv6 flows separate the port with a dot). Process summary lines and
    flows without two concrete endpoints are skipped.
    """
    stats: Dict[SocketKey, Counters] = {}
    in_idx, out_idx = 1, 2

    for line in output.splitlines():
        cols = [c.strip() for c in line.split(',')]
        if 'bytes_in' in cols and 'bytes_out' in cols:
            in_idx, out_idx = cols.index('bytes_in'), cols.index('bytes_out')
            continue
        if not cols or '<->' not in cols[0]:
            continue

        proto, _, endpoints = cols[0].partition(' ')
        # quic4/quic6 are UDP flows that nettop labels by their protocol
        if not proto.startswith(('tcp', 'udp', 'quic')):
            continue
        local, _, remote = endpoints.strip().partition('<->')

        key = None
        for sep in (('.', ':') if proto.endswith('6') else (':', '.')):
            try:
                lip, lp = _split_addr(local, sep)
                rip, rp = _split_addr(remote, sep)
            except ValueError:
                continue
            key = (lip, lp, rip, rp)
            break
        if key is None:
            continue

        try:
            received = int(cols[in_idx])
            sent = int(cols[out_idx])
        except (IndexError, ValueError):
            continue
        stats[key] = (sent, received)

    return stats


class TrafficMonitor:
    """
    Reads real per-connection byte counters and applies them to connections.
    """
    def __init__(self):
        self.platform = platform.system()
        self.traffic_history = {}   # conn.key -> [(timestamp, bytes_sent, bytes_received)]
        self._last: Dict[Tuple, Counters] = {}  # conn.key -> last measured counters
        self._failures = 0
        self.available = self.platform in ('Linux', 'Darwin')

    def reset(self) -> None:
        """Forget all remembered counters and history"""
        self.traffic_history.clear()
        self._last.clear()

    def update(self, connections: Dict) -> None:
        """Fill bytes_sent/bytes_received of all connections that can be measured"""
        stats = self._collect() if self.available else {}

        last = {}
        for key, conn in connections.items():
            counters = stats.get((conn.lip, conn.lp, conn.rip, conn.rp))
            if counters is None:
                # Not reported this round: keep the last real measurement
                counters = self._last.get(key)
            if counters is not None:
                conn.update_traffic(*counters)
                last[key] = counters
        self._last = last

        self.update_history(connections)

    def _collect(self) -> Dict[SocketKey, Counters]:
        if self.platform == 'Linux':
            cmd, parser = ['ss', '-H', '-t', '-i', '-n'], parse_ss_output
        else:
            cmd, parser = ['nettop', '-L', '1', '-n', '-x', '-J', 'bytes_in,bytes_out'], parse_nettop_output

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=5,
                                    errors='replace', stdin=subprocess.DEVNULL)
            if result.returncode != 0:
                raise RuntimeError(f"exit code {result.returncode}: {result.stderr.strip()[:200]}")
            stats = parser(result.stdout)
        except Exception as exc:
            self._failures += 1
            if self._failures >= MAX_FAILURES:
                self.available = False
                logger.warning("Traffic monitoring disabled: %s failed repeatedly (%s)", cmd[0], exc)
            else:
                logger.debug("%s failed: %s", cmd[0], exc)
            return {}

        self._failures = 0
        return stats

    def update_history(self, connections: Dict) -> None:
        """Record a data point per measured connection and drop closed ones"""
        now = time.time()

        for key in list(self.traffic_history):
            if key not in connections:
                del self.traffic_history[key]

        for key, conn in connections.items():
            if not getattr(conn, 'traffic_measured', False):
                continue
            history = self.traffic_history.setdefault(key, [])
            history.append((now, conn.bytes_sent, conn.bytes_received))
            if len(history) > HISTORY_LENGTH:
                del history[:-HISTORY_LENGTH]

            # Recent rate: against the sample RATE_WINDOW polls ago
            reference = history[max(0, len(history) - 1 - RATE_WINDOW)]
            elapsed = now - reference[0]
            if elapsed > 0:
                conn.rate_sent = max(0.0, (conn.bytes_sent - reference[1]) / elapsed)
                conn.rate_received = max(0.0, (conn.bytes_received - reference[2]) / elapsed)

    def get_traffic_rate(self, key: Tuple) -> Tuple[float, float]:
        """Average (sent, received) rate in bytes/sec over the recorded history"""
        history = self.traffic_history.get(key)
        if not history or len(history) < 2:
            return 0.0, 0.0

        newest, oldest = history[-1], history[0]
        time_diff = newest[0] - oldest[0]
        if time_diff <= 0:
            return 0.0, 0.0

        return ((newest[1] - oldest[1]) / time_diff,
                (newest[2] - oldest[2]) / time_diff)
