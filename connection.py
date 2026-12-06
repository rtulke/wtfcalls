#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
connection.py – Connection class definitions
"""
import ipaddress
import time
from typing import Optional, Tuple

# Remote ports of common services; used only by the direction fallback heuristic
WELL_KNOWN_PORTS = frozenset({
    20, 21,      # FTP
    22,          # SSH
    23,          # Telnet
    25,          # SMTP
    53,          # DNS
    80, 443,     # HTTP, HTTPS
    110, 995,    # POP3
    143, 993,    # IMAP
    194,         # IRC
    389, 636,    # LDAP
    427,         # SLP
    445,         # SMB
    465, 587,    # SMTP Submission
    514,         # Syslog
    543, 544,    # Kerberos
    873,         # rsync
    1080,        # SOCKS
    3128, 8080,  # HTTP Proxy
    5432,        # PostgreSQL
    3306,        # MySQL
    6667,        # IRC
    8443,        # HTTPS Alternate
})


def normalize_ip(ip: str) -> str:
    """
    Bring an IP address string into one canonical form so that the same
    address compares equal no matter which tool reported it.

    Strips brackets ("[::1]"), zone ids ("fe80::1%eth0"), unwraps
    IPv4-mapped IPv6 ("::ffff:1.2.3.4") and compresses IPv6.
    Unparseable input is returned stripped but otherwise unchanged.
    """
    if not ip:
        return ip or ""
    ip = ip.strip()
    if ip.startswith('[') and ip.endswith(']'):
        ip = ip[1:-1]
    if '%' in ip:
        ip = ip.split('%', 1)[0]
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if addr.version == 6 and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


class Connection:
    """
    Represents a network connection with metadata.
    """
    def __init__(self, pid: int, lip: str, lp: int, rip: str, rp: int,
                 process_name: str, timestamp: float = None,
                 direction: Optional[str] = None, proto: str = 'tcp'):
        self.pid = pid
        self.lip = lip
        self.lp = lp
        self.rip = rip
        self.rp = rp
        self.process_name = process_name
        self.timestamp = timestamp or time.time()
        self.proto = proto
        # 'in' / 'out' when the collector knows it, None -> port heuristic
        self._direction = direction if direction in ('in', 'out') else None

    @property
    def key(self) -> Tuple[int, str, int, str, int]:
        """Unique identifier for this connection"""
        return (self.pid, self.lip, self.lp, self.rip, self.rp)

    @property
    def direction(self) -> str:
        """
        Connection direction: "in" (inbound) or "out" (outbound).

        The collector sets this from the host's listening sockets when it can.
        Otherwise it is guessed from the port numbers.
        """
        if self._direction is not None:
            return self._direction
        return self._guess_direction()

    @direction.setter
    def direction(self, value: Optional[str]) -> None:
        self._direction = value if value in ('in', 'out') else None

    def _guess_direction(self) -> str:
        # Local privileged port talking to a high remote port: we are the server
        if self.lp < 1024 and self.rp >= 1024:
            return "in"

        # Remote port is a well-known service port: we are the client
        if self.rp in WELL_KNOWN_PORTS:
            return "out"

        # Both high: client (ephemeral) ports are typically the higher ones
        if self.lp >= 1024 and self.rp >= 1024:
            return "out" if self.lp > self.rp else "in"

        return "out"

    @property
    def direction_symbol(self) -> str:
        """Return a symbol representing the connection direction"""
        return "◀" if self.direction == "in" else "▶"

    def __eq__(self, other):
        if not isinstance(other, Connection):
            return False
        return self.key == other.key

    def __hash__(self):
        return hash(self.key)

    def __repr__(self):
        return (f"<{type(self).__name__} {self.process_name}[{self.pid}] "
                f"{self.lip}:{self.lp} -> {self.rip}:{self.rp}>")


class EnhancedConnection(Connection):
    """
    Extended Connection class with traffic monitoring and security features
    """
    def __init__(self, pid: int, lip: str, lp: int, rip: str, rp: int,
                 process_name: str, timestamp: float = None,
                 direction: Optional[str] = None, proto: str = 'tcp'):
        super().__init__(pid, lip, lp, rip, rp, process_name, timestamp, direction, proto)
        self.bytes_sent = 0
        self.bytes_received = 0
        # False until real per-socket counters were read for this connection.
        # bytes_sent/bytes_received stay 0 (never estimated) while this is False.
        self.traffic_measured = False
        # Recent throughput in bytes/second (0 until two measurements exist)
        self.rate_sent = 0.0
        self.rate_received = 0.0
        self.first_seen = self.timestamp
        self.last_seen = self.timestamp
        self.last_update = self.timestamp
        self.suspicious = False
        self.threat_level = 0  # 0: normal, 1: suspicious, 2: potentially malicious
        self.notes = ""
        self.context = {}  # For storing additional metadata

    def update_traffic(self, sent: int, received: int) -> None:
        """Set the measured traffic counters (total bytes since connection start)"""
        self.bytes_sent = int(sent)
        self.bytes_received = int(received)
        self.traffic_measured = True
        self.last_update = time.time()

    @property
    def duration(self) -> float:
        """Seconds between first and last time this connection was observed"""
        return max(0.0, self.last_seen - self.first_seen)

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization"""
        return {
            'pid': self.pid,
            'process_name': self.process_name,
            'protocol': self.proto,
            'local_ip': self.lip,
            'local_port': self.lp,
            'remote_ip': self.rip,
            'remote_port': self.rp,
            'direction': self.direction,
            'first_seen': self.first_seen,
            'last_seen': self.last_seen,
            'duration': self.duration,
            'bytes_sent': self.bytes_sent,
            'bytes_received': self.bytes_received,
            'traffic_measured': self.traffic_measured,
            'suspicious': self.suspicious,
            'threat_level': self.threat_level,
            'notes': self.notes
        }
