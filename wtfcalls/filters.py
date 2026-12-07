#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
filters.py – Command-line filters and interactive search matching

Pure functions and small classes without any UI dependency.
"""
import ipaddress
from typing import List, Optional, Sequence

ALERT_TYPES = ('normal', 'trusted', 'suspicious', 'malicious')
STATUS_WORDS = ('active', 'new', 'closed')
DIRECTION_WORDS = {
    'in': 'in', 'inbound': 'in', 'incoming': 'in',
    'out': 'out', 'outbound': 'out', 'outgoing': 'out',
}


class FilterError(ValueError):
    """A filter specification given by the user is invalid"""


def security_label(conn) -> str:
    """Classify a connection as 'malicious', 'suspicious', 'trusted' or 'normal'"""
    if getattr(conn, 'suspicious', False):
        return 'malicious' if getattr(conn, 'threat_level', 0) >= 2 else 'suspicious'
    if 'trusted' in (getattr(conn, 'notes', '') or '').lower():
        return 'trusted'
    return 'normal'


def parse_int_ranges(spec: str, low: int, high: int, what: str) -> List[range]:
    """
    Parse "80,443,8000-8999" into ranges. Raises FilterError on anything
    that is not a number or range within [low, high].
    """
    ranges = []
    for part in spec.split(','):
        part = part.strip()
        if not part:
            continue
        start_s, sep, end_s = part.partition('-')
        try:
            start = int(start_s)
            end = int(end_s) if sep else start
        except ValueError:
            raise FilterError(f"invalid {what} '{part}'") from None
        if start > end:
            raise FilterError(f"invalid {what} range '{part}' (start is greater than end)")
        if start < low or end > high:
            raise FilterError(f"{what} '{part}' is out of range ({low}-{high})")
        ranges.append(range(start, end + 1))
    if not ranges:
        raise FilterError(f"empty {what} filter")
    return ranges


def parse_ip_networks(spec: str) -> list:
    """Parse "192.168.1.0/24,10.0.0.1,2001:db8::/32" into ip_network objects"""
    networks = []
    for part in spec.split(','):
        part = part.strip()
        if not part:
            continue
        try:
            networks.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            raise FilterError(f"invalid IP address or network '{part}'") from None
    if not networks:
        raise FilterError("empty IP filter")
    return networks


def parse_names(spec: str) -> List[str]:
    names = [n.strip().lower() for n in spec.split(',') if n.strip()]
    if not names:
        raise FilterError("empty program name filter")
    return names


class ConnectionFilter:
    """
    The filters given on the command line. All given filters must match.
    """
    def __init__(self, pids: Optional[List[range]] = None, names: Optional[List[str]] = None,
                 ports: Optional[List[range]] = None, networks: Optional[list] = None,
                 alerts: Optional[Sequence[str]] = None, direction: Optional[str] = None):
        self.pids = pids or []
        self.names = names or []
        self.ports = ports or []
        self.networks = networks or []
        self.alerts = set(alerts or ())
        self.direction = direction

    @classmethod
    def from_config(cls, config: dict) -> "ConnectionFilter":
        """Build from parsed command-line arguments. Raises FilterError."""
        pids = names = ports = networks = None
        if config.get('filter_process'):
            pids = parse_int_ranges(config['filter_process'], 0, 2**32, "process ID")
        if config.get('filter_name'):
            names = parse_names(config['filter_name'])
        if config.get('filter_port'):
            ports = parse_int_ranges(config['filter_port'], 0, 65535, "port")
        if config.get('filter_ip'):
            networks = parse_ip_networks(config['filter_ip'])

        alerts = []
        for item in config.get('filter_alert') or []:
            for alert in str(item).split(','):
                alert = alert.strip().lower()
                if not alert:
                    continue
                if alert not in ALERT_TYPES:
                    raise FilterError(f"invalid alert type '{alert}' (choose from {', '.join(ALERT_TYPES)})")
                alerts.append(alert)

        return cls(pids, names, ports, networks, alerts, config.get('filter_connection'))

    @property
    def active(self) -> bool:
        return bool(self.pids or self.names or self.ports or self.networks
                    or self.alerts or self.direction)

    def matches(self, conn) -> bool:
        if self.pids and not any(conn.pid in r for r in self.pids):
            return False

        if self.names:
            name = (conn.process_name or '').lower()
            if not any(n in name for n in self.names):
                return False

        if self.ports and not any(conn.rp in r for r in self.ports):
            return False

        if self.networks:
            try:
                rip = ipaddress.ip_address(conn.rip)
            except ValueError:
                return False
            # Membership across IP versions is simply False
            if not any(rip in net for net in self.networks):
                return False

        if self.alerts and security_label(conn) not in self.alerts:
            return False

        if self.direction and conn.direction != self.direction:
            return False

        return True


def _term_matches(conn, term: str, status: Optional[str], hostname: Optional[str]) -> bool:
    name = (conn.process_name or '').lower()
    rip, lip = (conn.rip or '').lower(), (conn.lip or '').lower()
    host = (hostname or '').lower()

    # Explicit prefixes
    prefix, sep, value = term.partition(':')
    if sep and prefix in ('pid', 'port', 'ip', 'ipv4', 'ipv6', 'host', 'name'):
        value = value.strip()
        if not value:
            return False
        if prefix == 'pid':
            return value in str(conn.pid)
        if prefix == 'port':
            if value.isdigit():
                return int(value) in (conn.rp, conn.lp)
            return value in str(conn.rp) or value in str(conn.lp)
        if prefix == 'host':
            return value in host
        if prefix == 'name':
            return value in name
        if prefix == 'ipv4' and ':' in rip and ':' in lip:
            return False
        if prefix == 'ipv6' and ':' not in rip and ':' not in lip:
            return False
        return value in rip or value in lip

    # Connection status
    if term in STATUS_WORDS:
        return status is not None and term == status.lower()

    # Process name
    if term in name:
        return True

    # Security status
    if term in ALERT_TYPES:
        label = security_label(conn)
        # "normal" means "not flagged" and therefore includes trusted connections
        return label == term or (term == 'normal' and label == 'trusted')

    # Direction
    if term in DIRECTION_WORDS:
        return conn.direction == DIRECTION_WORDS[term]

    # Number: PID (substring) or port (exact)
    if term.isdigit():
        return term in str(conn.pid) or int(term) in (conn.rp, conn.lp)

    # IP address fragment or hostname
    return term in rip or term in lip or (bool(host) and term in host)


def matches_search(conn, query: str, status: Optional[str] = None,
                   hostname: Optional[str] = None) -> bool:
    """
    Check a connection against an interactive search query.

    The query is split on whitespace; every term must match. A term can be a
    process name fragment, a PID or port, an IP fragment, a hostname fragment,
    a status (active/new/closed), a security state
    (normal/trusted/suspicious/malicious), a direction (in/out/inbound/...)
    or use a prefix: pid: port: ip: ipv4: ipv6: host: name:
    """
    terms = (query or '').lower().split()
    return all(_term_matches(conn, term, status, hostname) for term in terms)
