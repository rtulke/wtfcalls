#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
collector.py – Connection collection classes
"""
import logging
import os
import platform
import re
import socket
import subprocess
from typing import Dict, List, Optional, Set, Tuple

import psutil

from .connection import Connection, EnhancedConnection, normalize_ip

logger = logging.getLogger("wtfcalls.collector")

UNKNOWN_PROCESS = '<Unknown>'

_LSOF_ESCAPE = re.compile(r'\\x([0-9a-fA-F]{2})')


def _split_host_port(addr: str) -> Tuple[str, int]:
    """Split "host:port" / "[v6]:port" as printed by lsof. Raises ValueError."""
    host, port = addr.rsplit(':', 1)
    return normalize_ip(host), int(port)


def parse_lsof_output(output: str) -> Tuple[List[dict], Dict[str, Set[int]]]:
    """
    Parse `lsof -i -n -P` output.

    Returns (connections, listeners): connections is a list of dicts
    (pid, name, proto, lip, lp, rip, rp); listeners is a list of dicts
    (pid, name, proto, ip, port) for listening TCP and bound UDP sockets,
    with ip "*" meaning all interfaces.
    """
    conns: List[dict] = []
    listeners: List[dict] = []

    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 9 or parts[0] == 'COMMAND':
            continue
        try:
            pid = int(parts[1])
        except ValueError:
            continue

        proto = parts[7].lower()
        if proto not in ('tcp', 'udp'):
            continue
        name_field = parts[8]
        state = parts[9] if len(parts) > 9 else ''
        command = _LSOF_ESCAPE.sub(lambda m: chr(int(m.group(1), 16)), parts[0])

        if '->' not in name_field:
            # Unconnected socket: listening TCP socket or bound UDP socket
            if proto == 'udp' or 'LISTEN' in state:
                try:
                    host, port = name_field.rsplit(':', 1)
                    listeners.append({'pid': pid, 'name': command, 'proto': proto,
                                      'ip': normalize_ip(host), 'port': int(port)})
                except ValueError:
                    pass   # e.g. "*:*"
            continue

        local, remote = name_field.split('->', 1)
        try:
            lip, lp = _split_host_port(local)
            rip, rp = _split_host_port(remote)
        except ValueError:
            continue

        conns.append({'pid': pid, 'name': command, 'proto': proto,
                      'lip': lip, 'lp': lp, 'rip': rip, 'rp': rp})

    return conns, listeners


class ConnectionCollector:
    """
    Collects network connection information.
    """
    connection_class = Connection

    def __init__(self, config: dict):
        self.config = config or {}
        self._is_macos = platform.system() == 'Darwin'
        self._name_cache: Dict[int, str] = {}
        self._seen_pids: Set[int] = set()
        # Listening TCP / bound UDP sockets found by the last get_connections():
        # dicts with pid, name, proto, ip ("*" = all interfaces), port
        self.last_listening: List[dict] = []

    def get_connections(self) -> Dict[Tuple, Connection]:
        """Get all current connections that have a remote endpoint"""
        # Determine which address family to use
        kind = 'inet4' if self.config.get('ipv4') else 'inet6' if self.config.get('ipv6') else 'inet'

        self._seen_pids = set()
        try:
            connections = self._get_connections_psutil(kind)
        except (psutil.Error, PermissionError, OSError) as exc:
            # psutil needs root for this on macOS; lsof at least shows our own processes
            logger.debug("psutil.net_connections failed (%s), falling back to lsof", exc)
            connections = self._get_connections_lsof()

        # Forget names of processes that no longer have connections (handles PID reuse)
        for pid in list(self._name_cache):
            if pid not in self._seen_pids:
                del self._name_cache[pid]

        return connections

    def _make_connection(self, pid: int, lip: str, lp: int, rip: str, rp: int,
                         process_name: str, direction: Optional[str], proto: str) -> Connection:
        return self.connection_class(pid=pid, lip=lip, lp=lp, rip=rip, rp=rp,
                                     process_name=process_name,
                                     direction=direction, proto=proto)

    def _get_connections_psutil(self, kind: str) -> Dict[Tuple, Connection]:
        """Get connections using psutil"""
        raw = psutil.net_connections(kind=kind)

        # Local ports this host accepts connections on, per protocol.
        # A connection whose local port is one of them is inbound.
        listening: Dict[str, Set[int]] = {'tcp': set(), 'udp': set()}
        listeners = {}
        for c in raw:
            if not c.laddr:
                continue
            if c.type == socket.SOCK_STREAM:
                if c.status != psutil.CONN_LISTEN:
                    continue
                proto = 'tcp'
            elif not c.raddr:
                proto = 'udp'
            else:
                continue
            listening[proto].add(c.laddr.port)
            pid = c.pid or 0
            ip = normalize_ip(c.laddr.ip)
            if ip in ('0.0.0.0', '::'):
                ip = '*'
            # One entry per socket address and process (forked workers share sockets)
            listeners[(proto, ip, c.laddr.port, pid)] = {
                'pid': pid, 'name': self._get_process_name(pid),
                'proto': proto, 'ip': ip, 'port': c.laddr.port}
        self.last_listening = list(listeners.values())

        connections = {}
        for c in raw:
            if not c.raddr or not c.laddr or c.status == psutil.CONN_LISTEN:
                continue

            pid = c.pid or 0
            proto = 'tcp' if c.type == socket.SOCK_STREAM else 'udp'
            lp, rp = c.laddr.port, c.raddr.port
            conn = self._make_connection(
                pid=pid,
                lip=normalize_ip(c.laddr.ip), lp=lp,
                rip=normalize_ip(c.raddr.ip), rp=rp,
                process_name=self._get_process_name(pid),
                direction='in' if lp in listening[proto] else 'out',
                proto=proto,
            )
            connections[conn.key] = conn

        return connections

    def _get_connections_lsof(self) -> Dict[Tuple, Connection]:
        """Get connections using the lsof command (fallback)"""
        selector = '-i4' if self.config.get('ipv4') else '-i6' if self.config.get('ipv6') else '-i'
        # +c0: do not truncate command names
        cmd = ['lsof', '+c0', selector, '-n', '-P']

        try:
            # lsof exits non-zero for harmless warnings, so the exit code is ignored
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=15, errors='replace')
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("lsof fallback failed: %s", exc)
            self.last_listening = []
            return {}

        parsed, found = parse_lsof_output(result.stdout)
        listening: Dict[str, Set[int]] = {'tcp': set(), 'udp': set()}
        listeners = {}
        for item in found:
            listening[item['proto']].add(item['port'])
            ip = '*' if item['ip'] in ('0.0.0.0', '::') else item['ip']
            name = self._get_process_name(item['pid'])
            listeners[(item['proto'], ip, item['port'], item['pid'])] = dict(
                item, ip=ip, name=item['name'] if name == UNKNOWN_PROCESS else name)
        self.last_listening = list(listeners.values())

        connections = {}
        for item in parsed:
            name = self._get_process_name(item['pid'])
            if name == UNKNOWN_PROCESS:
                name = item['name']
            conn = self._make_connection(
                pid=item['pid'], lip=item['lip'], lp=item['lp'],
                rip=item['rip'], rp=item['rp'], process_name=name,
                direction='in' if item['lp'] in listening[item['proto']] else 'out',
                proto=item['proto'],
            )
            connections[conn.key] = conn

        return connections

    def _get_process_name(self, pid: int) -> str:
        """Get a display name for a PID (cached while the process has connections)"""
        self._seen_pids.add(pid)
        if pid in self._name_cache:
            return self._name_cache[pid]
        name = self._lookup_process_name(pid)
        self._name_cache[pid] = name
        return name

    def _lookup_process_name(self, pid: int) -> str:
        if pid <= 0:
            # Socket owner not visible to us (other user's process, not root)
            return UNKNOWN_PROCESS
        try:
            proc = psutil.Process(pid)

            # macOS: try to extract a meaningful application name
            if self._is_macos:
                name = self._macos_bundle_name(proc)
                if name:
                    return name

            # Prefer the executable name from the command line (not truncated
            # like the kernel's 15-char comm, and stable across helper threads)
            try:
                cmdline = proc.cmdline()
            except (psutil.AccessDenied, psutil.ZombieProcess):
                cmdline = []
            if cmdline and cmdline[0]:
                arg0 = cmdline[0]
                if arg0.startswith('/'):
                    if ' ' in arg0 and not os.path.exists(arg0):
                        # Whole command line squeezed into argv[0] (e.g. Chromium children)
                        arg0 = arg0.split(' ', 1)[0]
                    base = os.path.basename(arg0)
                    if base:
                        return base
                elif ':' not in arg0 and ' ' not in arg0:
                    base = os.path.basename(arg0)
                    if base:
                        return base
                # else: rewritten process title like "sshd: user@pts/0" -> use name()

            return proc.name() or UNKNOWN_PROCESS

        except Exception:
            return UNKNOWN_PROCESS

    @staticmethod
    def _macos_bundle_name(proc) -> Optional[str]:
        try:
            exe = proc.exe()
        except (psutil.AccessDenied, psutil.ZombieProcess):
            return None
        if not exe:
            return None

        parts = exe.split('/')
        exec_name = parts[-1]
        if '/Contents/MacOS/' in exe:
            for part in parts:
                if part.endswith('.app') or part.endswith('.xpc'):
                    # Return the bundle identifier if the executable is named like one
                    if exec_name.startswith('com.') and '.' in exec_name:
                        return exec_name
                    # Otherwise return the app/bundle name without extension
                    return part.rsplit('.', 1)[0]
        return exec_name or None


class EnhancedConnectionCollector(ConnectionCollector):
    """
    ConnectionCollector that returns EnhancedConnection objects
    """
    connection_class = EnhancedConnection

    def get_connections(self) -> Dict[Tuple, EnhancedConnection]:
        return super().get_connections()
