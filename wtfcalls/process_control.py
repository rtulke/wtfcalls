#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
process_control.py – Safely signalling the process behind a connection

A PID alone does not identify a process: the kernel reuses PIDs. A target is
therefore resolved once (ProcessTarget), checked against the time the
connection was first seen, and psutil re-checks the process start time
before any signal is sent.
"""
import os
import platform
import signal
import subprocess
from typing import Optional

import psutil


class ProcessControlError(Exception):
    """The process cannot or must not be signalled; the message is for the user"""


class ProcessTarget:
    """A verified, still running process that may be signalled"""

    def __init__(self, process: psutil.Process, name: str, username: str):
        self.process = process
        self.pid = process.pid
        self.name = name
        self.username = username

    def describe(self) -> str:
        return f"{self.name} (PID {self.pid})"


def describe_process(pid: int) -> dict:
    """
    Context about a process for alerts: who runs what, started by whom.
    Never raises; fields that cannot be read are None.
    """
    info = {'user': None, 'exe': None, 'cmdline': None, 'cwd': None, 'started': None,
            'parent_pid': None, 'parent_name': None}
    if not pid or pid <= 0:
        return info
    try:
        process = psutil.Process(pid)
    except psutil.Error:
        return info

    def read(getter):
        try:
            return getter()
        except (psutil.Error, OSError, KeyError):
            return None

    info['user'] = read(process.username)
    info['exe'] = read(process.exe) or None
    cmdline = read(process.cmdline)
    if cmdline:
        text = ' '.join(cmdline)
        info['cmdline'] = text if len(text) <= 500 else text[:499] + '…'
    info['cwd'] = read(process.cwd) or None
    info['started'] = read(process.create_time)
    parent = read(process.parent)
    if parent is not None:
        info['parent_pid'] = parent.pid
        info['parent_name'] = read(parent.name)
    return info


def resolve_target(pid: int, connection_first_seen: Optional[float] = None,
                   for_signal: bool = True) -> ProcessTarget:
    """
    Look up the process that owns a connection. Raises ProcessControlError if
    it is unknown, gone, evidently a different process than the one that
    opened the connection, or (with for_signal) protected from being signalled.
    """
    if not pid or pid <= 0:
        raise ProcessControlError("The owning process is unknown (run as root to see all processes)")
    if for_signal and pid == 1:
        raise ProcessControlError("Refusing to signal PID 1 (init)")
    if for_signal and pid == os.getpid():
        raise ProcessControlError("Refusing to signal wtfcalls itself (use q to quit)")

    try:
        process = psutil.Process(pid)
        created = process.create_time()
        name = process.name()
        try:
            username = process.username()
        except (psutil.Error, KeyError):
            username = "?"
    except psutil.NoSuchProcess:
        raise ProcessControlError(f"Process {pid} no longer exists") from None
    except psutil.AccessDenied:
        raise ProcessControlError(f"No permission to inspect process {pid}") from None

    # A process that started after the connection was seen cannot own it:
    # the PID has been reused. (2s tolerance for clock granularity.)
    if connection_first_seen is not None and created > connection_first_seen + 2:
        raise ProcessControlError(
            f"PID {pid} now belongs to a different, newer process ({name}); not signalling it")

    return ProcessTarget(process, name, username)


def list_open_files(target: ProcessTarget) -> list:
    """
    Regular files the process currently has open, sorted by path:
    dicts with path, fd and mode (fd/mode are None where the platform does
    not report them). Raises ProcessControlError if they cannot be read.
    """
    try:
        if not target.process.is_running():
            raise psutil.NoSuchProcess(target.pid)
        files = target.process.open_files()
    except psutil.NoSuchProcess:
        raise ProcessControlError(f"{target.describe()} has already exited") from None
    except (psutil.AccessDenied, PermissionError):
        raise ProcessControlError(
            f"No permission to list the files of {target.describe()} owned by {target.username} "
            "(run wtfcalls as root)") from None
    except OSError as exc:
        raise ProcessControlError(f"Listing files of {target.describe()} failed: {exc.strerror or exc}") from None

    result = [{'path': f.path, 'fd': getattr(f, 'fd', None), 'mode': getattr(f, 'mode', None)}
              for f in files]
    result.sort(key=lambda item: (item['path'], item['fd'] if item['fd'] is not None else -1))
    return result


def signal_target(target: ProcessTarget, force: bool = False) -> str:
    """
    Send SIGTERM (or SIGKILL with force) to the target. Returns the signal
    name. Raises ProcessControlError when the process is gone or protected.
    """
    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        # psutil compares the start time first and raises NoSuchProcess if the
        # PID was reused since resolve_target()
        target.process.send_signal(sig)
    except psutil.NoSuchProcess:
        raise ProcessControlError(f"{target.describe()} has already exited") from None
    except (psutil.AccessDenied, PermissionError):
        raise ProcessControlError(
            f"No permission to signal {target.describe()} owned by {target.username} "
            "(run wtfcalls as root)") from None
    except OSError as exc:
        raise ProcessControlError(f"Signalling {target.describe()} failed: {exc.strerror or exc}") from None
    return sig.name


def _ss_address(ip: str) -> str:
    return f"[{ip}]" if ":" in ip else ip


def close_connection(conn) -> None:
    """
    Close one TCP connection without touching its process: the kernel aborts
    the socket (the process sees a connection error, the peer a reset).

    Linux only (`ss -K`, needs CONFIG_INET_DIAG_DESTROY) and root only.
    Raises ProcessControlError when it cannot be done or nothing was closed.
    """
    if platform.system() != 'Linux':
        raise ProcessControlError("Closing a single connection is only supported on Linux")
    if getattr(conn, 'proto', 'tcp') != 'tcp':
        raise ProcessControlError("Only TCP connections can be closed")
    if os.geteuid() != 0:
        raise ProcessControlError("Closing a single connection needs root (run wtfcalls with sudo)")

    command = ['ss', '-K', '-H', '-t', '-n',
               'src', _ss_address(conn.lip), 'sport', '=', f':{conn.lp}',
               'dst', _ss_address(conn.rip), 'dport', '=', f':{conn.rp}']
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=5,
                                errors='replace', stdin=subprocess.DEVNULL)
    except FileNotFoundError:
        raise ProcessControlError("The 'ss' tool (iproute2) is required to close connections") from None
    except (OSError, subprocess.SubprocessError) as exc:
        raise ProcessControlError(f"Closing the connection failed: {exc}") from None

    if result.returncode != 0:
        reason = result.stderr.strip().splitlines()[-1] if result.stderr.strip() else f"exit code {result.returncode}"
        raise ProcessControlError(f"Closing the connection failed: {reason}")
    # ss prints every socket it destroyed; no output means nothing matched
    if not result.stdout.strip():
        raise ProcessControlError(
            "Nothing was closed: the connection is already gone "
            "(or the kernel lacks CONFIG_INET_DIAG_DESTROY)")
