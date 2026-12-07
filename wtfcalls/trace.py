#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
trace.py – System calls of a running process, via strace (no Textual)

Builds the strace command line and styles its output. Attaching needs
permission to ptrace the process: root, or the same user where the kernel
allows it (kernel.yama.ptrace_scope = 0). Linux only.
"""
import os
import platform
import re
import shutil
from typing import List

from rich.text import Text

# (key, label, strace -e trace= expression or None for everything)
CATEGORIES = (
    ("network", "Network", "%network"),
    ("file", "Files", "%file"),
    ("process", "Processes", "%process,%signal"),
    ("all", "All calls", None),
)
CATEGORY_KEYS = tuple(key for key, _, _ in CATEGORIES)
CATEGORY_LABELS = {key: label for key, label, _ in CATEGORIES}

# Longest string argument strace prints before cutting it
STRING_LENGTH = 96

PERMISSION_HINT = ("Not permitted to trace this process: run wtfcalls as root "
                   "(or set kernel.yama.ptrace_scope to 0 for your own processes)")

# "[pid 123] 12:00:00.123456 rest" / "123 12:00:00.123456 rest" / "12:00:00.123456 rest"
_PREFIX = re.compile(r'^((?:\[pid\s+\d+\]\s+|\d+\s+)?\d\d:\d\d:\d\d(?:\.\d+)?\s+)(.*)$')
_CALL = re.compile(r'^(<\.\.\.\s+)?(\w+)(\(|\s+resumed>)')
# The last " = result" of the line; a returned descriptor is followed by what it is: " = 3<TCP:[...]>"
_RESULT = re.compile(r'^(.*)(\s=\s(-?\d+|0x[0-9a-f]+|\?)(?:<.*>)?(?:\s.*)?)$')
# strace's own messages: "strace: ..." or "/usr/bin/strace: ..."
_MESSAGE = re.compile(r'^(?:\S*/)?strace: ')

# Messages in English whatever the locale, so that they can be recognised
TRACE_ENVIRONMENT = {'LC_ALL': 'C', 'LANGUAGE': 'C'}


class TraceError(Exception):
    """Tracing is not possible; the message is for the user"""


def trace_command(pid: int, category: str = "network") -> List[str]:
    """The strace command that attaches to pid and all its threads and children"""
    if platform.system() != 'Linux':
        raise TraceError("Tracing system calls is only supported on Linux (strace)")
    if not pid or pid <= 0:
        raise TraceError("The owning process is unknown (run as root to see all processes)")
    if pid == os.getpid():
        raise TraceError("Refusing to trace wtfcalls itself")
    strace = shutil.which('strace')
    if strace is None:
        raise TraceError("The 'strace' tool is required to trace a process")

    expressions = {key: expression for key, _, expression in CATEGORIES}
    if category not in expressions:
        raise TraceError(f"Unknown trace category '{category}'")
    # -f: threads and children too, -tt: time with microseconds,
    # -yy: show what a file descriptor is (path, or both ends of a socket)
    command = [strace, '-f', '-tt', '-yy', '-s', str(STRING_LENGTH), '-p', str(pid)]
    if expressions[category]:
        command += ['-e', 'trace=' + expressions[category]]
    return command


def is_permission_error(line: str) -> bool:
    return bool(_MESSAGE.match(line)) and 'Operation not permitted' in line


def style_line(line: str) -> Text:
    """One line of strace output with the call name and its result set off"""
    text = Text(no_wrap=True)
    if _MESSAGE.match(line):
        text.append(line, style="yellow")
        return text

    match = _PREFIX.match(line)
    rest = line
    if match:
        text.append(match.group(1), style="dim")
        rest = match.group(2)

    if rest.startswith(('+++', '---')):      # process exit, signal delivery
        text.append(rest, style="magenta")
        return text

    result = _RESULT.match(rest)
    body, tail = (result.group(1), result.group(2)) if result else (rest, "")
    call = _CALL.match(body)
    if call:
        text.append(body[:call.start(2)])
        text.append(call.group(2), style="bold cyan")
        text.append(body[call.end(2):])
    else:
        text.append(body)
    if tail:
        failed = result.group(3).startswith('-')
        text.append(tail, style="red" if failed else "green")
    return text
