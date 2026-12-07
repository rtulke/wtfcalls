#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wtfcalls_tui.py – Textual user interface

All data handling lives in tracker.py / filters.py; this module only renders
the tracker's view and handles keys. Importing it requires `textual`.
"""
import asyncio
import ipaddress
import logging
import os
import time
from typing import List, Optional, Tuple

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.widgets import (DataTable, Footer, Header, Input, Label, OptionList, RichLog,
                             Static)
from textual.widgets.option_list import Option

from .chart import (GUTTER, IN_STYLE, MODE_LABELS, MODES, OUT_STYLE, RANGES, render_chart,
                    summarize)
from .dns_resolver import DNSResolver
from .filters import ConnectionFilter, security_label
from .pacing import AutoInterval
from .process_control import (ProcessControlError, ProcessTarget, close_connection,
                             describe_process, list_open_files, resolve_target, signal_target)
from .trace import (CATEGORIES, CATEGORY_KEYS, CATEGORY_LABELS, PERMISSION_HINT,
                    TRACE_ENVIRONMENT, TraceError, is_permission_error, style_line, trace_command)
from .tracker import STATUS_ACTIVE, STATUS_CLOSED, STATUS_NEW, ConnectionTracker
from .utils import ExportError, export_connections

logger = logging.getLogger("wtfcalls.tui")

# (column key, header, fixed width or None for the two flexible address columns)
COLUMNS = (
    ("pid", "PID", 7),
    ("program", "Program", 18),
    ("local", "Local IP", None),
    ("lport", "LPort", 5),
    ("remote", "Remote Host", None),
    ("rport", "RPort", 5),
    ("dir", "Dir", 3),
    ("security", "Security", 12),
    ("in", "In", 8),
    ("out", "Out", 8),
    ("status", "Status", 6),
)
COLUMN_KEYS = tuple(c[0] for c in COLUMNS)
ADDRESS_MIN_WIDTH = 15
LOCAL_MAX_WIDTH = 39    # full IPv6 address
REMOTE_MAX_WIDTH = 60   # room for hostnames

SECURITY_TEXT = {
    'malicious': ("⚠ Malicious", "bold red"),
    'suspicious': ("! Suspicious", "yellow"),
    'trusted': ("✓ Trusted", "green"),
    'normal': ("Normal", ""),
}

SEARCH_PATTERNS = (
    # Process names
    ("firefox", "Firefox browser connections"),
    ("chrome", "Chrome browser connections"),
    ("safari", "Safari browser connections"),
    ("ssh", "SSH processes"),
    ("python", "Python process connections"),
    ("node", "Node.js connections"),
    # Ports
    ("port:80", "HTTP connections"),
    ("port:443", "HTTPS connections"),
    ("port:22", "SSH connections"),
    ("port:3306", "MySQL connections"),
    ("port:5432", "PostgreSQL connections"),
    ("port:6379", "Redis connections"),
    ("port:8080", "HTTP alternative"),
    # IP ranges
    ("127.0.0.1", "Localhost connections"),
    ("192.168.", "Local network (192.168.x.x)"),
    ("10.", "Private network (10.x.x.x)"),
    ("ipv4:", "IPv4 connections matching a fragment"),
    ("ipv6:", "IPv6 connections matching a fragment"),
    ("host:", "Remote hostname contains ..."),
    ("pid:", "Process ID contains ..."),
    # Status
    ("new", "New connections"),
    ("active", "Established connections"),
    ("closed", "Recently closed connections"),
    # Security
    ("suspicious", "Suspicious connections"),
    ("malicious", "Malicious connections"),
    ("trusted", "Trusted connections"),
    ("normal", "Connections that are not flagged"),
    # Directions
    ("outbound", "Outgoing connections"),
    ("inbound", "Incoming connections"),
)
# Sort modes cycled with "s": (name shown in the status bar, key function or None)
# (column key, label, descending by default); the keys are resolved in WTFCallsApp._sort_order
SORT_COLUMNS = (
    ("status", "Status", False),
    ("pid", "PID", False),
    ("program", "Program", False),
    ("local", "Local IP", False),
    ("lport", "LPort", False),
    ("remote", "Remote Host", False),
    ("rport", "RPort", False),
    ("dir", "Dir", False),
    ("security", "Security", True),
    ("in", "In", True),
    ("out", "Out", True),
)
SORT_LABELS = {key: label for key, label, _ in SORT_COLUMNS}
DEFAULT_SORT = ("status", False)
STATUS_RANK = {STATUS_NEW: 0, STATUS_ACTIVE: 1, STATUS_CLOSED: 2}
SECURITY_RANK = {'normal': 0, 'trusted': 1, 'suspicious': 2, 'malicious': 3}

# Refresh intervals in seconds that + and - step through
REFRESH_STEPS = (0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0)

DEFAULT_SUGGESTIONS = ("firefox", "port:443", "192.168.", "suspicious")
MAX_SUGGESTIONS = 8


def fit(text: str, width: int) -> str:
    """Shorten text to width characters, marking the cut with an ellipsis"""
    if len(text) <= width:
        return text
    if width <= 1:
        return text[:width]
    return text[:width - 1] + "…"


def format_bytes(value: float) -> str:
    """Format a byte count to a short human-readable string"""
    value = float(value or 0)
    for unit in ("B", "K", "M", "G"):
        if value < 1024:
            return f"{int(value)}B" if unit == "B" else f"{value:.1f}{unit}"
        value /= 1024
    return f"{value:.1f}T"


def format_duration(seconds: float) -> str:
    seconds = int(max(0, seconds))
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        return f"{hours}h {minutes:02d}m {secs:02d}s"
    if minutes:
        return f"{minutes}m {secs:02d}s"
    return f"{secs}s"


def format_seconds(seconds: float) -> str:
    """0.25 -> "0.25s", 2.0 -> "2s" """
    return f"{seconds:.2f}".rstrip("0").rstrip(".") + "s"


def ip_sort_key(ip: str) -> tuple:
    """Order addresses numerically: IPv4 before IPv6, anything else last"""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return (9, 0, ip or "")
    return (address.version, int(address), "")


def group_by_process(rows) -> list:
    """Group tracker rows by owning process, keeping the order of first
    appearance: [((pid, name), [Row, ...]), ...]"""
    groups = {}
    for row in rows:
        groups.setdefault((row.conn.pid, row.conn.process_name), []).append(row)
    return list(groups.items())


def address_widths(total_width: int) -> Tuple[int, int]:
    """Widths of the local and remote address columns for a terminal width"""
    fixed = sum(w for _, _, w in COLUMNS if w is not None)
    # 2 cells padding per column, 2 for the table border, 1 for the scrollbar
    available = total_width - fixed - 2 * len(COLUMNS) - 3
    local = max(ADDRESS_MIN_WIDTH, min(LOCAL_MAX_WIDTH, available // 2))
    remote = max(ADDRESS_MIN_WIDTH, min(REMOTE_MAX_WIDTH, available - local))
    return local, remote


class SearchModal(ModalScreen):
    """
    Modal search dialog. Dismisses with the query string (may be empty to
    clear the filter) or None when cancelled.
    """

    CSS = """
    SearchModal {
        align: center middle;
    }

    #search_dialog {
        width: 90;
        max-width: 100%;
        height: auto;
        max-height: 100%;
        border: solid $accent;
        background: $surface;
    }

    #search_title {
        padding: 0 1;
        text-style: bold;
    }

    #search_input {
        margin: 0 1;
    }

    #suggestions {
        height: auto;
        max-height: 10;
        margin: 0 1;
    }

    #search_help {
        height: auto;
        margin: 0 1;
        padding: 0 1;
        color: $text-muted;
    }
    """

    BINDINGS = [
        Binding("escape", "cancel", "Cancel"),
        Binding("up", "suggestion_up", "Previous", show=False),
        Binding("down", "suggestion_down", "Next", show=False),
        Binding("tab", "autocomplete", "Complete"),
    ]

    def __init__(self, current_filter: str = ""):
        super().__init__()
        self.initial_query = current_filter
        self.suggestions: List[Tuple[str, str]] = []
        self.selected = 0

    def compose(self) -> ComposeResult:
        with Vertical(id="search_dialog"):
            yield Label("Search connections", id="search_title")
            yield Input(
                value=self.initial_query,
                placeholder="firefox, 443, pid:1234, 192.168., host:google, new, suspicious ...",
                id="search_input",
            )
            suggestions = OptionList(id="suggestions")
            suggestions.can_focus = False  # keep typing focus in the input
            yield suggestions
            yield Static(Text(
                "Terms are combined with AND (space separated).\n"
                "Process: firefox, name:ssh      Ports: 443, port:8080      PID: pid:1234\n"
                "Address: 192.168., ipv4:10.0, ipv6:fe80, host:example.com\n"
                "Status: new, active, closed     Security: normal, trusted, suspicious, malicious\n"
                "Direction: inbound, outbound    Enter=apply (empty clears)  Tab=complete  Esc=cancel"
            ), id="search_help")

    def on_mount(self) -> None:
        self.query_one("#search_input", Input).focus()
        self._update_suggestions(self.initial_query)

    @staticmethod
    def _last_term(query: str) -> str:
        if not query or query[-1].isspace():
            return ""
        return query.split()[-1].lower()

    def _update_suggestions(self, query: str) -> None:
        term = self._last_term(query)
        if not term:
            wanted = [p for p in SEARCH_PATTERNS if p[0] in DEFAULT_SUGGESTIONS]
        else:
            starts = [p for p in SEARCH_PATTERNS if p[0].startswith(term) and p[0] != term]
            contains = [p for p in SEARCH_PATTERNS
                        if term in p[0] and p not in starts and p[0] != term]
            wanted = starts + contains
        self.suggestions = wanted[:MAX_SUGGESTIONS]

        option_list = self.query_one("#suggestions", OptionList)
        option_list.clear_options()
        option_list.add_options([
            Option(Text(f"{pattern:<12} {description}"), id=str(index))
            for index, (pattern, description) in enumerate(self.suggestions)
        ])
        self.selected = 0
        option_list.highlighted = 0 if self.suggestions else None

    def _move_selection(self, delta: int) -> None:
        if not self.suggestions:
            return
        self.selected = max(0, min(len(self.suggestions) - 1, self.selected + delta))
        self.query_one("#suggestions", OptionList).highlighted = self.selected

    def _complete(self, pattern: str) -> str:
        """The input value with its last term replaced by pattern"""
        value = self.query_one("#search_input", Input).value
        if not value or value[-1].isspace():
            return value + pattern
        head = value[:len(value) - len(value.split()[-1])]
        return head + pattern

    def on_input_changed(self, event: Input.Changed) -> None:
        self._update_suggestions(event.value)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        event.stop()
        self.dismiss(event.value.strip())

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        """A suggestion was clicked: complete with it and keep typing"""
        event.stop()
        index = event.option_index
        if 0 <= index < len(self.suggestions):
            self.selected = index
            self.action_autocomplete()

    def action_suggestion_up(self) -> None:
        self._move_selection(-1)

    def action_suggestion_down(self) -> None:
        self._move_selection(1)

    def action_autocomplete(self) -> None:
        if not (0 <= self.selected < len(self.suggestions)):
            return
        search_input = self.query_one("#search_input", Input)
        search_input.value = self._complete(self.suggestions[self.selected][0])
        search_input.cursor_position = len(search_input.value)
        search_input.focus()

    def action_cancel(self) -> None:
        self.dismiss(None)


class DetailModal(ModalScreen):
    """Everything known about one connection, including why it was flagged"""

    CSS = """
    DetailModal {
        align: center middle;
    }

    #detail_dialog {
        width: 84;
        max-width: 100%;
        height: auto;
        max-height: 100%;
        border: solid $accent;
        background: $surface;
        padding: 0 1;
        overflow-y: auto;
    }
    """

    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("enter", "close", "Close", show=False),
        Binding("q", "close", "Close", show=False),
    ]

    def __init__(self, conn, status: str, hostname: str = "", process_info: Optional[dict] = None):
        super().__init__()
        self.conn = conn
        self.status = status
        self.hostname = hostname
        self.process_info = process_info or {}

    def details(self) -> Text:
        conn = self.conn
        label, style = SECURITY_TEXT[security_label(conn)]
        text = Text()

        def line(name: str, value: str, value_style: str = "") -> None:
            text.append(f"{name:<12}", style="bold")
            text.append(f"{value}\n", style=value_style)

        line("Process", f"{conn.process_name} (PID {conn.pid or 'unknown'})")
        info = self.process_info
        for name, field in (("User", 'user'), ("Executable", 'exe'), ("Command", 'cmdline')):
            if info.get(field):
                line(name, info[field])
        if info.get('parent_pid'):
            line("Parent", f"{info.get('parent_name') or 'unknown'} (PID {info['parent_pid']})")
        line("Protocol", getattr(conn, 'proto', 'tcp').upper())
        line("Local", f"{conn.lip} port {conn.lp}")
        line("Remote", f"{conn.rip} port {conn.rp}")
        if self.hostname and self.hostname != conn.rip:
            line("Hostname", self.hostname)
        line("Direction", "outbound" if conn.direction == "out" else "inbound")
        line("Status", self.status)
        first_seen = getattr(conn, 'first_seen', conn.timestamp)
        line("First seen", time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(first_seen))
             + f"  ({format_duration(getattr(conn, 'duration', 0))} observed)")
        if getattr(conn, 'traffic_measured', False):
            line("Received", f"{format_bytes(conn.bytes_received)}  ({format_bytes(conn.rate_received)}/s)")
            line("Sent", f"{format_bytes(conn.bytes_sent)}  ({format_bytes(conn.rate_sent)}/s)")
        else:
            line("Traffic", "no byte counters available for this socket")
        line("Security", label, style)

        rules = (getattr(conn, 'context', None) or {}).get('rules') or []
        for name, description, level in rules:
            text.append(f"  - {name}", style="bold")
            text.append(f" (level {level})")
            if description:
                text.append(f": {description}")
            text.append("\n")
        if not rules and getattr(conn, 'notes', ''):
            text.append(f"  {conn.notes}\n")

        text.append("\nEsc / Enter to close", style="dim")
        return text

    def compose(self) -> ComposeResult:
        with Vertical(id="detail_dialog"):
            yield Static(self.details(), id="detail_text")

    def action_close(self) -> None:
        self.dismiss(None)


class KillModal(ModalScreen):
    """
    Confirmation before signalling a process. Dismisses with "term", "kill"
    or None (cancelled). Nothing is sent without an explicit y or K.
    """

    CSS = """
    KillModal {
        align: center middle;
    }

    #kill_dialog {
        width: 72;
        max-width: 100%;
        height: auto;
        max-height: 100%;
        border: solid $error;
        background: $surface;
        padding: 0 1;
    }
    """

    BINDINGS = [
        Binding("y", "confirm('term')", "Terminate"),
        Binding("K", "confirm('kill')", "Force kill"),
        Binding("n", "cancel", "Cancel"),
        Binding("escape", "cancel", "Cancel", show=False),
    ]

    def __init__(self, target: ProcessTarget, connection_count: int):
        super().__init__()
        self.target = target
        self.connection_count = connection_count

    def message(self) -> Text:
        text = Text()
        text.append("Terminate process?\n\n", style="bold")
        text.append(f"{'Process':<13}", style="bold")
        text.append(f"{self.target.name}\n")
        text.append(f"{'PID':<13}", style="bold")
        text.append(f"{self.target.pid}\n")
        text.append(f"{'Owner':<13}", style="bold")
        text.append(f"{self.target.username}\n")
        text.append(f"{'Connections':<13}", style="bold")
        text.append(f"{self.connection_count} shown for this process\n\n")
        text.append("y", style="bold")
        text.append("  terminate (SIGTERM, lets the process clean up)\n")
        text.append("K", style="bold")
        text.append("  force kill (SIGKILL, shift+k)\n")
        text.append("n", style="bold")
        text.append(" / Esc  cancel")
        return text

    def compose(self) -> ComposeResult:
        with Vertical(id="kill_dialog"):
            yield Static(self.message(), id="kill_text")

    def action_confirm(self, how: str) -> None:
        self.dismiss(how)

    def action_cancel(self) -> None:
        self.dismiss(None)


class ConfirmModal(ModalScreen):
    """Yes/no question. Dismisses with True only on an explicit y."""

    CSS = """
    ConfirmModal {
        align: center middle;
    }

    #confirm_dialog {
        width: 76;
        max-width: 100%;
        height: auto;
        max-height: 100%;
        border: solid $error;
        background: $surface;
        padding: 0 1;
    }
    """

    BINDINGS = [
        Binding("y", "answer(True)", "Yes"),
        Binding("n", "answer(False)", "No"),
        Binding("escape", "answer(False)", "Cancel", show=False),
    ]

    def __init__(self, message: Text):
        super().__init__()
        self.message = message

    def compose(self) -> ComposeResult:
        with Vertical(id="confirm_dialog"):
            yield Static(self.message, id="confirm_text")

    def action_answer(self, answer: bool) -> None:
        self.dismiss(answer)


class KeyedTable(DataTable):
    """
    Row-cursor table whose rows are identified by keys. update_rows() changes
    as little as possible and keeps cursor and scroll position.

    Navigation: Up/Down one row, PgUp/PgDn PAGE_STEP rows, Home/End first/last row.
    """

    PAGE_STEP = 10

    BINDINGS = [
        Binding("pageup", "move_rows(-1)", "Page up", show=False),
        Binding("pagedown", "move_rows(1)", "Page down", show=False),
        Binding("home", "jump('first')", "First row", show=False),
        Binding("end", "jump('last')", "Last row", show=False),
        Binding("ctrl+home", "jump('first')", "First row", show=False),
        Binding("ctrl+end", "jump('last')", "Last row", show=False),
    ]

    def __init__(self, **kwargs):
        super().__init__(cursor_type="row", zebra_stripes=True, show_header=True, **kwargs)
        self._column_keys: Tuple[str, ...] = ()
        self._keys: List[str] = []
        self._signatures: dict = {}

    def set_columns(self, columns) -> None:
        """Replace all columns: iterable of (key, label, width or None for auto)"""
        self.clear(columns=True)
        self._keys = []
        self._signatures = {}
        self._column_keys = tuple(key for key, _, _ in columns)
        for key, label, width in columns:
            self.add_column(label, width=width, key=key)

    def action_move_rows(self, pages: int) -> None:
        if self.row_count:
            target = self.cursor_row + pages * self.PAGE_STEP
            self.move_cursor(row=max(0, min(self.row_count - 1, target)))

    def action_jump(self, where: str) -> None:
        if self.row_count:
            self.move_cursor(row=0 if where == "first" else self.row_count - 1)

    def cursor_key(self) -> Optional[str]:
        if not self._keys:
            return None
        row = self.cursor_row
        return self._keys[row] if 0 <= row < len(self._keys) else None

    def update_rows(self, rows: List[Tuple[str, Tuple[Text, ...]]]) -> None:
        """Show exactly these rows (key, cells), changing as little as possible"""
        if not self._column_keys:
            return
        keys = [key for key, _ in rows]
        signatures = {key: tuple((cell.plain, str(cell.style)) for cell in cells)
                      for key, cells in rows}

        if keys == self._keys:
            # Same rows in the same order: only touch cells whose content changed
            for key, cells in rows:
                old = self._signatures.get(key)
                new = signatures[key]
                if old == new:
                    continue
                for column, cell, old_sig, new_sig in zip(self._column_keys, cells, old, new):
                    if old_sig != new_sig:
                        self.update_cell(key, column, cell)
            self._signatures = signatures
            return

        cursor_key = self.cursor_key()
        cursor_row = self.cursor_row
        scroll_y = self.scroll_y

        self.clear()
        for key, cells in rows:
            self.add_row(*cells, key=key)
        self._keys = keys
        self._signatures = signatures

        if not rows:
            return
        # Follow the row the cursor was on; if it is gone keep the position
        if cursor_key in signatures:
            target = keys.index(cursor_key)
        else:
            target = max(0, min(cursor_row, len(rows) - 1))
        try:
            self.move_cursor(row=target, scroll=False)
        except TypeError:  # older Textual without the scroll argument
            self.move_cursor(row=target)

        def restore_scroll() -> None:
            self.scroll_to(y=scroll_y, animate=False)
        restore_scroll()
        # Again once the new virtual size is known, so the offset is not clamped away
        self.call_after_refresh(restore_scroll)


class ConnectionTable(KeyedTable):
    """The main connection list"""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._widths: Optional[Tuple[int, int]] = None
        self._column_layout = None

    def on_resize(self, event) -> None:
        # Widgets reliably get Resize in every Textual version; the App does not
        handler = getattr(self.app, "table_resized", None)
        if handler is not None:
            handler()

    def set_layout(self, local: int, remote: int, rates: bool = False) -> bool:
        """(Re)create the columns for the given address column widths and
        traffic mode (totals or bytes/second).
        Returns True if the table was rebuilt and needs its rows again."""
        if self._column_layout == (local, remote, rates):
            return False
        self._column_layout = (local, remote, rates)
        self._widths = (local, remote)
        flexible = {"local": local, "remote": remote}
        self.set_columns([
            (key,
             label + "/s" if rates and key in ("in", "out") else label,
             width if width is not None else flexible[key])
            for key, label, width in COLUMNS
        ])
        return True


ALERT_COLUMNS = (
    ("time", "Time", 8),
    ("level", "Level", 10),
    ("program", "Program", 18),
    ("pid", "PID", 7),
    ("remote", "Remote", 34),
    ("rules", "Rules", 34),
    ("seen", "Seen", 9),
    ("state", "State", 7),
)
ALERT_LEVELS = {'critical': ("Malicious", "bold red"), 'warning': ("Suspicious", "yellow")}
ALERT_STATES = {
    'active': "connection is still open",
    'closed': "connection closed",
    'cleared': "connection still open but no longer flagged",
}


def _clock(timestamp) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(timestamp)) if timestamp else "unknown"


def alert_details_text(alert: dict, hostname: str = "") -> Text:
    """Everything recorded about an alert, for the alert detail dialog"""
    details = alert.get('details') or {}
    info = details.get('process_info') or {}
    label, style = ALERT_LEVELS.get(alert.get('level'), ("Suspicious", "yellow"))
    text = Text()

    def heading(title: str) -> None:
        text.append(f"{title}\n", style="bold underline")

    def line(name: str, value, value_style: str = "") -> None:
        text.append(f"  {name:<12}", style="bold")
        text.append(f"{value if value not in (None, '') else 'unknown'}\n", style=value_style)

    heading(f"Alert #{alert.get('id', '?')}")
    line("Raised", _clock(alert.get('timestamp')))
    line("Level", f"{label} (threat level {details.get('threat_level', '?')})", style)
    state = details.get('state', 'active')
    line("State", f"{state}: {ALERT_STATES.get(state, '')}")
    for rule in details.get('rules') or []:
        text.append("  Rule        ", style="bold")
        text.append(rule.get('name', ''), style="bold")
        if rule.get('description'):
            text.append(f": {rule['description']}")
        text.append(f" (level {rule.get('threat_level', '?')})\n")
    if not details.get('rules') and details.get('notes'):
        line("Reason", details['notes'])

    text.append("\n")
    heading("Process")
    line("Name", f"{details.get('process')} (PID {details.get('pid') or 'unknown'})")
    line("User", info.get('user'))
    line("Executable", info.get('exe'))
    line("Command", info.get('cmdline'))
    line("Directory", info.get('cwd'))
    line("Started", _clock(info.get('started')) if info.get('started') else None)
    if info.get('parent_pid'):
        line("Parent", f"{info.get('parent_name') or 'unknown'} (PID {info['parent_pid']})")
    else:
        line("Parent", None)

    text.append("\n")
    heading("Connection")
    line("Protocol", str(details.get('protocol', 'tcp')).upper())
    line("Direction", "inbound" if details.get('direction') == "in" else "outbound")
    line("Local", f"{details.get('local_ip')} port {details.get('local_port')}")
    line("Remote", f"{details.get('remote_ip')} port {details.get('remote_port')}")
    if hostname and hostname != details.get('remote_ip'):
        line("Hostname", hostname)
    first, last = details.get('first_seen'), details.get('last_seen')
    line("First seen", _clock(first))
    line("Last seen", _clock(last) + (f"  ({format_duration(last - first)} observed)"
                                      if first and last else ""))
    if details.get('ended'):
        line("Ended", _clock(details['ended']))
    if details.get('traffic_measured'):
        line("Received", format_bytes(details.get('bytes_received', 0)))
        line("Sent", format_bytes(details.get('bytes_sent', 0)))
    else:
        line("Traffic", "no byte counters available for this socket")

    text.append("\nEsc / Enter to close", style="dim")
    return text


class TextModal(ModalScreen):
    """Scrollable read-only text dialog; Esc, Enter or q closes it"""

    CSS = """
    TextModal {
        align: center middle;
    }

    #text_dialog {
        width: 100;
        max-width: 100%;
        height: auto;
        max-height: 100%;
        border: solid $accent;
        background: $surface;
        padding: 0 1;
        overflow-y: auto;
    }
    """

    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("enter", "close", "Close", show=False),
        Binding("q", "close", "Close", show=False),
    ]

    def __init__(self, text: Text):
        super().__init__()
        self.text = text

    def compose(self) -> ComposeResult:
        with Vertical(id="text_dialog"):
            yield Static(self.text, id="text_body")

    def action_close(self) -> None:
        self.dismiss(None)


class AlertsScreen(ModalScreen):
    """History of security alerts, newest first. Enter shows an alert in full."""

    CSS = """
    AlertsScreen {
        align: center middle;
    }

    #alerts_dialog {
        width: 100%;
        height: 100%;
        border: solid $warning;
        background: $surface;
    }

    #alerts_title {
        padding: 0 1;
        text-style: bold;
    }

    #alerts_table {
        height: 1fr;
    }
    """

    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("a", "close", "Close", show=False),
        Binding("q", "close", "Close", show=False),
    ]

    def __init__(self, get_alerts, resolve):
        super().__init__()
        self.get_alerts = get_alerts      # () -> list of alert dicts
        self.resolve = resolve            # ip -> hostname
        self._alerts = {}
        self.title_text = ""

    def compose(self) -> ComposeResult:
        with Vertical(id="alerts_dialog"):
            yield Static(Text("Security alerts"), id="alerts_title")
            yield KeyedTable(id="alerts_table")

    def on_mount(self) -> None:
        table = self.query_one("#alerts_table", KeyedTable)
        table.set_columns(ALERT_COLUMNS)
        table.focus()
        self.refresh_alerts()
        self.set_interval(1.0, self.refresh_alerts)

    def refresh_alerts(self) -> None:
        alerts = list(self.get_alerts())
        alerts.sort(key=lambda alert: (alert.get('timestamp', 0), alert.get('id', 0)), reverse=True)
        self._alerts = {str(alert.get('id')): alert for alert in alerts}

        rows = []
        for alert in alerts:
            details = alert.get('details') or {}
            state = details.get('state', 'active')
            base = "" if state == 'active' else "dim"
            label, style = ALERT_LEVELS.get(alert.get('level'), ("Suspicious", "yellow"))
            host = self.resolve(details.get('remote_ip') or "")
            rules = ", ".join(rule.get('name', '') for rule in details.get('rules') or []) \
                or details.get('notes', '')
            first, last = details.get('first_seen'), details.get('last_seen')
            rows.append((str(alert.get('id')), (
                Text(time.strftime("%H:%M:%S", time.localtime(alert.get('timestamp', 0))), style=base),
                Text(label, style=(style + " " + base).strip()),
                Text(fit(str(details.get('process') or ''), 18), style=base),
                Text(str(details.get('pid') or "-"), style=base),
                Text(fit(f"{host}:{details.get('remote_port')}", 34), style=base),
                Text(fit(rules, 34), style=base),
                Text(format_duration(last - first) if first and last else "-", style=base),
                Text(state, style=base),
            )))
        self.query_one("#alerts_table", KeyedTable).update_rows(rows)

        active = sum(1 for a in alerts if (a.get('details') or {}).get('state') == 'active')
        title = (f"Security alerts: {len(alerts)} total, {active} active"
                 "   (Enter = details, Esc = close)") if alerts else \
            "Security alerts: none so far   (Esc = close)"
        self.title_text = title
        self.query_one("#alerts_title", Static).update(Text(title))

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        event.stop()
        alert = self._alerts.get(event.row_key.value)
        if alert is not None:
            host = self.resolve((alert.get('details') or {}).get('remote_ip') or "")
            self.app.push_screen(TextModal(alert_details_text(alert, host)))

    def action_close(self) -> None:
        self.dismiss(None)


FILE_COLUMNS = (
    ("fd", "FD", 5),
    ("mode", "Mode", 5),
    ("path", "Path", None),
)


class OpenFilesScreen(ModalScreen):
    """Regular files a process has open (snapshot; r reloads)"""

    CSS = """
    OpenFilesScreen {
        align: center middle;
    }

    #files_dialog {
        width: 100%;
        height: 100%;
        border: solid $accent;
        background: $surface;
    }

    #files_title {
        padding: 0 1;
        text-style: bold;
    }

    #files_table {
        height: 1fr;
    }
    """

    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("o", "close", "Close", show=False),
        Binding("q", "close", "Close", show=False),
        Binding("r", "reload", "Reload"),
    ]

    def __init__(self, target: ProcessTarget, files: list):
        super().__init__()
        self.target = target
        self.files = files
        self.title_text = ""

    def compose(self) -> ComposeResult:
        with Vertical(id="files_dialog"):
            yield Static(Text("Open files"), id="files_title")
            yield KeyedTable(id="files_table")

    def on_mount(self) -> None:
        table = self.query_one("#files_table", KeyedTable)
        table.set_columns(FILE_COLUMNS)
        table.focus()
        self.show_files()

    def show_files(self, note: str = "") -> None:
        rows = [(f"{index}", (
            Text(str(item['fd']) if item['fd'] is not None else "-"),
            Text(item['mode'] or "-"),
            Text(item['path']),
        )) for index, item in enumerate(self.files)]
        self.query_one("#files_table", KeyedTable).update_rows(rows)
        title = (f"Open files of {self.target.describe()}, user {self.target.username}: "
                 f"{len(self.files)}   (r = reload, Esc = close)")
        if note:
            title += f"   {note}"
        self.title_text = title
        self.query_one("#files_title", Static).update(Text(title))

    def action_reload(self) -> None:
        try:
            self.files = list_open_files(self.target)
        except ProcessControlError as exc:
            self.show_files(str(exc))
            return
        self.show_files()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        event.stop()

    def action_close(self) -> None:
        self.dismiss(None)


LISTEN_COLUMNS = (
    ("proto", "Proto", 5),
    ("address", "Address", 39),
    ("port", "Port", 5),
    ("pid", "PID", 7),
    ("program", "Program", 24),
    ("exposure", "Reachable from", 20),
    ("conns", "Inbound", 7),
)
EXPOSURE_TEXT = {
    'all': ("all interfaces", "yellow"),
    'address': ("this address only", ""),
    'local': ("this machine only", "dim"),
}


class ListeningScreen(ModalScreen):
    """Sockets this machine accepts connections on, most exposed first"""

    CSS = """
    ListeningScreen {
        align: center middle;
    }

    #listen_dialog {
        width: 100%;
        height: 100%;
        border: solid $accent;
        background: $surface;
    }

    #listen_title {
        padding: 0 1;
        text-style: bold;
    }

    #listen_table {
        height: 1fr;
    }
    """

    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("l", "close", "Close", show=False),
        Binding("q", "close", "Close", show=False),
    ]

    def __init__(self, get_listening):
        super().__init__()
        self.get_listening = get_listening   # () -> tracker.listening_sockets()
        self.title_text = ""

    def compose(self) -> ComposeResult:
        with Vertical(id="listen_dialog"):
            yield Static(Text("Listening ports"), id="listen_title")
            yield KeyedTable(id="listen_table")

    def on_mount(self) -> None:
        table = self.query_one("#listen_table", KeyedTable)
        table.set_columns(LISTEN_COLUMNS)
        table.focus()
        self.refresh_listening()
        self.set_interval(1.0, self.refresh_listening)

    def refresh_listening(self) -> None:
        entries = self.get_listening()
        rows = []
        for entry in entries:
            label, style = EXPOSURE_TEXT[entry['exposure']]
            rows.append((
                repr((entry['proto'], entry['ip'], entry['port'], entry['pid'])),
                (
                    Text(entry['proto'].upper()),
                    Text("* (any)" if entry['ip'] == '*' else fit(entry['ip'], 39)),
                    Text(str(entry['port'])),
                    Text(str(entry['pid']) if entry['pid'] else "-"),
                    Text(fit(entry['name'] or "", 24)),
                    Text(label, style=style),
                    Text(str(entry['connections']) if entry['connections'] else "-"),
                )))
        self.query_one("#listen_table", KeyedTable).update_rows(rows)

        exposed = sum(1 for entry in entries if entry['exposure'] == 'all')
        self.title_text = (f"Listening ports: {len(entries)} sockets, "
                           f"{exposed} reachable on all interfaces   (Esc = close)")
        self.query_one("#listen_title", Static).update(Text(self.title_text))

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        event.stop()

    def action_close(self) -> None:
        self.dismiss(None)


class SortModal(ModalScreen):
    """
    Choose the sort column and its direction: Space selects the highlighted
    column, left/right switches the direction of the highlighted column, Enter
    applies. Dismisses with (column key, descending) or None when cancelled.
    """

    CSS = """
    SortModal {
        align: center middle;
    }

    #sort_dialog {
        width: 46;
        max-width: 100%;
        height: auto;
        max-height: 100%;
        border: solid $accent;
        background: $surface;
    }

    #sort_title {
        padding: 0 1;
        text-style: bold;
    }

    #sort_columns {
        height: auto;
        max-height: 100%;
        margin: 0 1;
    }

    #sort_help {
        height: auto;
        padding: 0 2;
        color: $text-muted;
    }
    """

    BINDINGS = [
        Binding("escape", "cancel", "Cancel"),
        Binding("s", "cancel", "Cancel", show=False),
        Binding("q", "cancel", "Cancel", show=False),
        Binding("space", "mark", "Select column"),
        # priority: the list would otherwise take Enter for itself
        Binding("enter", "apply", "Apply", priority=True),
        Binding("left", "toggle_direction", "Direction"),
        Binding("right", "toggle_direction", "Direction", show=False),
    ]

    def __init__(self, column: str = DEFAULT_SORT[0], descending: bool = DEFAULT_SORT[1]):
        super().__init__()
        self.current = column
        # Every column remembers its own direction while the dialog is open
        self.directions = {key: default for key, _, default in SORT_COLUMNS}
        self.directions[column] = descending

    def compose(self) -> ComposeResult:
        with Vertical(id="sort_dialog"):
            yield Label("Sort by", id="sort_title")
            yield OptionList(id="sort_columns")
            yield Static(Text("↑/↓ move   Space select column (●)\n←/→ direction   Enter apply   Esc cancel"),
                         id="sort_help")

    def on_mount(self) -> None:
        keys = [key for key, _, _ in SORT_COLUMNS]
        self._fill(keys.index(self.current) if self.current in keys else 0)
        self.query_one("#sort_columns", OptionList).focus()

    def _fill(self, highlighted: int) -> None:
        option_list = self.query_one("#sort_columns", OptionList)
        option_list.clear_options()
        option_list.add_options([
            Option(Text(f"{'●' if key == self.current else ' '} {label:<13}"
                        f"{'▼ descending' if self.directions[key] else '▲ ascending'}"), id=key)
            for key, label, _ in SORT_COLUMNS
        ])
        option_list.highlighted = highlighted

    def selection(self) -> Tuple[str, bool]:
        """(column key, descending) of the highlighted line"""
        index = self.query_one("#sort_columns", OptionList).highlighted or 0
        key = SORT_COLUMNS[index][0]
        return key, self.directions[key]

    def action_toggle_direction(self) -> None:
        index = self.query_one("#sort_columns", OptionList).highlighted or 0
        key = SORT_COLUMNS[index][0]
        self.directions[key] = not self.directions[key]
        self._fill(index)

    def on_option_list_option_selected(self, event: OptionList.OptionSelected) -> None:
        """Click on a column: select it, like Space"""
        event.stop()
        self.current = SORT_COLUMNS[event.option_index][0]
        self._fill(event.option_index)

    def action_mark(self) -> None:
        """Space: make the highlighted column the sort column; the dialog stays open"""
        index = self.query_one("#sort_columns", OptionList).highlighted or 0
        self.current = SORT_COLUMNS[index][0]
        self._fill(index)

    def action_apply(self) -> None:
        """Enter: sort by the selected (●) column in the direction shown for it"""
        self.dismiss((self.current, self.directions[self.current]))

    def action_cancel(self) -> None:
        self.dismiss(None)


class ChartArea(Static):
    """The drawing area of the chart; tells its screen when its size changed"""

    def on_resize(self, event) -> None:
        handler = getattr(self.screen, "refresh_chart", None)
        if handler is not None:
            handler()


class ChartScreen(ModalScreen):
    """Traffic over time, of everything or of one process"""

    CSS = """
    ChartScreen {
        align: center middle;
    }

    #chart_dialog {
        width: 100%;
        height: 100%;
        border: solid $accent;
        background: $surface;
    }

    #chart_title, #chart_legend, #chart_help {
        height: auto;
        padding: 0 1;
    }

    #chart_title {
        text-style: bold;
    }

    #chart_area {
        height: 1fr;
        padding: 0 1;
    }
    """

    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("q", "close", "Close", show=False),
        Binding("c", "close", "Close", show=False),
        Binding("p", "close", "Close", show=False),
        Binding("left", "change_range(-1)", "Shorter"),
        Binding("right", "change_range(1)", "Longer"),
        Binding("m", "cycle_mode", "In/Out"),
        Binding("b", "set_mode('both')", "Both", show=False),
        Binding("i", "set_mode('in')", "In", show=False),
        Binding("o", "set_mode('out')", "Out", show=False),
    ] + [Binding(str(number), f"set_range({number - 1})", label, show=False)
         for number, (label, _) in enumerate(RANGES, 1)]

    # How often to look for new samples; drawing only happens when there are any
    CHECK_INTERVAL = 0.1

    def __init__(self, history, key=None, title: str = "all connections",
                 range_index: int = 1, mode: str = "both"):
        super().__init__()
        self.history = history          # TrafficHistory
        self.key = key                  # (pid, name), or None for everything
        self.subject = title
        self.range_index = max(0, min(len(RANGES) - 1, range_index))
        self.mode = mode if mode in MODES else "both"
        self.points = []                # what is currently drawn
        self._drawn = None              # history version, size and settings of the last drawing

    def compose(self) -> ComposeResult:
        with Vertical(id="chart_dialog"):
            yield Static(Text(""), id="chart_title")
            yield Static(Text(""), id="chart_legend")
            yield ChartArea(Text(""), id="chart_area")
            yield Static(Text(""), id="chart_help")

    def on_mount(self) -> None:
        self.refresh_chart()
        self.set_interval(self.CHECK_INTERVAL, self.refresh_chart)

    @property
    def seconds(self) -> int:
        return RANGES[self.range_index][1]

    def refresh_chart(self) -> None:
        """Redraw if there is new data or the size or settings changed"""
        area = self.query_one("#chart_area", ChartArea)
        # content_size excludes the padding
        width, height = area.content_size.width, area.content_size.height
        state = (self.history.version, width, height, self.range_index, self.mode)
        if state == self._drawn:
            return
        self._drawn = state

        seconds = self.seconds
        self.points = self.history.points(self.key, seconds, max(0, width - GUTTER) * 2)
        area.update(render_chart(self.points, width, height, self.mode,
                                 self.history.ended, seconds, format_bytes))

        started = self.history.started
        title = Text(f"Traffic: {self.subject}")
        if started is not None:
            title.append("   recorded since " + time.strftime(
                "%H:%M:%S" if time.time() - started < 86400 else "%d %b %H:%M",
                time.localtime(started)), style="dim")
        self.query_one("#chart_title", Static).update(title)
        self.query_one("#chart_legend", Static).update(self.legend())
        self.query_one("#chart_help", Static).update(self.help_line())

    def legend(self) -> Text:
        """Current, average and peak rate and the amount transferred in the range shown"""
        stats = summarize(self.points, self.history.totals(self.key, self.seconds))
        text = Text()
        for name, label, style in (("in", "▲ In ", IN_STYLE), ("out", "▼ Out", OUT_STYLE)):
            if self.mode not in ("both", name):
                continue
            values = stats[name]
            if text:
                text.append("\n")
            text.append(label, style=f"bold {style}")
            text.append(f"  now {format_bytes(values['now']) + '/s':<10}"
                        f"avg {format_bytes(values['avg']) + '/s':<10}"
                        f"peak {format_bytes(values['peak']) + '/s':<10}"
                        f"total {format_bytes(values['total'])}")
        return text

    def help_line(self) -> Text:
        text = Text("←/→ range  ", style="dim")
        for index, (label, _) in enumerate(RANGES):
            text.append(f" {label} ", style="reverse bold" if index == self.range_index else "dim")
        text.append(f"   m: {MODE_LABELS[self.mode]}   Esc close", style="dim")
        return text

    def action_change_range(self, delta: int) -> None:
        self.action_set_range(self.range_index + delta)

    def action_set_range(self, index: int) -> None:
        self.range_index = max(0, min(len(RANGES) - 1, index))
        self.refresh_chart()

    def action_cycle_mode(self) -> None:
        self.action_set_mode(MODES[(MODES.index(self.mode) + 1) % len(MODES)])

    def action_set_mode(self, mode: str) -> None:
        self.mode = mode
        self.refresh_chart()

    def action_close(self) -> None:
        self.dismiss(None)


class TraceScreen(ModalScreen):
    """Live system calls of one process (strace). Closing the screen detaches."""

    CSS = """
    TraceScreen {
        align: center middle;
    }

    #trace_dialog {
        width: 100%;
        height: 100%;
        border: solid $accent;
        background: $surface;
    }

    #trace_title, #trace_help {
        height: auto;
        padding: 0 1;
    }

    #trace_title {
        text-style: bold;
    }

    #trace_log {
        height: 1fr;
        padding: 0 1;
        background: $surface;
    }
    """

    BINDINGS = [
        Binding("escape", "close", "Close"),
        Binding("q", "close", "Close", show=False),
        Binding("T", "close", "Close", show=False),
        Binding("space", "toggle_pause", "Pause"),
        Binding("c", "clear", "Clear"),
        Binding("n", "set_category('network')", "Network"),
        Binding("f", "set_category('file')", "Files"),
        Binding("p", "set_category('process')", "Processes"),
        Binding("a", "set_category('all')", "All calls"),
    ]

    MAX_LINES = 5000          # kept in the log
    MAX_PENDING = 20000       # waiting to be shown; beyond that lines are dropped
    FLUSH_INTERVAL = 0.1
    FLUSH_LINES = 400         # shown per flush, so a flood cannot stall the interface

    def __init__(self, subject: str, pid: int, build_command=trace_command,
                 category: str = "network"):
        super().__init__()
        self.subject = subject
        self.pid = pid
        self.build_command = build_command    # (pid, category) -> command line
        self.category = category if category in CATEGORY_KEYS else "network"
        self.paused = False
        self.lines = 0            # lines received since the last clear
        self.dropped = 0
        self.state = "starting"
        self.title_text = ""
        self._pending: List[str] = []
        self._process = None
        self._hinted = False

    def compose(self) -> ComposeResult:
        with Vertical(id="trace_dialog"):
            yield Static(Text(""), id="trace_title")
            yield RichLog(id="trace_log", max_lines=self.MAX_LINES, wrap=False,
                          highlight=False, markup=False, auto_scroll=True)
            yield Static(Text(""), id="trace_help")

    def on_mount(self) -> None:
        self.query_one("#trace_log", RichLog).focus()
        self._start()
        self.set_interval(self.FLUSH_INTERVAL, self._flush)

    def on_unmount(self) -> None:
        self._stop()

    # ------------------------------------------------------- the tracer

    def _start(self) -> None:
        self._stop()
        self.state = "starting"
        self._hinted = False
        # exclusive: a previous tracer of this screen is cancelled
        self.run_worker(self._trace(self.category), exclusive=True, group="trace")
        self._render_title()

    def _stop(self) -> None:
        process, self._process = self._process, None
        if process is not None and process.returncode is None:
            try:
                process.terminate()   # strace detaches from the process and exits
            except ProcessLookupError:
                pass

    async def _trace(self, category: str) -> None:
        process = None
        try:
            command = self.build_command(self.pid, category)
            process = await asyncio.create_subprocess_exec(
                *command, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE, limit=1024 * 1024,
                env=dict(os.environ, **TRACE_ENVIRONMENT))
            self._process = process
            self.state = "running"
            while True:
                try:
                    raw = await process.stderr.readline()
                except ValueError:
                    continue          # a line longer than the limit: skip it
                if not raw:
                    break
                self._receive(raw.decode(errors='replace').rstrip('\n'))
            code = await process.wait()
            self.state = "ended" if code == 0 else f"ended (exit code {code})"
        except (TraceError, OSError) as exc:
            self._receive(f"strace: {exc}")
            self.state = "failed"
        finally:
            if process is not None and process.returncode is None:
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass

    def _receive(self, line: str) -> None:
        self.lines += 1
        if len(self._pending) >= self.MAX_PENDING:
            self.dropped += 1
            return
        self._pending.append(line)
        if is_permission_error(line) and not self._hinted:
            self._hinted = True
            self._pending.append("strace: " + PERMISSION_HINT)

    def _flush(self) -> None:
        """Move received lines into the log (unless paused) and update the title"""
        if not self.paused and self._pending:
            batch, self._pending = self._pending[:self.FLUSH_LINES], self._pending[self.FLUSH_LINES:]
            log = self.query_one("#trace_log", RichLog)
            for line in batch:
                log.write(style_line(line))
        self._render_title()

    def _render_title(self) -> None:
        parts = [f"Trace: {self.subject}", CATEGORY_LABELS[self.category], self.state,
                 f"{self.lines} lines"]
        if self.dropped:
            parts.append(f"{self.dropped} dropped")
        if self.paused:
            parts.append(f"PAUSED ({len(self._pending)} waiting)")
        title = "  |  ".join(parts)
        if title != self.title_text:
            self.title_text = title
            self.query_one("#trace_title", Static).update(Text(title))
            help_text = Text("", style="dim")
            for key, (name, label, _) in zip("nfpa", CATEGORIES):
                help_text.append(f" {key} {label} ",
                                 style="reverse bold" if name == self.category else "dim")
            help_text.append("   Space pause   c clear   Esc close (detaches)", style="dim")
            self.query_one("#trace_help", Static).update(help_text)

    # ---------------------------------------------------------- actions

    def action_set_category(self, category: str) -> None:
        if category == self.category:
            return
        self.category = category
        self._pending.clear()
        self._receive(f"strace: now tracing: {CATEGORY_LABELS[category]}")
        self._start()

    def action_toggle_pause(self) -> None:
        self.paused = not self.paused
        self._render_title()

    def action_clear(self) -> None:
        self._pending.clear()
        self.lines = self.dropped = 0
        self.query_one("#trace_log", RichLog).clear()
        self._render_title()

    def action_close(self) -> None:
        self._stop()
        self.dismiss(None)


class DebugDisplay(Static):
    """Shows the most recent debug messages (--debug)"""

    MAX_MESSAGES = 4

    def __init__(self, **kwargs):
        super().__init__(Text("DEBUG: ready"), **kwargs)
        self.messages: List[str] = []

    def add_debug(self, message: str) -> None:
        self.messages.append(f"{time.strftime('%H:%M:%S')} {message}")
        del self.messages[:-self.MAX_MESSAGES]
        self.update(Text("\n".join(self.messages)))


class StatusDisplay(Static):
    """One-line status bar"""

    def __init__(self, **kwargs):
        super().__init__(Text("Initializing..."), **kwargs)
        self.text = "Initializing..."

    def show(self, text: str, frozen: bool = False) -> None:
        self.text = text
        self.set_class(frozen, "frozen")
        # Text, not str: user input (search filter) must never be parsed as markup
        self.update(Text(text, no_wrap=True, overflow="ellipsis"))


class WTFCallsApp(App):
    """Interactive connection monitor"""

    CSS = """
    ConnectionTable {
        height: 1fr;
        border: solid $accent;
        scrollbar-size-vertical: 1;
    }

    StatusDisplay {
        height: 1;
        background: $accent;
        color: $text;
        padding: 0 1;
    }

    StatusDisplay.frozen {
        background: $warning;
    }

    DebugDisplay {
        height: 6;
        background: $surface;
        border: solid $primary;
        padding: 0 1;
    }
    """

    TITLE = "WTFCalls - Interactive Network Monitor"

    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("escape", "quit", "Quit", show=False),
        Binding("ctrl+c", "quit", "Quit", show=False),
        Binding("r", "refresh", "Refresh"),
        Binding("R", "reset", "Reset"),
        Binding("space", "toggle_freeze", "Freeze"),
        Binding("/", "open_search", "Search"),
        Binding("ctrl+l", "clear_search", "Clear search", show=False),
        Binding("s", "open_sort", "Sort"),
        Binding("c", "show_chart(False)", "Chart"),
        Binding("p", "show_chart(True)", "Process chart", show=False),
        Binding("plus,equals_sign", "change_interval(-1)", "Faster", show=False),
        Binding("minus", "change_interval(1)", "Slower", show=False),
        Binding("A", "toggle_auto_interval", "Auto refresh", show=False),
        Binding("t", "toggle_rates", "Total/Rate"),
        Binding("e", "export", "Export"),
        Binding("k", "kill_process", "Kill"),
        Binding("a", "show_alerts", "Alerts"),
        Binding("l", "show_listening", "Listening"),
        Binding("o", "show_open_files", "Files"),
        Binding("T", "trace_process", "Trace"),
        Binding("g", "toggle_group", "Group"),
        Binding("x", "close_connection", "Cut", show=False),
    ]

    def __init__(self, config: dict, tracker: Optional[ConnectionTracker] = None,
                 conn_filter: Optional[ConnectionFilter] = None,
                 dns_resolver: Optional[DNSResolver] = None,
                 allow_kill: bool = True, **kwargs):
        super().__init__(**kwargs)
        self.config = config
        # 'auto': the interval follows the cost of a poll and the activity (see pacing.py)
        # (the default when no interval is given)
        self.auto_interval = config.get('poll_interval') in (None, 'auto')
        self.refresh_interval = 1.0 if self.auto_interval else \
            max(0.1, float(config.get('poll_interval') or 1.0))
        self._startup_interval = self.refresh_interval
        self._refresh_timer = None
        self._pacer = AutoInterval(self.refresh_interval)

        self.dns_resolver = dns_resolver or DNSResolver(
            enable_resolution=not config.get('show_ip', False))
        self.conn_filter = conn_filter if conn_filter is not None else ConnectionFilter.from_config(config)
        self.tracker = tracker or ConnectionTracker(config)

        self.frozen = False
        self.frozen_timestamp: Optional[float] = None
        self.current_search_filter = ""
        # False when the connections are not real (demo): the PIDs must not be
        # signalled or inspected
        self.allow_kill = allow_kill
        self.trace_command = trace_command    # (pid, category) -> strace command line

        self._poll_lock = asyncio.Lock()
        self._error = ""
        self._flash = ""
        self._flash_timer = None
        self._counts = (0, 0, 0, 0)
        self._rows = {}          # table row key -> tracker Row currently shown
        self._visible = []       # all rows that pass filters and search (also when collapsed)
        self.grouped = False     # one summary row per process
        self.expanded = set()    # (pid, name) of processes expanded in the grouped view
        self._group_count = 0
        self.sort_column, self.sort_desc = DEFAULT_SORT   # key from SORT_COLUMNS, descending?
        self.show_rates = False  # In/Out columns: totals or bytes/second

        self.connection_table: Optional[ConnectionTable] = None
        self.status_display: Optional[StatusDisplay] = None
        self.debug_display: Optional[DebugDisplay] = None

    # ----------------------------------------------------------- layout

    def compose(self) -> ComposeResult:
        yield Header()
        with Vertical():
            self.status_display = StatusDisplay()
            yield self.status_display
            self.connection_table = ConnectionTable()
            yield self.connection_table
            if self.config.get('debug'):
                self.debug_display = DebugDisplay()
                yield self.debug_display
        yield Footer()

    async def on_mount(self) -> None:
        self._apply_widths()
        await self.refresh_data()
        self.debug(f"startup: {len(self.tracker.active_connections)} connections")
        self._refresh_timer = self.set_interval(self.refresh_interval, self._timer_tick)

    def on_unmount(self) -> None:
        self.dns_resolver.shutdown()

    def table_resized(self) -> None:
        """Called by the connection table when its width changed"""
        if self._apply_widths():
            self.update_display()

    def _apply_widths(self) -> bool:
        if not self.connection_table:
            return False
        # The table spans the full width; before the first layout fall back to the app size
        width = self.connection_table.size.width or self.size.width
        return self.connection_table.set_layout(*address_widths(width), self.show_rates)

    def debug(self, message: str) -> None:
        if self.debug_display:
            self.debug_display.add_debug(message)

    # ------------------------------------------------------------- data

    async def _timer_tick(self) -> None:
        # Skip this tick if the previous poll is still running
        if not self._poll_lock.locked():
            await self.refresh_data()

    async def refresh_data(self) -> None:
        """Poll (unless frozen) and redraw. Never raises."""
        async with self._poll_lock:
            try:
                if not self.frozen:
                    before = set(self.tracker.active_connections)
                    started = time.monotonic()
                    # Collecting spawns subprocesses and reads /proc: keep it off the UI loop
                    await asyncio.to_thread(self.tracker.poll)
                    if self.auto_interval:
                        # Fast while connections come and go or a chart is watched
                        active = (set(self.tracker.active_connections) != before
                                  or isinstance(self.screen, ChartScreen))
                        self._set_interval(self._pacer.update(time.monotonic() - started, active))
                self._error = ""
            except Exception as exc:
                logger.exception("Polling connections failed")
                self._error = f"{type(exc).__name__}: {exc}"
                self.debug(f"poll failed: {self._error}")
        try:
            self.update_display()
        except Exception as exc:
            logger.exception("Updating the display failed")
            self._error = f"{type(exc).__name__}: {exc}"
            self._render_status()

    def update_display(self) -> None:
        """Redraw table and status bar from the tracker state"""
        if not self.connection_table or not self.status_display:
            return

        # While frozen, time stands still too: nothing ages out of NEW/CLOSED
        now = self.frozen_timestamp if self.frozen and self.frozen_timestamp else time.time()
        view = self.tracker.view(now, self.conn_filter, self.current_search_filter,
                                 self.dns_resolver.resolve, *self._sort_order())

        self._visible = view.rows
        if self.grouped:
            table_rows = self._grouped_rows(view.rows)
        else:
            self._rows = {repr(row.key): row for row in view.rows}
            table_rows = [(repr(row.key), self.format_connection_row(row.conn, row.status))
                          for row in view.rows]
        self.connection_table.update_rows(table_rows)
        self._counts = (view.active, view.new, view.closed, view.suspicious)
        self._render_status()

    def _grouped_rows(self, rows) -> list:
        """Table rows for the per-process view: one summary row per process,
        followed by its connections when the process is expanded"""
        groups = group_by_process(rows)
        if self.sort_column in ("in", "out"):
            # Order processes by their total, like the connections are
            attr = self._traffic_attr()
            groups.sort(key=lambda g: sum(getattr(r.conn, attr, 0) or 0 for r in g[1]
                                          if getattr(r.conn, 'traffic_measured', False)),
                        reverse=self.sort_desc)

        self._rows = {}
        self._group_count = len(groups)
        table_rows = []
        for group_key, members in groups:
            key = "group:" + repr(group_key)
            expanded = group_key in self.expanded
            # k and o on a summary row act on the process, via any of its connections
            self._rows[key] = members[0]
            table_rows.append((key, self.format_group_row(group_key, members, expanded)))
            if expanded:
                for row in members:
                    self._rows[repr(row.key)] = row
                    table_rows.append((repr(row.key),
                                       self.format_connection_row(row.conn, row.status, indent=True)))
        # Forget expansion state of processes that are gone
        self.expanded &= {group_key for group_key, _ in groups}
        return table_rows

    def format_group_row(self, group_key, members, expanded: bool) -> Tuple[Text, ...]:
        """Summary row of one process in the grouped view"""
        local_width, remote_width = self.connection_table._widths or (LOCAL_MAX_WIDTH, REMOTE_MAX_WIDTH)
        pid, name = group_key
        statuses = {row.status for row in members}
        if STATUS_NEW in statuses:
            status, status_style = STATUS_NEW, "bold green"
        elif statuses == {STATUS_CLOSED}:
            status, status_style = STATUS_CLOSED, "dim"
        else:
            status, status_style = "ACTIVE", ""
        base = "dim" if status == STATUS_CLOSED else ""

        order = ('normal', 'trusted', 'suspicious', 'malicious')
        worst = max((security_label(row.conn) for row in members), key=order.index)
        label, security_style = SECURITY_TEXT[worst]

        measured = [row for row in members if getattr(row.conn, 'traffic_measured', False)]
        if measured:
            live = [row for row in measured if row.status != STATUS_CLOSED]
            if self.show_rates:
                traffic_in = format_bytes(sum(row.conn.rate_received for row in live))
                traffic_out = format_bytes(sum(row.conn.rate_sent for row in live))
            else:
                traffic_in = format_bytes(sum(row.conn.bytes_received for row in measured))
                traffic_out = format_bytes(sum(row.conn.bytes_sent for row in measured))
        else:
            traffic_in = traffic_out = "-"

        hosts = sorted({self.dns_resolver.resolve(row.conn.rip) for row in members})
        ports = sorted({row.conn.rp for row in members})
        directions = {row.conn.direction for row in members}
        count = len(members)

        return (
            Text(str(pid) if pid else "-", style=base),
            Text(fit(("▾ " if expanded else "▸ ") + (name or ""), 18), style=(base + " bold").strip()),
            Text(fit(f"{count} connection{'s' if count != 1 else ''}", local_width), style=base),
            Text("", style=base),
            Text(fit(hosts[0] if len(hosts) == 1 else f"{len(hosts)} hosts", remote_width), style=base),
            Text(str(ports[0]) if len(ports) == 1 else "*", style=base),
            Text("↔" if len(directions) > 1 else ("→" if "out" in directions else "←"), style=base),
            Text(label, style=security_style),
            Text(traffic_in, style=base),
            Text(traffic_out, style=base),
            Text(status, style=status_style),
        )

    def _alert_history(self) -> list:
        monitor = self.tracker.security_monitor
        return monitor.alert_history if monitor is not None else []

    def _traffic_attr(self) -> str:
        """The connection attribute behind the In or Out column as currently shown"""
        if self.sort_column == "in":
            return "rate_received" if self.show_rates else "bytes_received"
        return "rate_sent" if self.show_rates else "bytes_sent"

    def _sort_order(self):
        """(sort key or None for the default order, reverse) for tracker.view()"""
        column, desc = self.sort_column, self.sort_desc
        if column == "status":
            # Ascending is the tracker's own order: new, active, closed
            return (lambda row: STATUS_RANK[row.status], True) if desc else (None, False)
        if column in ("in", "out"):
            attr = self._traffic_attr()
            # Sockets without counters come last in both directions
            if desc:
                return (lambda row: (getattr(row.conn, 'traffic_measured', False),
                                     getattr(row.conn, attr, 0) or 0)), True
            return (lambda row: (not getattr(row.conn, 'traffic_measured', False),
                                 getattr(row.conn, attr, 0) or 0)), False
        resolve = self.dns_resolver.resolve
        keys = {
            "pid": lambda row: row.conn.pid,
            "program": lambda row: ((row.conn.process_name or "").lower(), row.conn.pid),
            "local": lambda row: ip_sort_key(row.conn.lip),
            "lport": lambda row: row.conn.lp,
            "remote": lambda row: (resolve(row.conn.rip) or "").lower(),
            "rport": lambda row: (row.conn.rp, row.conn.rip),
            "dir": lambda row: row.conn.direction,
            "security": lambda row: SECURITY_RANK[security_label(row.conn)],
        }
        return keys[column], desc

    def _render_status(self) -> None:
        if not self.status_display:
            return
        active, new, closed, suspicious = self._counts
        parts = [f"Active: {active}", f"New: {new}", f"Closed: {closed}"]
        if suspicious:
            parts.append(f"Suspicious: {suspicious}")
        alerts = len(self._alert_history())
        if alerts:
            parts.append(f"Alerts: {alerts}")
        traffic = self.tracker.traffic_monitor
        if traffic is None or not getattr(traffic, 'available', False):
            parts.append("Traffic: n/a")
        if self.frozen and self.frozen_timestamp:
            parts.append("FROZEN at " + time.strftime("%H:%M:%S", time.localtime(self.frozen_timestamp)))
        if self.grouped:
            parts.append(f"Grouped: {self._group_count} processes")
        if (self.sort_column, self.sort_desc) != DEFAULT_SORT:
            parts.append(f"Sort: {SORT_LABELS[self.sort_column]} {'▼' if self.sort_desc else '▲'}")
        if self.auto_interval:
            parts.append(f"Refresh: auto {format_seconds(self.refresh_interval)}")
        elif self.refresh_interval != self._startup_interval:
            parts.append(f"Refresh: {format_seconds(self.refresh_interval)}")
        if self.current_search_filter:
            parts.append(f"Search: {self.current_search_filter}")
        if self._error:
            parts.append(f"Error: {self._error}")
        if self._flash:
            parts.append(self._flash)
        self.status_display.show(" | ".join(parts), frozen=self.frozen)

    def flash(self, message: str, seconds: float = 2.0) -> None:
        """Show a short-lived note in the status bar"""
        self._flash = message
        if self._flash_timer is not None:
            self._flash_timer.stop()
        self._flash_timer = self.set_timer(seconds, self._clear_flash)
        self._render_status()

    def _clear_flash(self) -> None:
        self._flash = ""
        self._flash_timer = None
        self._render_status()

    def format_connection_row(self, conn, status: str, indent: bool = False) -> Tuple[Text, ...]:
        """Format a connection as table cells (one Text per column)"""
        local_width, remote_width = self.connection_table._widths or (LOCAL_MAX_WIDTH, REMOTE_MAX_WIDTH)
        closed = status == STATUS_CLOSED
        base = "dim" if closed else ""

        label, security_style = SECURITY_TEXT[security_label(conn)]
        if closed:
            security_style = (security_style + " dim").strip()

        if getattr(conn, 'traffic_measured', False) and self.show_rates:
            # A closed connection transfers nothing any more
            traffic_in = format_bytes(0 if closed else conn.rate_received)
            traffic_out = format_bytes(0 if closed else conn.rate_sent)
        elif getattr(conn, 'traffic_measured', False):
            traffic_in = format_bytes(conn.bytes_received)
            traffic_out = format_bytes(conn.bytes_sent)
        else:
            traffic_in = traffic_out = "-"  # no counters for this socket (e.g. UDP)

        status_style = "bold green" if status == STATUS_NEW else base
        remote = self.dns_resolver.resolve(conn.rip)

        return (
            Text(str(conn.pid) if conn.pid else "-", style=base),
            Text(fit(("  " if indent else "") + (conn.process_name or ""), 18), style=base),
            Text(fit(conn.lip, local_width), style=base),
            Text(str(conn.lp), style=base),
            Text(fit(remote, remote_width), style=base),
            Text(str(conn.rp), style=base),
            Text("→" if conn.direction == "out" else "←", style=base),
            Text(label, style=security_style),
            Text(traffic_in, style=base),
            Text(traffic_out, style=base),
            Text(status, style=status_style),
        )

    # ---------------------------------------------------------- actions

    def _unfreeze(self) -> None:
        self.frozen = False
        self.frozen_timestamp = None
        self.tracker.paused = False

    async def action_refresh(self) -> None:
        """Manual refresh - unfreezes if frozen"""
        self._unfreeze()
        await self.refresh_data()
        self.flash("refreshed")

    async def action_reset(self) -> None:
        """Forget all connection history, traffic history, DNS cache and the search"""
        self._unfreeze()
        self.current_search_filter = ""
        async with self._poll_lock:
            await asyncio.to_thread(self.tracker.reset)
        self.dns_resolver.clear()
        await self.refresh_data()
        self.flash("reset complete", 3.0)

    async def action_toggle_freeze(self) -> None:
        """Freeze the display at the current state / resume"""
        if self.frozen:
            self._unfreeze()
            await self.refresh_data()
        else:
            self.frozen = True
            self.frozen_timestamp = time.time()
            # A poll that is still running must not change the frozen picture
            self.tracker.paused = True
            self.update_display()

    def action_open_search(self) -> None:
        if len(self.screen_stack) > 1:
            return  # a dialog is already open
        self.push_screen(SearchModal(self.current_search_filter), self._on_search_result)

    def _on_search_result(self, query: Optional[str]) -> None:
        if query is None:
            return  # cancelled: keep the current filter
        self.current_search_filter = query
        self.debug(f"search filter: {query!r}")
        self.update_display()

    def action_clear_search(self) -> None:
        self.current_search_filter = ""
        self.update_display()

    def action_open_sort(self) -> None:
        """Choose the sort column and direction"""
        if len(self.screen_stack) > 1:
            return
        self.push_screen(SortModal(self.sort_column, self.sort_desc), self._on_sort_result)

    def _on_sort_result(self, choice: Optional[Tuple[str, bool]]) -> None:
        if choice is None:
            return  # cancelled: keep the current order
        self.sort_column, self.sort_desc = choice
        self.update_display()

    def action_change_interval(self, direction: int) -> None:
        """Refresh more often (-1) or less often (+1)"""
        current = self.refresh_interval
        if direction < 0:
            steps = [s for s in REFRESH_STEPS if s < current - 1e-9]
            new = steps[-1] if steps else current
        else:
            steps = [s for s in REFRESH_STEPS if s > current + 1e-9]
            new = steps[0] if steps else current
        self.auto_interval = False   # a manual choice ends the automatic mode
        self._set_interval(new)
        self.flash(f"Refresh every {format_seconds(new)}")

    def _set_interval(self, seconds: float) -> None:
        """Poll every `seconds` from now on"""
        if seconds == self.refresh_interval:
            return
        self.refresh_interval = seconds
        if self._refresh_timer is not None:
            self._refresh_timer.stop()
            self._refresh_timer = self.set_interval(seconds, self._timer_tick)

    def action_toggle_auto_interval(self) -> None:
        """Let the refresh interval adapt itself / keep the current one"""
        self.auto_interval = not self.auto_interval
        if self.auto_interval:
            self._pacer = AutoInterval(self.refresh_interval)
            self.flash("Refresh interval: automatic")
        else:
            self.flash(f"Refresh every {format_seconds(self.refresh_interval)}")

    def _chart_key(self):
        """(pid, name) of the process under the cursor, or None"""
        if not self.connection_table:
            return None
        row = self._rows.get(self.connection_table.cursor_key() or "")
        return (row.conn.pid, row.conn.process_name) if row is not None else None

    def action_show_chart(self, process: bool = False) -> None:
        """Traffic over time: of everything, or of the selected row's process"""
        if len(self.screen_stack) > 1:
            return
        key = None
        title = "all connections"
        if process:
            key = self._chart_key()
            if key is None:
                self.flash("No connection selected")
                return
            title = f"{key[1] or '?'} (PID {key[0] or 'unknown'})"
        self.push_screen(ChartScreen(self.tracker.history, key, title))

    def action_toggle_rates(self) -> None:
        """Switch the In/Out columns between total bytes and bytes per second"""
        self.show_rates = not self.show_rates
        self._apply_widths()
        self.update_display()

    def action_export(self) -> None:
        """Write the connections currently shown (after filters and search) to a JSON file"""
        filename = os.path.abspath(time.strftime("wtfcalls-export-%Y%m%d-%H%M%S.json"))
        connections = {row.key: row.conn for row in self._visible}
        try:
            count = export_connections(connections, filename, "json")
        except ExportError as exc:
            self.flash(f"Export failed: {exc}", 5.0)
            return
        self.flash(f"Exported {count} connections to {filename}", 5.0)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Enter or click on a row: show its details"""
        event.stop()
        key = event.row_key.value
        row = self._rows.get(key)
        if row is None or len(self.screen_stack) > 1:
            return  # unknown row, or a dialog is already open
        if key.startswith("group:"):
            # Summary row: expand or collapse the process
            self.expanded ^= {(row.conn.pid, row.conn.process_name)}
            self.update_display()
            return
        # Process context only for real, still existing processes
        info = describe_process(row.conn.pid) if self.allow_kill and row.status != STATUS_CLOSED else {}
        self.push_screen(DetailModal(row.conn, row.status,
                                     self.dns_resolver.resolve(row.conn.rip), info))

    def _selected_process(self, what: str, for_signal: bool = True):
        """(connection, verified process) of the row under the cursor, or None after
        telling the user why not"""
        if len(self.screen_stack) > 1 or not self.connection_table:
            return None
        if not self.allow_kill:
            self.flash(f"{what} is disabled in this mode", 3.0)
            return None
        row = self._rows.get(self.connection_table.cursor_key() or "")
        if row is None:
            self.flash("No connection selected")
            return None
        try:
            return row.conn, resolve_target(row.conn.pid, getattr(row.conn, 'first_seen', None),
                                            for_signal=for_signal)
        except ProcessControlError as exc:
            self.flash(str(exc), 5.0)
            return None

    def action_show_open_files(self) -> None:
        """List the files the process of the selected connection has open"""
        selected = self._selected_process("Open files", for_signal=False)
        if selected is None:
            return
        _, target = selected
        try:
            files = list_open_files(target)
        except ProcessControlError as exc:
            self.flash(str(exc), 5.0)
            return
        self.push_screen(OpenFilesScreen(target, files))

    def action_trace_process(self) -> None:
        """Show the system calls of the selected connection's process as they happen"""
        selected = self._selected_process("Tracing", for_signal=False)
        if selected is None:
            return
        _, target = selected
        try:
            self.trace_command(target.pid, "network")   # can it be traced at all?
        except TraceError as exc:
            self.flash(str(exc), 5.0)
            return
        logger.info("Tracing %s on user request", target.describe())
        self.push_screen(TraceScreen(target.describe(), target.pid, self.trace_command))

    def action_kill_process(self) -> None:
        """Ask for confirmation, then signal the process of the selected connection"""
        selected = self._selected_process("Kill")
        if selected is None:
            return
        conn, target = selected

        count = sum(1 for other in self._visible if other.conn.pid == conn.pid)

        def on_choice(choice: Optional[str]) -> None:
            if choice not in ("term", "kill"):
                return
            try:
                sent = signal_target(target, force=(choice == "kill"))
            except ProcessControlError as exc:
                logger.warning("%s", exc)
                self.flash(str(exc), 5.0)
                return
            logger.info("Sent %s to %s on user request", sent, target.describe())
            self.flash(f"Sent {sent} to {target.describe()}", 5.0)

        self.push_screen(KillModal(target, count), on_choice)

    def action_show_alerts(self) -> None:
        """Open the alert history"""
        if len(self.screen_stack) > 1:
            return
        self.push_screen(AlertsScreen(self._alert_history, self.dns_resolver.resolve))

    def action_show_listening(self) -> None:
        """Open the list of listening ports"""
        if len(self.screen_stack) > 1:
            return
        self.push_screen(ListeningScreen(self.tracker.listening_sockets))

    def action_toggle_group(self) -> None:
        """Switch between one row per connection and one row per process"""
        self.grouped = not self.grouped
        self.update_display()

    def action_close_connection(self) -> None:
        """Ask for confirmation, then close only the selected connection (Linux, root)"""
        if len(self.screen_stack) > 1 or not self.connection_table:
            return
        if not self.allow_kill:
            self.flash("Closing connections is disabled in this mode", 3.0)
            return
        key = self.connection_table.cursor_key() or ""
        row = self._rows.get(key)
        if row is None:
            self.flash("No connection selected")
            return
        if key.startswith("group:"):
            self.flash("Expand the process (Enter) and select one connection to close", 4.0)
            return
        if row.status == STATUS_CLOSED:
            self.flash("This connection is already closed", 3.0)
            return
        conn = row.conn

        message = Text()
        message.append("Close this connection?\n\n", style="bold")
        message.append(f"{'Process':<10}", style="bold")
        message.append(f"{conn.process_name} (PID {conn.pid or 'unknown'}) keeps running\n")
        message.append(f"{'Local':<10}", style="bold")
        message.append(f"{conn.lip} port {conn.lp}\n")
        message.append(f"{'Remote':<10}", style="bold")
        message.append(f"{self.dns_resolver.resolve(conn.rip)} port {conn.rp}\n\n")
        message.append("y", style="bold")
        message.append("  close it    ")
        message.append("n", style="bold")
        message.append(" / Esc  cancel")

        def on_answer(confirmed: Optional[bool]) -> None:
            if not confirmed:
                return
            try:
                close_connection(conn)
            except ProcessControlError as exc:
                logger.warning("%s", exc)
                self.flash(str(exc), 6.0)
                return
            logger.info("Closed connection %r on user request", conn)
            self.flash(f"Closed {conn.process_name} -> {conn.rip}:{conn.rp}", 5.0)

        self.push_screen(ConfirmModal(message), on_answer)
