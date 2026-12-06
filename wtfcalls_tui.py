#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wtfcalls_tui.py – Textual user interface

All data handling lives in tracker.py / filters.py; this module only renders
the tracker's view and handles keys. Importing it requires `textual`.
"""
import asyncio
import logging
import time
from typing import List, Optional, Tuple

from rich.text import Text
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.widgets import DataTable, Footer, Header, Input, Label, OptionList, Static
from textual.widgets.option_list import Option

from dns_resolver import DNSResolver
from filters import ConnectionFilter, security_label
from tracker import STATUS_CLOSED, STATUS_NEW, ConnectionTracker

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


class ConnectionTable(DataTable):
    """Connection list that keeps cursor and scroll position across updates"""

    def __init__(self, **kwargs):
        super().__init__(cursor_type="row", zebra_stripes=True, show_header=True, **kwargs)
        self._widths: Optional[Tuple[int, int]] = None
        self._keys: List[str] = []
        self._signatures: dict = {}

    def set_address_widths(self, local: int, remote: int) -> bool:
        """(Re)create the columns for the given address column widths.
        Returns True if the table was rebuilt and needs its rows again."""
        if self._widths == (local, remote):
            return False
        self._widths = (local, remote)
        self.clear(columns=True)
        self._keys = []
        self._signatures = {}
        flexible = {"local": local, "remote": remote}
        for key, label, width in COLUMNS:
            self.add_column(label, width=width if width is not None else flexible[key], key=key)
        return True

    def _cursor_key(self) -> Optional[str]:
        if not self._keys:
            return None
        row = self.cursor_row
        return self._keys[row] if 0 <= row < len(self._keys) else None

    def update_rows(self, rows: List[Tuple[str, Tuple[Text, ...]]]) -> None:
        """Show exactly these rows (key, cells), changing as little as possible"""
        if self._widths is None:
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
                for column, cell, old_sig, new_sig in zip(COLUMN_KEYS, cells, old, new):
                    if old_sig != new_sig:
                        self.update_cell(key, column, cell)
            self._signatures = signatures
            return

        cursor_key = self._cursor_key()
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
        Binding("ctrl+l", "clear_search", "Clear search"),
    ]

    def __init__(self, config: dict, tracker: Optional[ConnectionTracker] = None,
                 conn_filter: Optional[ConnectionFilter] = None,
                 dns_resolver: Optional[DNSResolver] = None, **kwargs):
        super().__init__(**kwargs)
        self.config = config
        self.refresh_interval = max(0.1, float(config.get('poll_interval') or 1.0))

        self.dns_resolver = dns_resolver or DNSResolver(
            enable_resolution=not config.get('show_ip', False))
        self.conn_filter = conn_filter if conn_filter is not None else ConnectionFilter.from_config(config)
        self.tracker = tracker or ConnectionTracker(config)

        self.frozen = False
        self.frozen_timestamp: Optional[float] = None
        self.current_search_filter = ""

        self._poll_lock = asyncio.Lock()
        self._error = ""
        self._flash = ""
        self._flash_timer = None
        self._counts = (0, 0, 0, 0)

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
        self.set_interval(self.refresh_interval, self._timer_tick)

    def on_unmount(self) -> None:
        self.dns_resolver.shutdown()

    def on_resize(self, event) -> None:
        if self._apply_widths():
            self.update_display()

    def _apply_widths(self) -> bool:
        if not self.connection_table:
            return False
        return self.connection_table.set_address_widths(*address_widths(self.size.width))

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
                    # Collecting spawns subprocesses and reads /proc: keep it off the UI loop
                    await asyncio.to_thread(self.tracker.poll)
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
                                 self.dns_resolver.resolve)

        self.connection_table.update_rows(
            [(repr(row.key), self.format_connection_row(row.conn, row.status)) for row in view.rows])
        self._counts = (view.active, view.new, view.closed, view.suspicious)
        self._render_status()

    def _render_status(self) -> None:
        if not self.status_display:
            return
        active, new, closed, suspicious = self._counts
        parts = [f"Active: {active}", f"New: {new}", f"Closed: {closed}"]
        if suspicious:
            parts.append(f"Suspicious: {suspicious}")
        traffic = self.tracker.traffic_monitor
        if traffic is None or not getattr(traffic, 'available', False):
            parts.append("Traffic: n/a")
        if self.frozen and self.frozen_timestamp:
            parts.append("FROZEN at " + time.strftime("%H:%M:%S", time.localtime(self.frozen_timestamp)))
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

    def format_connection_row(self, conn, status: str) -> Tuple[Text, ...]:
        """Format a connection as table cells (one Text per column)"""
        local_width, remote_width = self.connection_table._widths or (LOCAL_MAX_WIDTH, REMOTE_MAX_WIDTH)
        closed = status == STATUS_CLOSED
        base = "dim" if closed else ""

        label, security_style = SECURITY_TEXT[security_label(conn)]
        if closed:
            security_style = (security_style + " dim").strip()

        if getattr(conn, 'traffic_measured', False):
            traffic_in = format_bytes(conn.bytes_received)
            traffic_out = format_bytes(conn.bytes_sent)
        else:
            traffic_in = traffic_out = "-"  # no counters for this socket (e.g. UDP)

        status_style = "bold green" if status == STATUS_NEW else base
        remote = self.dns_resolver.resolve(conn.rip)

        return (
            Text(str(conn.pid) if conn.pid else "-", style=base),
            Text(fit(conn.process_name or "", 18), style=base),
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
        if isinstance(self.screen, SearchModal):
            return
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
