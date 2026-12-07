#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
chart.py – Draws traffic over time as text (Braille dots, 2x4 per character)

Pure functions from chart points (see history.py) to rich Text; no Textual.
"""
import time
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from rich.text import Text

from .history import Point

# (label, seconds); every range is covered by one resolution tier in history.py
RANGES = (
    ("1m", 60), ("5m", 300), ("15m", 900),
    ("1h", 3600), ("6h", 6 * 3600),
    ("1d", 86400), ("7d", 7 * 86400),
    ("4w", 28 * 86400),
)
MODES = ("both", "in", "out")
MODE_LABELS = {"both": "In + Out", "in": "In", "out": "Out"}

GUTTER = 10          # y axis: 8 characters label, a space, the axis line
MIN_WIDTH = GUTTER + 12
MIN_HEIGHT = 5
MIN_SCALE = 1024.0   # the y axis never ends below 1 K/s, so idle noise stays small

# (colour next to the zero line, colour at the top of the scale)
IN_COLORS = ("#2ea043", "#7ee787")
OUT_COLORS = ("#388bfd", "#a5d6ff")
IN_STYLE, OUT_STYLE = IN_COLORS[1], OUT_COLORS[1]

# Braille dot masks for 0..4 dots, filled from the bottom / from the top of a cell
_UP_LEFT, _UP_RIGHT = (0x00, 0x40, 0x44, 0x46, 0x47), (0x00, 0x80, 0xA0, 0xB0, 0xB8)
_DOWN_LEFT, _DOWN_RIGHT = (0x00, 0x01, 0x03, 0x07, 0x47), (0x00, 0x08, 0x18, 0x38, 0xB8)


def default_format(value: float) -> str:
    value = float(value or 0)
    for unit in ("B", "K", "M", "G"):
        if value < 1024:
            return f"{int(value)}B" if unit == "B" else f"{value:.1f}{unit}"
        value /= 1024
    return f"{value:.1f}T"


def nice_ceiling(value: float) -> float:
    """The next "round" value (1, 2, 3, 4, 5, 6, 8, 10, 15, ... of a binary unit) at or above value"""
    value = max(float(value or 0), MIN_SCALE)
    unit = 1.0
    while value >= unit * 1024:
        unit *= 1024
    for step in (1, 2, 3, 4, 5, 6, 8, 10, 15, 20, 30, 40, 50, 60, 80,
                 100, 150, 200, 300, 400, 500, 600, 800):
        if value <= step * unit:
            return step * unit
    return unit * 1024


def summarize(points: Sequence[Point],
              totals: Tuple[float, float, float] = (0.0, 0.0, 0.0)) -> Dict[str, Dict[str, float]]:
    """
    Latest and peak rate of the points, plus the bytes transferred and the
    average rate from totals (bytes sent, bytes received, seconds recorded),
    for "in" and "out".
    """
    known = [p for p in points if p is not None]
    recorded = totals[2]
    result = {}
    for name, index in (("out", 0), ("in", 1)):
        values = [p[index] for p in known]
        result[name] = {
            'now': values[-1] if values else 0.0,
            'peak': max(values) if values else 0.0,
            'avg': totals[index] / recorded if recorded > 0 else 0.0,
            'total': totals[index],
        }
    return result


def _blend(low: str, high: str, position: float) -> str:
    position = max(0.0, min(1.0, position))
    parts = []
    for offset in (1, 3, 5):
        a, b = int(low[offset:offset + 2], 16), int(high[offset:offset + 2], 16)
        parts.append(round(a + (b - a) * position))
    return "#%02x%02x%02x" % tuple(parts)


def _dot_heights(values: Sequence[Optional[float]], rows: int, scale: float) -> List[int]:
    """Bar height in dots for every value; anything above zero shows at least one dot"""
    full = rows * 4
    heights = []
    for value in values:
        if not value or value <= 0:
            heights.append(0)
        else:
            heights.append(max(1, min(full, round(value / scale * full))))
    return heights


def _bar_rows(values: Sequence[Optional[float]], rows: int, scale: float,
              colors: Tuple[str, str], downward: bool = False) -> List[Text]:
    """`rows` lines of bars, top line first. Two values per character."""
    heights = _dot_heights(values, rows, scale)
    left_masks, right_masks = (_DOWN_LEFT, _DOWN_RIGHT) if downward else (_UP_LEFT, _UP_RIGHT)
    lines = []
    for line in range(rows):
        distance = line if downward else rows - 1 - line     # rows away from the zero line
        style = _blend(colors[0], colors[1], distance / max(1, rows - 1))
        chars = []
        for x in range(0, len(heights) - 1, 2):
            left = max(0, min(4, heights[x] - 4 * distance))
            right = max(0, min(4, heights[x + 1] - 4 * distance))
            mask = left_masks[left] | right_masks[right]
            chars.append(chr(0x2800 | mask) if mask else " ")
        lines.append(Text("".join(chars), style=style))
    return lines


def _gutter(label: str = "", axis: str = "│") -> Text:
    text = Text(f"{label:>{GUTTER - 2}} ", style="dim")
    text.append(axis, style="dim")
    return text


def _time_labels(width: int, end: float, seconds: float) -> str:
    """Clock times under the chart: left edge, quarters, right edge"""
    if seconds <= 900:
        pattern = "%H:%M:%S"
    elif seconds <= 86400:
        pattern = "%H:%M"
    else:
        pattern = "%d %b %H:%M"
    cells = [" "] * width
    for fraction in (0.0, 1.0, 0.5, 0.25, 0.75):
        label = time.strftime(pattern, time.localtime(end - seconds * (1 - fraction)))
        start = max(0, min(width - len(label), round(fraction * width - len(label) / 2)))
        if len(label) > width or any(c != " " for c in cells[max(0, start - 2):start + len(label) + 2]):
            continue   # no room next to the labels already placed
        cells[start:start + len(label)] = label
    return "".join(cells)


def render_chart(points: Sequence[Point], width: int, height: int, mode: str = "both",
                 end: Optional[float] = None, seconds: float = 60,
                 fmt: Callable[[float], str] = default_format) -> Text:
    """
    Draw the points (oldest first, (sent, received) rates or None) into a
    width x height character area: bars for incoming traffic above the zero
    line and for outgoing traffic below it, each with its own scale (mode
    "both"), or one of the two over the full height. `end` is the time of the newest point.
    """
    if width < MIN_WIDTH or height < MIN_HEIGHT:
        return Text("(window too small for the chart)", style="dim")

    plot_width = width - GUTTER
    # Exactly two values per character; keep the newest when there are too many
    wanted = plot_width * 2
    points = list(points)[-wanted:]
    points = [None] * (wanted - len(points)) + points

    received = [None if p is None else p[1] for p in points]
    sent = [None if p is None else p[0] for p in points]

    def scale_of(values) -> float:
        return nice_ceiling(max((v for v in values if v), default=0.0))

    def labelled(lines: List[Text], downward: bool, scale: float) -> List[Text]:
        """Put the y axis in front of the bar lines"""
        top, half = fmt(scale) + "/s", fmt(scale / 2) + "/s"
        count = len(lines)
        labels = {(count - 1) if downward else 0: top}
        if count >= 4:
            labels[count // 2 if downward else (count - 1) // 2] = half
        result = []
        for index, line in enumerate(lines):
            row = _gutter(labels.get(index, ""), "┤" if index in labels else "│")
            row.append_text(line)
            result.append(row)
        return result

    plot_rows = height - 2      # one line for the zero axis, one for the times
    lines: List[Text] = []
    if mode == "both":
        in_rows = (plot_rows + 1) // 2
        # Each half has its own scale: one direction is usually much smaller than the other
        scale = scale_of(received)
        lines += labelled(_bar_rows(received, in_rows, scale, IN_COLORS), False, scale)
        axis = _gutter("0", "┼")
        axis.append("─" * plot_width, style="dim")
        lines.append(axis)
        scale = scale_of(sent)
        lines += labelled(_bar_rows(sent, plot_rows - in_rows, scale, OUT_COLORS, downward=True),
                          True, scale)
    else:
        values, colors = (received, IN_COLORS) if mode == "in" else (sent, OUT_COLORS)
        scale = scale_of(values)
        lines += labelled(_bar_rows(values, plot_rows, scale, colors), False, scale)
        axis = _gutter("0", "┼")
        axis.append("─" * plot_width, style="dim")
        lines.append(axis)

    if all(p is None for p in points):
        note = " no traffic recorded yet "
        row = min(len(lines) - 1, max(0, (plot_rows - 1) // 4))
        start = GUTTER + max(0, (plot_width - len(note)) // 2)
        plain = lines[row].plain
        lines[row] = Text(plain[:start] + note + plain[start + len(note):], style="dim")

    times = Text(" " * GUTTER, style="dim")
    if end is not None:
        times.append(_time_labels(plot_width, end, seconds), style="dim")
    lines.append(times)

    return Text("\n").join(lines[:height])
