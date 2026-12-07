#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
history.py – Traffic over time, for the charts (no UI)

Bytes are recorded per poll into buckets of several resolutions, so that a
chart of the last minute and one of the last weeks both stay small:

    1 s   buckets for 15 minutes
    15 s  buckets for 6 hours
    5 min buckets for 7 days
    30 min buckets for 28 days

Everything is kept in memory only: the history starts when wtfcalls starts.
"""
import threading
from typing import Dict, Hashable, List, Optional, Tuple

# (bucket length in seconds, number of buckets kept)
TIERS = ((1.0, 900), (15.0, 1440), (300.0, 2016), (1800.0, 1344))

# (rate sent, rate received) in bytes/second, or None where nothing was recorded
Point = Optional[Tuple[float, float]]


class _Tier:
    def __init__(self, step: float, capacity: int):
        self.step = step
        self.capacity = capacity
        self.buckets: Dict[int, List[float]] = {}   # bucket index -> [sent, received]

    def add(self, start: float, end: float, sent: float, received: float) -> None:
        """Spread the bytes transferred between start and end over the buckets they cover"""
        last = int(end // self.step)
        first = max(int(start // self.step), last - self.capacity + 1)
        span = end - start
        for index in range(first, last + 1):
            if span > 0:
                overlap = min(end, (index + 1) * self.step) - max(start, index * self.step)
                share = max(0.0, overlap) / span
            else:
                share = 1.0
            if share <= 0 or not (sent or received):
                continue
            bucket = self.buckets.setdefault(index, [0.0, 0.0])
            bucket[0] += sent * share
            bucket[1] += received * share

        if len(self.buckets) > self.capacity + 64:
            oldest = last - self.capacity
            for index in [i for i in self.buckets if i <= oldest]:
                del self.buckets[index]

    def transferred(self, start: float, end: float, first: float, last: float) -> Tuple[float, float]:
        """Bytes (sent, received) between start and end, assuming an even rate
        inside each bucket. first/last: the time span that was recorded at all."""
        sent = received = 0.0
        for index in range(int(start // self.step), int(end // self.step) + 1):
            bucket = self.buckets.get(index)
            if bucket is None:
                continue
            # The first and the newest bucket are only partly covered by data
            lower = max(index * self.step, first)
            upper = min((index + 1) * self.step, last)
            length = upper - lower
            if length <= 0:
                continue
            share = (min(end, upper) - max(start, lower)) / length
            if share > 0:
                sent += bucket[0] * share
                received += bucket[1] * share
        return sent, received


class RateSeries:
    """Bytes sent/received over time for one subject (everything, or one process)"""

    def __init__(self, start: float, tiers=TIERS):
        self.first = start     # nothing is known before this time
        self.last = start      # nothing is known after this time
        self._tiers = [_Tier(step, capacity) for step, capacity in tiers]

    def add(self, now: float, sent: float, received: float, since: Optional[float] = None) -> None:
        """Record the bytes transferred between `since` (default: the previous call) and now"""
        start = self.last if since is None else max(self.last, since)
        if now < start:
            return   # clock went backwards: drop the sample
        for tier in self._tiers:
            tier.add(start, now, sent, received)
        self.last = now

    def points(self, seconds: float, count: int, end: Optional[float] = None) -> List[Point]:
        """
        The `seconds` before `end` (default: the last recorded sample) as
        `count` points, oldest first. Each point is the average
        (sent, received) rate of its slice, or None where the slice lies
        before the recording began. Nothing was transferred after the last
        sample.
        """
        if count <= 0 or seconds <= 0:
            return []
        end = self.last if end is None else end
        tier = next((t for t in self._tiers if t.step * t.capacity >= seconds), self._tiers[-1])
        width = seconds / count
        begin = end - seconds
        result: List[Point] = []
        for i in range(count):
            start = max(begin + i * width, self.first)
            stop = min(begin + (i + 1) * width, end)
            if stop - start <= 0:
                result.append(None)
                continue
            sent = received = 0.0
            if min(stop, self.last) > start:
                sent, received = tier.transferred(start, min(stop, self.last), self.first, self.last)
            result.append((sent / (stop - start), received / (stop - start)))
        return result


    def totals(self, seconds: float, end: Optional[float] = None) -> Tuple[float, float, float]:
        """(bytes sent, bytes received, seconds recorded) within the `seconds` before `end`"""
        end = self.last if end is None else end
        start = max(end - seconds, self.first)
        if end - start <= 0:
            return 0.0, 0.0, 0.0
        sent = received = 0.0
        if min(end, self.last) > start:
            tier = next((t for t in self._tiers if t.step * t.capacity >= seconds), self._tiers[-1])
            sent, received = tier.transferred(start, min(end, self.last), self.first, self.last)
        return sent, received, end - start


class TrafficHistory:
    """
    The traffic of everything together and of each process over time.
    record() is called by the tracker's poll thread, points() by the UI.
    """
    MAX_PROCESSES = 300
    # A process without measured connections for this long is forgotten
    FORGET_AFTER = 3600.0

    def __init__(self):
        self._lock = threading.Lock()
        self.clear()

    def clear(self) -> None:
        with self._lock:
            self._total: Optional[RateSeries] = None
            self._processes: Dict[Hashable, RateSeries] = {}
            self._previous: Optional[float] = None   # time of the previous record()
            self.version = 0                         # changes with every record()

    @property
    def started(self) -> Optional[float]:
        """When the recording began (None: nothing recorded yet)"""
        total = self._total
        return total.first if total is not None else None

    @property
    def ended(self) -> Optional[float]:
        """Time of the newest sample (None: nothing recorded yet)"""
        return self._previous

    def record(self, now: float, total: Tuple[float, float],
               processes: Dict[Hashable, Tuple[float, float]]) -> None:
        """
        Record the bytes (sent, received) transferred since the previous call:
        in total and per process key. Processes that currently have measured
        connections must be listed even when they transferred nothing.
        """
        with self._lock:
            since = self._previous if self._previous is not None else now
            if now < since:
                return
            if self._total is None:
                self._total = RateSeries(since)
            self._total.add(now, *total)

            for key, (sent, received) in processes.items():
                series = self._processes.get(key)
                if series is None:
                    series = self._processes[key] = RateSeries(since)
                # since: a process that was away for a while transferred nothing meanwhile
                series.add(now, sent, received, since)

            if len(self._processes) > self.MAX_PROCESSES or self.version % 600 == 0:
                gone = sorted((s.last, k) for k, s in self._processes.items() if k not in processes)
                excess = len(self._processes) - self.MAX_PROCESSES
                for index, (last, key) in enumerate(gone):
                    if index < excess or now - last > self.FORGET_AFTER:
                        del self._processes[key]

            self._previous = now
            self.version += 1

    def points(self, key: Optional[Hashable], seconds: float, count: int) -> List[Point]:
        """Chart points (see RateSeries.points) for one process, or in total with key None"""
        with self._lock:
            series = self._total if key is None else self._processes.get(key)
            if series is None:
                return [None] * max(0, count)
            return series.points(seconds, count, self._previous)

    def totals(self, key: Optional[Hashable], seconds: float) -> Tuple[float, float, float]:
        """(bytes sent, bytes received, seconds recorded) in the last `seconds`"""
        with self._lock:
            series = self._total if key is None else self._processes.get(key)
            if series is None:
                return 0.0, 0.0, 0.0
            return series.totals(seconds, self._previous)
