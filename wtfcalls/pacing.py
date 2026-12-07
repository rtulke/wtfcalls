#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
pacing.py – Chooses the refresh interval automatically (no UI)

Two things decide how often it is worth polling:

  cost      a poll must stay a small share of the time (LOAD), so a slow
            machine or thousands of connections are polled less often
  activity  while connections come and go (or a chart is being watched) the
            fastest affordable interval is used; when nothing changes the
            interval grows step by step up to IDLE_INTERVAL
"""
from typing import Optional


class AutoInterval:
    MIN_INTERVAL = 0.25      # never faster than this
    IDLE_INTERVAL = 2.0      # where the interval settles when nothing changes
    MAX_INTERVAL = 10.0      # never slower than this, however expensive a poll is
    LOAD = 0.10              # share of the time that polling may take
    BACKOFF = 1.25           # growth per poll without activity
    SMOOTHING = 0.3          # weight of the newest poll duration

    def __init__(self, interval: float = 1.0):
        self.interval = interval
        self.cost: Optional[float] = None    # smoothed duration of a poll in seconds

    def update(self, duration: float, active: bool) -> float:
        """
        Take the duration of the poll that just finished and whether anything
        changed; returns the interval to wait before the next one.
        """
        duration = max(0.0, duration)
        if self.cost is None:
            self.cost = duration
        else:
            self.cost += (duration - self.cost) * self.SMOOTHING

        fastest = min(self.MAX_INTERVAL, max(self.MIN_INTERVAL, self.cost / self.LOAD))
        if active:
            interval = fastest
        else:
            slowest = max(self.IDLE_INTERVAL, fastest)
            interval = min(slowest, max(self.interval, fastest) * self.BACKOFF)
        self.interval = round(interval, 2)
        return self.interval
