#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
logfile.py – Log file handler that never takes the program down

The log files belong in the working directory. That directory may not be
writable (read-only, or a network file system that does not accept root), so
the file is opened when the first record is written, and if that fails the
handler moves to the user's state directory or, as a last resort, goes quiet.
"""
import logging
import os


def state_directory() -> str:
    """Per-user directory for files the program writes when the working directory is not writable"""
    base = os.environ.get('XDG_STATE_HOME') or os.path.join(os.path.expanduser('~'), '.local', 'state')
    return os.path.join(base, 'wtfcalls')


class LogFileHandler(logging.FileHandler):
    """FileHandler that opens lazily and falls back instead of raising"""

    def __init__(self, filename: str, mode: str = 'a'):
        super().__init__(filename, mode=mode, delay=True)
        self._candidates = [self.baseFilename,
                            os.path.join(state_directory(), os.path.basename(filename))]
        self.disabled = False

    def _open(self):
        while self._candidates:
            path = self._candidates[0]
            try:
                directory = os.path.dirname(path)
                if path != self.baseFilename or not os.path.isdir(directory):
                    os.makedirs(directory, mode=0o700, exist_ok=True)
                self.baseFilename = path
                return super()._open()
            except OSError:
                self._candidates.pop(0)
        self.disabled = True
        return None

    def emit(self, record: logging.LogRecord) -> None:
        if self.disabled:
            return
        try:
            super().emit(record)
        except OSError:
            self.disabled = True   # e.g. the disk filled up: stop trying
