"""Terminal/PTY helper utilities shared by process execution and namespace joining."""

from __future__ import annotations

import fcntl
import io
import os
import sys
import termios


def copy_winsize(src_fd: int, dst_fd: int) -> None:
    """Copy terminal window size (rows/cols/pixels) from ``src_fd`` to ``dst_fd``.

    Setting ``TIOCSWINSZ`` on a PTY master also delivers ``SIGWINCH`` to the
    child process so size-sensitive TUIs learn their real dimensions. No-op if
    either descriptor is not a terminal.
    """
    try:
        winsize = fcntl.ioctl(src_fd, termios.TIOCGWINSZ, b"\x00" * 8)
        fcntl.ioctl(dst_fd, termios.TIOCSWINSZ, winsize)
    except OSError:
        pass


def controlling_tty_fd() -> int | None:
    """Return a usable terminal file descriptor among stdin/stdout/stderr, or None."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        try:
            fd = stream.fileno()
        except (io.UnsupportedOperation, OSError, ValueError):
            continue
        if os.isatty(fd):
            return fd
    return None
