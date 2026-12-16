"""
Fast TCP connect sweep, shared by the Modbus and service scanners.

Until v2.7 each sweep ran one blocking connect() per thread, 50-80 threads at
a time. On a real subnet most addresses are empty, and an empty address costs
the whole connect timeout, so a /24 service sweep (254 hosts x 25 ports) spent
most of its time waiting — 6,350 attempts / 80 threads x 2 s is over two and
a half minutes of nothing.

Here the attempts are coroutines on one event loop: a few hundred can be
pending at once for the cost of a few hundred sockets, not a few hundred
threads. Targets are taken lazily from an iterator, so a /16 never becomes a
million-entry list in memory.

Order matters for the devices on the other end. Callers pass targets
port-major (every host on port 21, then every host on port 22, ...), so at
any moment a given controller is seeing roughly one connection attempt, not
twenty-five at once. Small field controllers have small TCP stacks.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import struct
import sys
import threading
from contextlib import contextmanager
from typing import Any, Callable, Iterable, Optional

log = logging.getLogger(__name__)

# Longest any one probe may take once connected. Each read has the probe
# timeout, but a peer sending one byte just inside it, again and again,
# could otherwise hold a probe (and the scan, which Stop could not end) for
# hours. Used by the service probes and the OPC UA exchange.
PROBE_TIME_LIMIT_S = 15.0


@contextmanager
def time_limit(sock: Any, seconds: Optional[float] = None):
    """Shut the socket down if the block has not finished within `seconds`
    (default PROBE_TIME_LIMIT_S), which ends any read in progress on it.
    `sock` may also be a function returning the socket, or None while there
    is none yet: an HTTPS request makes its own, and does its TLS handshake
    inside the request."""
    seconds = PROBE_TIME_LIMIT_S if seconds is None else seconds

    def expire() -> None:
        s = sock() if callable(sock) else sock
        if s is None:
            return
        try:
            # The plain socket's shutdown, even for a TLS socket: the TLS
            # one also drops its TLS state, which another thread may be
            # using at this moment.
            socket.socket.shutdown(s, socket.SHUT_RDWR)
        except OSError:
            pass
    timer = threading.Timer(seconds, expire)
    timer.daemon = True
    timer.start()
    try:
        yield
    finally:
        timer.cancel()

# Hard ceiling on simultaneous connection attempts. Windows and Linux both
# handle this comfortably; much past it, a home-grade firewall's connection
# table starts to notice.
MAX_CONCURRENCY = 512

# Connection attempts open to one address at a time. Port-major order spreads
# a sweep of many hosts by itself, but a short target list (three controllers)
# used to give each host ~25 simultaneous connections, and a small gateway
# with 4-8 TCP sockets then refused the building system's own session.
PER_HOST_LIMIT = 2


# Windows: SIO_TCP_INITIAL_RTO, with TCP_INITIAL_RTO_PARAMETERS {USHORT Rtt;
# UCHAR MaxSynRetransmissions} = {unspecified, no retransmissions}.
_SIO_TCP_INITIAL_RTO = 0x98000011
_NO_SYN_RETRANSMISSIONS = struct.pack('<HBx', 0xFFFF, 0xFE)
_wsa_ioctl = None


def fast_refusal(sock: socket.socket) -> bool:
    """Have a refused connection on `sock` reported at once.

    Windows answers a connection refused with a reset by sending the SYN
    again, twice, and reports the refusal only after about two seconds; the
    sweep's one-second wait ran out first, so every closed port on a live
    host cost a full second (25 ports, two at a time, 13 s a host). With no
    SYN retransmissions the reset ends the attempt at once. Nothing is lost:
    the first retransmission of a SYN that got no answer at all comes a
    second after it, when the sweep has stopped waiting anyway. Linux reports
    a reset at once already. Returns whether the setting was applied.
    """
    global _wsa_ioctl
    if sys.platform != 'win32':
        return False
    try:
        if _wsa_ioctl is None:
            import ctypes
            from ctypes import wintypes
            fn = ctypes.WinDLL('ws2_32', use_last_error=True).WSAIoctl
            fn.argtypes = [ctypes.c_size_t, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
                           ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                           ctypes.c_void_p, ctypes.c_void_p]
            fn.restype = ctypes.c_int
            _wsa_ioctl = (fn, ctypes, wintypes)
        fn, ctypes, wintypes = _wsa_ioctl
        got = wintypes.DWORD(0)
        return fn(sock.fileno(), _SIO_TCP_INITIAL_RTO, _NO_SYN_RETRANSMISSIONS,
                  len(_NO_SYN_RETRANSMISSIONS), None, 0, ctypes.byref(got), None, None) == 0
    except (OSError, AttributeError, ValueError):
        return False


async def _connect(ip: str, port: int, timeout: float) -> bool:
    """One connection attempt: whether `ip`:`port` accepted it. Closed again
    at once; nothing is sent."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    except OSError as e:
        log.debug("sweep socket: %s", e)
        return False
    try:
        sock.setblocking(False)
        fast_refusal(sock)
        await asyncio.wait_for(asyncio.get_running_loop().sock_connect(sock, (ip, port)),
                               timeout)
        return True
    except (OSError, asyncio.TimeoutError, ValueError):
        return False
    finally:
        sock.close()


def tcp_sweep(targets: Iterable[tuple[str, int]], *,
              timeout: float,
              concurrency: int = 256,
              total: int = 0,
              stop_event=None,
              on_open: Optional[Callable[[str, int], None]] = None,
              progress: Optional[Callable[[int, int], None]] = None,
              per_host: int = PER_HOST_LIMIT,
              ) -> list[tuple[str, int]]:
    """Try a TCP connection to each (ip, port); return the ones that accepted.

    `total`, if known, is passed to `progress(done, total)`, which is called
    every few dozen attempts. `on_open(ip, port)` fires as each open port is
    found. A set `stop_event` ends the sweep after the attempts in flight.
    No address has more than `per_host` attempts open at once.
    Runs its own event loop, so call it from a plain (non-async) thread.
    """
    concurrency = max(1, min(concurrency, MAX_CONCURRENCY))
    per_host = max(1, per_host)
    found: list[tuple[str, int]] = []
    done = 0
    it = iter(targets)
    # One semaphore per address with attempts pending, dropped when idle so a
    # /16 does not leave 65,536 of them behind.
    limits: dict[str, asyncio.Semaphore] = {}
    users: dict[str, int] = {}

    def report() -> None:
        if progress:
            try:
                progress(done, total)
            except Exception:
                log.exception("progress callback failed")


    async def limited(ip: str, port: int) -> bool:
        sem = limits.get(ip)
        if sem is None:
            sem = limits[ip] = asyncio.Semaphore(per_host)
        users[ip] = users.get(ip, 0) + 1
        try:
            async with sem:
                if stop_event is not None and stop_event.is_set():
                    return False
                return await _connect(ip, port, timeout)
        finally:
            users[ip] -= 1
            if not users[ip]:
                del users[ip], limits[ip]

    async def worker() -> None:
        nonlocal done
        for ip, port in it:                 # shared iterator: safe on one loop
            if stop_event is not None and stop_event.is_set():
                return
            if await limited(ip, port):
                found.append((ip, port))
                if on_open:
                    try:
                        on_open(ip, port)
                    except Exception:
                        log.exception("on_open callback failed")
            done += 1
            if done % 32 == 0:
                report()

    async def main() -> None:
        # A device that resets the connection as it is being closed makes the
        # loop log a scary-looking traceback. It is routine on a sweep.
        asyncio.get_running_loop().set_exception_handler(
            lambda _loop, ctx: log.debug("sweep: %s", ctx.get('message')))
        await asyncio.gather(*(worker() for _ in range(concurrency)))

    asyncio.run(main())
    report()
    return found
