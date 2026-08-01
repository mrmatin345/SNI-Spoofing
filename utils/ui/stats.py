"""Thread-safe session metrics behind every number the console shows.

Two threads write here — the asyncio loop (tunnel lifecycle, byte accounting)
and the WinDivert worker (handshake anomalies) — while a third, the dashboard's
refresh thread, reads. A single lock guards all of it; the critical sections are
a handful of integer updates, so the hot path (one call per ``recv``) costs
about as much as the ``recv`` bookkeeping itself.

The counters :class:`Stats` exposes as plain attributes (``total_tunnels``,
``active``, ``peak_active``, ``failed_handshake``, ``failed_connect``) are part
of the module's contract — they predate this rewrite and are read directly by
the test-suite, so they stay public and are updated in place.
"""

from __future__ import annotations

import threading
import time
from collections import deque

#: How many samples the throughput sparkline keeps, and how wide each one is.
SERIES_CAPACITY = 120
SERIES_INTERVAL = 1.0

#: Handshake latencies kept for the median readout.
LATENCY_SAMPLES = 256

#: How many recent connection outcomes decide the verdict. Small enough that a
#: network going bad shows up within seconds, large enough that one unlucky
#: handshake on an otherwise healthy link does not raise an alarm.
VERDICT_WINDOW = 24

#: Recent failure keys kept to tell "one flow retrying" from "every flow failing".
FAILURE_KEY_WINDOW = 64

#: Verdicts, worst to best. ``ready`` means listening but untested — the honest
#: answer before the first client arrives, and the one thing a bound socket can
#: never tell you.
VERDICT_READY = "ready"
VERDICT_WORKING = "working"
VERDICT_STRUGGLING = "struggling"
VERDICT_BLOCKED = "blocked"

# Asymmetric thresholds: it takes a clearly good rate to claim the bypass is
# working and a clearly bad one to give up on it. Without that gap a link
# sitting near a single threshold flips the verdict — and prints a line — every
# second, which is worse than showing nothing at all.
WORKING_ENTER = 0.75
WORKING_EXIT = 0.55
BLOCKED_ENTER = 0.20
BLOCKED_EXIT = 0.35

#: Failures need this much evidence before the verdict turns pessimistic. One
#: success, by contrast, is proof: a decoy the peer accepted cannot be a fluke.
MIN_VERDICT_SAMPLES = 5


class RateSeries:
    """A fixed-length ring of per-interval totals, used for sparklines.

    Buckets close lazily: nothing accumulates in the background, and a quiet
    period is back-filled with zeros the next time the series is touched. An
    idle proxy therefore costs exactly nothing while the chart still shows an
    honest "we went quiet here" gap.
    """

    def __init__(self, capacity: int = SERIES_CAPACITY, interval: float = SERIES_INTERVAL):
        self.capacity = capacity
        self.interval = interval
        self._closed: "deque[float]" = deque([0.0] * capacity, maxlen=capacity)
        self._current = 0.0
        self._bucket = 0
        self._epoch = time.monotonic()
        self._peak = 0.0

    def _roll(self, now: float) -> None:
        bucket = int((now - self._epoch) / self.interval)
        if bucket <= self._bucket:
            return
        gap = bucket - self._bucket
        self._closed.append(self._current)
        if self._current > self._peak:
            self._peak = self._current
        # A long silence must not loop once per skipped second.
        for _ in range(min(gap - 1, self.capacity)):
            self._closed.append(0.0)
        self._current = 0.0
        self._bucket = bucket

    def add(self, amount: float, now: "float | None" = None) -> None:
        self._roll(time.monotonic() if now is None else now)
        self._current += amount

    def values(self, now: "float | None" = None) -> "list[float]":
        """Closed buckets as rates per second, oldest first."""
        self._roll(time.monotonic() if now is None else now)
        return [v / self.interval for v in self._closed]

    def rate(self, now: "float | None" = None) -> float:
        """The most recently completed bucket, in units per second."""
        self._roll(time.monotonic() if now is None else now)
        return self._closed[-1] / self.interval if self._closed else 0.0

    def peak_rate(self, now: "float | None" = None) -> float:
        self._roll(time.monotonic() if now is None else now)
        return self._peak / self.interval


class Tunnel:
    """One live tunnel, as the connections table sees it.

    The two byte counters are each written by exactly one relay direction, so
    they need no lock of their own; the aggregate totals they forward to
    :class:`Stats` are the ones that are shared.
    """

    __slots__ = ("key", "client", "dest", "opened_at", "sent", "received",
                 "setup_ms", "_stats")

    def __init__(self, key: int, client, dest, stats: "Stats",
                 setup_ms: "float | None" = None):
        self.key = key
        self.client = client
        self.dest = dest
        self.opened_at = time.monotonic()
        self.sent = 0        # client → destination
        self.received = 0    # destination → client
        self.setup_ms = setup_ms
        self._stats = stats

    @property
    def age(self) -> float:
        return time.monotonic() - self.opened_at

    @property
    def total(self) -> int:
        return self.sent + self.received

    def upload(self, count: int) -> None:
        """Record *count* bytes travelling client → destination."""
        self.sent += count
        self._stats.add_upload(count)

    def download(self, count: int) -> None:
        """Record *count* bytes travelling destination → client."""
        self.received += count
        self._stats.add_download(count)


class Stats:
    """Every counter the UI can display, guarded by one lock."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at = time.monotonic()

        # -- long-standing public counters ------------------------------------
        self.total_tunnels = 0
        self.active = 0
        self.peak_active = 0
        self.failed_handshake = 0
        self.failed_connect = 0

        # -- traffic ----------------------------------------------------------
        self.bytes_up = 0
        self.bytes_down = 0
        self.up_series = RateSeries()
        self.down_series = RateSeries()

        # -- quality ----------------------------------------------------------
        self.setup_latencies: "deque[float]" = deque(maxlen=LATENCY_SAMPLES)
        self.last_event_at = self.started_at
        self._tunnels: "dict[int, Tunnel]" = {}
        self._next_key = 0
        self._outcomes: "deque[bool]" = deque(maxlen=VERDICT_WINDOW)
        self._verdict = VERDICT_READY
        self._failure_keys: "deque" = deque(maxlen=FAILURE_KEY_WINDOW)

    # -- lifecycle ---------------------------------------------------------- #

    def open(self, client=None, dest=None, setup_ms: "float | None" = None):
        """Register a tunnel; returns ``(tunnel, total, active)``.

        An established tunnel *is* the success: the decoy was injected and the
        peer acknowledged it, which is the whole thing the verdict is asking
        about. What is deliberately not recorded here is a second outcome when the
        same tunnel later closes — a tunnel that carried traffic for an hour and
        then ended normally is not a failure, and counting both would make every
        success cancel itself out.
        """
        with self._lock:
            self.total_tunnels += 1
            self.active += 1
            if self.active > self.peak_active:
                self.peak_active = self.active
            self.last_event_at = time.monotonic()
            if setup_ms is not None:
                self.setup_latencies.append(setup_ms)
            self._next_key += 1
            self._outcomes.append(True)
            tunnel = Tunnel(self._next_key, client, dest, self, setup_ms)
            self._tunnels[tunnel.key] = tunnel
            return tunnel, self.total_tunnels, self.active

    def close(self, tunnel: "Tunnel | None" = None) -> int:
        with self._lock:
            if self.active > 0:
                self.active -= 1
            self.last_event_at = time.monotonic()
            if tunnel is not None:
                self._tunnels.pop(tunnel.key, None)
            return self.active

    # -- traffic ------------------------------------------------------------ #

    def add_upload(self, count: int) -> None:
        with self._lock:
            self.bytes_up += count
            self.up_series.add(count)

    def add_download(self, count: int) -> None:
        with self._lock:
            self.bytes_down += count
            self.down_series.add(count)

    # -- failures ----------------------------------------------------------- #

    def add_handshake_failure(self, key=None) -> "tuple[int, int]":
        """Record one interrupted handshake; returns ``(total, distinct flows)``.

        *key* identifies the connection (its source port). One flow retrying
        forty times and forty flows failing once produce the same counter but
        call for opposite remedies, so the spread is tracked alongside the count.
        """
        with self._lock:
            self.failed_handshake += 1
            self.last_event_at = time.monotonic()
            self._outcomes.append(False)
            if key is not None:
                self._failure_keys.append(key)
            spread = len(set(self._failure_keys)) if self._failure_keys else 0
            return self.failed_handshake, spread

    def add_connect_failure(self) -> int:
        with self._lock:
            self.failed_connect += 1
            self.last_event_at = time.monotonic()
            self._outcomes.append(False)
            return self.failed_connect

    # -- derived ------------------------------------------------------------ #

    @property
    def uptime(self) -> float:
        return time.monotonic() - self.started_at

    @property
    def attempts(self) -> int:
        return self.total_tunnels + self.failed_handshake + self.failed_connect

    @property
    def success_rate(self) -> float:
        """Share of connection attempts that produced a working tunnel (0-1)."""
        attempts = self.attempts
        return 1.0 if attempts == 0 else self.total_tunnels / attempts

    def verdict(self) -> str:
        """Is the bypass actually working, judged by recent outcomes?

        A bound socket proves nothing: the proxy accepts connections happily
        while every single decoy is being eaten by a middlebox. The only honest
        signal is how many recent attempts turned into a working tunnel, so that
        is what the status is derived from — and until a client has actually
        tried, the answer is ``ready``, not ``working``.

        The transitions carry hysteresis, so the verdict describes a trend
        rather than tracking every wobble in the last few handshakes.
        """
        with self._lock:
            return self._verdict_locked()

    def _verdict_locked(self) -> str:
        """:meth:`verdict` with ``_lock`` already held.

        The hysteresis state (``_verdict``) is advanced here, so this is a read
        that writes. Keeping it in one place means the transition happens exactly
        once per call regardless of which entry point asked, instead of a second
        caller re-running it against a half-updated view.
        """
        outcomes = self._outcomes
        current = self._verdict
        if not outcomes:
            return VERDICT_READY
        count = len(outcomes)
        rate = sum(1 for ok in outcomes if ok) / count
        enough = count >= MIN_VERDICT_SAMPLES

        if current == VERDICT_WORKING:
            if enough and rate < BLOCKED_ENTER:
                current = VERDICT_BLOCKED
            elif enough and rate < WORKING_EXIT:
                current = VERDICT_STRUGGLING
        elif rate >= WORKING_ENTER or (current == VERDICT_READY and rate > 0):
            # The first accepted decoy is the answer the operator is waiting
            # for; it should not have to clear a statistical bar.
            current = VERDICT_WORKING
        elif enough and rate < BLOCKED_ENTER:
            current = VERDICT_BLOCKED
        elif enough and rate >= BLOCKED_EXIT:
            current = VERDICT_STRUGGLING
        elif current == VERDICT_READY and enough:
            current = VERDICT_BLOCKED

        self._verdict = current
        return current

    def recent_success_rate(self) -> "float | None":
        with self._lock:
            return self._recent_success_rate_locked()

    def _recent_success_rate_locked(self) -> "float | None":
        if not self._outcomes:
            return None
        return sum(1 for ok in self._outcomes if ok) / len(self._outcomes)

    def median_setup_ms(self) -> "float | None":
        with self._lock:
            return self._median_setup_ms_locked()

    def _median_setup_ms_locked(self) -> "float | None":
        samples = sorted(self.setup_latencies)
        if not samples:
            return None
        mid = len(samples) // 2
        if len(samples) % 2:
            return samples[mid]
        return (samples[mid - 1] + samples[mid]) / 2.0

    def snapshot(self) -> dict:
        """One consistent view of everything the renderers need.

        Every value is read under the same lock acquisition. Computing the
        derived ones afterwards was cheaper but produced a torn view: a tunnel
        counted in ``total_tunnels`` yet missing from ``success_rate``, or a
        ``verdict`` reflecting outcomes newer than the counters printed beside it.
        """
        now = time.monotonic()
        with self._lock:
            attempts = self.attempts
            return {
                "uptime": now - self.started_at,
                "total_tunnels": self.total_tunnels,
                "active": self.active,
                "peak_active": self.peak_active,
                "failed_handshake": self.failed_handshake,
                "failed_connect": self.failed_connect,
                "bytes_up": self.bytes_up,
                "bytes_down": self.bytes_down,
                "up_rate": self.up_series.rate(now),
                "down_rate": self.down_series.rate(now),
                "up_series": self.up_series.values(now),
                "down_series": self.down_series.values(now),
                "peak_up": self.up_series.peak_rate(now),
                "peak_down": self.down_series.peak_rate(now),
                "idle_for": now - self.last_event_at,
                # ``opened_at`` alone is not a total order: the monotonic clock is
                # only granular to ~15 ms on Windows, so tunnels opened in the same
                # tick would come back in an arbitrary order. The key increases
                # once per tunnel and breaks every tie.
                "tunnels": sorted(
                    self._tunnels.values(),
                    key=lambda t: (t.opened_at, t.key), reverse=True,
                ),
                "attempts": attempts,
                "success_rate": (
                    1.0 if attempts == 0 else self.total_tunnels / attempts
                ),
                "median_setup_ms": self._median_setup_ms_locked(),
                "verdict": self._verdict_locked(),
                "recent_success_rate": self._recent_success_rate_locked(),
            }
