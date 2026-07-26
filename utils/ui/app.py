"""The single object the rest of the program talks to about output.

:class:`ConsoleUI` owns the session metrics, decides *what* is worth saying, and
hands the *how* to whichever renderer suits the terminal. Everything in here is
presentational: no call in this module can change how a packet is built, sent or
relayed.

Two ideas drive the behaviour:

**Say things once, and say them usefully.** A hostile network produces the same
failure hundreds of times a minute. Raw repetition is not information, so
repeated failures collapse into a throttled line that carries a count and a
remedy instead of a stack trace.

**Never lose the record.** Live state is drawn in a region the terminal keeps
repainting, but every meaningful event is also written to the scrollback as an
ordinary line, so piping the run to a file loses nothing but the animation.
"""

from __future__ import annotations

import threading
import time

from utils.ui import format as fmt
from utils.ui.stats import Stats
from utils.ui.theme import DEBUG, Capabilities, Glyphs

APP_NAME = "SNI-SPOOFING"
APP_VERSION = "v2.0"
TAGLINE = "Deep packet inspection bypass  ·  TLS ClientHello decoy injection"

SUPPORT = {
    "headline": "If this tool helps you reach the free internet, please consider supporting it.",
    "subline": "More free-internet projects are on the way and need your support.",
    "rows": (
        ("USDT (BEP20)", "0x76a768B53Ca77B43086946315f0BDF21156bF424"),
        ("USDT (TRC20)", "TU5gKvKqcXPn8itp1DouBCwcqGHMemBm8o"),
        ("Telegram", "@patterniha  ·  @projectXhttp"),
    ),
}

#: Never emit the same aggregated warning more often than this (seconds).
THROTTLE_INTERVAL = 12.0

#: The first connections of a session are reported one by one, because seeing
#: an individual tunnel come up is how an operator knows the tool works at all.
VERBOSE_TUNNELS = 12

#: Tunnel lines closer together than this are coalesced — tightly while the
#: session is still young, then lazily, once "it works" has been established and
#: the cockpit is a better place to watch the count.
COALESCE_WINDOW = 0.4
QUIET_WINDOW = 5.0

#: How often the ticker wakes to flush coalesced lines and beat the heartbeat.
TICK_INTERVAL = 1.0

#: Hysteresis keeps the verdict itself stable; this keeps the *announcements*
#: stable too, on a link that genuinely oscillates.
VERDICT_THROTTLE = 20.0


# --------------------------------------------------------------------------- #
# Diagnosis
# --------------------------------------------------------------------------- #

# Direction decides the culprit, so it is matched before anything else.
#
# ``fake_tcp`` reports anomalies on both halves of the handshake, and every
# reason string already says which. An *inbound* anomaly means the network did
# something to the peer's packets — DPI, the usual suspect. An *outbound* one
# means a packet was altered between our socket and the wire, which the network
# cannot do: something on this very machine (another bypass tool, a VPN TAP, an
# AV network filter) is rewriting it. Same symptom, opposite remedy — so
# matching "seq not matched" without first asking which direction it came from
# sends the operator after the wrong problem.

_TIMEOUT = ("no reply to the decoy",
            "the DPI or the destination dropped it")

#: The peer's packets were interfered with. Ordered: "no syn sent" and "syn-ack"
#: both contain "ack", so the specific markers have to come first.
_INBOUND_DIAGNOSES = (
    ("no syn sent", ("a reply arrived before we sent anything",
                     "a middlebox is answering for the destination")),
    ("syn-ack", ("the handshake reply did not match",
                 "DPI or peer interference on the SYN-ACK")),
    ("seq", ("TCP sequence mismatch from the destination",
             "a middlebox rewrote the stream")),
    ("ack", ("TCP acknowledgement mismatch from the destination",
             "a middlebox rewrote the stream")),
)

#: Our own packets were altered on the way out.
_OUTBOUND_DIAGNOSES = (
    ("after fake sent", ("our own socket sent data before the decoy landed",
                         "usually harmless — the client closed early or retried")),
)

_OUTBOUND_DEFAULT = (
    "one of our own packets was altered before it left this machine",
    "another DPI-bypass tool, a VPN or an AV network filter is interfering",
)


def diagnose(reason: "str | None") -> "tuple[str, str]":
    """Turn a terse internal anomaly string into ``(what, why)`` in plain words."""
    if not reason:
        return "connection interrupted during handshake", "no reply from the destination"
    lowered = reason.lower()
    if "timeout" in lowered or "no response" in lowered:
        return _TIMEOUT
    if "outbound" in lowered:
        for marker, result in _OUTBOUND_DIAGNOSES:
            if marker in lowered:
                return result
        return _OUTBOUND_DEFAULT
    for marker, result in _INBOUND_DIAGNOSES:
        if marker in lowered:
            return result
    return "unexpected packet during handshake", "DPI or peer interference"


class _Throttle:
    """Emit at most one line per interval, remembering what was suppressed."""

    def __init__(self, interval: float = THROTTLE_INTERVAL):
        self.interval = interval
        self._last = 0.0
        self._lock = threading.Lock()

    def allow(self, first: bool = False) -> bool:
        now = time.monotonic()
        with self._lock:
            if first or now - self._last >= self.interval:
                self._last = now
                return True
            return False


# --------------------------------------------------------------------------- #
# The facade
# --------------------------------------------------------------------------- #


class ConsoleUI:
    """Everything the program can say, and the state needed to say it well."""

    def __init__(self, caps: "Capabilities | None" = None) -> None:
        self.stats = Stats()
        self.caps = caps if caps is not None else Capabilities()
        self.caps.harden_stream()
        self.glyphs = Glyphs(self.caps.unicode)
        self.debug_enabled = DEBUG
        self.cfg: dict = {}
        self.state = "boot"

        self._renderer = self._build_renderer()
        self._handshake_throttle = _Throttle()
        self._connect_throttle = _Throttle()
        self._verdict_throttle = _Throttle(VERDICT_THROTTLE)
        self._coalesce_lock = threading.Lock()
        self._pending_tunnels = 0
        self._last_tunnel_line = 0.0
        self._last_heartbeat = time.monotonic()
        self._verdict = "ready"
        self._ticker: "threading.Thread | None" = None
        self._stopping = threading.Event()

    # -- construction ------------------------------------------------------- #

    def _build_renderer(self):
        from utils.ui.renderers import LiveRenderer, PlainRenderer, StreamRenderer

        if not self.caps.rich:
            return PlainRenderer(APP_NAME, self.caps.stream, self.caps.unicode)
        cls = LiveRenderer if self.caps.mode == "dashboard" else StreamRenderer
        return cls(APP_NAME, self.caps, self.glyphs, self.stats, TAGLINE)

    @property
    def renderer(self):
        return self._renderer

    # -- ticker ------------------------------------------------------------- #

    def _start_ticker(self) -> None:
        if self._ticker is not None:
            return
        self._ticker = threading.Thread(
            target=self._tick_loop, name="ui-ticker", daemon=True
        )
        self._ticker.start()

    def _tick_loop(self) -> None:
        while not self._stopping.wait(TICK_INTERVAL):
            try:
                self._flush_tunnels()
                self._maybe_heartbeat()
            except Exception:  # noqa: BLE001 - the UI must never kill the proxy
                pass

    def _maybe_heartbeat(self) -> None:
        """Periodic throughput line, for renderers with no live region."""
        if not getattr(self._renderer, "wants_heartbeat", False):
            return
        if self.state not in ("live", "degraded"):
            return
        now = time.monotonic()
        if now - self._last_heartbeat < self._renderer.HEARTBEAT_INTERVAL:
            return
        snap = self.stats.snapshot()
        if not snap["active"] and not snap["up_rate"] and not snap["down_rate"]:
            return  # nothing happened; stay quiet
        self._last_heartbeat = now
        render = getattr(self._renderer, "heartbeat", None)
        if render is not None:
            render(snap)
            return
        self.info(
            "throughput  %s %s   %s %s" % (
                self.glyphs.up, fmt.rate_human(snap["up_rate"]),
                self.glyphs.down, fmt.rate_human(snap["down_rate"]),
            ),
            detail="%d active  %s  %s moved" % (
                snap["active"], self.glyphs.sep,
                fmt.bytes_human(snap["bytes_up"] + snap["bytes_down"]),
            ),
        )

    # -- log levels --------------------------------------------------------- #

    def info(self, msg: str, detail: "str | None" = None) -> None:
        self._renderer.log("info", msg, detail)

    def success(self, msg: str, detail: "str | None" = None) -> None:
        self._renderer.log("success", msg, detail)

    def warn(self, msg: str, detail: "str | None" = None) -> None:
        self._renderer.log("warn", msg, detail)

    def error(self, msg: str, detail: "str | None" = None) -> None:
        self._renderer.log("error", msg, detail)

    def debug(self, msg: str, detail: "str | None" = None) -> None:
        if self.debug_enabled:
            self._renderer.log("debug", msg, detail)

    def fatal(self, msg: str, detail: "str | None" = None, hints=()) -> None:
        """A startup problem the operator has to fix, with a way out of it."""
        self.set_state("down")
        self._renderer.stop()
        self._renderer.fatal(msg, detail or "", hints)

    # -- startup ------------------------------------------------------------ #

    def banner(self) -> None:
        self._renderer.banner(APP_VERSION, TAGLINE)
        self.debug("terminal capabilities", detail=self.caps.describe())

    def boot_begin(self) -> None:
        self._renderer.boot_begin()

    def step(self, label: str, state: str = "ok", detail: str = "") -> None:
        """Report one preflight step: ``ok``, ``warn``, ``fail`` or ``skip``."""
        self._renderer.boot_step(label, state, detail)

    def boot_end(self, ok: bool = True) -> None:
        self._renderer.boot_end(ok)

    def online(self, listen_host: str, listen_port: int, connect_ip: str,
               connect_port: int, fake_sni: str, interface: str, method: str,
               data_mode: str = "tls") -> None:
        """The proxy is listening: show the route and open the live view."""
        self.cfg = {
            "listen": "%s:%d" % (listen_host, listen_port),
            "dest": "%s:%d" % (connect_ip, connect_port),
            "fake_sni": fake_sni,
            "interface": interface,
            "method": method,
            "data_mode": data_mode.upper(),
        }
        self._renderer.set_context(self.cfg)
        self._renderer.route(self.cfg)
        self.set_state("live")
        self._renderer.start()
        self._start_ticker()
        self.info("waiting for connections", detail="point your client at " + self.cfg["listen"])

    def support(self) -> None:
        self._renderer.support(SUPPORT)

    def set_state(self, state: str) -> None:
        self.state = state
        self._renderer.set_state(state)

    # -- connection lifecycle ----------------------------------------------- #

    def tunnel_up(self, client_addr, dest, setup_ms: "float | None" = None):
        """Record an established tunnel; returns its handle for byte accounting."""
        tunnel, total, active = self.stats.open(client_addr, dest, setup_ms)
        detail = "active %d  %s  #%d" % (active, self.glyphs.sep, total)
        if setup_ms is not None:
            detail += "  %s  %s" % (self.glyphs.sep, fmt.latency_human(setup_ms))

        now = time.monotonic()
        window = COALESCE_WINDOW if total <= VERBOSE_TUNNELS else QUIET_WINDOW
        with self._coalesce_lock:
            # A burst of connections (one page load opens dozens) must not push
            # the interesting lines off the screen; roll them into one.
            coalesced = now - self._last_tunnel_line < window
            if coalesced:
                self._pending_tunnels += 1
            else:
                pending, self._pending_tunnels = self._pending_tunnels, 0
                self._last_tunnel_line = now

        self._check_verdict()
        if coalesced:
            return tunnel
        if pending:
            detail += "  (+%d)" % pending
        self.success(
            "tunnel up    %s %s %s"
            % (fmt.endpoint(client_addr), self.glyphs.arrow, fmt.endpoint(dest)),
            detail=detail,
        )
        return tunnel

    def _flush_tunnels(self) -> None:
        """Emit whatever the coalescing window swallowed, so counts never lag."""
        with self._coalesce_lock:
            if not self._pending_tunnels:
                return
            window = (COALESCE_WINDOW if self.stats.total_tunnels <= VERBOSE_TUNNELS
                      else QUIET_WINDOW)
            if time.monotonic() - self._last_tunnel_line < window:
                return
            pending, self._pending_tunnels = self._pending_tunnels, 0
            self._last_tunnel_line = time.monotonic()
        self.success(
            "tunnel up    %d more connection(s)" % pending,
            detail="active %d  %s  #%d"
            % (self.stats.active, self.glyphs.sep, self.stats.total_tunnels),
        )

    def tunnel_down(self, client_addr, dest, tunnel=None) -> None:
        moved = ""
        if tunnel is not None:
            moved = "%s %s  %s %s  %s  %s" % (
                self.glyphs.up, fmt.bytes_human(tunnel.sent),
                self.glyphs.down, fmt.bytes_human(tunnel.received),
                self.glyphs.sep, fmt.age_human(tunnel.age),
            )
        active = self.stats.close(tunnel)
        # Normal teardown is quiet: the cockpit already shows the count drop.
        self.debug(
            "tunnel down  %s %s %s"
            % (fmt.endpoint(client_addr), self.glyphs.arrow, fmt.endpoint(dest)),
            detail=moved or ("active %d" % active),
        )

    def connect_failed(self, dest, error: "str | None" = None) -> None:
        """The outbound TCP connection to the destination could not be opened."""
        count = self.stats.add_connect_failure()
        if self.debug_enabled:
            self.error("could not reach " + fmt.endpoint(dest), detail=error)
            return
        if self._connect_throttle.allow(first=count == 1):
            self.warn(
                "destination unreachable  " + fmt.endpoint(dest),
                detail="%d failed  %s  check CONNECT_IP / network" % (count, self.glyphs.sep),
            )
        self._check_verdict()

    def handshake_failed(self, dest=None, reason: "str | None" = None, key=None) -> None:
        """The DPI or the peer interfered with one spoofed handshake.

        On a hostile network these are routine and can arrive hundreds per
        minute, so they are aggregated: the operator needs the rate, the spread
        and the likely cause — not one line per dropped packet.
        """
        count, spread = self.stats.add_handshake_failure(key)
        what, why = diagnose(reason)
        if self.debug_enabled:
            self.warn(
                "handshake interrupted %s %s"
                % (self.glyphs.arrow, fmt.endpoint(dest) if dest else "?"),
                detail="%s  %s  [%s]" % (what, why, reason),
            )
        elif self._handshake_throttle.allow(first=count == 1):
            # One flow retrying forty times and forty flows failing once look
            # identical in a counter, and call for opposite responses.
            scope = ""
            if spread > 1:
                scope = " across %d flows" % spread
            elif spread == 1:
                scope = " (one flow retrying)"
            self.warn(
                "%d handshake(s) interrupted%s" % (count, scope),
                detail="last: %s  %s  %s" % (what, self.glyphs.sep, why),
            )
        self._check_verdict()

    def injector_lost(self, detail: str) -> None:
        self.set_state("degraded")
        self.error("packet injector stopped", detail=detail)

    # -- verdict ------------------------------------------------------------ #

    def _check_verdict(self) -> None:
        """Announce changes in whether the bypass is actually getting through.

        The listening socket says nothing about whether decoys are being
        accepted; this is the line that tells an operator the tool works — or
        that it has stopped working — without them having to read counters.
        """
        verdict = self.stats.verdict()
        if verdict == self._verdict:
            return
        previous, self._verdict = self._verdict, verdict
        if self.state != "live":
            return
        # The first confirmation always gets through; later flips are rationed.
        first = previous == "ready" and verdict == "working"
        if not self._verdict_throttle.allow(first=first):
            return
        recent = self.stats.recent_success_rate()
        share = fmt.percent(recent) if recent is not None else "?"
        if verdict == "working":
            if previous == "ready":
                self.success(
                    "bypass confirmed  %s  the decoy is being accepted" % self.glyphs.shield,
                    detail="setup %s median" % fmt.latency_human(self.stats.median_setup_ms()),
                )
            else:
                self.success("bypass recovered", detail="%s of recent attempts succeed" % share)
        elif verdict == "struggling":
            self.warn(
                "bypass degrading",
                detail="only %s of recent attempts succeed  %s  the network is fighting back"
                % (share, self.glyphs.sep),
            )
        elif verdict == "blocked" and previous != "ready":
            self.error(
                "bypass is not getting through",
                detail="%s of recent attempts succeed  %s  try a different FAKE_SNI"
                % (share, self.glyphs.sep),
            )

    # -- shutdown ----------------------------------------------------------- #

    def shutdown(self) -> None:
        self._stopping.set()
        self.set_state("down")
        self._flush_tunnels()
        self._renderer.report(self.stats.snapshot(), self.cfg)


# --------------------------------------------------------------------------- #
# asyncio noise suppression
# --------------------------------------------------------------------------- #

_BENIGN_MARKERS = (
    "overlapped",              # "Cancelling an overlapped future failed"
    "handle is invalid",       # WinError 6
    "winerror 6",
    "eof",                     # the relay loop's normal end-of-stream ValueError
    "connection reset",
    "connection aborted",
    "broken pipe",
)


def silence_event_loop_noise(loop, ui=None) -> None:
    """Stop asyncio from spamming the console with benign teardown tracebacks.

    On Windows the proactor loop cannot cleanly cancel a pending overlapped
    operation once a socket is closed at end-of-stream, and reports it via
    ``call_exception_handler`` as ``Cancelling an overlapped future failed`` /
    ``OSError: [WinError 6]`` / ``ValueError: eof``. None of that indicates a
    problem — it is a connection closing — but the loop prints a full traceback
    for every closed tunnel. This drops those events (visible under
    ``SNI_DEBUG=1``) while still surfacing anything genuinely unexpected as one
    concise line. It changes only how errors are *reported*.
    """
    target = ui if ui is not None else globals().get("_default_ui")

    def _handler(loop, context):
        message = context.get("message", "")
        exc = context.get("exception")
        blob = ("%s %r" % (message, exc)).lower()
        if any(marker in blob for marker in _BENIGN_MARKERS):
            if target is not None:
                target.debug("asyncio teardown (benign)", detail=message or repr(exc))
            return
        if DEBUG:
            loop.default_exception_handler(context)
        elif target is not None:
            target.error("internal event-loop error", detail=message or repr(exc))

    loop.set_exception_handler(_handler)
