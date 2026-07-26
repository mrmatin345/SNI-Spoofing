"""The three ways this app can draw itself.

``PlainRenderer``
    No ``rich``, no colour, no cursor tricks — just ``print``. The tool must
    still be usable when the dependency is missing.

``StreamRenderer``
    A modern log stream: colour-coded gutter, aligned columns, phase rules,
    cards for the things worth framing. Every line survives in the scrollback
    and is greppable, which is what you want when output is piped to a file, the
    terminal is short, or the run is being pasted into a bug report.

``LiveRenderer``
    ``StreamRenderer`` plus a cockpit pinned to the bottom of the window: state,
    uptime, throughput sparklines and (given room) the live tunnel list. Log
    lines keep scrolling *above* it, so the live view costs no history.

The renderer is chosen once from :class:`~utils.ui.theme.Capabilities`; every
one of them implements the same small interface, so the facade in
:mod:`utils.ui.app` never asks which is in use.
"""

from __future__ import annotations

import atexit
import sys
import threading
from datetime import datetime

from utils.ui import format as fmt

# --------------------------------------------------------------------------- #
# Level vocabulary, shared by all renderers
# --------------------------------------------------------------------------- #

#: level → (glyph attribute, text style)
LEVELS = {
    "debug": ("debug", "faint"),
    "info": ("info", "info"),
    "success": ("ok", "ok"),
    "warn": ("warn", "warn"),
    "error": ("fail", "err"),
}

#: level → the plain-text marker used when there is no colour to lean on.
PLAIN_MARKS = {
    "debug": "  ",
    "info": "* ",
    "success": "+ ",
    "warn": "! ",
    "error": "x ",
}

#: Seconds between throughput heartbeat lines in the stream renderer.
HEARTBEAT_INTERVAL = 30.0


class BaseRenderer:
    """The interface :mod:`utils.ui.app` codes against."""

    #: True when this renderer has no live region and needs periodic throughput
    #: lines written into the log instead. The facade's ticker honours it.
    wants_heartbeat = True
    HEARTBEAT_INTERVAL = HEARTBEAT_INTERVAL

    def start(self) -> None: ...

    def stop(self) -> None: ...

    def banner(self, version: str, tagline: str) -> None: ...

    def boot_begin(self) -> None: ...

    def boot_step(self, label: str, state: str, detail: str = "") -> None: ...

    def boot_end(self, ok: bool) -> None: ...

    def log(self, level: str, message: str, detail: "str | None" = None) -> None: ...

    def card(self, title: str, rows, subtitle: str = "", border: str = "rule") -> None: ...

    def route(self, cfg: dict) -> None: ...

    def support(self, cfg: dict) -> None: ...

    def fatal(self, title: str, detail: str = "", hints=()) -> None: ...

    def set_state(self, state: str) -> None: ...

    def set_context(self, cfg: dict) -> None: ...

    def report(self, snapshot: dict, cfg: dict) -> None: ...


# --------------------------------------------------------------------------- #
# Plain
# --------------------------------------------------------------------------- #


class PlainRenderer(BaseRenderer):
    """Last-resort renderer: correct, boring, always available."""

    def __init__(self, app_name: str, stream=None, unicode_ok: bool = True) -> None:
        self.app_name = app_name
        self.stream = stream if stream is not None else sys.stdout
        self.unicode = unicode_ok
        self._lock = threading.Lock()

    def _write(self, text: str = "") -> None:
        if not self.unicode:
            text = fmt.to_ascii(text)
        with self._lock:
            try:
                print(text, file=self.stream, flush=True)
            except (OSError, ValueError):  # stream closed during shutdown
                pass

    def banner(self, version: str, tagline: str) -> None:
        self._write()
        self._write("=== %s %s ===" % (self.app_name, version))
        self._write(tagline)
        self._write()

    def boot_step(self, label: str, state: str, detail: str = "") -> None:
        if state in ("pending", "running"):
            return
        mark = {"ok": "ok", "warn": "warn", "fail": "FAIL", "skip": "skip"}.get(state, state)
        self._write("  [%-4s] %-26s %s" % (mark, label, detail))

    def log(self, level: str, message: str, detail: "str | None" = None) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        extra = ("  " + detail) if detail else ""
        self._write(" %s %s%s%s" % (stamp, PLAIN_MARKS.get(level, "  "), message, extra))

    def card(self, title: str, rows, subtitle: str = "", border: str = "rule") -> None:
        self._write()
        if title:
            self._write("-- %s --" % title)
        for label, value in rows:
            self._write("  %-22s %s" % (label, value))
        self._write()

    def route(self, cfg: dict) -> None:
        self._write(
            "  client -> %s -> [decoy SNI: %s] -> %s"
            % (cfg["listen"], cfg["fake_sni"], cfg["dest"])
        )

    def support(self, cfg: dict) -> None:
        self._write()
        self._write("Support this project:")
        for label, value in cfg.get("rows", ()):
            self._write("  %-14s %s" % (label, value))
        self._write()

    def fatal(self, title: str, detail: str = "", hints=()) -> None:
        self._write()
        self._write("ERROR: %s" % title)
        if detail:
            self._write("  %s" % detail)
        for hint in hints:
            self._write("  -> %s" % hint)
        self._write()

    def report(self, snapshot: dict, cfg: dict) -> None:
        self._write()
        self._write(
            "Shutting down. uptime %s | tunnels %d | peak %d | "
            "up %s | down %s | handshake-fails %d | connect-fails %d"
            % (
                fmt.clock(snapshot["uptime"]),
                snapshot["total_tunnels"],
                snapshot["peak_active"],
                fmt.bytes_human(snapshot["bytes_up"]),
                fmt.bytes_human(snapshot["bytes_down"]),
                snapshot["failed_handshake"],
                snapshot["failed_connect"],
            )
        )
        self._write()


# --------------------------------------------------------------------------- #
# Rich stream
# --------------------------------------------------------------------------- #


class StreamRenderer(BaseRenderer):
    """A colour-coded, column-aligned log stream built on ``rich``."""

    def __init__(self, app_name: str, caps, glyphs, stats, tagline: str = "") -> None:
        from rich.console import Console
        from rich.theme import Theme

        from utils.ui.theme import theme_for

        self.app_name = app_name
        self.caps = caps
        self.glyphs = glyphs
        self.stats = stats
        self.tagline = tagline
        self.state = "boot"
        self.cfg: dict = {}
        # Legacy code pages have no U+2026, so over-long lines are cut cleanly
        # there instead of gaining a character the console cannot encode.
        self.overflow = "ellipsis" if caps.unicode else "crop"
        self._lock = threading.RLock()
        self._stopping = threading.Event()

        self.console = Console(
            file=caps.stream,
            theme=Theme(theme_for(caps)),
            highlight=False,
            soft_wrap=False,
            no_color=not caps.color,
            emoji=False,
            legacy_windows=None,
        )

    # -- plumbing ----------------------------------------------------------- #

    @property
    def width(self) -> int:
        return max(40, self.console.width)

    def _say(self, value):
        """Free text on its way to the console, made safe for its code page.

        Messages arrive from everywhere — literals, ``config.json``, exception
        strings — so the transliteration happens once, here, instead of at every
        call site. The UI's own symbols never pass through: they come from the
        glyph set, which is already chosen for this terminal.
        """
        if value is None or self.caps.unicode:
            return value
        return fmt.to_ascii(value)

    def _print(self, renderable, **kwargs) -> None:
        with self._lock:
            try:
                self.console.print(renderable, **kwargs)
            except (OSError, ValueError):  # stream closed mid-shutdown
                pass

    def stop(self) -> None:
        self._stopping.set()

    # -- primitives --------------------------------------------------------- #

    def _log_text(self, level: str, message: str, detail: "str | None"):
        from rich.text import Text

        glyph_name, style = LEVELS.get(level, LEVELS["info"])
        # On a terminal an over-long line is cropped rather than wrapped: a
        # ragged second line without a gutter is harder to scan than a lost
        # tail, and the full text is one SNI_DEBUG=1 away. Piped output keeps
        # everything, because there is nothing to scan and plenty to grep.
        line = Text(no_wrap=self.caps.interactive, overflow="ellipsis")
        # A coloured gutter makes severity scannable without reading a word.
        line.append(self.glyphs.bar_left if self.glyphs.unicode else "|", style=style)
        line.append(" %s " % datetime.now().strftime("%H:%M:%S"), style="faint")
        line.append("%s " % getattr(self.glyphs, glyph_name), style=style)
        line.append(self._say(message),
                    style=style if level in ("error", "warn") else "value")
        if detail:
            line.append("  %s  " % self.glyphs.chevron, style="rule")
            line.append(self._say(detail), style="muted")
        return line

    def heartbeat(self, snap: dict) -> None:
        """A periodic throughput line that carries its own little chart.

        A live widget can only ever show *now*. Printing the sparkline into the
        scrollback means scrolling back shows the shape of the whole session —
        and it survives being piped to a file or pasted into a bug report,
        which is where these logs usually end up.
        """
        from rich.text import Text

        from utils.ui.widgets import sparkline

        glyphs = self.glyphs
        line = Text()
        line.append(glyphs.bar_left if glyphs.unicode else "|", style="info")
        line.append(" %s " % datetime.now().strftime("%H:%M:%S"), style="faint")
        line.append("%s " % glyphs.debug, style="info")
        line.append("%s %-10s" % (glyphs.up, fmt.rate_human(snap["up_rate"])),
                    style="spark.up")
        line.append("%s %-10s " % (glyphs.down, fmt.rate_human(snap["down_rate"])),
                    style="spark.down")
        line.append_text(sparkline(
            snap["down_series"], 24, glyphs, self.caps.color,
            ramp=("#4C1D95", "#A78BFA", "#DDD6FE"),
            peak=max(snap["peak_up"], snap["peak_down"], 1.0)))
        line.append("  %s  " % glyphs.chevron, style="rule")
        line.append("%d active  %s  %s moved" % (
            snap["active"], glyphs.sep,
            fmt.bytes_human(snap["bytes_up"] + snap["bytes_down"])), style="muted")
        if self.caps.interactive:
            self._print(line, no_wrap=True, overflow=self.overflow)
        else:
            self._print(line, soft_wrap=True)

    def log(self, level: str, message: str, detail: "str | None" = None) -> None:
        text = self._log_text(level, message, detail)
        if self.caps.interactive:
            self._print(text, no_wrap=True, overflow=self.overflow)
        else:
            self._print(text, soft_wrap=True)

    # -- composed screens --------------------------------------------------- #

    def banner(self, version: str, tagline: str) -> None:
        from rich.text import Text

        from utils.ui.widgets import gradient_rule, wordmark

        self._print(Text())
        self._print(
            wordmark(self.width, self.glyphs, self.caps.color, version,
                     self._say(tagline))
        )
        self._print(gradient_rule(self.width, colored=self.caps.color,
                                  char="\u2500" if self.glyphs.unicode else "-"))

    def boot_begin(self) -> None:
        from rich.text import Text

        self._print(Text())
        self._print(Text("  preflight", style="label"))

    def boot_step(self, label: str, state: str, detail: str = "") -> None:
        from utils.ui.widgets import checklist_line

        if state in ("pending", "running"):
            return  # the stream has no cursor to rewrite; only outcomes are printed
        self._print(checklist_line(self._say(label), state, self._say(detail),
                                   self.glyphs))

    def boot_end(self, ok: bool) -> None:
        from rich.text import Text

        self._print(Text())

    def card(self, title: str, rows, subtitle: str = "", border: str = "rule") -> None:
        from utils.ui.widgets import framed, kv_grid

        rows = [(self._say(label), self._say(value) if isinstance(value, str) else value)
                for label, value in rows]
        self._print(
            framed(kv_grid(rows), title=self._say(title), subtitle=self._say(subtitle),
                   glyphs=self.glyphs, border=border)
        )

    def route(self, cfg: dict) -> None:
        from utils.ui.widgets import framed, route_flow

        cfg = {key: self._say(value) if isinstance(value, str) else value
               for key, value in cfg.items()}
        self._print(
            framed(
                route_flow(cfg, self.glyphs, self.caps.color, self.width),
                title="route",
                glyphs=self.glyphs,
                border="accent.dim",
                padding=(1, 2),
            )
        )

    def support(self, cfg: dict) -> None:
        from rich.text import Text

        from utils.ui.widgets import framed

        body = Text()
        body.append(self._say(cfg.get("headline", "")), style="value")
        body.append("\n")
        body.append(self._say(cfg.get("subline", "")), style="muted")
        for label, value in cfg.get("rows", ()):
            body.append("\n")
            body.append("%-14s" % self._say(label), style="label")
            body.append(self._say(value), style="accent")
        self._print(
            framed(body, title="support", glyphs=self.glyphs, border="accent.dim",
                   padding=(1, 2))
        )

    def fatal(self, title: str, detail: str = "", hints=()) -> None:
        from rich.text import Text

        from utils.ui.widgets import framed

        body = Text()
        body.append(self._say(title), style="err")
        if detail:
            body.append("\n\n")
            body.append(self._say(detail), style="value")
        if hints:
            body.append("\n")
            for hint in hints:
                body.append("\n  %s " % self.glyphs.arrow, style="err.dim")
                body.append(self._say(hint), style="muted")
        self._print(Text())
        self._print(framed(body, title="cannot start", glyphs=self.glyphs, border="err"))
        self._print(Text())

    def set_state(self, state: str) -> None:
        self.state = state

    def set_context(self, cfg: dict) -> None:
        self.cfg = {key: self._say(value) if isinstance(value, str) else value
                    for key, value in cfg.items()}

    # -- shutdown ----------------------------------------------------------- #

    def report(self, snapshot: dict, cfg: dict) -> None:
        from rich.text import Text

        from utils.ui.widgets import framed, kv_grid, sparkline

        transferred = snapshot["bytes_up"] + snapshot["bytes_down"]
        rows = [
            ("Uptime", fmt.clock(snapshot["uptime"])),
            ("Tunnels served", "%d" % snapshot["total_tunnels"]),
            ("Peak concurrent", "%d" % snapshot["peak_active"]),
            ("Data transferred", "%s   %s %s   %s %s" % (
                fmt.bytes_human(transferred),
                self.glyphs.up, fmt.bytes_human(snapshot["bytes_up"]),
                self.glyphs.down, fmt.bytes_human(snapshot["bytes_down"]),
            )),
            ("Peak throughput", "%s %s   %s %s" % (
                self.glyphs.up, fmt.rate_human(snapshot["peak_up"]),
                self.glyphs.down, fmt.rate_human(snapshot["peak_down"]),
            )),
            ("Handshake latency", fmt.latency_human(snapshot["median_setup_ms"]) + " median"),
            ("Handshakes interrupted", "%d" % snapshot["failed_handshake"]),
            ("Unreachable attempts", "%d" % snapshot["failed_connect"]),
            ("Success rate", "%s of %d attempt(s)" % (
                fmt.percent(snapshot["success_rate"]), snapshot["attempts"])),
        ]
        if transferred:
            # Same growth rule as the cockpit: one column per elapsed second, so
            # a two-minute session is not drawn as a mostly-empty axis.
            chart_width = max(12, min(self.width - 30, int(snapshot["uptime"]) + 2))
            ceiling = max(snapshot["peak_up"], snapshot["peak_down"], 1.0)
            rows.append(("", Text()))
            for label, key, ramp in (
                ("Upload", "up_series", ("#0E7490", "#22D3EE", "#67E8F9")),
                ("Download", "down_series", ("#4C1D95", "#A78BFA", "#DDD6FE")),
            ):
                rows.append((label, sparkline(
                    snapshot[key], chart_width, self.glyphs, self.caps.color,
                    ramp=ramp, peak=ceiling)))
        self._print(Text())
        self._print(
            framed(kv_grid(rows), title="session report",
                   subtitle="thanks for running %s" % self.app_name,
                   glyphs=self.glyphs, border="accent.dim")
        )
        self._print(Text())


# --------------------------------------------------------------------------- #
# Rich stream + live cockpit
# --------------------------------------------------------------------------- #


class LiveRenderer(StreamRenderer):
    """The stream renderer with a live status cockpit pinned below it.

    ``rich.Live`` owns the bottom of the window and repaints it a few times a
    second; anything printed through the same console is emitted *above* that
    region, so the scrollback stays a normal, greppable log.
    """

    #: Repaints per second. Four is enough to feel live and costs microseconds.
    REFRESH_HZ = 4

    #: The cockpit already shows throughput continuously.
    wants_heartbeat = False

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._live = None
        self._started = False

    # -- lifecycle ---------------------------------------------------------- #

    def start(self) -> None:
        from rich.live import Live

        if self._started:
            return
        self._started = True
        self._live = Live(
            self._cockpit(),
            console=self.console,
            auto_refresh=True,
            refresh_per_second=self.REFRESH_HZ,
            # The cockpit is a live view, not a record: on the way out it is
            # erased so the scrollback ends with the log and the session report
            # rather than a frozen frame claiming the proxy is still up.
            transient=True,
            vertical_overflow="crop",
            get_renderable=self._cockpit,
        )
        try:
            self._live.start(refresh=True)
        except Exception:  # pragma: no cover - terminal refused the live region
            self._live = None
            return
        # While Live runs, rich swaps sys.stdout/stderr for proxies so that
        # anything printed outside this renderer — a traceback, a library
        # warning — lands above the pinned region instead of through it. Those
        # proxies are only unwound by stop(); an exit path that skips it would
        # leave the interpreter writing into a dead object, so guarantee it.
        atexit.register(self.stop)

    def stop(self) -> None:
        self._stopping.set()
        live, self._live = self._live, None
        if live is not None:
            try:
                live.stop()
            except Exception:  # pragma: no cover - console already torn down
                pass

    def _print(self, renderable, **kwargs) -> None:
        # rich.Live clears its region, prints, and repaints; the lock keeps two
        # threads from interleaving halfway through that dance.
        with self._lock:
            try:
                self.console.print(renderable, **kwargs)
            except (OSError, ValueError):
                pass

    def set_state(self, state: str) -> None:
        self.state = state
        live = self._live
        if live is not None:
            try:
                live.refresh()
            except Exception:  # pragma: no cover
                pass

    # -- the cockpit -------------------------------------------------------- #

    def _detail_level(self) -> int:
        """How much of the cockpit fits: 0 compact, 1 charts, 2 charts+tunnels.

        The cockpit permanently occupies the bottom of the window, so its height
        is budgeted against the terminal's: six rows are always affordable, the
        sparklines cost three more, and the tunnel list is only worth its rows on
        a genuinely tall window.
        """
        height = self.console.size.height
        if height >= 38:
            return 2
        if height >= 26:
            return 1
        return 0

    def _spark_row(self, glyph: str, glyph_style: str, rate: float, series,
                   ceiling: float, chart_width: int, ramp):
        from rich.text import Text

        from utils.ui.widgets import fit, sparkline

        row = Text()
        row.append("%s " % glyph, style=glyph_style)
        # Wide enough for the longest rate this can produce ("1023.9 MB/s"), so
        # the two charts stay column-aligned with each other.
        row.append("%11s  " % fmt.rate_human(rate), style=glyph_style)
        row.append_text(
            sparkline(series, chart_width, self.glyphs, self.caps.color,
                      ramp=ramp, peak=ceiling)
        )
        return fit(row, self.width - 6, self.overflow)

    def _cockpit(self):
        from rich.console import Group
        from rich.text import Text

        from utils.ui.widgets import (connections_table, fit, framed, sparkline,
                                      state_border, stat_strip, stat_tile,
                                      status_pill)

        snap = self.stats.snapshot()
        width = self.width
        inner = width - 6  # panel borders + horizontal padding
        level = self._detail_level()
        glyphs = self.glyphs
        issues = snap["failed_handshake"] + snap["failed_connect"]
        # While serving, the headline is the verdict — whether decoys are
        # actually being accepted — not the fact that a socket is bound.
        state = snap["verdict"] if self.state == "live" else self.state

        # -- line 1: state, uptime, route ------------------------------------
        head = Text()
        head.append_text(status_pill(state, glyphs, self.caps.color))
        head.append("  ")
        head.append(fmt.clock(snap["uptime"]), style="value")
        head.append("  %s  " % glyphs.sep, style="rule")
        if self.cfg:
            head.append(self.cfg.get("listen", ""), style="muted")
            head.append(" %s " % glyphs.arrow, style="accent.dim")
            head.append(glyphs.shield, style="brand")
            head.append(" %s " % glyphs.arrow, style="accent.dim")
            head.append(self.cfg.get("dest", ""), style="muted")
        if not snap["total_tunnels"]:
            head.append("   waiting for connections%s" % glyphs.ellipsis, style="faint")
        elif width >= 88:
            head.append("   decoy ", style="faint")
            head.append(fmt.shorten(self.cfg.get("fake_sni", ""), 26), style="warn.dim")

        # -- line 2: the numbers ----------------------------------------------
        tiles = [
            stat_tile("active", Text("%d" % snap["active"], style="ok"),
                      Text("peak %d" % snap["peak_active"], style="faint")),
            stat_tile("served", Text("%d" % snap["total_tunnels"], style="value"),
                      Text("%s ok" % fmt.percent(snap["success_rate"]), style="faint")),
        ]
        if level == 0:
            # No sparklines to carry the rates, so the strip has to.
            tiles += [
                stat_tile("%s up" % glyphs.up,
                          Text(fmt.rate_human(snap["up_rate"]), style="spark.up"),
                          Text(fmt.bytes_human(snap["bytes_up"]), style="faint")),
                stat_tile("%s down" % glyphs.down,
                          Text(fmt.rate_human(snap["down_rate"]), style="spark.down"),
                          Text(fmt.bytes_human(snap["bytes_down"]), style="faint")),
            ]
        else:
            tiles.append(
                stat_tile("moved",
                          Text(fmt.bytes_human(snap["bytes_up"] + snap["bytes_down"]),
                               style="value"),
                          Text("%s %s  %s %s" % (
                              glyphs.up, fmt.bytes_human(snap["bytes_up"]),
                              glyphs.down, fmt.bytes_human(snap["bytes_down"])),
                              style="faint"))
            )
        if width >= 78:
            tiles.append(
                stat_tile("setup",
                          Text(fmt.latency_human(snap["median_setup_ms"]), style="value"),
                          Text("median", style="faint"))
            )
        if width >= 96:
            tiles.append(
                stat_tile("issues",
                          Text("%d" % issues, style="warn" if issues else "faint"),
                          Text("dpi %d  %s  net %d" % (
                              snap["failed_handshake"], glyphs.sep,
                              snap["failed_connect"]), style="faint"))
            )

        body = [fit(head, inner, self.overflow),
                stat_strip(tiles, glyphs, self.caps.color)]

        # -- charts -------------------------------------------------------- #
        if level >= 1:
            # Both directions share one ceiling, so their heights stay comparable.
            ceiling = max(snap["peak_up"], snap["peak_down"], 1.0)
            # The chart grows out of the left edge over the first minutes rather
            # than sitting in a mostly-empty box: one column per elapsed second,
            # up to the space available.
            chart_width = max(12, min(inner - 16, int(snap["uptime"]) + 2))
            body += [
                Text(),
                self._spark_row(glyphs.up, "spark.up", snap["up_rate"],
                                snap["up_series"], ceiling, chart_width,
                                ("#0E7490", "#22D3EE", "#67E8F9")),
                self._spark_row(glyphs.down, "spark.down", snap["down_rate"],
                                snap["down_series"], ceiling, chart_width,
                                ("#4C1D95", "#A78BFA", "#DDD6FE")),
            ]

        # -- live tunnels ---------------------------------------------------- #
        if level >= 2:
            rows = max(3, min(6, self.console.size.height // 8))
            body += [Text(), connections_table(snap["tunnels"], glyphs, width, rows)]

        if level >= 1:
            subtitle = Text()
            subtitle.append("peak %s  " % fmt.rate_human(
                max(snap["peak_up"], snap["peak_down"])), style="faint")
            subtitle.append("%s  ctrl-c stop" % glyphs.sep, style="faint")
        else:
            # No room for a chart row, so the pulse rides the frame itself: the
            # subtitle carries a miniature of the traffic. Motion, zero rows.
            subtitle = Text()
            subtitle.append_text(sparkline(
                snap["down_series"], min(24, max(8, inner // 4)), glyphs,
                self.caps.color, ramp=("#4C1D95", "#A78BFA", "#DDD6FE")))
            subtitle.append("  %s  ctrl-c stop" % glyphs.sep, style="faint")

        return framed(
            Group(*body),
            title=self.app_name.lower(),
            subtitle=subtitle,
            glyphs=glyphs,
            border=state_border(state),
            padding=(0, 2),
        )

    # -- shutdown ----------------------------------------------------------- #

    def report(self, snapshot: dict, cfg: dict) -> None:
        self.stop()
        super().report(snapshot, cfg)
