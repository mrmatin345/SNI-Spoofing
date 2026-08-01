"""Console UI for SNI-Spoofing.

The UI automatically uses an ASCII-safe rendering mode on Windows. This avoids
question-mark replacement characters in classic cmd.exe, PowerShell hosts,
PyInstaller executables, and terminals whose active code page or font cannot
render Rich's Unicode symbols. Set SNI_UNICODE_UI=1 to opt into Unicode on a
modern Windows Terminal; set SNI_ASCII_UI=1 to force ASCII anywhere.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from datetime import datetime, timedelta

APP_NAME = "SNI-SPOOFING"
APP_VERSION = "1.2.1"
TAGLINE = "Bypass Deep Packet Inspection / TCP/TLS header manipulation"

DEBUG = os.environ.get("SNI_DEBUG", "").strip().lower() in ("1", "true", "yes", "on")

try:
    from rich import box
    from rich.align import Align
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.theme import Theme

    _RICH = True
except Exception:  # pragma: no cover
    _RICH = False

_THEME = {
    "brand": "bold cyan",
    "accent": "cyan",
    "muted": "grey58",
    "ok": "bold green",
    "okdim": "green",
    "warn": "yellow",
    "err": "bold red",
    "info": "bright_blue",
    "value": "bold white",
    "live": "bold green",
}

_TRUE = ("1", "true", "yes", "on")


def _unicode_ui_enabled() -> bool:
    """Return True only when Unicode output was explicitly or safely enabled."""
    if os.environ.get("SNI_ASCII_UI", "").strip().lower() in _TRUE:
        return False
    if os.environ.get("SNI_UNICODE_UI", "").strip().lower() in _TRUE:
        return True

    # The application is Windows-first. Classic Windows console hosts often
    # replace bullets, arrows, ellipses and box-drawing glyphs with '?', even
    # when Python reports a UTF-8 stream. Prefer reliability there. Users of a
    # modern Windows Terminal can opt in with SNI_UNICODE_UI=1.
    if os.name == "nt":
        return False

    stream = getattr(sys, "stdout", None)
    encoding = getattr(stream, "encoding", None) or "utf-8"
    try:
        "✓✗▲•·→—…●╭╮╰╯".encode(encoding)
    except (LookupError, UnicodeEncodeError):
        return False
    return True


def _endpoint(addr) -> str:
    try:
        host, port = addr[0], addr[1]
        return f"{host}:{port}"
    except Exception:
        return str(addr)


def _friendly(reason: str | None) -> str:
    if not reason:
        return "connection interrupted during handshake"
    r = reason.lower()
    if "no syn sent" in r:
        return "unexpected reply before the handshake started"
    if "syn-ack" in r and ("seq" in r or "ack" in r):
        return "handshake reply didn't match (DPI/peer interference)"
    if "seq not matched" in r or "seq change" in r:
        return "TCP sequence mismatch (DPI/peer interference)"
    if "ack not matched" in r or "ack_num is not zero" in r:
        return "TCP acknowledgement mismatch (DPI/peer interference)"
    if "after fake sent" in r or "after fake" in r:
        return "peer answered after the decoy was injected"
    return "unexpected packet during handshake"


class _Stats:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.started_at = time.monotonic()
        self.total_tunnels = 0
        self.active = 0
        self.peak_active = 0
        self.failed_handshake = 0
        self.failed_connect = 0

    def open(self) -> tuple[int, int]:
        with self._lock:
            self.total_tunnels += 1
            self.active += 1
            self.peak_active = max(self.peak_active, self.active)
            return self.total_tunnels, self.active

    def close(self) -> int:
        with self._lock:
            if self.active > 0:
                self.active -= 1
            return self.active

    def add_handshake_failure(self) -> int:
        with self._lock:
            self.failed_handshake += 1
            return self.failed_handshake

    def add_connect_failure(self) -> int:
        with self._lock:
            self.failed_connect += 1
            return self.failed_connect


class _UI:
    def __init__(self) -> None:
        self.stats = _Stats()
        self._lock = threading.Lock()
        self.unicode = _unicode_ui_enabled()
        if _RICH:
            # safe_box makes Rich downgrade unsupported box characters. The
            # explicit ASCII box below guarantees stable output on Windows.
            self.console = Console(
                theme=Theme(_THEME),
                highlight=False,
                soft_wrap=False,
                safe_box=True,
            )
        else:
            self.console = None

    @property
    def panel_box(self):
        return box.ROUNDED if self.unicode else box.ASCII

    def glyph(self, unicode_value: str, ascii_value: str) -> str:
        return unicode_value if self.unicode else ascii_value

    def _out(self, renderable, **kwargs) -> None:
        with self._lock:
            if self.console is not None:
                self.console.print(renderable, **kwargs)
            else:
                print(renderable)

    def _log(self, icon: str, style: str, msg: str, detail: str | None = None) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        if self.console is not None:
            line = Text()
            line.append(f" {ts} ", style="muted")
            line.append(f"{icon} ", style=style)
            line.append(msg, style=style if style in ("ok", "err") else "value")
            if detail:
                line.append(f" {detail}", style="muted")
            self._out(line, soft_wrap=True)
        else:
            extra = f" {detail}" if detail else ""
            self._out(f" {ts} {icon} {msg}{extra}")

    def info(self, msg: str, detail: str | None = None) -> None:
        self._log(self.glyph("•", "i"), "info", msg, detail)

    def success(self, msg: str, detail: str | None = None) -> None:
        self._log(self.glyph("✓", "+"), "ok", msg, detail)

    def warn(self, msg: str, detail: str | None = None) -> None:
        self._log(self.glyph("▲", "!"), "warn", msg, detail)

    def error(self, msg: str, detail: str | None = None) -> None:
        self._log(self.glyph("✗", "x"), "err", msg, detail)

    def debug(self, msg: str, detail: str | None = None) -> None:
        if DEBUG:
            self._log(self.glyph("·", "."), "muted", msg, detail)

    def banner(self) -> None:
        if self.console is None:
            self._out(f"\n=== {APP_NAME} v{APP_VERSION} ===\n{TAGLINE}\n")
            return
        title = Text(justify="center")
        title.append(APP_NAME, style="brand")
        title.append(f" v{APP_VERSION}\n", style="muted")
        title.append(TAGLINE, style="accent")
        self._out(Text())
        self._out(
            Panel(
                Align.center(title),
                box=self.panel_box,
                border_style="accent",
                padding=(1, 4),
            )
        )

    def online(
        self,
        listen_host: str,
        listen_port: int,
        connect_ip: str,
        connect_port: int,
        fake_sni: str,
        interface: str,
        method: str,
        data_mode: str = "tls",
    ) -> None:
        arrow = self.glyph("→", "->")
        separator = self.glyph("·", "|")
        waiting = self.glyph("waiting for connections…", "waiting for connections...")

        if self.console is None:
            self._out(
                f"Listening on {listen_host}:{listen_port} {arrow} "
                f"{connect_ip}:{connect_port} "
                f"(fake SNI: {fake_sni}, via {interface})"
            )
            self._out(f"LIVE - {waiting}\n")
            return

        table = Table.grid(padding=(0, 2))
        table.add_column(justify="right", style="muted", no_wrap=True)
        table.add_column(style="value")
        table.add_row("Listen", f"{listen_host}:{listen_port}")
        table.add_row("Forward", f"{arrow} {connect_ip}:{connect_port}")
        table.add_row("Fake SNI", fake_sni)
        table.add_row("Interface", interface)
        table.add_row("Method", f"{method} {separator} {data_mode.upper()}")
        self._out(
            Panel(
                table,
                title="[muted]configuration[/]",
                title_align="left",
                box=self.panel_box,
                border_style="muted",
                padding=(1, 2),
            )
        )
        status = Text()
        status.append(self.glyph(" ● ", " [*] "), style="live")
        status.append("LIVE", style="live")
        status.append(f" - {waiting}", style="muted")
        self._out(status)
        self._out(Text())

    def support(self) -> None:
        separator = self.glyph("·", "|")
        if self.console is None:
            self._out(
                "If this tool helps you reach the free internet, please consider "
                "supporting the project.\nUSDT (BEP20): "
                "0x76a768B53Ca77B43086946315f0BDF21156bF424\n"
                f"Telegram: @patterniha {separator} @projectXhttp\n"
            )
            return
        body = Text()
        body.append(
            "If this tool helps you reach the free internet, please consider supporting it.\n",
            style="value",
        )
        body.append("More free-internet projects are on the way and need your support.\n\n", style="muted")
        body.append("USDT (BEP20) ", style="muted")
        body.append("0x76a768B53Ca77B43086946315f0BDF21156bF424\n", style="accent")
        body.append("Telegram ", style="muted")
        body.append("@patterniha", style="accent")
        body.append(f" {separator} ", style="muted")
        body.append("@projectXhttp", style="accent")
        self._out(
            Panel(
                body,
                title="[brand]Support this project[/]",
                title_align="left",
                box=self.panel_box,
                border_style="accent",
                padding=(1, 2),
            )
        )

    def tunnel_up(self, client_addr, dest) -> None:
        total, active = self.stats.open()
        arrow = self.glyph("→", "->")
        separator = self.glyph("·", "|")
        self.success(
            f"tunnel established {_endpoint(client_addr)} {arrow} {_endpoint(dest)}",
            detail=f"active {active} {separator} total {total}",
        )

    def tunnel_down(self, client_addr, dest) -> None:
        active = self.stats.close()
        arrow = self.glyph("→", "->")
        self.debug(
            f"tunnel closed {_endpoint(client_addr)} {arrow} {_endpoint(dest)}",
            detail=f"active {active}",
        )

    def connect_failed(self, dest, error: str | None = None) -> None:
        n = self.stats.add_connect_failure()
        if DEBUG:
            self.error(f"could not reach {_endpoint(dest)}", detail=error)
        elif n == 1 or n % 20 == 0:
            self.warn(
                f"can't reach destination {_endpoint(dest)}",
                detail=f"{n} failed so far - check CONNECT_IP / network",
            )

    def handshake_failed(self, dest=None, reason: str | None = None) -> None:
        n = self.stats.add_handshake_failure()
        arrow = self.glyph("→", "->")
        if DEBUG:
            self.warn(
                f"handshake interrupted {arrow} {_endpoint(dest) if dest else '?'}",
                detail=f"{_friendly(reason)} [{reason}]",
            )
        elif n == 1 or n % 25 == 0:
            self.warn(
                f"{n} handshake attempt(s) interrupted by network/DPI",
                detail="the client will simply retry - this is usually harmless",
            )

    def shutdown(self) -> None:
        uptime = timedelta(seconds=int(time.monotonic() - self.stats.started_at))
        s = self.stats
        separator = self.glyph("·", "|")
        if self.console is None:
            self._out(
                f"\nShutting down. uptime {uptime} {separator} tunnels {s.total_tunnels} "
                f"{separator} peak {s.peak_active} {separator} "
                f"handshake-fails {s.failed_handshake} {separator} "
                f"connect-fails {s.failed_connect}\n"
            )
            return
        table = Table.grid(padding=(0, 2))
        table.add_column(justify="right", style="muted", no_wrap=True)
        table.add_column(style="value")
        table.add_row("Uptime", str(uptime))
        table.add_row("Tunnels served", str(s.total_tunnels))
        table.add_row("Peak concurrent", str(s.peak_active))
        table.add_row("Handshakes interrupted", str(s.failed_handshake))
        table.add_row("Unreachable attempts", str(s.failed_connect))
        self._out(Text())
        self._out(
            Panel(
                table,
                title="[brand]session summary[/]",
                subtitle="[muted]goodbye[/]",
                title_align="left",
                box=self.panel_box,
                border_style="accent",
                padding=(1, 2),
            )
        )


ui = _UI()


def silence_event_loop_noise(loop) -> None:
    """Suppress benign Windows socket teardown noise without hiding real errors."""
    benign_markers = (
        "overlapped",
        "handle is invalid",
        "winerror 6",
        "eof",
        "connection reset",
        "connection aborted",
        "broken pipe",
    )

    def _handler(loop, context):
        message = context.get("message", "")
        exc = context.get("exception")
        blob = f"{message} {exc!r}".lower()
        if any(marker in blob for marker in benign_markers):
            ui.debug("asyncio teardown (benign)", detail=message or repr(exc))
            return
        if DEBUG:
            loop.default_exception_handler(context)
        else:
            ui.error("internal event-loop error", detail=message or repr(exc))

    loop.set_exception_handler(_handler)
