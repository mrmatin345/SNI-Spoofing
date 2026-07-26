"""Colour, glyphs and terminal-capability detection for the console UI.

Everything in this module is *presentational*. It answers three questions the
rest of the UI keeps asking:

* **What can this terminal do?**  :class:`Capabilities` inspects stdout, the
  environment and the active code page once at import time.
* **What does a colour role look like?**  :data:`THEME` maps semantic role
  names (``ok``, ``warn``, ``brand`` …) to concrete ``rich`` styles, so no other
  module ever hard-codes a colour.
* **Which characters are safe to print?**  :class:`Glyphs` exposes a Unicode set
  and a byte-compatible ASCII set; the right one is chosen from the detected
  output encoding, because legacy Windows consoles still run on cp1252 and a
  stray ``✓`` there raises ``UnicodeEncodeError`` mid-render.

Colour choices are deliberately background-agnostic: only pills and the header
bar set a background, and body text uses ``bold``/``dim`` over the terminal's own
foreground so the UI stays legible on light and dark themes alike.
"""

from __future__ import annotations

import os
import sys

# --------------------------------------------------------------------------- #
# Environment switches
# --------------------------------------------------------------------------- #

#: Full technical detail (per-packet anomalies, tracebacks) is opt-in.
DEBUG = os.environ.get("SNI_DEBUG", "").strip().lower() in ("1", "true", "yes", "on")

#: ``auto`` (default), ``dashboard``, ``plain``/``stream``, or ``ascii``.
UI_MODE = os.environ.get("SNI_UI", "auto").strip().lower()

#: The dashboard needs at least this much room before it beats a plain stream.
MIN_DASHBOARD_WIDTH = 76
MIN_DASHBOARD_HEIGHT = 20


def _truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() not in ("", "0", "false", "no", "off")


class Capabilities:
    """What the attached terminal can actually render.

    Detected once and passed around; nothing here re-reads the environment, so
    behaviour cannot drift halfway through a session.
    """

    def __init__(self, stream=None) -> None:
        self.stream = stream if stream is not None else sys.stdout
        self.rich = _RICH_AVAILABLE
        self.interactive = self._detect_tty()
        self.unicode = self._detect_unicode()
        self.color = self._detect_color()
        self.mode = self._detect_mode()

    # -- probes ------------------------------------------------------------- #

    def _detect_tty(self) -> bool:
        # PyInstaller's windowed build hands us a stream with no isatty at all.
        try:
            return bool(self.stream.isatty())
        except Exception:  # pragma: no cover - exotic stream wrappers
            return False

    def _detect_unicode(self) -> bool:
        if UI_MODE == "ascii":
            return False
        encoding = (getattr(self.stream, "encoding", None) or "").lower()
        if not encoding:
            return False
        if encoding.startswith(("utf", "cp65001")):
            return True
        # cp1252, cp437 and friends: probe rather than guess, since the exact
        # set of encodable glyphs differs between the DOS code pages.
        try:
            "─│┌╭●▁█↑→✓✗⠋".encode(encoding)
        except (UnicodeEncodeError, LookupError):
            return False
        return True

    def _detect_color(self) -> bool:
        # no-color.org: any *non-empty* value disables colour, whatever it says.
        # "NO_COLOR=0" and "NO_COLOR=false" mean no colour, not "colour please".
        if os.environ.get("NO_COLOR", ""):
            return False
        if os.environ.get("TERM", "").lower() == "dumb":
            return False
        if _truthy("FORCE_COLOR") or os.environ.get("CLICOLOR_FORCE", "") not in ("", "0"):
            return True
        return self.interactive

    def _detect_mode(self) -> str:
        """``"dashboard"`` for the live view, ``"stream"`` for log lines."""
        if UI_MODE in ("plain", "stream", "log", "ascii"):
            return "stream"
        if UI_MODE == "dashboard":
            return "dashboard" if self.rich else "stream"
        if not self.rich or not self.interactive:
            return "stream"
        width, height = self.size()
        if width < MIN_DASHBOARD_WIDTH or height < MIN_DASHBOARD_HEIGHT:
            return "stream"
        return "dashboard"

    # -- helpers ------------------------------------------------------------ #

    def size(self) -> "tuple[int, int]":
        """Current terminal size, with a sane guess for non-interactive streams."""
        try:
            size = os.get_terminal_size(self.stream.fileno())
            return max(20, size.columns), max(5, size.lines)
        except Exception:
            return 100, 30

    def harden_stream(self) -> None:
        """Make the output stream incapable of raising on an odd character.

        A ``UnicodeEncodeError`` from a decorative glyph would take down a proxy
        that is otherwise working perfectly — the worst possible trade. Where the
        stream supports it, unencodable characters degrade to ``?`` instead.
        Only done for streams that already failed the Unicode probe, so a normal
        UTF-8 terminal is left untouched.
        """
        if self.unicode:
            return
        try:
            self.stream.reconfigure(errors="replace")
        except Exception:  # pragma: no cover - not a reconfigurable stream
            pass

    def describe(self) -> str:
        return "mode=%s rich=%s tty=%s unicode=%s color=%s" % (
            self.mode, self.rich, self.interactive, self.unicode, self.color,
        )


try:  # ``rich`` is the preferred renderer; the UI still works without it.
    import rich  # noqa: F401

    _RICH_AVAILABLE = True
except Exception:  # pragma: no cover - defensive fallback
    _RICH_AVAILABLE = False


# --------------------------------------------------------------------------- #
# Palette
# --------------------------------------------------------------------------- #

# Brand ramp, used for the wordmark gradient and the accent rules. Violet →
# cyan reads as "modern network tooling" without drifting into neon.
BRAND_RAMP = ("#8B5CF6", "#7C6BFF", "#5C8BFF", "#38BDF8", "#22D3EE")

#: Semantic role → ``rich`` style. The only place colours are spelled out.
THEME = {
    # identity
    "brand": "bold #A78BFA",
    "brand.alt": "bold #22D3EE",
    "accent": "#22D3EE",
    "accent.dim": "#0E7490",
    # states
    "ok": "bold #34D399",
    "ok.dim": "#10B981",
    "warn": "bold #FBBF24",
    "warn.dim": "#D97706",
    "err": "bold #FB7185",
    "err.dim": "#E11D48",
    "info": "#60A5FA",
    "live": "bold #34D399",
    "idle": "bold #FBBF24",
    "down": "bold #FB7185",
    # text
    "value": "bold",
    "label": "#94A3B8",
    "muted": "#7C8899",
    "faint": "#5B6472",
    "rule": "#3F4855",
    # chrome
    "pill.live": "bold #052E16 on #34D399",
    "pill.idle": "bold #1C1917 on #FBBF24",
    "pill.down": "bold #4C0519 on #FB7185",
    "pill.boot": "bold #172554 on #60A5FA",
    "header": "bold #E2E8F0",
    "spark.up": "#22D3EE",
    "spark.down": "#A78BFA",
    "meter.on": "#34D399",
    "meter.off": "#3F4855",
}

#: Role → plain style for terminals without colour. Keeps emphasis, drops hue.
THEME_MONO = {
    "brand": "bold",
    "brand.alt": "bold",
    "accent": "",
    "accent.dim": "dim",
    "ok": "bold",
    "ok.dim": "",
    "warn": "bold",
    "warn.dim": "",
    "err": "bold",
    "err.dim": "",
    "info": "",
    "live": "bold",
    "idle": "bold",
    "down": "bold",
    "value": "bold",
    "label": "dim",
    "muted": "dim",
    "faint": "dim",
    "rule": "dim",
    "pill.live": "reverse bold",
    "pill.idle": "reverse bold",
    "pill.down": "reverse bold",
    "pill.boot": "reverse bold",
    "header": "bold",
    "spark.up": "",
    "spark.down": "dim",
    "meter.on": "",
    "meter.off": "dim",
}


def theme_for(caps: Capabilities) -> dict:
    """The style table appropriate for *caps*."""
    return dict(THEME if caps.color else THEME_MONO)


# --------------------------------------------------------------------------- #
# Glyphs
# --------------------------------------------------------------------------- #


class Glyphs:
    """Characters used by the UI, in a Unicode and an ASCII flavour.

    Attribute names are semantic (``ok``, ``arrow``, ``spark``) so callers never
    branch on the terminal themselves — they just read ``glyphs.ok``.
    """

    UNICODE = {
        "ok": "✓",
        "fail": "✗",
        "warn": "▲",
        "info": "•",
        "debug": "·",
        "dot": "●",
        "ring": "◇",
        "diamond": "◆",
        "arrow": "→",
        "arrow_bold": "➜",
        "up": "↑",
        "down": "↓",
        "swap": "⇄",
        "chevron": "›",
        "pending": "○",
        "running": "◐",
        "bar_left": "▏",
        "sep": "│",
        "ellipsis": "…",
        "shield": "◈",
        "bolt": "⚡",
        "elbow": "╰─",
        "underline": "▔",
    }

    ASCII = {
        "ok": "+",
        "fail": "x",
        "warn": "!",
        "info": "*",
        "debug": ".",
        "dot": "o",
        "ring": "o",
        "diamond": "*",
        "arrow": "->",
        "arrow_bold": "=>",
        "up": "^",
        "down": "v",
        "swap": "<>",
        "chevron": ">",
        "pending": "-",
        "running": "*",
        "bar_left": "|",
        "sep": "|",
        "ellipsis": "...",
        "shield": "#",
        "bolt": "!",
        "elbow": "\\-",
        "underline": "~",
    }

    #: Ramps for sparklines and meters, lowest level first. Index 0 is the
    #: "nothing happened" baseline — a visible floor rather than a blank, so an
    #: idle chart reads as a quiet line instead of a hole in the layout.
    SPARK_UNICODE = "▁▂▃▄▅▆▇█"
    SPARK_ASCII = "_.-=+*#@"
    METER_UNICODE = ("█", "░")
    METER_ASCII = ("#", "-")
    SPINNER_UNICODE = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    SPINNER_ASCII = "|/-\\"

    def __init__(self, unicode_ok: bool = True) -> None:
        self.unicode = unicode_ok
        table = self.UNICODE if unicode_ok else self.ASCII
        for name, value in table.items():
            setattr(self, name, value)
        self.spark = self.SPARK_UNICODE if unicode_ok else self.SPARK_ASCII
        self.meter_on, self.meter_off = (
            self.METER_UNICODE if unicode_ok else self.METER_ASCII
        )
        self.spinner = self.SPINNER_UNICODE if unicode_ok else self.SPINNER_ASCII

    def box(self):
        """The ``rich`` box style matching this glyph set."""
        from rich import box

        return box.ROUNDED if self.unicode else box.ASCII


# --------------------------------------------------------------------------- #
# Colour maths (for the wordmark gradient and meters)
# --------------------------------------------------------------------------- #


def _hex_to_rgb(value: str) -> "tuple[int, int, int]":
    value = value.lstrip("#")
    return int(value[0:2], 16), int(value[2:4], 16), int(value[4:6], 16)


def _rgb_to_hex(rgb) -> str:
    return "#%02X%02X%02X" % rgb


def lerp_color(start: str, end: str, t: float) -> str:
    """Blend two ``#rrggbb`` colours; *t* runs 0.0 → 1.0."""
    t = 0.0 if t < 0.0 else 1.0 if t > 1.0 else t
    a, b = _hex_to_rgb(start), _hex_to_rgb(end)
    return _rgb_to_hex(tuple(round(x + (y - x) * t) for x, y in zip(a, b)))


def ramp_color(t: float, ramp=BRAND_RAMP) -> str:
    """Sample a multi-stop colour ramp at *t* (0.0 → 1.0)."""
    if len(ramp) == 1:
        return ramp[0]
    t = 0.0 if t < 0.0 else 1.0 if t > 1.0 else t
    span = 1.0 / (len(ramp) - 1)
    index = min(int(t / span), len(ramp) - 2)
    return lerp_color(ramp[index], ramp[index + 1], (t - index * span) / span)
