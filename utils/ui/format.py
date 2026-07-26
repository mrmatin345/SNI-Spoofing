"""Number, size and duration formatting shared by every renderer.

Small on purpose: the dashboard redraws these several times a second, so each
helper stays allocation-cheap and free of locale lookups.
"""

from __future__ import annotations

_SIZE_UNITS = ("B", "KB", "MB", "GB", "TB", "PB")

#: Typographic characters that creep into messages, and their ASCII stand-ins.
#: The UI's own symbols come from :class:`~utils.ui.theme.Glyphs`; this catches
#: everything else — literals, exception text, values out of ``config.json`` —
#: on its way to a console whose code page cannot encode it.
_ASCII_MAP = {
    "·": "-", "•": "*", "—": "-", "–": "-", "…": "...",
    "→": "->", "←": "<-", "↑": "^", "↓": "v", "⇄": "<>",
    "✓": "+", "✗": "x", "▲": "!", "●": "o", "◆": "*", "◇": "o", "◈": "#",
    "‹": "<", "›": ">", "«": "<<", "»": ">>",
    "'": "'", "'": "'", '"': '"', '"': '"',
    "×": "x", "°": " deg", "±": "+/-", "⌀": "avg", "≈": "~",
    "│": "|", "▏": "|", "─": "-",
}

_ASCII_TABLE = {ord(key): value for key, value in _ASCII_MAP.items()}


def to_ascii(value: str) -> str:
    """Make *value* printable on a console that only speaks ASCII.

    Known typography is transliterated; anything else left over degrades to
    ``?`` rather than raising ``UnicodeEncodeError`` in the middle of a render
    and taking down a proxy that is otherwise working perfectly.
    """
    if not value:
        return value
    translated = value.translate(_ASCII_TABLE)
    if translated.isascii():
        return translated
    return translated.encode("ascii", "replace").decode("ascii")


def bytes_human(count: float, precision: int = 1) -> str:
    """``1536`` → ``"1.5 KB"``. Binary steps, familiar labels."""
    value = float(count)
    for unit in _SIZE_UNITS:
        if value < 1024.0 or unit == _SIZE_UNITS[-1]:
            if unit == "B":
                return "%d B" % int(value)
            return "%.*f %s" % (precision, value, unit)
        value /= 1024.0
    return "%.*f %s" % (precision, value, _SIZE_UNITS[-1])  # pragma: no cover


def rate_human(per_second: float) -> str:
    """Throughput with the unit attached; ``0`` renders as a quiet dash-free zero."""
    if per_second <= 0:
        return "0 B/s"
    return bytes_human(per_second) + "/s"


def duration_human(seconds: float) -> str:
    """``3672`` → ``"1h 01m"``; short spans keep their seconds."""
    seconds = int(max(0, seconds))
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days:
        return "%dd %02dh" % (days, hours)
    if hours:
        return "%dh %02dm" % (hours, minutes)
    if minutes:
        return "%dm %02ds" % (minutes, secs)
    return "%ds" % secs


def clock(seconds: float) -> str:
    """``3672`` → ``"01:01:12"``, for the fixed-width uptime readout."""
    seconds = int(max(0, seconds))
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    return "%02d:%02d:%02d" % (hours, minutes, secs)


def age_human(seconds: float) -> str:
    """Compact age for the connections table: ``"4s"``, ``"3m"``, ``"2h"``."""
    seconds = int(max(0, seconds))
    if seconds < 60:
        return "%ds" % seconds
    if seconds < 3600:
        return "%dm" % (seconds // 60)
    if seconds < 86400:
        return "%dh" % (seconds // 3600)
    return "%dd" % (seconds // 86400)


def latency_human(milliseconds: "float | None") -> str:
    if milliseconds is None:
        return "—"
    if milliseconds < 1:
        return "<1 ms"
    if milliseconds < 1000:
        return "%d ms" % round(milliseconds)
    return "%.1f s" % (milliseconds / 1000.0)


def percent(fraction: float) -> str:
    """``0.9834`` → ``"98%"``; keeps a decimal only where it changes the reading."""
    value = max(0.0, min(1.0, fraction)) * 100.0
    if 99.0 < value < 100.0:
        return "99.9%" if value >= 99.9 else "%.1f%%" % value
    return "%d%%" % round(value)


def endpoint(addr) -> str:
    """Format a ``(host, port)`` pair — or anything else — as ``host:port``."""
    # Strings are subscriptable too, and "weird"[0:2] is not an address.
    if not isinstance(addr, (tuple, list)) or len(addr) < 2:
        return str(addr)
    try:
        host, port = addr[0], addr[1]
    except Exception:
        return str(addr)
    if isinstance(host, str) and ":" in host:  # IPv6 literal
        return "[%s]:%s" % (host, port)
    return "%s:%s" % (host, port)


def shorten(text: str, width: int, ellipsis: str = "…") -> str:
    """Truncate *text* to *width* columns, keeping the informative tail.

    Endpoints and SNIs are most distinctive at the end (``…vercel.com``), so the
    head is what gets dropped.
    """
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    keep = width - len(ellipsis)
    if keep <= 0:
        return text[:width]
    return ellipsis + text[-keep:]


def truncate(text: str, width: int, ellipsis: str = "…") -> str:
    """Truncate *text* to *width* columns, keeping the head."""
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    keep = width - len(ellipsis)
    if keep <= 0:
        return text[:width]
    return text[:keep] + ellipsis
