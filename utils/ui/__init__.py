"""The console interface: one ``ui`` object, three ways of drawing it.

    from utils.ui import ui

    ui.banner()
    ui.step("windivert driver", "ok", "filter accepted")
    ui.online(...)
    tunnel = ui.tunnel_up(client, dest, setup_ms=41.2)
    tunnel.upload(4096)

The package is *purely presentational*. Packet manipulation, socket handling and
the bypass logic live elsewhere and know nothing about it; every module here can
be deleted and replaced without touching a byte of the DPI-bypass core.

Layout
------
``theme``      terminal capability detection, palette, glyph sets
``format``     bytes / rates / durations / endpoints as text
``stats``      thread-safe session metrics and throughput series
``widgets``    reusable ``rich`` renderables (wordmark, sparkline, cards …)
``renderers``  plain, streaming and live-cockpit output back-ends
``app``        the facade that decides *what* to say
``demo``       a traffic simulator, so the UI can be previewed anywhere

Environment
-----------
``SNI_UI``     ``auto`` (default) · ``dashboard`` · ``plain`` · ``ascii``
``SNI_DEBUG``  ``1`` to show per-packet anomalies and full tracebacks
``NO_COLOR``   set (to anything) to drop colour but keep the layout
"""

from __future__ import annotations

from utils.ui.app import (APP_NAME, APP_VERSION, TAGLINE, ConsoleUI, diagnose,
                          silence_event_loop_noise as _silence_with)
from utils.ui.theme import DEBUG, Capabilities, Glyphs

#: The process-wide console. Built once, from the terminal we were started with.
ui = ConsoleUI()


def silence_event_loop_noise(loop) -> None:
    """Install an asyncio exception handler that drops benign teardown noise."""
    _silence_with(loop, ui)


__all__ = [
    "APP_NAME",
    "APP_VERSION",
    "TAGLINE",
    "Capabilities",
    "ConsoleUI",
    "DEBUG",
    "Glyphs",
    "diagnose",
    "silence_event_loop_noise",
    "ui",
]
