"""Compatibility shim for the pre-2.0 console module.

The console grew from a handful of print helpers into a small package with its
own theming, metrics and renderers; it now lives in :mod:`utils.ui`. This module
keeps the old import path working so existing scripts (and anyone's local
patches) do not break:

    from utils.console import ui, DEBUG, silence_event_loop_noise

New code should import from :mod:`utils.ui` directly.
"""

from utils.ui import DEBUG, silence_event_loop_noise, ui

__all__ = ["DEBUG", "silence_event_loop_noise", "ui"]
