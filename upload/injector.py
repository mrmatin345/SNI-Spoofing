"""Thin WinDivert wrapper: receive diverted packets, hand them to a subclass."""

from abc import ABC, abstractmethod
from typing import Callable, Optional

from pydivert import WinDivert, Packet

# WinDivert can hand us a single segment as large as 64 KiB when the NIC has
# large-send offload enabled, and a buffer that is too small makes the driver
# fail the receive instead of truncating it. Size for the worst case: a full IP
# packet plus room for headers.
RECV_BUFFER_SIZE = 65575


class TcpInjector(ABC):
    def __init__(self, w_filter: str):
        self.w_filter = w_filter
        self.w: WinDivert = WinDivert(w_filter)

    @abstractmethod
    def inject(self, packet: Packet):
        raise NotImplementedError

    def open(self) -> None:
        """Open the WinDivert handle.

        Call this from the main thread before starting :meth:`run`: opening is
        what actually loads the driver, so missing administrator rights or a
        filter the driver rejects surface here as an ordinary exception, instead
        of killing a background thread and leaving a proxy that accepts
        connections it can never complete.
        """
        self.w.open()

    def run(self, on_fatal: Optional[Callable[[BaseException], None]] = None) -> None:
        """Pump packets until the handle is closed or an error ends the loop."""
        try:
            if not self.w.is_open:
                self.open()
            while True:
                self.inject(self.w.recv(RECV_BUFFER_SIZE))
        except Exception as exc:  # noqa: BLE001 - top level of a worker thread
            if on_fatal is not None:
                on_fatal(exc)
        finally:
            self.close()

    def close(self) -> None:
        """Close the handle if it is open.

        Idempotent and safe to call from either thread: shutting down races the
        receive loop, which closes the handle on its way out too.
        """
        if self.w.is_open:
            try:
                self.w.close()
            except (OSError, RuntimeError):
                pass
