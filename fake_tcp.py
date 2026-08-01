"""The bypass itself: watch a TCP handshake and slip a decoy ClientHello into it.

Timeline for one connection (all times relative to the outbound SYN):

    out SYN          -> record our ISN, forward
    in  SYN-ACK      -> record the peer's ISN, forward
    out ACK          -> forward, then schedule the decoy
    (+1 ms) decoy    -> a full TLS ClientHello carrying the fake SNI, sent with
                        a sequence number one record *behind* the real stream
    in  ACK          -> the peer has seen (and discarded) the decoy; the DPI
                        middlebox has seen the fake SNI. Hand back to asyncio.

The peer discards the decoy because it is out of window, so the real connection
is untouched — but any middlebox reassembling by sequence order has already
committed to the wrong SNI.
"""

import asyncio
import queue
import socket
import threading
import time

from pydivert import Packet

from injector import TcpInjector
from monitor_connection import MonitorConnection
from utils.ui import ui

# Handshake outcomes handed from the injector thread back to asyncio.
MSG_FAKE_ACKED = "fake_data_ack_recv"
MSG_UNEXPECTED_CLOSE = "unexpected_close"

# The decoy has to leave *after* the handshake ACK it rides behind. A single
# millisecond is enough to guarantee the ordering without being noticeable.
DECOY_DELAY = 0.001

# TCP flag tuples: (syn, ack, rst, fin).
_SYN = (True, False, False, False)
_SYN_ACK = (True, True, False, False)
_ACK = (False, True, False, False)


def _flags(packet: Packet):
    tcp = packet.tcp
    return tcp.syn, tcp.ack, tcp.rst, tcp.fin


def _payload_len(packet: Packet) -> int:
    """Payload size without materialising it.

    ``packet.tcp.payload`` copies the whole payload out of the memoryview just
    to answer "is it empty?", which is pure waste on a per-packet hot path.
    """
    tcp = packet.tcp
    # max() matches the slicing semantics of .payload for a malformed header.
    return max(0, len(tcp.raw) - tcp.header_len)


class _DelayedSender:
    """One worker thread that injects decoy packets after :data:`DECOY_DELAY`.

    The original code spawned a thread per connection purely to sleep for a
    millisecond; under load that is thousands of thread creations for a few
    microseconds of work each. Every decoy carries the same delay, so items come
    off a plain FIFO already in due order and one long-lived thread suffices.
    """

    def __init__(self, delay: float = DECOY_DELAY):
        self._delay = delay
        self._queue: "queue.SimpleQueue" = queue.SimpleQueue()
        self._start_lock = threading.Lock()
        self._thread = None

    def submit(self, fn, *args) -> None:
        self._ensure_running()
        self._queue.put((time.monotonic() + self._delay, fn, args))

    def _ensure_running(self) -> None:
        if self._thread is not None:
            return
        with self._start_lock:
            if self._thread is None:
                self._thread = threading.Thread(
                    target=self._run, name="decoy-sender", daemon=True
                )
                self._thread.start()

    def _run(self) -> None:
        while True:
            due, fn, args = self._queue.get()
            remaining = due - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)
            try:
                fn(*args)
            except Exception as exc:  # noqa: BLE001 - one bad decoy must not stop the rest
                ui.debug("decoy injection failed", detail=repr(exc))


class FakeInjectiveConnection(MonitorConnection):
    def __init__(self, sock: socket.socket, src_ip: str, dst_ip: str,
                 src_port: int, dst_port: int, fake_data: bytes,
                 bypass_method: str, peer_sock: socket.socket):
        super().__init__(sock, src_ip, dst_ip, src_port, dst_port)
        self.fake_data = fake_data
        self.sch_fake_sent = False
        self.fake_sent = False
        self.t2a_event = asyncio.Event()
        self.t2a_msg = ""
        self.bypass_method = bypass_method
        self.peer_sock = peer_sock
        self.running_loop = asyncio.get_running_loop()

    def signal(self, msg: str, close: bool = False) -> None:
        """Report the handshake outcome to the waiting coroutine (thread-safe).

        With *close* the two sockets are torn down as well — on the event loop's
        thread, never on the caller's. Both are registered with the loop's
        selector for as long as ``sock_recv``/``sock_connect`` is pending, so
        closing them from the WinDivert thread races the loop's own bookkeeping:
        the selector can be left holding a stale registration, and on Windows the
        loop can surface it as ``OSError: [WinError 10038]`` from inside an
        unrelated callback.
        """
        self.t2a_msg = msg
        try:
            self.running_loop.call_soon_threadsafe(self._deliver, close)
        except RuntimeError:
            # Loop already closed (we are shutting down); nobody left to wake.
            pass

    def _deliver(self, close: bool) -> None:
        """Wake the waiting coroutine. Runs on the event loop thread only."""
        if close:
            self.sock.close()
            self.peer_sock.close()
        self.t2a_event.set()


class FakeTcpInjector(TcpInjector):

    def __init__(self, w_filter: str, connections: "dict[tuple, FakeInjectiveConnection]"):
        super().__init__(w_filter)
        self.connections = connections
        self._sender = _DelayedSender()
        # Two threads inject through the same WinDivert handle: the receive loop
        # (forwarding what it captured) and the decoy sender. WinDivertSend is not
        # documented as thread-safe on one handle, and both paths hand the driver a
        # ctypes buffer built from the packet they own, so serialise the calls.
        self._send_lock = threading.Lock()

    def _send(self, packet: Packet, recalculate_checksum: bool = False) -> None:
        """Inject *packet*, serialised against the other thread's injections."""
        with self._send_lock:
            self.w.send(packet, recalculate_checksum)

    # -- decoy injection ---------------------------------------------------- #

    def send_fake(self, packet: Packet, connection: FakeInjectiveConnection) -> None:
        """Turn the captured handshake ACK into the decoy record and inject it."""
        with connection.thread_lock:
            if not connection.monitor:
                return
            if connection.bypass_method != "wrong_seq":
                raise NotImplementedError(
                    "unknown bypass method: " + connection.bypass_method
                )

            fake_data = connection.fake_data
            packet.tcp.psh = True
            # Growing the payload rebuilds the packet buffer, and pydivert's
            # payload setter updates ip.packet_len itself on that path.
            packet.tcp.payload = fake_data
            if packet.ipv4:
                packet.ipv4.ident = (packet.ipv4.ident + 1) & 0xffff
            # One record *behind* the real stream: the peer drops it as already
            # acknowledged, the DPI middlebox parses it as the ClientHello.
            packet.tcp.seq_num = (connection.syn_seq + 1 - len(fake_data)) & 0xffffffff
            connection.fake_sent = True
            self._send(packet, True)

    # -- packet handlers ---------------------------------------------------- #

    def on_unexpected_packet(self, packet: Packet, connection: FakeInjectiveConnection, info_m: str):
        # Presentation only: report the interruption meaningfully instead of
        # dumping the raw packet object. The teardown below is unchanged.
        ui.handshake_failed(dest=(connection.dst_ip, connection.dst_port),
                            reason=info_m, key=connection.src_port)
        connection.monitor = False
        # The sockets belong to the event loop, so it closes them: signal(close=True)
        # hops over with call_soon_threadsafe instead of closing from this thread.
        connection.signal(MSG_UNEXPECTED_CLOSE, close=True)
        self._send(packet, False)

    def on_inbound_packet(self, packet: Packet, connection: FakeInjectiveConnection):
        if connection.syn_seq == -1:
            self.on_unexpected_packet(packet, connection, "unexpected inbound packet, no syn sent!")
            return

        flags = _flags(packet)
        if flags == _SYN_ACK and _payload_len(packet) == 0:
            seq_num = packet.tcp.seq_num
            ack_num = packet.tcp.ack_num
            if connection.syn_ack_seq != -1 and connection.syn_ack_seq != seq_num:
                self.on_unexpected_packet(packet, connection,
                                          "unexpected inbound syn-ack packet, seq change! " + str(seq_num) + " " + str(
                                              connection.syn_ack_seq))
                return
            if ack_num != ((connection.syn_seq + 1) & 0xffffffff):
                self.on_unexpected_packet(packet, connection,
                                          "unexpected inbound syn-ack packet, ack not matched! " + str(
                                              ack_num) + " " + str(connection.syn_seq))
                return
            connection.syn_ack_seq = seq_num
            self._send(packet, False)
            return

        if flags == _ACK and connection.fake_sent and _payload_len(packet) == 0:
            seq_num = packet.tcp.seq_num
            ack_num = packet.tcp.ack_num
            if connection.syn_ack_seq == -1 or ((connection.syn_ack_seq + 1) & 0xffffffff) != seq_num:
                self.on_unexpected_packet(packet, connection,
                                          "unexpected inbound ack packet, seq not matched! " + str(seq_num) + " " + str(
                                              connection.syn_ack_seq))
                return
            if ack_num != ((connection.syn_seq + 1) & 0xffffffff):
                self.on_unexpected_packet(packet, connection,
                                          "unexpected inbound ack packet, ack not matched! " + str(ack_num) + " " + str(
                                              connection.syn_seq))
                return

            # Decoy delivered and acknowledged: stop intercepting and let the
            # real traffic flow. The ACK itself is ours, so it is not forwarded.
            connection.monitor = False
            connection.signal(MSG_FAKE_ACKED)
            return

        self.on_unexpected_packet(packet, connection, "unexpected inbound packet")

    def on_outbound_packet(self, packet: Packet, connection: FakeInjectiveConnection):
        if connection.sch_fake_sent:
            self.on_unexpected_packet(packet, connection, "unexpected outbound packet, recv packet after fake sent!")
            return

        flags = _flags(packet)
        if flags == _SYN and _payload_len(packet) == 0:
            seq_num = packet.tcp.seq_num
            if packet.tcp.ack_num != 0:
                self.on_unexpected_packet(packet, connection, "unexpected outbound syn packet, ack_num is not zero!")
                return
            if connection.syn_seq != -1 and connection.syn_seq != seq_num:
                self.on_unexpected_packet(packet, connection, "unexpected outbound syn packet, seq not matched! " + str(
                    seq_num) + " " + str(connection.syn_seq))
                return
            connection.syn_seq = seq_num
            self._send(packet, False)
            return

        if flags == _ACK and _payload_len(packet) == 0:
            seq_num = packet.tcp.seq_num
            ack_num = packet.tcp.ack_num
            if connection.syn_seq == -1 or ((connection.syn_seq + 1) & 0xffffffff) != seq_num:
                self.on_unexpected_packet(packet, connection,
                                          "unexpected outbound ack packet, seq not matched! " + str(
                                              seq_num) + " " + str(connection.syn_seq))
                return
            if connection.syn_ack_seq == -1 or ack_num != ((connection.syn_ack_seq + 1) & 0xffffffff):
                self.on_unexpected_packet(packet, connection,
                                          "unexpected outbound ack packet, ack not matched! " + str(
                                              ack_num) + " " + str(connection.syn_ack_seq))
                return

            self._send(packet, False)
            connection.sch_fake_sent = True
            self._sender.submit(self.send_fake, packet, connection)
            return

        self.on_unexpected_packet(packet, connection, "unexpected outbound packet")

    # -- dispatch ----------------------------------------------------------- #

    def inject(self, packet: Packet):
        if packet.is_outbound:
            c_id = (packet.ip.src_addr, packet.tcp.src_port, packet.ip.dst_addr, packet.tcp.dst_port)
            handler = self.on_outbound_packet
        else:
            c_id = (packet.ip.dst_addr, packet.tcp.dst_port, packet.ip.src_addr, packet.tcp.src_port)
            handler = self.on_inbound_packet

        connection = self.connections.get(c_id)
        if connection is None:
            # Not one of ours (or already retired): pass it through untouched.
            self._send(packet, False)
            return

        with connection.thread_lock:
            if not connection.monitor:
                self._send(packet, False)
                return
            handler(packet, connection)
