"""SNI-Spoofing — a local TCP proxy that hides the real SNI from DPI middleboxes.

For every accepted connection the proxy opens an outbound TCP connection to the
configured destination, lets the WinDivert thread slip a decoy TLS ClientHello
into the handshake (see :mod:`fake_tcp`), and only starts relaying the real
traffic once the decoy has been acknowledged.
"""

import asyncio
import os
import socket
import sys
import threading
import traceback

from fake_tcp import MSG_FAKE_ACKED, FakeInjectiveConnection, FakeTcpInjector
from utils.config import ConfigError, Settings, load_config
from utils.console import DEBUG, ui, silence_event_loop_noise
from utils.network_tools import get_default_interface_ipv4, resolve_ipv4
from utils.packet_templates import ClientHelloMaker

# Read size for the relay. One full TCP segment plus slack fits in a single recv.
RECV_BUFFER_SIZE = 65575

# How long to wait for the peer to acknowledge the decoy before giving up. The
# decoy goes out ~1 ms after the handshake ACK, so this is generous.
HANDSHAKE_TIMEOUT = 2.0

# Aggressive keep-alive: dead peers are reaped in ~17 s instead of hours, which
# matters for a proxy whose connections are expected to be interfered with.
KEEPALIVE_OPTS = (("TCP_KEEPIDLE", 11), ("TCP_KEEPINTVL", 2), ("TCP_KEEPCNT", 3))

DATA_MODE = "tls"
BYPASS_METHOD = "wrong_seq"


def get_exe_dir() -> str:
    """Directory holding the .exe (PyInstaller) or this script."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def set_tcp_keepalive(sock: socket.socket) -> None:
    """Enable TCP keep-alive, skipping options this platform does not expose.

    TCP_KEEPIDLE/INTVL/CNT only exist on recent Windows builds; where they are
    missing keep-alive still works with the OS defaults.
    """
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for opt_name, value in KEEPALIVE_OPTS:
        opt = getattr(socket, opt_name, None)
        if opt is None:
            continue
        try:
            sock.setsockopt(socket.IPPROTO_TCP, opt, value)
        except (OSError, AttributeError):
            pass


def build_divert_filters(interface_ip: str, connect_ip: str, connect_port: int):
    """WinDivert filters for this proxy's flows, best first.

    Only handshake segments are interesting, and every one of them (SYN, SYN-ACK,
    ACK, RST, FIN) is payload-free. Excluding data segments keeps the entire
    relay inside the kernel instead of copying every byte of proxied traffic out
    to Python and re-injecting it — a large win on throughput and latency.

    ``tcp.PayloadLength`` is not available on every WinDivert build, so the
    unfiltered variant is returned as a fallback; the caller tries them in order.
    """
    flow = (
        "(ip.SrcAddr == {me} and ip.DstAddr == {peer} and tcp.DstPort == {port})"
        " or "
        "(ip.SrcAddr == {peer} and ip.DstAddr == {me} and tcp.SrcPort == {port})"
    ).format(me=interface_ip, peer=connect_ip, port=connect_port)
    return (
        "tcp and tcp.PayloadLength == 0 and (" + flow + ")",
        "tcp and (" + flow + ")",
    )


async def relay(src: socket.socket, dst: socket.socket, peer_task) -> None:
    """Pump bytes from *src* to *dst* until either end goes away.

    Both directions tear the pair down together: whichever side finishes first
    closes both sockets and cancels its peer, so no half-open relay is left
    running. Cleanup is idempotent, so the peer's own teardown is harmless.
    """
    loop = asyncio.get_running_loop()
    try:
        while True:
            data = await loop.sock_recv(src, RECV_BUFFER_SIZE)
            if not data:
                break  # clean end of stream
            await loop.sock_sendall(dst, data)
    except OSError:
        pass  # peer vanished mid-transfer; teardown below is the same either way
    finally:
        src.close()
        dst.close()
        peer_task.cancel()


class SniProxy:
    """The listening proxy: one instance owns the connection registry."""

    def __init__(self, settings: Settings, connect_ip: str, interface_ipv4: str):
        self.settings = settings
        self.connect_ip = connect_ip
        self.interface_ipv4 = interface_ipv4
        self.dest = (connect_ip, settings.connect_port)
        self.fake_sni = settings.fake_sni_bytes
        self.connections: "dict[tuple, FakeInjectiveConnection]" = {}
        # Both are bound once the loop is running; an asyncio.Event created
        # outside a loop can end up attached to the wrong one.
        self.injector_failed: asyncio.Event = None
        self._loop = None

    def bind_loop(self) -> None:
        """Attach to the running loop so worker threads can wake it safely."""
        self._loop = asyncio.get_running_loop()
        self.injector_failed = asyncio.Event()

    # -- connection lifecycle ----------------------------------------------- #

    def _drop(self, conn: FakeInjectiveConnection) -> None:
        """Stop monitoring a connection and unregister it (idempotent)."""
        conn.monitor = False
        self.connections.pop(conn.id, None)

    async def _await_decoy_ack(self, conn: FakeInjectiveConnection) -> bool:
        """Wait for the peer to acknowledge the injected decoy ClientHello."""
        try:
            await asyncio.wait_for(conn.t2a_event.wait(), HANDSHAKE_TIMEOUT)
        except asyncio.TimeoutError:
            ui.handshake_failed(dest=self.dest, reason="no response (timeout)")
            return False
        # Any other outcome was already reported by the injector thread
        # (FakeTcpInjector.on_unexpected_packet), so don't log it twice.
        return conn.t2a_msg == MSG_FAKE_ACKED

    async def handle(self, client_sock: socket.socket, client_addr) -> None:
        loop = asyncio.get_running_loop()
        server_sock = None
        conn = None
        tunnel_open = False
        try:
            # One draw covers the ClientHello's random, session id and key share.
            entropy = os.urandom(96)
            fake_data = ClientHelloMaker.get_client_hello_with(
                entropy[:32], entropy[32:64], self.fake_sni, entropy[64:]
            )

            server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server_sock.setblocking(False)
            server_sock.bind((self.interface_ipv4, 0))
            set_tcp_keepalive(server_sock)
            src_port = server_sock.getsockname()[1]

            # Register before connecting: the SYN must already find its
            # connection in the registry when the injector thread sees it.
            conn = FakeInjectiveConnection(
                server_sock, self.interface_ipv4, self.connect_ip, src_port,
                self.settings.connect_port, fake_data, BYPASS_METHOD, client_sock,
            )
            self.connections[conn.id] = conn

            try:
                await loop.sock_connect(server_sock, self.dest)
            except OSError as exc:
                ui.connect_failed(self.dest, error=str(exc))
                return

            if not await self._await_decoy_ack(conn):
                return

            self._drop(conn)
            ui.tunnel_up(client_addr, self.dest)
            tunnel_open = True

            outbound = asyncio.create_task(
                relay(server_sock, client_sock, asyncio.current_task())
            )
            await relay(client_sock, server_sock, outbound)

        except asyncio.CancelledError:
            raise  # normal teardown when the peer relay direction closes first
        except Exception:
            # One failing connection must never take down the proxy. Keep the
            # console calm: a concise line by default, traceback under SNI_DEBUG.
            if DEBUG:
                traceback.print_exc()
            else:
                ui.error("connection error", detail="run with SNI_DEBUG=1 for details")
        finally:
            if conn is not None:
                self._drop(conn)
            if server_sock is not None:
                server_sock.close()
            client_sock.close()
            if tunnel_open:
                ui.tunnel_down(client_addr, self.dest)

    # -- accept loop --------------------------------------------------------- #

    async def _abort_on_injector_failure(self, serve_task: asyncio.Task) -> None:
        await self.injector_failed.wait()
        serve_task.cancel()

    def on_injector_failure(self, exc: BaseException) -> None:
        """Called from the WinDivert thread when its receive loop dies.

        Without the injector every connection would hang for the handshake
        timeout and fail, so stop the accept loop instead of pretending to work.
        """
        ui.error("packet injector stopped", detail=str(exc) or repr(exc))
        if self._loop is None:
            return
        try:
            self._loop.call_soon_threadsafe(self.injector_failed.set)
        except RuntimeError:
            pass  # loop already closed; we are shutting down anyway

    async def serve(self) -> None:
        s = self.settings
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setblocking(False)
        # On Windows SO_REUSEADDR lets a second instance silently steal a port
        # that is already in use, splitting traffic between two proxies.
        # SO_EXCLUSIVEADDRUSE is the correct opt-in there; elsewhere plain
        # SO_REUSEADDR avoids the usual TIME_WAIT rebind delay.
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive is not None:
            listener.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        else:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((s.listen_host, s.listen_port))
        except OSError as exc:
            listener.close()
            raise ConfigError(
                "could not bind to %s:%d (%s). Is the port already in use or the "
                "address invalid?" % (s.listen_host, s.listen_port, exc)
            ) from None

        loop = asyncio.get_running_loop()
        # Presentation only: silence the proactor loop's benign teardown noise.
        silence_event_loop_noise(loop)
        listener.listen()
        ui.online(
            s.listen_host, s.listen_port, self.connect_ip, s.connect_port,
            s.fake_sni, self.interface_ipv4, BYPASS_METHOD, DATA_MODE,
        )

        guard = asyncio.create_task(
            self._abort_on_injector_failure(asyncio.current_task())
        )
        try:
            while True:
                client_sock, addr = await loop.sock_accept(listener)
                client_sock.setblocking(False)
                set_tcp_keepalive(client_sock)
                asyncio.create_task(self.handle(client_sock, addr))
        finally:
            guard.cancel()
            listener.close()


def open_injector(connections, filters) -> FakeTcpInjector:
    """Open a WinDivert handle, trying each filter until one is accepted."""
    last_exc = RuntimeError("no WinDivert filter to try")
    for w_filter in filters:
        injector = FakeTcpInjector(w_filter, connections)
        try:
            injector.open()
        except Exception as exc:  # noqa: BLE001 - reported to the user below
            last_exc = exc
            continue
        ui.debug("windivert filter active", detail=w_filter)
        return injector
    raise last_exc


async def run(proxy: SniProxy, filters) -> None:
    proxy.bind_loop()
    injector = open_injector(proxy.connections, filters)
    threading.Thread(
        target=injector.run, args=(proxy.on_injector_failure,),
        name="windivert", daemon=True,
    ).start()
    try:
        await proxy.serve()
    except asyncio.CancelledError:
        # Expected only when the injector thread died and stopped the accept
        # loop; its error was already reported.
        if not proxy.injector_failed.is_set():
            raise
    finally:
        injector.close()


def main() -> int:
    ui.banner()
    if not sys.platform.startswith("win"):
        ui.fatal(
            "unsupported platform",
            "WinDivert is Windows-only, so this proxy cannot run on "
            + sys.platform + ".",
        )
        return 1

    try:
        settings = load_config(os.path.join(get_exe_dir(), "config.json"))
    except ConfigError as exc:
        ui.fatal("invalid configuration", str(exc))
        return 1

    connect_ip = resolve_ipv4(settings.connect_host)
    if not connect_ip:
        ui.fatal(
            "cannot resolve destination",
            "CONNECT_IP (" + settings.connect_host + ") is neither an IPv4 "
            "address nor a resolvable hostname.",
        )
        return 1

    interface_ipv4 = get_default_interface_ipv4(connect_ip)
    if not interface_ipv4:
        ui.fatal(
            "no route to destination",
            "Could not determine the local IPv4 interface used to reach "
            + connect_ip + ". Check your network connection and CONNECT_IP.",
        )
        return 1

    proxy = SniProxy(settings, connect_ip, interface_ipv4)
    filters = build_divert_filters(interface_ipv4, connect_ip, settings.connect_port)

    ui.support()
    try:
        asyncio.run(run(proxy, filters))
    except KeyboardInterrupt:
        ui.shutdown()
        return 0
    except ConfigError as exc:
        ui.fatal("could not start the proxy", str(exc))
        return 1
    except Exception as exc:  # noqa: BLE001 - last line of defence for the CLI
        if DEBUG:
            traceback.print_exc()
        ui.fatal(
            "could not start the packet injector",
            str(exc) or repr(exc),
        )
        ui.info("WinDivert needs administrator privileges — try running as admin.")
        return 1
    ui.shutdown()
    return 1


if __name__ == "__main__":
    sys.exit(main())
