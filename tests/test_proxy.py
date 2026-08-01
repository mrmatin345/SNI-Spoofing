"""Proxy lifecycle tests: relaying, teardown and failure paths.

The WinDivert layer is stubbed and the decoy acknowledgement is simulated, so
these exercise the asyncio half of the proxy end to end (real sockets, real
listener) on any platform. Run with:

    python -m pytest tests/
    python tests/test_proxy.py       # plain-stdlib fallback
"""
import asyncio
import os
import socket
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

if "pydivert" not in sys.modules:  # pragma: no cover - real driver wins if present
    _stub = types.ModuleType("pydivert")
    _stub.Packet = type("Packet", (), {})
    _stub.WinDivert = type("WinDivert", (), {"__init__": lambda self, f: None})
    sys.modules["pydivert"] = _stub

import fake_tcp  # noqa: E402
import main  # noqa: E402
from utils.config import parse_config  # noqa: E402

LOOPBACK = "127.0.0.1"


def _settings(listen_port, connect_port):
    return parse_config({
        "LISTEN_HOST": LOOPBACK,
        "LISTEN_PORT": listen_port,
        "CONNECT_IP": LOOPBACK,
        "CONNECT_PORT": connect_port,
        "FAKE_SNI": "auth.vercel.com",
    })


def _free_port():
    s = socket.socket()
    s.bind((LOOPBACK, 0))
    port = s.getsockname()[1]
    s.close()
    return port


async def _uppercase_server():
    async def handle(reader, writer):
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                writer.write(data.upper())
                await writer.drain()
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            writer.close()

    return await asyncio.start_server(handle, LOOPBACK, 0)


async def _ack_every_decoy(proxy):
    """Stand in for the WinDivert thread: acknowledge every decoy immediately."""
    acked = set()
    while True:
        for cid, conn in list(proxy.connections.items()):
            if cid not in acked:
                acked.add(cid)
                conn.monitor = False
                conn.signal(fake_tcp.MSG_FAKE_ACKED)
        await asyncio.sleep(0.001)


async def _start(proxy):
    proxy.bind_loop()
    task = asyncio.create_task(proxy.serve())
    await asyncio.sleep(0.1)
    return task


async def _wait_until(predicate, timeout=10.0, what="condition"):
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("timed out waiting for " + what)
        await asyncio.sleep(0.02)


async def _roundtrip(port, payload):
    reader, writer = await asyncio.open_connection(LOOPBACK, port)
    writer.write(payload)
    await writer.drain()
    got = await reader.readexactly(len(payload))
    writer.close()
    return got


def _run(coro):
    return asyncio.run(asyncio.wait_for(coro, 60))


def test_relay_forwards_then_tears_both_sides_down():
    async def scenario():
        left, client = socket.socketpair()
        server, right = socket.socketpair()
        for s in (left, client, server, right):
            s.setblocking(False)

        async def idle():
            await asyncio.sleep(3600)

        peer = asyncio.create_task(idle())
        relay = asyncio.create_task(main.relay(left, server, peer))
        await asyncio.sleep(0)
        client.send(b"payload")
        await asyncio.sleep(0.05)
        assert right.recv(64) == b"payload"

        client.close()  # end of stream must tear the whole pair down
        await asyncio.wait_for(relay, 5)
        assert peer.cancelled(), "peer direction was left running"
        assert left.fileno() == -1 and server.fileno() == -1, "sockets leaked"
        right.close()

    _run(scenario())


def test_tunnel_relays_traffic_and_cleans_up():
    async def scenario():
        server = await _uppercase_server()
        dest_port = server.sockets[0].getsockname()[1]
        proxy = main.SniProxy(_settings(_free_port(), dest_port), LOOPBACK, LOOPBACK)
        serve = await _start(proxy)
        acker = asyncio.create_task(_ack_every_decoy(proxy))
        port = proxy.settings.listen_port
        before = proxy_stats()

        assert await _roundtrip(port, b"hello world") == b"HELLO WORLD"

        big = bytes(range(256)) * 4096  # 1 MiB, forces partial writes
        assert await _roundtrip(port, big) == big.upper()

        results = await asyncio.gather(*(_roundtrip(port, b"n%d" % i) for i in range(25)))
        assert results == [b"N%d" % i for i in range(25)]

        await _wait_until(lambda: not proxy.connections, what="registry to drain")
        await _wait_until(lambda: proxy_stats()["active"] == 0,
                          what="tunnel_up/tunnel_down counters to balance")
        assert proxy_stats()["total"] - before["total"] == 27

        for task in (serve, acker):
            task.cancel()
        server.close()

    _run(scenario())


def test_unreachable_destination_closes_the_client_without_crashing():
    async def scenario():
        dead_port = _free_port()  # nothing ever listens here
        proxy = main.SniProxy(_settings(_free_port(), dead_port), LOOPBACK, LOOPBACK)
        serve = await _start(proxy)
        before = proxy_stats()["connect_failures"]

        reader, writer = await asyncio.open_connection(LOOPBACK, proxy.settings.listen_port)
        assert await asyncio.wait_for(reader.read(16), 5) == b""
        writer.close()

        await _wait_until(lambda: not proxy.connections, what="registry to drain")
        assert proxy_stats()["connect_failures"] == before + 1
        serve.cancel()

    _run(scenario())


def test_handshake_timeout_closes_the_client_without_crashing():
    async def scenario():
        server = await _uppercase_server()
        dest_port = server.sockets[0].getsockname()[1]
        proxy = main.SniProxy(_settings(_free_port(), dest_port), LOOPBACK, LOOPBACK)
        serve = await _start(proxy)  # no decoy acknowledgement: must time out
        before = proxy_stats()["handshake_failures"]
        original_timeout = main.HANDSHAKE_TIMEOUT
        main.HANDSHAKE_TIMEOUT = 0.3
        try:
            reader, writer = await asyncio.open_connection(LOOPBACK, proxy.settings.listen_port)
            assert await asyncio.wait_for(reader.read(16), 5) == b""
            writer.close()
        finally:
            main.HANDSHAKE_TIMEOUT = original_timeout

        await _wait_until(lambda: not proxy.connections, what="registry to drain")
        assert proxy_stats()["handshake_failures"] == before + 1
        serve.cancel()
        server.close()

    _run(scenario())


def test_injector_failure_stops_the_accept_loop_and_frees_the_port():
    async def scenario():
        port = _free_port()
        proxy = main.SniProxy(_settings(port, _free_port()), LOOPBACK, LOOPBACK)
        serve = await _start(proxy)

        proxy.on_injector_failure(OSError("driver gone"))
        try:
            await asyncio.wait_for(serve, 5)
        except asyncio.CancelledError:
            pass
        assert proxy.injector_failed.is_set()

        # The listener must have been released, not leaked.
        probe = socket.socket()
        probe.bind((LOOPBACK, port))
        probe.close()

    _run(scenario())


def test_binding_a_busy_port_reports_a_config_error():
    from utils.config import ConfigError

    async def scenario():
        busy = socket.socket()
        busy.bind((LOOPBACK, 0))
        busy.listen()
        port = busy.getsockname()[1]
        proxy = main.SniProxy(_settings(port, _free_port()), LOOPBACK, LOOPBACK)
        proxy.bind_loop()
        try:
            await proxy.serve()
        except ConfigError as exc:
            assert "could not bind" in str(exc)
        else:
            raise AssertionError("expected ConfigError when the port is taken")
        finally:
            busy.close()

    _run(scenario())


def proxy_stats():
    # The same ``ui`` object main.py reports into — utils.ui.ui. Reading a
    # different instance is how these assertions used to see nothing but zeros.
    from utils.ui import ui
    return {
        "total": ui.stats.total_tunnels,
        "active": ui.stats.active,
        "connect_failures": ui.stats.failed_connect,
        "handshake_failures": ui.stats.failed_handshake,
    }


if __name__ == "__main__":
    failures = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print("PASS", name)
            except Exception as exc:  # noqa: BLE001
                failures += 1
                print("FAIL", name, "->", repr(exc))
    sys.exit(1 if failures else 0)
