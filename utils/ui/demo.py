"""Preview the console without Windows, WinDivert or administrator rights.

    python -m utils.ui.demo                # a ~25 s simulated session
    python -m utils.ui.demo --scene boot   # just the startup sequence
    python -m utils.ui.demo --scene error  # what a failed start looks like
    SNI_UI=plain python -m utils.ui.demo   # the streaming renderer
    SNI_UI=ascii python -m utils.ui.demo   # the legacy-console glyph set

The proxy itself only runs on Windows as administrator, which makes the UI
awkward to review, screenshot or regression-test. This module drives the exact
same :data:`utils.ui.ui` object with synthetic traffic, so what you see here is
what an operator sees — no separate mock UI to drift out of sync.

Nothing in here is imported by the proxy at runtime.
"""

from __future__ import annotations

import argparse
import random
import sys
import time

from utils.ui import ui

DEST = ("188.114.98.0", 443)
LISTEN = ("0.0.0.0", 40443)
FAKE_SNI = "auth.vercel.com"
INTERFACE = "192.168.1.34"

_REASONS = (
    "unexpected inbound syn-ack packet, seq change! 118 4001",
    "unexpected inbound ack packet, ack not matched! 9 12",
    "unexpected outbound packet, recv packet after fake sent!",
    "unexpected inbound packet, no syn sent!",
)


def _client(rng: random.Random):
    return ("127.0.0.1", rng.randint(49152, 65535))


def scene_boot(rng: random.Random, pause: float) -> None:
    """Banner plus the preflight checklist, as a real start would print it."""
    ui.banner()
    ui.boot_begin()
    steps = (
        ("operating system", "ok", "Windows 11 26100 (x64)"),
        ("privileges", "ok", "administrator"),
        ("configuration", "ok", "config.json  ·  5 keys"),
        ("destination", "ok", "%s:%d  ·  resolved" % DEST),
        ("local interface", "ok", INTERFACE),
        ("windivert driver", "ok", "handle open"),
        ("packet filter", "ok", "payload-free segments only (kernel fast path)"),
    )
    for label, state, detail in steps:
        time.sleep(pause * 0.18)
        ui.step(label, state, detail)
    ui.boot_end(True)
    ui.support()
    time.sleep(pause * 0.3)
    # online() is last: it opens the live cockpit, which owns the bottom of the
    # window from here on.
    ui.online(LISTEN[0], LISTEN[1], DEST[0], DEST[1], FAKE_SNI, INTERFACE,
              "wrong_seq", "tls")


def scene_error() -> None:
    """The failure path: what a non-administrator start looks like."""
    ui.banner()
    ui.boot_begin()
    ui.step("operating system", "ok", "Windows 11 26100 (x64)")
    ui.step("privileges", "fail", "not elevated")
    ui.step("configuration", "skip", "not reached")
    ui.boot_end(False)
    ui.fatal(
        "could not open the packet injector",
        "WinDivert could not load its driver: Access is denied. (WinError 5)",
        hints=(
            "right-click the executable and choose 'Run as administrator'",
            "in PowerShell: Start-Process SNI-Spoofing.exe -Verb RunAs",
            "some endpoint-protection suites block driver loading — allowlist WinDivert",
        ),
    )


def scene_traffic(rng: random.Random, duration: float, speed: float,
                  failures: bool) -> None:
    """A busy session: tunnels opening, transferring, closing and failing."""
    open_tunnels = []
    started = time.monotonic()
    tick = 0.08 / max(speed, 0.05)

    while time.monotonic() - started < duration:
        elapsed = time.monotonic() - started
        # A burst early on (a page load), then a steadier trickle.
        pressure = 0.55 if elapsed < duration * 0.25 else 0.14

        if rng.random() < pressure and len(open_tunnels) < 14:
            tunnel = ui.tunnel_up(_client(rng), DEST, setup_ms=rng.uniform(18, 120))
            if tunnel is not None:
                open_tunnels.append(tunnel)

        for tunnel in list(open_tunnels):
            if rng.random() < 0.75:
                tunnel.upload(rng.randint(400, 60_000))
            if rng.random() < 0.9:
                tunnel.download(rng.randint(2_000, 900_000))
            if tunnel.age > rng.uniform(2.0, 9.0):
                open_tunnels.remove(tunnel)
                ui.tunnel_down(tunnel.client, tunnel.dest, tunnel)

        if failures and rng.random() < 0.10:
            ui.handshake_failed(dest=DEST, reason=rng.choice(_REASONS))
        if failures and rng.random() < 0.012:
            ui.connect_failed(DEST, error="[WinError 10060] connection timed out")

        time.sleep(tick)

    for tunnel in open_tunnels:
        ui.tunnel_down(tunnel.client, tunnel.dest, tunnel)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m utils.ui.demo",
        description="Preview the SNI-Spoofing console UI with simulated traffic.",
    )
    parser.add_argument("--scene", default="all",
                        choices=("all", "boot", "traffic", "error", "report"),
                        help="which part of the session to render")
    parser.add_argument("--duration", type=float, default=25.0,
                        help="seconds of simulated traffic (default: 25)")
    parser.add_argument("--speed", type=float, default=1.0,
                        help="simulation speed multiplier (default: 1.0)")
    parser.add_argument("--seed", type=int, default=7,
                        help="RNG seed, so runs are reproducible")
    parser.add_argument("--no-failures", action="store_true",
                        help="simulate a clean network with no DPI interference")
    args = parser.parse_args(argv)

    rng = random.Random(args.seed)

    if args.scene == "error":
        scene_error()
        return 0

    if args.scene in ("all", "boot", "report", "traffic"):
        scene_boot(rng, pause=1.0 / max(args.speed, 0.05))

    if args.scene in ("all", "traffic", "report"):
        try:
            scene_traffic(rng, args.duration, args.speed, not args.no_failures)
        except KeyboardInterrupt:
            pass

    if args.scene in ("all", "report"):
        ui.shutdown()
    return 0


if __name__ == "__main__":  # pragma: no cover - manual preview entry point
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        ui.shutdown()
        sys.exit(0)
