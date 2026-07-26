"""Tests for the console UI package.

The UI is the one part of this project that a non-Windows machine can exercise
end to end, so these cover the parts that actually break in the field: the
capability decision table, the metrics under concurrency, the glyph fallbacks,
and whether every screen renders at all in every mode. Run with:

    python -m pytest tests/
    python tests/test_ui.py          # plain-stdlib fallback
"""
import io
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.ui import format as fmt  # noqa: E402
from utils.ui import theme as theme_mod  # noqa: E402
from utils.ui.app import ConsoleUI, diagnose, silence_event_loop_noise  # noqa: E402
from utils.ui.stats import RateSeries, Stats  # noqa: E402
from utils.ui.theme import THEME, THEME_MONO, Capabilities, Glyphs  # noqa: E402


# --------------------------------------------------------------------------- #
# Fakes
# --------------------------------------------------------------------------- #


class FakeStream:
    """A text sink that can pretend to be a terminal of a given encoding.

    Not a ``StringIO`` subclass: ``encoding`` is read-only there, and the whole
    point is to drive the capability detection with encodings this machine does
    not actually have.
    """

    def __init__(self, tty=True, encoding="utf-8"):
        self._buffer = io.StringIO()
        self._tty = tty
        self.encoding = encoding
        self.closed = False

    def write(self, text):
        return self._buffer.write(text)

    def flush(self):
        pass

    def isatty(self):
        return self._tty

    def fileno(self):
        raise io.UnsupportedOperation("fileno")

    def reconfigure(self, **kwargs):  # matches TextIOWrapper's API
        return None

    def getvalue(self):
        return self._buffer.getvalue()


def make_caps(tty=True, encoding="utf-8", color=True, mode=None, rich=True):
    caps = Capabilities(FakeStream(tty=tty, encoding=encoding))
    caps.color = color
    caps.rich = rich
    if mode is not None:
        caps.mode = mode
    return caps


def make_ui(**kwargs):
    return ConsoleUI(make_caps(**kwargs))


def drive(ui, tunnels=3):
    """Push one of everything through the UI so each screen gets rendered."""
    ui.banner()
    ui.boot_begin()
    ui.step("operating system", "ok", "Windows 11")
    ui.step("privileges", "warn", "not elevated")
    ui.step("configuration", "skip", "not reached")
    ui.boot_end(True)
    ui.support()
    ui.online("0.0.0.0", 40443, "1.2.3.4", 443, "auth.vercel.com", "10.0.0.7",
              "wrong_seq", "tls")
    for index in range(tunnels):
        tunnel = ui.tunnel_up(("127.0.0.1", 50000 + index), ("1.2.3.4", 443),
                              setup_ms=40.0 + index)
        tunnel.upload(1024)
        tunnel.download(8192)
        ui.tunnel_down(tunnel.client, tunnel.dest, tunnel)
    ui.handshake_failed(("1.2.3.4", 443), "unexpected inbound ack packet, seq not matched! 1 2")
    ui.connect_failed(("1.2.3.4", 443), "timed out")
    ui.info("hello")
    ui.warn("careful")
    ui.error("broken")
    ui.fatal("cannot start", "because reasons", hints=("try this", "or that"))
    ui.shutdown()


# --------------------------------------------------------------------------- #
# format
# --------------------------------------------------------------------------- #


def test_byte_and_rate_formatting():
    assert fmt.bytes_human(0) == "0 B"
    assert fmt.bytes_human(999) == "999 B"
    assert fmt.bytes_human(1024) == "1.0 KB"
    assert fmt.bytes_human(1536) == "1.5 KB"
    assert fmt.bytes_human(1024 ** 3) == "1.0 GB"
    assert fmt.rate_human(0) == "0 B/s"
    assert fmt.rate_human(2048) == "2.0 KB/s"


def test_duration_formatting():
    assert fmt.clock(0) == "00:00:00"
    assert fmt.clock(3672) == "01:01:12"
    assert fmt.duration_human(45) == "45s"
    assert fmt.duration_human(3672) == "1h 01m"
    assert fmt.age_human(5) == "5s"
    assert fmt.age_human(120) == "2m"
    assert fmt.age_human(7200) == "2h"


def test_percent_and_latency():
    assert fmt.percent(1.0) == "100%"
    assert fmt.percent(0.5) == "50%"
    assert fmt.percent(0.9995) == "99.9%"
    assert fmt.latency_human(None) == "—"
    assert fmt.latency_human(0.4) == "<1 ms"
    assert fmt.latency_human(42.4) == "42 ms"
    assert fmt.latency_human(2500) == "2.5 s"


def test_endpoint_and_truncation():
    assert fmt.endpoint(("1.2.3.4", 443)) == "1.2.3.4:443"
    assert fmt.endpoint(("::1", 443)) == "[::1]:443"
    assert fmt.endpoint("weird") == "weird"
    # shorten() keeps the tail, truncate() keeps the head.
    assert fmt.shorten("abcdefghij", 6) == "…fghij"
    assert fmt.truncate("abcdefghij", 6) == "abcde…"
    assert fmt.shorten("short", 20) == "short"


# --------------------------------------------------------------------------- #
# stats
# --------------------------------------------------------------------------- #


def test_rate_series_closes_buckets_and_backfills_silence():
    series = RateSeries(capacity=8, interval=1.0)
    base = series._epoch
    series.add(100, now=base + 0.1)
    series.add(100, now=base + 0.2)
    # Nothing is closed until the bucket rolls over.
    assert series.values(now=base + 0.3)[-1] == 0.0
    assert series.rate(now=base + 1.5) == 200.0
    # A long silence backfills zeros instead of repeating the last value.
    assert series.rate(now=base + 6.0) == 0.0
    assert series.peak_rate(now=base + 6.0) == 200.0
    assert len(series.values(now=base + 6.0)) == 8


def test_rate_series_survives_a_very_long_gap():
    series = RateSeries(capacity=16, interval=1.0)
    base = series._epoch
    series.add(5, now=base + 0.1)
    # Ten days of silence must not loop 864000 times.
    values = series.values(now=base + 864000)
    assert len(values) == 16
    assert values[-1] == 0.0


def test_stats_counters_and_derived_values():
    stats = Stats()
    assert stats.success_rate == 1.0  # nothing attempted yet

    first, total, active = stats.open(("c", 1), ("d", 2), setup_ms=40.0)
    assert (total, active) == (1, 1)
    second, total, active = stats.open(("c", 2), ("d", 2), setup_ms=60.0)
    assert (total, active) == (2, 2)
    assert stats.peak_active == 2

    first.upload(1000)
    second.download(3000)
    assert stats.bytes_up == 1000
    assert stats.bytes_down == 3000

    stats.add_handshake_failure()
    stats.add_connect_failure()
    assert stats.attempts == 4
    assert abs(stats.success_rate - 0.5) < 1e-9
    assert stats.median_setup_ms() == 50.0

    assert stats.close(first) == 1
    assert stats.close(second) == 0
    assert stats.close(second) == 0  # idempotent, never goes negative
    assert stats.snapshot()["tunnels"] == []


def test_verdict_starts_ready_and_confirms_on_the_first_success():
    stats = Stats()
    assert stats.verdict() == "ready"
    stats.add_handshake_failure(key=1)
    assert stats.verdict() == "ready", "one failure is not yet evidence of anything"
    stats.open(("c", 1), ("d", 2))
    assert stats.verdict() == "working", "an accepted decoy is proof, not a sample"


def test_verdict_degrades_and_recovers():
    stats = Stats()
    stats.open(("c", 1), ("d", 2))
    assert stats.verdict() == "working"
    for index in range(20):
        stats.add_handshake_failure(key=index)
    assert stats.verdict() == "blocked"
    for _ in range(24):
        stats.open(("c", 1), ("d", 2))
    assert stats.verdict() == "working"


def test_verdict_does_not_flap_around_a_threshold():
    """A link parked between "fine" and "bad" must not oscillate the verdict.

    Without hysteresis a steady 2-in-3 success rate crosses a single threshold
    on almost every event and prints a status line each time — noise that reads
    as instability the network does not actually have.
    """
    stats = Stats()
    stats.open(("c", 1), ("d", 2))
    seen = set()
    for index in range(120):
        if index % 3:
            stats.open(("c", 1), ("d", 2))
        else:
            stats.add_handshake_failure(key=index)
        seen.add(stats.verdict())
    assert seen == {"working"}, seen


def test_failure_spread_separates_one_flow_from_many():
    stats = Stats()
    for _ in range(10):
        count, spread = stats.add_handshake_failure(key=54321)
    assert (count, spread) == (10, 1), "one flow retrying"
    stats = Stats()
    for port in range(10):
        count, spread = stats.add_handshake_failure(key=port)
    assert (count, spread) == (10, 10), "ten different flows failing"


def test_snapshot_reports_live_tunnels_newest_first():
    stats = Stats()
    old, _, _ = stats.open(("c", 1), ("d", 2))
    new, _, _ = stats.open(("c", 2), ("d", 2))
    live = stats.snapshot()["tunnels"]
    assert [t.client for t in live] == [new.client, old.client]


def test_stats_are_thread_safe():
    stats = Stats()
    workers, per_worker = 8, 200

    def churn():
        for _ in range(per_worker):
            tunnel, _, _ = stats.open(("c", 1), ("d", 2), setup_ms=10.0)
            tunnel.upload(10)
            tunnel.download(20)
            stats.add_handshake_failure()
            stats.close(tunnel)

    threads = [threading.Thread(target=churn) for _ in range(workers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    expected = workers * per_worker
    assert stats.total_tunnels == expected
    assert stats.failed_handshake == expected
    assert stats.active == 0
    assert stats.bytes_up == expected * 10
    assert stats.bytes_down == expected * 20
    assert stats.snapshot()["tunnels"] == []


# --------------------------------------------------------------------------- #
# theme / glyphs
# --------------------------------------------------------------------------- #


def test_every_theme_role_has_a_monochrome_counterpart():
    assert set(THEME) == set(THEME_MONO)


def test_ascii_glyphs_are_actually_ascii():
    unicode_glyphs, ascii_glyphs = Glyphs(True), Glyphs(False)
    assert set(Glyphs.UNICODE) == set(Glyphs.ASCII)
    for name in Glyphs.ASCII:
        value = getattr(ascii_glyphs, name)
        value.encode("ascii")  # raises if a non-ASCII glyph leaked in
        assert getattr(unicode_glyphs, name)
    for ramp in (ascii_glyphs.spark, ascii_glyphs.spinner,
                 ascii_glyphs.meter_on + ascii_glyphs.meter_off):
        ramp.encode("ascii")
    assert len(ascii_glyphs.spark) == len(unicode_glyphs.spark)


def test_capabilities_pick_ascii_for_a_legacy_code_page():
    assert make_caps(encoding="cp1252").unicode is False
    assert make_caps(encoding="utf-8").unicode is True
    assert make_caps(encoding="").unicode is False


def test_capabilities_mode_decision_table():
    original = theme_mod.UI_MODE
    try:
        theme_mod.UI_MODE = "auto"
        assert Capabilities(FakeStream(tty=True)).mode == "dashboard"
        assert Capabilities(FakeStream(tty=False)).mode == "stream"

        theme_mod.UI_MODE = "plain"
        assert Capabilities(FakeStream(tty=True)).mode == "stream"

        theme_mod.UI_MODE = "ascii"
        caps = Capabilities(FakeStream(tty=True))
        assert caps.mode == "stream" and caps.unicode is False

        theme_mod.UI_MODE = "dashboard"
        assert Capabilities(FakeStream(tty=True)).mode == "dashboard"
    finally:
        theme_mod.UI_MODE = original


def test_narrow_or_short_terminals_fall_back_to_the_stream():
    original = theme_mod.UI_MODE
    try:
        theme_mod.UI_MODE = "auto"
        caps = Capabilities.__new__(Capabilities)
        caps.stream = FakeStream(tty=True)
        caps.rich = True
        caps.interactive = True
        caps.unicode = True
        caps.color = True
        caps.size = lambda: (40, 50)   # too narrow
        assert caps._detect_mode() == "stream"
        caps.size = lambda: (120, 10)  # too short
        assert caps._detect_mode() == "stream"
        caps.size = lambda: (120, 40)
        assert caps._detect_mode() == "dashboard"
    finally:
        theme_mod.UI_MODE = original


def test_gradient_maths_stay_in_range():
    from utils.ui.theme import lerp_color, ramp_color

    assert lerp_color("#000000", "#FFFFFF", 0.0) == "#000000"
    assert lerp_color("#000000", "#FFFFFF", 1.0) == "#FFFFFF"
    assert lerp_color("#000000", "#FFFFFF", 0.5) == "#808080"
    for t in (-5.0, 0.0, 0.37, 1.0, 42.0):
        colour = ramp_color(t)
        assert colour.startswith("#") and len(colour) == 7


# --------------------------------------------------------------------------- #
# diagnosis
# --------------------------------------------------------------------------- #


def test_diagnose_translates_injector_reasons():
    what, why = diagnose("unexpected inbound syn-ack packet, seq change! 1 2")
    assert "handshake" in what.lower() or "reply" in what.lower()
    assert why
    assert diagnose(None)[0]
    assert diagnose("something nobody has seen before")[0]
    assert "decoy" in diagnose("no response (timeout)")[0]


def test_diagnose_blames_the_right_side_of_the_wire():
    """Outbound anomalies are our own packets, and mean something local.

    fake_tcp reports the same symptom on both halves of the handshake. Inbound
    means the network mangled the peer's packets; outbound means something on
    this machine mangled ours before they left — which the network cannot do.
    Same words, opposite remedy, so direction has to be matched first.
    """
    inbound = diagnose("unexpected inbound ack packet, seq not matched! 5 9")
    outbound = diagnose("unexpected outbound ack packet, seq not matched! 5 9")
    assert inbound != outbound
    assert "destination" in inbound[0] or "middlebox" in inbound[1]
    assert "this machine" in outbound[0]
    assert "VPN" in outbound[1] or "AV" in outbound[1]

    # Our own stack sending after the decoy is routine, not a DPI event.
    local = diagnose("unexpected outbound packet, recv packet after fake sent!")
    assert "our own socket" in local[0]
    assert "harmless" in local[1]

    for reason in ("unexpected outbound syn packet, ack_num is not zero!",
                   "unexpected outbound packet"):
        assert "this machine" in diagnose(reason)[0], reason


# --------------------------------------------------------------------------- #
# renderers
# --------------------------------------------------------------------------- #


def test_every_screen_renders_in_stream_mode():
    ui = make_ui(tty=True, mode="stream")
    drive(ui)
    out = ui.caps.stream.getvalue()
    assert "SNI" in out
    assert "tunnel up" in out
    assert "session report" in out


def test_every_screen_renders_in_dashboard_mode():
    ui = make_ui(tty=True, mode="dashboard")
    drive(ui)
    assert ui.caps.stream.getvalue()


def test_every_screen_renders_without_colour_or_unicode():
    for kwargs in (
        {"color": False},
        {"encoding": "cp1252"},
        {"tty": False},
        {"color": False, "encoding": "cp437", "tty": False},
    ):
        ui = make_ui(mode="stream", **kwargs)
        drive(ui)
        out = ui.caps.stream.getvalue()
        assert out
        if not ui.caps.unicode:
            out.encode("ascii", "strict")  # nothing a legacy console can't print


def test_every_screen_renders_without_rich():
    ui = make_ui(rich=False)
    drive(ui)
    out = ui.caps.stream.getvalue()
    assert "SNI-SPOOFING" in out
    assert "Shutting down" in out


def test_the_cockpit_never_eats_more_than_half_the_window():
    from rich.console import Console
    from rich.theme import Theme

    from utils.ui.theme import theme_for

    ui = make_ui(tty=True, mode="dashboard")
    renderer = ui.renderer
    ui.online("0.0.0.0", 40443, "1.2.3.4", 443, "auth.vercel.com", "10.0.0.7",
              "wrong_seq", "tls")
    for index in range(20):
        tunnel = ui.tunnel_up(("127.0.0.1", 50000 + index), ("1.2.3.4", 443), 40.0)
        tunnel.download(1_000_000)

    for width, height in ((60, 20), (80, 24), (100, 30), (120, 40), (200, 60)):
        renderer.console = Console(
            file=ui.caps.stream, width=width, height=height,
            theme=Theme(theme_for(ui.caps)), highlight=False, emoji=False,
        )
        lines = renderer.console.render_lines(
            renderer._cockpit(), renderer.console.options, pad=False
        )
        assert len(lines) <= max(6, height // 2), (width, height, len(lines))
        for line in lines:
            assert sum(len(segment.text) for segment in line) <= width


def test_the_cockpit_height_never_changes_with_traffic():
    """The pinned region must not resize as tunnels come and go.

    ``rich.Live`` holds the bottom of a *normal* screen — no alternate buffer —
    so a footer that grew a row per connection would shove the scrollback around
    on every connect and, on conhost, can leave a half-erased frame behind.
    Terminal size may change the height; traffic must not.
    """
    from rich.console import Console
    from rich.theme import Theme

    from utils.ui.theme import theme_for

    ui = make_ui(tty=True, mode="dashboard")
    renderer = ui.renderer
    ui.online("0.0.0.0", 40443, "1.2.3.4", 443, "auth.vercel.com", "10.0.0.7",
              "wrong_seq", "tls")

    for width, height in ((80, 24), (100, 30), (120, 44)):
        renderer.console = Console(
            file=ui.caps.stream, width=width, height=height,
            theme=Theme(theme_for(ui.caps)), highlight=False, emoji=False,
        )
        heights, live = set(), []
        for target in (0, 1, 3, 6, 25):
            while len(live) < target:
                tunnel = ui.tunnel_up(("127.0.0.1", 40000 + len(live)),
                                      ("1.2.3.4", 443), 40.0)
                tunnel.download(1_000_000)
                live.append(tunnel)
            heights.add(len(renderer.console.render_lines(
                renderer._cockpit(), renderer.console.options, pad=False)))
        assert len(heights) == 1, (width, height, sorted(heights))
        for tunnel in live:
            ui.tunnel_down(tunnel.client, tunnel.dest, tunnel)


def test_no_color_follows_the_spec():
    """Any non-empty NO_COLOR disables colour — including "0" and "false"."""
    original = os.environ.get("NO_COLOR")
    try:
        for value, expected in (("1", False), ("0", False), ("false", False),
                                ("", True)):
            os.environ["NO_COLOR"] = value
            assert Capabilities(FakeStream(tty=True)).color is expected, value
        del os.environ["NO_COLOR"]
        assert Capabilities(FakeStream(tty=True)).color is True
    finally:
        os.environ.pop("NO_COLOR", None)
        if original is not None:
            os.environ["NO_COLOR"] = original


def test_sparkline_is_exactly_as_wide_as_asked():
    from utils.ui.widgets import sparkline

    glyphs = Glyphs(True)
    for values in ([], [0] * 30, [0, 5, 10, 0, 3], list(range(50))):
        for width in (1, 12, 40):
            text = sparkline(values, width, glyphs, colored=True)
            assert len(text.plain) == width
    # Every non-zero sample must be visible, however small next to the peak.
    text = sparkline([1000, 1], 2, glyphs, colored=False)
    assert text.plain[-1] != glyphs.spark[0]


def test_meter_fills_proportionally():
    from utils.ui.widgets import meter

    glyphs = Glyphs(True)
    assert meter(0.0, 10, glyphs).plain == glyphs.meter_off * 10
    assert meter(1.0, 10, glyphs).plain == glyphs.meter_on * 10
    assert meter(0.5, 10, glyphs).plain.count(glyphs.meter_on) == 5
    assert len(meter(5.0, 10, glyphs).plain) == 10  # clamped, not overflowing


# --------------------------------------------------------------------------- #
# behaviour
# --------------------------------------------------------------------------- #


def test_repeated_failures_are_aggregated_not_repeated():
    ui = make_ui(mode="stream")
    for _ in range(50):
        ui.handshake_failed(("1.2.3.4", 443), "unexpected inbound packet")
        ui.connect_failed(("1.2.3.4", 443))
    out = ui.caps.stream.getvalue()
    assert ui.stats.failed_handshake == 50
    assert ui.stats.failed_connect == 50
    # One line each, not a hundred: the counters carry the volume.
    assert out.count("handshake(s) interrupted") == 1
    assert out.count("destination unreachable") == 1


def test_tunnel_bursts_are_coalesced_and_then_flushed():
    ui = make_ui(mode="stream")
    for index in range(40):
        ui.tunnel_up(("127.0.0.1", 40000 + index), ("1.2.3.4", 443))
    assert ui.stats.total_tunnels == 40
    lines = [line for line in ui.caps.stream.getvalue().splitlines() if "tunnel up" in line]
    assert 0 < len(lines) < 40, "a burst of tunnels should not print one line each"
    # Whatever the window swallowed is still reported, not silently dropped.
    ui._last_tunnel_line = 0.0
    ui._flush_tunnels()
    reported = 0
    for line in ui.caps.stream.getvalue().splitlines():
        if "more connection(s)" in line:
            reported += int(line.split("tunnel up")[1].split()[0])
        elif "tunnel up" in line:
            reported += 1 + (int(line.split("(+")[1].split(")")[0]) if "(+" in line else 0)
    assert reported == 40


def test_debug_lines_are_hidden_unless_enabled():
    ui = make_ui(mode="stream")
    ui.debug_enabled = False
    ui.debug("invisible")
    assert "invisible" not in ui.caps.stream.getvalue()
    ui.debug_enabled = True
    ui.debug("visible")
    assert "visible" in ui.caps.stream.getvalue()


def test_legacy_stats_attributes_survive():
    # test_proxy.py reads these directly; they are part of the contract.
    ui = make_ui(mode="stream")
    for name in ("total_tunnels", "active", "peak_active",
                 "failed_handshake", "failed_connect"):
        assert isinstance(getattr(ui.stats, name), int)


def test_the_old_import_path_still_works():
    import utils.console as legacy

    assert legacy.ui is not None
    assert hasattr(legacy, "DEBUG")
    assert callable(legacy.silence_event_loop_noise)


def test_benign_loop_noise_is_swallowed_and_real_errors_are_not():
    class FakeLoop:
        def __init__(self):
            self.handler = None
            self.defaulted = 0

        def set_exception_handler(self, handler):
            self.handler = handler

        def default_exception_handler(self, context):
            self.defaulted += 1

    ui = make_ui(mode="stream")
    ui.debug_enabled = False
    loop = FakeLoop()
    silence_event_loop_noise(loop, ui)

    loop.handler(loop, {"message": "Cancelling an overlapped future failed",
                        "exception": OSError(6, "The handle is invalid")})
    assert "overlapped" not in ui.caps.stream.getvalue()

    loop.handler(loop, {"message": "something genuinely broken",
                        "exception": RuntimeError("boom")})
    assert "internal event-loop error" in ui.caps.stream.getvalue()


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
