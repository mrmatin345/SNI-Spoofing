"""Tests for the parts of the bypass that do not need the WinDivert driver.

``pydivert`` is Windows-only, so it is stubbed before importing ``fake_tcp``:
these cover the decoy scheduler and the divert-filter construction, not packet
manipulation itself. Run with:

    python -m pytest tests/
    python tests/test_fake_tcp.py    # plain-stdlib fallback
"""
import os
import sys
import threading
import time
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

if "pydivert" not in sys.modules:  # pragma: no cover - real driver wins if present
    _stub = types.ModuleType("pydivert")
    _stub.Packet = type("Packet", (), {})
    _stub.WinDivert = type("WinDivert", (), {"__init__": lambda self, f: None})
    sys.modules["pydivert"] = _stub

import fake_tcp  # noqa: E402
import main  # noqa: E402


def test_decoy_sender_runs_jobs_in_order_on_a_single_thread():
    before = threading.active_count()
    seen = []
    done = threading.Event()
    sender = fake_tcp._DelayedSender(delay=0.001)
    total = 300
    for i in range(total):
        sender.submit(lambda n: (seen.append(n), done.set() if len(seen) == total else None), i)
    assert done.wait(10), "scheduler did not drain"
    assert seen == list(range(total)), "decoys were reordered"
    # The point of the scheduler: one worker thread, not one per connection.
    assert threading.active_count() - before <= 1


def test_decoy_sender_waits_for_the_delay():
    fired = threading.Event()
    sender = fake_tcp._DelayedSender(delay=0.05)
    start = time.monotonic()
    sender.submit(fired.set)
    assert fired.wait(5)
    assert time.monotonic() - start >= 0.04


def test_decoy_sender_survives_a_failing_job():
    seen = []
    done = threading.Event()
    sender = fake_tcp._DelayedSender(delay=0.001)

    def boom():
        raise RuntimeError("injection failed")

    sender.submit(boom)
    sender.submit(lambda: (seen.append("after"), done.set()))
    assert done.wait(5), "one failing job stopped the scheduler"
    assert seen == ["after"]


def test_divert_filters_cover_both_directions_and_prefer_the_fast_one():
    fast, fallback = main.build_divert_filters("10.0.0.5", "1.2.3.4", 443)
    # The fast filter skips data segments so bulk relay traffic stays in kernel.
    assert "tcp.PayloadLength == 0" in fast
    assert "PayloadLength" not in fallback
    for f in (fast, fallback):
        assert "ip.SrcAddr == 10.0.0.5 and ip.DstAddr == 1.2.3.4 and tcp.DstPort == 443" in f
        assert "ip.SrcAddr == 1.2.3.4 and ip.DstAddr == 10.0.0.5 and tcp.SrcPort == 443" in f


def test_open_injector_falls_back_when_a_filter_is_rejected():
    attempted = []

    class FakeInjector:
        """Stands in for FakeTcpInjector; rejects the PayloadLength filter."""

        def __init__(self, w_filter, connections):
            self.w_filter = w_filter

        def open(self):
            attempted.append(self.w_filter)
            if "PayloadLength" in self.w_filter:
                raise OSError(87, "The parameter is incorrect.")

    original = main.FakeTcpInjector
    main.FakeTcpInjector = FakeInjector
    try:
        fast, fallback = main.build_divert_filters("10.0.0.5", "1.2.3.4", 443)
        injector = main.open_injector({}, (fast, fallback))
        assert attempted == [fast, fallback]
        assert injector.w_filter == fallback
    finally:
        main.FakeTcpInjector = original


def test_open_injector_reports_the_error_when_no_filter_works():
    class AlwaysFails:
        def __init__(self, w_filter, connections):
            pass

        def open(self):
            raise OSError(5, "Access is denied.")

    original = main.FakeTcpInjector
    main.FakeTcpInjector = AlwaysFails
    try:
        main.open_injector({}, main.build_divert_filters("10.0.0.5", "1.2.3.4", 443))
    except OSError as exc:
        assert "Access is denied" in str(exc)
    else:
        raise AssertionError("expected the last OSError to propagate")
    finally:
        main.FakeTcpInjector = original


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
