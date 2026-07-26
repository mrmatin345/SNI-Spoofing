"""Tests for config.json validation.

Pure logic — no sockets, no WinDivert — so they run on any platform. Run with:

    python -m pytest tests/
    python tests/test_config.py      # plain-stdlib fallback
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.config import ConfigError, load_config, parse_config  # noqa: E402

VALID = {
    "LISTEN_HOST": "0.0.0.0",
    "LISTEN_PORT": 40443,
    "CONNECT_IP": "188.114.98.0",
    "CONNECT_PORT": 443,
    "FAKE_SNI": "auth.vercel.com",
}


def _with(**overrides):
    cfg = dict(VALID)
    cfg.update(overrides)
    return cfg


def _rejects(cfg, why):
    try:
        parse_config(cfg)
    except ConfigError:
        return
    raise AssertionError("expected ConfigError for " + why)


def test_valid_config_is_normalised():
    s = parse_config(VALID)
    assert s.listen_host == "0.0.0.0"
    assert s.listen_port == 40443
    assert s.connect_host == "188.114.98.0"
    assert s.connect_port == 443
    assert s.fake_sni_bytes == b"auth.vercel.com"
    assert s.connect_is_ip is True


def test_hostnames_are_accepted_but_not_flagged_as_ip():
    s = parse_config(_with(CONNECT_IP="example.com"))
    assert s.connect_is_ip is False


def test_surrounding_whitespace_is_stripped():
    assert parse_config(_with(CONNECT_IP="  1.2.3.4  ")).connect_host == "1.2.3.4"


def test_missing_keys_are_reported():
    for key in VALID:
        _rejects({k: v for k, v in VALID.items() if k != key}, "missing " + key)


def test_ports_must_be_integers_in_range():
    for key in ("LISTEN_PORT", "CONNECT_PORT"):
        for bad in (0, -1, 65536, 70000, "443", 443.0, None):
            _rejects(_with(**{key: bad}), "%s=%r" % (key, bad))
        # bool is an int subclass; it must not sneak through the range check.
        _rejects(_with(**{key: True}), key + "=True")


def test_fake_sni_length_budget():
    # The SNI shares a fixed 219-byte budget with the ClientHello padding.
    assert parse_config(_with(FAKE_SNI="x" * 219)).fake_sni_bytes == b"x" * 219
    _rejects(_with(FAKE_SNI="x" * 220), "SNI over the 219-byte budget")
    # Multi-byte characters count as bytes, not characters.
    _rejects(_with(FAKE_SNI="é" * 110), "SNI over the budget once encoded")
    _rejects(_with(FAKE_SNI=""), "empty SNI")
    _rejects(_with(FAKE_SNI=123), "non-string SNI")


def test_hosts_must_be_non_empty_strings_without_whitespace():
    for bad in ("", "   ", "a b", 42, None):
        _rejects(_with(LISTEN_HOST=bad), "LISTEN_HOST=%r" % (bad,))
        _rejects(_with(CONNECT_IP=bad), "CONNECT_IP=%r" % (bad,))


def test_non_object_json_is_rejected():
    _rejects([1, 2, 3], "a JSON array instead of an object")


def test_load_config_reports_file_problems():
    with tempfile.TemporaryDirectory() as tmp:
        missing = os.path.join(tmp, "config.json")
        try:
            load_config(missing)
        except ConfigError as exc:
            assert "not found" in str(exc)
        else:
            raise AssertionError("expected ConfigError for a missing file")

        broken = os.path.join(tmp, "broken.json")
        with open(broken, "w", encoding="utf-8") as f:
            f.write("{not json")
        try:
            load_config(broken)
        except ConfigError as exc:
            assert "not valid JSON" in str(exc)
        else:
            raise AssertionError("expected ConfigError for malformed JSON")

        good = os.path.join(tmp, "good.json")
        with open(good, "w", encoding="utf-8") as f:
            json.dump(VALID, f)
        assert load_config(good).listen_port == 40443


def test_shipped_config_is_valid():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    assert load_config(os.path.join(root, "config.json")).connect_port == 443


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
