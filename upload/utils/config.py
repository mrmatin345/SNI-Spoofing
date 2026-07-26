"""Loading and validation of ``config.json``.

Deliberately free of side effects — no sockets, no DNS, no ``sys.exit`` — so the
rules that decide whether a configuration is usable can be unit tested on any
platform. Anything that needs the network (resolving a hostname, finding the
outgoing interface) lives in :mod:`utils.network_tools` and is applied by the
caller.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass

from utils.packet_templates import MAX_SNI_LEN

REQUIRED_KEYS = ("LISTEN_HOST", "LISTEN_PORT", "CONNECT_IP", "CONNECT_PORT", "FAKE_SNI")


class ConfigError(ValueError):
    """Raised when config.json is missing, malformed, or out of range."""


@dataclass(frozen=True)
class Settings:
    """A validated configuration."""

    listen_host: str
    listen_port: int
    connect_host: str
    connect_port: int
    fake_sni: str

    @property
    def fake_sni_bytes(self) -> bytes:
        return self.fake_sni.encode()

    @property
    def connect_is_ip(self) -> bool:
        """True when ``connect_host`` is already a literal IPv4 address."""
        try:
            ipaddress.IPv4Address(self.connect_host)
        except ValueError:
            return False
        return True


def _require_port(cfg: dict, key: str) -> int:
    value = cfg[key]
    # bool is an int subclass and would silently pass the range check.
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value < 65536:
        raise ConfigError("%s must be an integer between 1 and 65535, got: %r" % (key, value))
    return value


def _require_host(cfg: dict, key: str) -> str:
    value = cfg[key]
    if not isinstance(value, str) or not value.strip():
        raise ConfigError("%s must be a non-empty string, got: %r" % (key, value))
    value = value.strip()
    if any(c.isspace() for c in value):
        raise ConfigError("%s must not contain whitespace, got: %r" % (key, value))
    return value


def parse_config(cfg: dict) -> Settings:
    """Validate a raw config mapping and return the normalised settings."""
    if not isinstance(cfg, dict):
        raise ConfigError("config.json must contain a JSON object")

    missing = [k for k in REQUIRED_KEYS if k not in cfg]
    if missing:
        raise ConfigError("config.json is missing required keys: " + ", ".join(missing))

    fake_sni = cfg["FAKE_SNI"]
    if not isinstance(fake_sni, str) or not fake_sni:
        raise ConfigError("FAKE_SNI must be a non-empty string.")
    sni_len = len(fake_sni.encode())
    if sni_len > MAX_SNI_LEN:
        raise ConfigError(
            "FAKE_SNI is too long (max %d bytes), got: %d" % (MAX_SNI_LEN, sni_len)
        )

    return Settings(
        listen_host=_require_host(cfg, "LISTEN_HOST"),
        listen_port=_require_port(cfg, "LISTEN_PORT"),
        connect_host=_require_host(cfg, "CONNECT_IP"),
        connect_port=_require_port(cfg, "CONNECT_PORT"),
        fake_sni=fake_sni,
    )


def load_config(path: str) -> Settings:
    """Read and validate ``config.json``, raising :class:`ConfigError` on any problem."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except FileNotFoundError:
        raise ConfigError("config.json not found at: " + path) from None
    except OSError as exc:
        raise ConfigError("could not read config.json (%s): %s" % (path, exc)) from None
    except json.JSONDecodeError as exc:
        raise ConfigError("config.json is not valid JSON: " + str(exc)) from None
    return parse_config(raw)
