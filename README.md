# SNI-Spoofing

Bypass DPI (Deep Packet Inspection) with IP/TCP-header manipulation.

## How it works

The tool runs a local TCP proxy. For each incoming connection it:

1. Opens an outgoing TCP connection to the configured destination.
2. Uses [WinDivert](https://reqrypt.org/windivert.html) (via `pydivert`) to
   intercept the handshake and inject a **fake TLS ClientHello** carrying a
   decoy SNI.
3. Sends that fake packet with a deliberately **wrong TCP sequence number**
   (`wrong_seq` method). The DPI middlebox inspects it and sees the decoy SNI,
   while the real server silently discards the out-of-window segment.
4. Relays the real traffic afterwards, so your genuine SNI is never seen by the
   DPI in a way it can act on.

## Requirements

- **Windows** (WinDivert is Windows-only) with administrator privileges.
- **Python 3.9+**.
- `pydivert>=2.1.0` (installs the bundled WinDivert driver).

```bash
pip install -r requirements.txt
```

## Configuration

Edit `config.json`:

| Key           | Description                                              |
|---------------|----------------------------------------------------------|
| `LISTEN_HOST` | Local address the proxy listens on (e.g. `0.0.0.0`).     |
| `LISTEN_PORT` | Local port the proxy listens on (e.g. `40443`).          |
| `CONNECT_IP`  | Destination to tunnel to — an IPv4 address or a hostname. |
| `CONNECT_PORT`| Destination port (usually `443`).                        |
| `FAKE_SNI`    | Decoy SNI shown to the DPI (max 219 bytes).              |

A hostname in `CONNECT_IP` is resolved once at startup and pinned for the whole
session, because the WinDivert filter is built from the literal address.
Configuration problems are reported up front with the reason, instead of failing
later per connection.

## Usage

Run **as administrator** (WinDivert needs it):

```bash
python main.py
```

Then point your client at `LISTEN_HOST:LISTEN_PORT`. On startup the proxy shows
a banner and a panel with the active configuration, then a live status line.

Stop with `Ctrl+C` — you'll get a short session summary (uptime, tunnels
served, peak concurrency, interrupted handshakes).

## Console output

The console is designed to stay calm and readable while the proxy runs:

- **Tunnels** are logged the moment they're established, with the client, the
  destination and live/total counts.
- **Failures** (an unreachable destination, or a handshake the DPI/peer
  interrupted) are summarized rather than dumped. Occasional interrupted
  handshakes are normal on hostile networks — the client just retries.
- **Debug mode**: set the `SNI_DEBUG` environment variable to see every
  per-connection anomaly (with the raw reason) and full tracebacks:

  ```bash
  # Windows (PowerShell), run as administrator
  $env:SNI_DEBUG=1; python main.py
  ```

## Project layout

| Path                        | Role                                                     |
|-----------------------------|----------------------------------------------------------|
| `main.py`                   | Config startup, the listening proxy and the relay loops.  |
| `fake_tcp.py`               | The bypass: watches the handshake, injects the decoy.     |
| `injector.py`               | Thin WinDivert wrapper (open / receive / re-inject).      |
| `monitor_connection.py`     | Per-connection handshake state shared with the injector.  |
| `utils/config.py`           | `config.json` loading and validation (no side effects).   |
| `utils/packet_templates.py` | Byte-level TLS record builders.                           |
| `utils/network_tools.py`    | Interface discovery and hostname resolution.              |
| `utils/console.py`          | All console output (purely presentational).               |

## Tests

The test suite stubs the Windows-only `pydivert`, so it runs anywhere:

```bash
python -m pytest tests -q          # or: python tests/test_proxy.py
```

It covers the TLS template byte layout, config validation, the decoy scheduler,
the divert-filter fallback, and the proxy lifecycle end to end (relaying,
teardown, unreachable destinations, handshake timeouts).

## Notes

- Only IPv4 destinations are currently wired up in `main.py`.
- The `wrong_seq` bypass method is the only one currently implemented.
- Only payload-free segments are diverted into userspace when the WinDivert
  build supports `tcp.PayloadLength`; the handshake is all the bypass needs to
  see, so relayed traffic stays on the kernel fast path. On builds that reject
  that filter the proxy transparently falls back to diverting every segment.

---

حمایت کنید، کارهای بزرگی در دست انجام هست:

USDT (BEP20): `0x76a768B53Ca77B43086946315f0BDF21156bF424`

USDT (TRC20): `TU5gKvKqcXPn8itp1DouBCwcqGHMemBm8o`

- https://t.me/projectXhttp
- https://t.me/patterniha
