# SNI-Spoofing

Bypass DPI (Deep Packet Inspection) with IP/TCP-header manipulation.

```
███████╗███╗   ██╗██╗   S P O O F I N G   v2.0
██╔════╝████╗  ██║██║   Deep packet inspection bypass · TLS ClientHello decoy injection
███████╗██╔██╗ ██║██║
```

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
- `rich>=13.7.0` for the console UI (optional — the tool degrades to plain text
  without it).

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

## Usage

Run **as administrator** (WinDivert needs it):

```bash
python main.py
```

Then point your client at `LISTEN_HOST:LISTEN_PORT`. Stop with `Ctrl+C`.

## The console

The UI is built around one question — *is the bypass actually getting through?*
— and it is answered from real outcomes, never from the fact that a socket is
open.

### Startup is a checklist, not a wall of text

Every precondition is reported as it passes, so a failure arrives with
everything that already worked visible above it:

```
  ✓  operating system          Windows 11 26100 (x64)
  ✓  privileges                administrator
  ✓  configuration             config.json  ·  listen 0.0.0.0:40443
  ✓  destination               188.114.98.0:443
  ✓  local interface           192.168.1.34
  ✓  windivert driver          handle open
  ✓  packet filter             payload-free segments only (kernel fast path)
```

Then the route, with the decoy annotated — the one picture that explains the
whole tool:

```
╭─ route ──────────────────────────────────────────────────────────────────╮
│                                                                          │
│  client  →  0.0.0.0:40443  →  ◈ spoof  →  188.114.98.0:443               │
│                               ╰─ the DPI sees  auth.vercel.com           │
│                                                ▔▔▔▔▔▔▔▔▔▔▔▔▔▔▔  your     │
│                                                real SNI stays hidden     │
│                                                                          │
│  interface 192.168.1.34   │   method wrong_seq   │   payload TLS         │
╰──────────────────────────────────────────────────────────────────────────╯
```

When something is wrong, the error says what to do about it:

```
╭─ cannot start ───────────────────────────────────────────────────────────╮
│  could not open the packet injector                                      │
│                                                                          │
│  WinDivert could not load its driver: Access is denied. (WinError 5)     │
│                                                                          │
│    → WinDivert needs administrator rights — run this as administrator    │
│    → in PowerShell: Start-Process .\SNI-Spoofing.exe -Verb RunAs         │
│    → some antivirus / EDR suites block driver loading; allowlist it      │
╰──────────────────────────────────────────────────────────────────────────╯
```

### A live cockpit, without losing the log

While the proxy runs, a status panel is pinned to the bottom of the window and
log lines keep scrolling normally *above* it — so the scrollback stays a plain,
greppable, pasteable record:

```
▏ 20:14:03 ✓ bypass confirmed  ◈  the decoy is being accepted  ›  setup 58 ms median
▏ 20:14:07 ✓ tunnel up    127.0.0.1:54095 → 188.114.98.0:443  ›  active 3  │  #7  │  41 ms
▏ 20:14:31 · ↑ 1.7 MB/s  ↓ 29.7 MB/s  ▃▄▆█▇▅▄▃▂▃▅▇█▇▆▄  ›  5 active  │  1.5 GB moved
▏ 20:15:12 ▲ 24 handshake(s) interrupted across 19 flows  ›  last: TCP sequence mismatch

╭─ sni-spoofing ───────────────────────────────────────────────────────────────────────╮
│   ● WORKING   00:04:12  │  0.0.0.0:40443 → ◈ → 188.114.98.0:443   decoy auth.vercel…  │
│  ACTIVE       │  SERVED      │  MOVED                 │  SETUP     │  ISSUES          │
│  14           │  428         │  1.3 GB                │  73 ms     │  28              │
│  peak 22      │  97% ok      │  ↑ 72.9 MB  ↓ 1.2 GB   │  median    │  dpi 26 │ net 2  │
│                                                                                      │
│  ↑   2.0 MB/s  ▁▁▂▂▃▃▂▂▂▃▄▅▆▇█▇▆▅▄▃▂▂▁▁▂▃▄▅                                          │
│  ↓  35.6 MB/s  ▁▂▆█▇▇█▇█▇▇▇▇█▇▇█▆▄▃▂▂▃▅▇█▇▆                                          │
│                                                                                      │
│  CLIENT               DESTINATION           AGE           ↑           ↓              │
│  127.0.0.1:65458      188.114.98.0:443      12s    189.2 KB      4.8 MB              │
╰──────────────────────────────────────── peak 84.5 MB/s  │  ctrl-c stop ──────────────╯
```

**The status pill is a verdict, not a socket state.** A bound listener proves
nothing — the proxy will happily accept connections while every decoy is being
eaten by a middlebox. So the pill is derived from how many recent attempts
actually produced a working tunnel:

| Pill         | Meaning                                                       |
|--------------|---------------------------------------------------------------|
| `READY`      | Listening, but no client has tried yet — nothing is proven.   |
| `WORKING`    | Decoys are being accepted.                                    |
| `STRUGGLING` | Most attempts still succeed, but the network is fighting back.|
| `BLOCKED`    | Almost nothing is getting through — try a different `FAKE_SNI`.|
| `DEGRADED`   | The packet injector died; the proxy is shutting down.         |

Transitions carry hysteresis, so a link parked between "fine" and "bad" does not
flip the verdict — or print a line — every second.

### Noise control

- **Repeated failures aggregate.** A hostile network produces the same failure
  hundreds of times a minute; that is not information. One throttled line
  carries the count, the spread and the likely cause instead.
- **The spread matters.** *"24 interrupted across 19 flows"* and *"24
  interrupted (one flow retrying)"* have opposite remedies, so they are never
  rendered the same way.
- **Connection bursts fold.** One page load opens dozens of tunnels; after the
  first few they roll into a single line, and the cockpit carries the live count.
- **Benign asyncio teardown noise is suppressed.** Windows' proactor loop prints
  a traceback for every closed socket; those are dropped, and anything genuinely
  unexpected still surfaces as one concise line.

### It adapts to the terminal

The renderer is chosen once, from what the terminal can actually do:

| Situation                                   | What you get                          |
|---------------------------------------------|---------------------------------------|
| Interactive terminal, ≥76×20                | Live cockpit + scrolling log          |
| Piped to a file, or a short/narrow window   | Streaming log with periodic heartbeats|
| Legacy code page (cp1252, cp437)            | ASCII glyphs, no box drawing          |
| `NO_COLOR` set, or a dumb terminal          | Full layout, no colour                |
| `rich` not installed                        | Plain `print`, everything still works |

Nothing is lost by dropping a tier — every tier carries the same information.

| Variable    | Values                                          |
|-------------|-------------------------------------------------|
| `SNI_UI`    | `auto` (default) · `dashboard` · `plain` · `ascii` |
| `SNI_DEBUG` | `1` for per-packet anomalies and full tracebacks |
| `NO_COLOR`  | set to anything to drop colour, keep the layout  |

```powershell
# Windows (PowerShell), run as administrator
$env:SNI_DEBUG=1; python main.py
```

### Preview it without Windows

The proxy needs Windows and admin rights, which makes the UI awkward to review.
The demo drives the *same* UI object with simulated traffic, on any platform:

```bash
python -m utils.ui.demo                # a ~25 s simulated session
python -m utils.ui.demo --scene boot   # just the startup sequence
python -m utils.ui.demo --scene error  # what a failed start looks like
SNI_UI=plain  python -m utils.ui.demo  # the streaming renderer
SNI_UI=ascii  python -m utils.ui.demo  # the legacy-console glyph set
```

## Project layout

| Path                        | Role                                                     |
|-----------------------------|----------------------------------------------------------|
| `main.py`                   | Preflight, the listening proxy and the relay loops.       |
| `fake_tcp.py`               | The bypass: watches the handshake, injects the decoy.     |
| `injector.py`               | Thin WinDivert wrapper (open / receive / re-inject).      |
| `monitor_connection.py`     | Per-connection handshake state shared with the injector.  |
| `utils/config.py`           | `config.json` loading and validation (no side effects).   |
| `utils/packet_templates.py` | Byte-level TLS record builders.                           |
| `utils/network_tools.py`    | Interface discovery and hostname resolution.              |
| `utils/ui/`                 | The console (purely presentational — see below).          |
| `utils/console.py`          | Compatibility shim for the pre-2.0 import path.           |

The console is a package, because it is the part of this project most likely to
be read, tweaked and restyled:

| Module                | Responsibility                                          |
|-----------------------|----------------------------------------------------------|
| `utils/ui/theme.py`   | Terminal capability detection, palette, glyph sets.      |
| `utils/ui/format.py`  | Bytes, rates, durations and endpoints as text.           |
| `utils/ui/stats.py`   | Thread-safe metrics, throughput series, the verdict.     |
| `utils/ui/widgets.py` | Reusable renderables (wordmark, sparkline, cards, table).|
| `utils/ui/renderers.py`| Plain, streaming and live-cockpit back-ends.            |
| `utils/ui/app.py`     | The facade: decides *what* is worth saying.              |
| `utils/ui/demo.py`    | The traffic simulator behind `python -m utils.ui.demo`.  |

None of it can change how a packet is built, sent or relayed. The only hooks the
proxy exposes to it are a byte counter on each relay direction and the preflight
step reports.

## Tests

The suite stubs the Windows-only `pydivert`, so it runs anywhere:

```bash
python -m pytest tests -q          # or: python tests/test_ui.py
```

It covers the TLS template byte layout, config validation, the decoy scheduler,
the divert-filter fallback, the proxy lifecycle end to end (relaying, teardown,
unreachable destinations, handshake timeouts), and the console: the capability
decision table, metrics under concurrency, glyph fallbacks, verdict hysteresis,
and that every screen renders in every mode — including with `rich` missing.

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
