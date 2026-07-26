"""Reusable renderables: the visual vocabulary of the console.

Every widget takes the terminal's :class:`~utils.ui.theme.Capabilities` and
:class:`~utils.ui.theme.Glyphs` and returns a plain ``rich`` renderable. Nothing
here reads global state or prints; composition is the caller's job, which is
what lets the same widgets serve both the live dashboard and the streaming
renderer.
"""

from __future__ import annotations

from rich import box
from rich.align import Align
from rich.cells import cell_len
from rich.columns import Columns
from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from utils.ui import format as fmt
from utils.ui.theme import BRAND_RAMP, ramp_color

# --------------------------------------------------------------------------- #
# Wordmark
# --------------------------------------------------------------------------- #

# "ANSI Shadow" letterforms for the three-character mark. Only the letters we
# actually need are carried, so the table stays readable.
_MARK = {
    "S": [
        "███████╗",
        "██╔════╝",
        "███████╗",
        "╚════██║",
        "███████║",
        "╚══════╝",
    ],
    "N": [
        "███╗   ██╗",
        "████╗  ██║",
        "██╔██╗ ██║",
        "██║╚██╗██║",
        "██║ ╚████║",
        "╚═╝  ╚═══╝",
    ],
    "I": [
        "██╗",
        "██║",
        "██║",
        "██║",
        "██║",
        "╚═╝",
    ],
}

#: Width at which the full logo lockup fits comfortably.
LOCKUP_WIDTH = 84


def fit(text: Text, width: int, overflow: str = "ellipsis") -> Text:
    """Clip *text* to *width* columns, in place.

    ``rich`` only honours ``no_wrap``/``overflow`` when they are passed to
    ``Console.print``; a ``Text`` nested inside a panel or group is wrapped
    regardless of its own attributes. Anything that must stay exactly one row
    tall — every line of the live cockpit — is therefore clipped explicitly.
    """
    text.truncate(max(1, width), overflow=overflow)
    return text


def gradient_text(value: str, ramp=BRAND_RAMP, colored: bool = True,
                  fallback: str = "brand") -> Text:
    """Paint *value* across a colour ramp, one step per character."""
    if not colored:
        return Text(value, style=fallback)
    text = Text()
    span = max(len(value) - 1, 1)
    for index, char in enumerate(value):
        if char == " ":
            text.append(char)
            continue
        text.append(char, style="bold " + ramp_color(index / span, ramp))
    return text


def gradient_rule(width: int, ramp=BRAND_RAMP, colored: bool = True,
                  char: str = "-") -> Text:
    """A horizontal rule that fades along the brand ramp."""
    width = max(1, width)
    if not colored:
        return Text(char * width, style="rule")
    text = Text()
    # One style per run of characters rather than per character: a 200-column
    # rule would otherwise cost 200 style objects on every repaint.
    steps = min(width, 24)
    per_step = width / steps
    drawn = 0
    for index in range(steps):
        end = round((index + 1) * per_step)
        count = end - drawn
        drawn = end
        if count > 0:
            text.append(char * count, style=ramp_color(index / max(steps - 1, 1), ramp))
    return text


def wordmark(width: int, glyphs, colored: bool = True, version: str = "",
             tagline: str = "") -> "Group | Text":
    """The brand lockup, sized to the terminal.

    Wide terminals get the block "SNI" mark with the rest of the identity set
    beside it; narrow ones get a single tracked-out line; terminals that cannot
    encode box-drawing characters get plain text. All three carry the same
    information, so nothing is lost by dropping a tier.
    """
    if not glyphs.unicode:
        head = Text()
        head.append("SNI-SPOOFING", style="brand")
        if version:
            head.append("  " + version, style="muted")
        return Group(head, Text(tagline, style="accent") if tagline else Text())

    if width >= LOCKUP_WIDTH:
        rows = ["", "", "", "", "", ""]
        for letter in "SNI":
            for index, line in enumerate(_MARK[letter]):
                rows[index] += line
        mark = Text()
        height = len(rows)
        span = max(max(len(row) for row in rows) - 1, 1)
        for row_index, row in enumerate(rows):
            if row_index:
                mark.append("\n")
            if not colored:
                mark.append(row, style="brand")
                continue
            # A diagonal sweep: mostly left-to-right, with enough vertical drift
            # that the mark reads as one lit surface instead of six stripes.
            for col, char in enumerate(row):
                if char == " ":
                    mark.append(char)
                    continue
                t = 0.75 * (col / span) + 0.25 * (row_index / (height - 1))
                mark.append(char, style=ramp_color(t, BRAND_RAMP))

        side = Text()
        side.append("\n")
        side.append_text(gradient_text("S P O O F I N G", colored=colored))
        if version:
            side.append("   " + version, style="muted")
        side.append("\n")
        if tagline:
            side.append(tagline, style="accent")
        side.append("\n")
        side.append(
            "%s decoy ClientHello  %s wrong-seq injection  %s kernel fast path"
            % (glyphs.diamond, glyphs.diamond, glyphs.diamond),
            style="faint",
        )
        lockup = Table.grid(padding=(0, 3))
        lockup.add_column(no_wrap=True)
        lockup.add_column(no_wrap=True)
        lockup.add_row(mark, Align(side, vertical="middle"))
        return Group(lockup)

    head = Text()
    head.append(glyphs.shield + "  ", style="brand.alt")
    head.append_text(gradient_text("S N I · S P O O F I N G", colored=colored))
    if version:
        head.append("   " + version, style="muted")
    body = [head]
    if tagline:
        body.append(Text(tagline, style="accent"))
    return Group(*body)


# --------------------------------------------------------------------------- #
# Charts and meters
# --------------------------------------------------------------------------- #


def sparkline(values, width: int, glyphs, colored: bool = True,
              ramp=("#164E63", "#22D3EE", "#A78BFA"), peak: "float | None" = None) -> Text:
    """A single-row chart of *values*, brightest where the traffic is heaviest.

    The last *width* samples are drawn, scaled against either *peak* or the
    window's own maximum, so a burst never flattens the rest of the chart into
    invisibility.
    """
    width = max(1, width)
    window = list(values)[-width:]
    if len(window) < width:
        window = [0.0] * (width - len(window)) + window

    ceiling = peak if peak else max(window)
    ramp_chars = glyphs.spark
    levels = len(ramp_chars) - 1
    if ceiling <= 0:
        return Text(ramp_chars[0] * width, style="faint")

    text = Text()
    run_style = None
    run = []
    for value in window:
        if value <= 0:
            char, style = ramp_chars[0], "faint"
        else:
            share = value / ceiling
            # Any non-zero sample must be visible, hence the max(1, …).
            char = ramp_chars[max(1, min(levels, int(round(share * levels))))]
            style = ("bold " + ramp_color(share, ramp)) if colored else "value"
        # Consecutive samples usually share a style; batching them keeps a
        # 100-column chart down to a handful of spans per repaint.
        if style != run_style:
            if run:
                text.append("".join(run), style=run_style)
            run, run_style = [], style
        run.append(char)
    if run:
        text.append("".join(run), style=run_style)
    return text


def meter(fraction: float, width: int, glyphs, colored: bool = True,
          style_on: str = "meter.on", style_off: str = "meter.off") -> Text:
    """A horizontal fill bar; *fraction* runs 0.0 → 1.0."""
    width = max(1, width)
    fraction = 0.0 if fraction < 0 else 1.0 if fraction > 1 else fraction
    filled = int(round(fraction * width))
    text = Text()
    text.append(glyphs.meter_on * filled, style=style_on if colored else "value")
    text.append(glyphs.meter_off * (width - filled), style=style_off if colored else "faint")
    return text


# --------------------------------------------------------------------------- #
# Status
# --------------------------------------------------------------------------- #

#: state → (label, pill style, panel border style)
#:
#: The lifecycle states (``boot``/``live``/``down``) describe the process; the
#: verdicts (``ready`` … ``blocked``) describe whether the bypass is actually
#: getting through, which is the question an operator is really asking.
STATES = {
    "boot": ("STARTING", "pill.boot", "accent.dim"),
    "live": ("LIVE", "pill.live", "accent.dim"),
    "ready": ("READY", "pill.boot", "accent.dim"),
    "working": ("WORKING", "pill.live", "accent.dim"),
    "struggling": ("STRUGGLING", "pill.idle", "warn.dim"),
    "blocked": ("BLOCKED", "pill.down", "err.dim"),
    "degraded": ("DEGRADED", "pill.idle", "warn.dim"),
    "down": ("STOPPED", "pill.down", "rule"),
}


def status_pill(state: str, glyphs, colored: bool = True) -> Text:
    label, pill, _border = STATES.get(state, STATES["boot"])
    text = Text()
    if colored:
        text.append(" %s %s " % (glyphs.dot, label), style=pill)
    else:
        text.append("[%s %s]" % (glyphs.dot, label), style="value")
    return text


def state_border(state: str) -> str:
    return STATES.get(state, STATES["boot"])[2]


def kv_grid(rows, label_style: str = "label", value_style: str = "value") -> Table:
    """A right-aligned label / left-aligned value grid, the UI's default form."""
    table = Table.grid(padding=(0, 2))
    table.add_column(justify="right", style=label_style, no_wrap=True)
    table.add_column(style=value_style, overflow="fold")
    for label, value in rows:
        if isinstance(value, str):
            value = Text(value, style=value_style)
        table.add_row(label, value)
    return table


def stat_tile(label: str, value, sub=None, accent: str = "value") -> Table:
    """One KPI: small label, large value, optional sub-line."""
    tile = Table.grid()
    tile.add_column(no_wrap=True)
    tile.add_row(Text(label.upper(), style="label"))
    tile.add_row(value if isinstance(value, Text) else Text(str(value), style=accent))
    tile.add_row(sub if isinstance(sub, Text) else Text(sub or "", style="faint"))
    return tile


def stat_strip(tiles, glyphs, colored: bool = True) -> Columns:
    """A row of KPI tiles separated by hairlines."""
    rendered = []
    for index, tile in enumerate(tiles):
        if index:
            rendered.append(Text("\n".join([glyphs.sep] * 3), style="rule"))
        rendered.append(tile)
    return Columns(rendered, padding=(0, 2), expand=True)


# --------------------------------------------------------------------------- #
# Route diagram
# --------------------------------------------------------------------------- #


def route_flow(cfg: dict, glyphs, colored: bool = True, width: int = 80) -> Group:
    """The path a byte takes, with the spoofing step called out.

    This is the one picture that explains the whole tool, so the decoy is
    *annotated* rather than merely listed: a connector drops out of the spoofing
    hop to the name the DPI will read, underlined, with the consequence spelled
    out beside it. The settings that decide the path are folded into the same
    card instead of repeated in a second one.
    """
    inner = max(24, width - 6)  # panel borders + padding
    over = "ellipsis" if glyphs.unicode else "crop"
    arrow = "  %s  " % glyphs.arrow
    spoof = "%s spoof" % glyphs.shield

    line = Text()
    line.append("client", style="muted")
    line.append(arrow, style="accent.dim")
    line.append(cfg["listen"], style="value")
    line.append(arrow, style="accent.dim")
    line.append(spoof, style="brand")
    line.append(arrow, style="accent.dim")
    line.append(cfg["dest"], style="value")

    caption = "%s the DPI sees  " % glyphs.elbow
    sni = fmt.shorten(cfg["fake_sni"], max(12, inner // 2))
    note = "your real SNI stays hidden"
    # Arrows, the shield and the elbow are East-Asian-Ambiguous: under a CJK
    # locale they occupy two cells each. Aligning on len() would shear the
    # annotation away from the hop it points at, so measure in cells.
    caption_cells = cell_len(caption)
    sni_cells = cell_len(sni)
    # The connector hangs under the spoofing hop, which is what makes the
    # annotation read as pointing *at* that step. When space runs short the
    # explanation goes first and the alignment second, because the alignment is
    # what carries the meaning.
    indent = cell_len("client") + 2 * cell_len(arrow) + cell_len(cfg["listen"])
    if indent + caption_cells + sni_cells + cell_len(note) + 2 > inner:
        note = ""
    if indent + caption_cells + sni_cells > inner:
        indent = 0

    annotation = Text()
    annotation.append(" " * indent + caption, style="rule")
    annotation.append(sni, style="warn")

    underline = Text()
    underline.append(" " * (indent + caption_cells), style="rule")
    underline.append(glyphs.underline * sni_cells, style="warn.dim")
    if note:
        underline.append("  " + note, style="faint")

    meta = Text()
    for index, (label, value) in enumerate((
        ("interface", cfg["interface"]),
        ("method", cfg["method"]),
        ("payload", cfg["data_mode"]),
    )):
        if index:
            meta.append("   %s   " % glyphs.sep, style="rule")
        meta.append(label + " ", style="label")
        meta.append(value, style="value")

    return Group(
        fit(line, inner, over),
        fit(annotation, inner, over),
        fit(underline, inner, over),
        Text(),
        fit(meta, inner, over),
    )


# --------------------------------------------------------------------------- #
# Boot checklist
# --------------------------------------------------------------------------- #

#: step state → (glyph attribute, style)
_STEP_STATES = {
    "pending": ("pending", "faint"),
    "running": ("running", "info"),
    "ok": ("ok", "ok"),
    "warn": ("warn", "warn"),
    "fail": ("fail", "err"),
    "skip": ("debug", "faint"),
}


def checklist_line(label: str, state: str, detail: str = "", glyphs=None) -> Text:
    glyph_name, style = _STEP_STATES.get(state, _STEP_STATES["pending"])
    text = Text()
    text.append("  %s  " % getattr(glyphs, glyph_name), style=style)
    text.append(label.ljust(26), style="value" if state != "pending" else "faint")
    if detail:
        text.append(detail, style="muted" if state in ("ok", "skip") else style)
    return text


# --------------------------------------------------------------------------- #
# Tables
# --------------------------------------------------------------------------- #


def connections_table(tunnels, glyphs, width: int, limit: int = 8) -> Table:
    """The live tunnel list: newest first, byte counters per direction."""
    table = Table(
        box=box.SIMPLE_HEAD if glyphs.unicode else box.ASCII,
        show_edge=False,
        pad_edge=False,
        expand=False,
        header_style="label",
        border_style="rule",
        padding=(0, 2, 0, 0),
    )
    table.add_column("CLIENT", style="value", no_wrap=True, min_width=18)
    table.add_column("DESTINATION", style="muted", no_wrap=True, min_width=18)
    table.add_column("AGE", justify="right", style="muted", no_wrap=True, min_width=4)
    table.add_column(glyphs.up, justify="right", style="spark.up", no_wrap=True,
                     min_width=9)
    table.add_column(glyphs.down, justify="right", style="spark.down", no_wrap=True,
                     min_width=9)

    # Exactly *limit* body rows, always. This table lives inside a region pinned
    # to the bottom of the window with no alternate screen, so a height that
    # tracked the tunnel count would resize the pinned region on every connect
    # and disconnect — the surest way to strand a half-erased footer on conhost.
    overflow_row = len(tunnels) > limit
    shown = tunnels[:limit - 1] if overflow_row else tunnels[:limit]
    for tunnel in shown:
        table.add_row(
            fmt.shorten(fmt.endpoint(tunnel.client), max(9, width // 4)),
            fmt.shorten(fmt.endpoint(tunnel.dest), max(9, width // 4)),
            fmt.age_human(tunnel.age),
            fmt.bytes_human(tunnel.sent),
            fmt.bytes_human(tunnel.received),
        )
    if overflow_row:
        table.add_row(
            Text("+%d more" % (len(tunnels) - len(shown)), style="faint"),
            "", "", "", "",
        )
    elif not shown:
        table.add_row(Text("no tunnels yet", style="faint"), "", "", "", "")
    for _ in range(limit - len(table.rows)):
        table.add_row("", "", "", "", "")
    return table


def framed(renderable, title="", subtitle="", glyphs=None,
           border: str = "rule", padding=(1, 2)) -> Panel:
    """The UI's single panel style, so every card matches.

    *subtitle* may be a ``Text`` as well as a string — the live cockpit passes a
    sparkline through it.
    """
    if isinstance(subtitle, str):
        subtitle = ("[faint]%s[/]" % subtitle) if subtitle else None
    return Panel(
        renderable,
        title=("[label]%s[/]" % title) if title else None,
        subtitle=subtitle,
        title_align="left",
        subtitle_align="right",
        box=glyphs.box() if glyphs is not None else box.ROUNDED,
        border_style=border,
        padding=padding,
    )
