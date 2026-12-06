"""Programmatic logo generation (flat vector, no external dependencies).

Produces the project logo as SVG so it stays crisp at any size and can be
embedded directly in the HTML report:

    python3 -m wmscore.logo            # writes logo/*.svg
    python3 -m wmscore.logo --print    # dump the square logo to stdout

Design: magnifying glass over a wireframe globe, shield behind the lens, a
">_" terminal cursor inside the lens. Neon green (#00FF9C) + cyan (#00D4FF)
on dark navy. No third-party trademarks are used.
"""

import os
import sys

GREEN = "#00FF9C"
CYAN = "#00D4FF"
NAVY = "#0A1220"
NAVY_LIGHT = "#122238"

FONT = "'DejaVu Sans','Segoe UI',Arial,Helvetica,sans-serif"
MONO = "'DejaVu Sans Mono','Courier New',monospace"


def _defs(uid: str) -> str:
    return f"""
  <defs>
    <linearGradient id="ring{uid}" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="{GREEN}"/>
      <stop offset="100%" stop-color="{CYAN}"/>
    </linearGradient>
    <linearGradient id="shield{uid}" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="{CYAN}" stop-opacity="0.28"/>
      <stop offset="100%" stop-color="{GREEN}" stop-opacity="0.10"/>
    </linearGradient>
    <radialGradient id="glow{uid}" cx="50%" cy="50%" r="50%">
      <stop offset="60%" stop-color="{GREEN}" stop-opacity="0.14"/>
      <stop offset="100%" stop-color="{GREEN}" stop-opacity="0"/>
    </radialGradient>
    <filter id="soft{uid}" x="-30%" y="-30%" width="160%" height="160%">
      <feGaussianBlur stdDeviation="10"/>
    </filter>
  </defs>"""


def _mark(cx: float, cy: float, scale: float, uid: str = "") -> str:
    """The icon group centred on (cx, cy). scale=1 fits a 512px box."""
    s = scale
    g = []
    # soft neon glow behind the lens
    g.append(f'<circle cx="{cx}" cy="{cy}" r="{230 * s}" fill="url(#glow{uid})"/>')
    # globe (wireframe)
    r = 168 * s
    g.append(f'<g fill="none" stroke="{CYAN}" stroke-opacity="0.55" stroke-width="{5 * s}">')
    g.append(f'<circle cx="{cx}" cy="{cy}" r="{r}"/>')
    g.append(f'<ellipse cx="{cx}" cy="{cy}" rx="{64 * s}" ry="{r}"/>')
    g.append(f'<ellipse cx="{cx}" cy="{cy}" rx="{125 * s}" ry="{r}"/>')
    g.append(f'<line x1="{cx - r}" y1="{cy}" x2="{cx + r}" y2="{cy}"/>')
    g.append(f'<path d="M {cx - 152 * s} {cy - 88 * s} Q {cx} {cy - 32 * s} {cx + 152 * s} {cy - 88 * s}"/>')
    g.append(f'<path d="M {cx - 152 * s} {cy + 88 * s} Q {cx} {cy + 32 * s} {cx + 152 * s} {cy + 88 * s}"/>')
    g.append("</g>")
    # shield behind the lens
    g.append(
        f'<path d="M {cx - 108 * s} {cy - 92 * s} '
        f'L {cx + 108 * s} {cy - 92 * s} '
        f'L {cx + 108 * s} {cy + 24 * s} '
        f'Q {cx + 108 * s} {cy + 118 * s} {cx} {cy + 168 * s} '
        f'Q {cx - 108 * s} {cy + 118 * s} {cx - 108 * s} {cy + 24 * s} Z" '
        f'fill="url(#shield{uid})" stroke="{GREEN}" stroke-width="{7 * s}" '
        f'stroke-linejoin="round" stroke-opacity="0.95"/>'
    )
    # handle
    g.append(
        f'<line x1="{cx + 150 * s}" y1="{cy + 150 * s}" x2="{cx + 268 * s}" y2="{cy + 268 * s}" '
        f'stroke="url(#ring{uid})" stroke-width="{62 * s}" stroke-linecap="round"/>'
    )
    # lens rim
    g.append(
        f'<circle cx="{cx}" cy="{cy}" r="{222 * s}" fill="none" '
        f'stroke="url(#ring{uid})" stroke-width="{34 * s}"/>'
    )
    # terminal cursor ">_" inside the lens
    g.append(
        f'<polyline points="{cx - 92 * s},{cy - 62 * s} {cx - 18 * s},{cy - 6 * s} '
        f'{cx - 92 * s},{cy + 50 * s}" fill="none" stroke="{GREEN}" '
        f'stroke-width="{22 * s}" stroke-linecap="round" stroke-linejoin="round"/>'
    )
    g.append(
        f'<rect x="{cx - 2 * s}" y="{cy + 26 * s}" width="{96 * s}" height="{20 * s}" '
        f'rx="{10 * s}" fill="{GREEN}"/>'
    )
    return "\n  ".join(g)


def logo_svg(width: int = 1024, height: int = 1024, with_text: bool = True,
             with_background: bool = True, transparent: bool = False) -> str:
    """Return a complete standalone SVG document."""
    uid = f"{width}{int(with_text)}"
    bg = ""
    if with_background and not transparent:
        bg = (f'<rect width="1024" height="1024" rx="196" fill="{NAVY}"/>'
              f'<rect x="8" y="8" width="1008" height="1008" rx="190" fill="none" '
              f'stroke="{CYAN}" stroke-opacity="0.18" stroke-width="3"/>')
    if with_text:
        mark = _mark(430, 400, 0.86, uid)
        text = f"""
  <text x="512" y="806" text-anchor="middle" font-family="{FONT}" font-size="86"
        font-weight="800" letter-spacing="2" fill="#EAF6FF">WEB MISCONFIG</text>
  <text x="512" y="900" text-anchor="middle" font-family="{FONT}" font-size="86"
        font-weight="800" letter-spacing="14" fill="{GREEN}">SCANNER</text>
  <text x="512" y="962" text-anchor="middle" font-family="{MONO}" font-size="34"
        fill="{CYAN}" letter-spacing="1">by mrdineshpathro</text>"""
    else:
        mark = _mark(452, 452, 1.0, uid)
        text = ""
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024"
     width="{width}" height="{height}" role="img"
     aria-label="Web Misconfiguration Scanner logo by mrdineshpathro">{_defs(uid)}
  {bg}
  {mark}{text}
</svg>
"""


def square_icon_svg(size: int = 1024) -> str:
    """Icon-only, transparent background, for the HTML report header."""
    return logo_svg(size, size, with_text=False, transparent=True)


def write_assets(outdir: str = "logo") -> list:
    os.makedirs(outdir, exist_ok=True)
    assets = {
        "logo.svg": logo_svg(1024, 1024),
        "logo-4k.svg": logo_svg(4096, 4096),
        "logo-icon.svg": square_icon_svg(1024),
        "logo-transparent.svg": logo_svg(1024, 1024, transparent=True),
        "logo-mono.svg": logo_svg(1024, 1024, with_text=False, transparent=True),
    }
    written = []
    for name, content in assets.items():
        path = os.path.join(outdir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        written.append(path)
    return written


if __name__ == "__main__":
    if "--print" in sys.argv:
        sys.stdout.write(logo_svg(512, 512))
    else:
        for p in write_assets():
            print(f"wrote {p}")
