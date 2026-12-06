# Web Misconfiguration Scanner — logo assets

Modern flat-vector cyber identity for **WEB MISCONFIGURATION SCANNER** by
**mrdineshpathro**. No official Kali Linux logo, mark or trademark is used.

![Logo](logo.svg)

## Palette

| Role | Hex | Use |
|---|---|---|
| Neon green | `#00FF9C` | primary accent, "SCANNER" wordmark, shield, cursor |
| Cyan | `#00D4FF` | secondary accent, globe wireframe, "by mrdineshpathro" |
| Dark navy | `#0A1220` | background |
| Surface navy | `#122238` | panels inside the HTML report |
| Near white | `#EAF6FF` | main wordmark text |

## Symbol

Magnifying glass (audit) over a wireframe globe (the web), a shield outline
behind the lens (defence) and a terminal prompt `>_` inside the lens (the
scanner CLI). Readable down to 32 px because everything is a thick stroke
on a solid background.

## Files

| File | Size | Background | Purpose |
|---|---|---|---|
| `logo-4k.png` | 1254² | navy | **main deliverable**, raster, full lockup with wordmark |
| `logo-4k.svg` | 4096² | navy | vector master, infinite scale |
| `logo.svg` | 1024² | navy | README / docs |
| `logo-transparent.svg` | 1024² | transparent | overlay on any background |
| `logo-icon-4k.png` | 1254² | navy | square social avatar / app icon (mark only) |
| `logo-icon.svg` | 1024² | transparent | favicon / report header (mark only) |
| `logo-mono.svg` | 1024² | transparent | single-colour / stencil use |

The two SVGs and the icon are generated deterministically, so they can be
regenerated at any size:

```bash
python3 -m wmscore.logo          # rewrites logo/*.svg
python3 -m wmscore.logo --print  # dump the square logo to stdout
make logo                        # same thing through the Makefile
```

`logo-icon.svg` is embedded directly into every HTML report, so reports work
offline with no external assets.

## Usage rules

* Keep clear space of at least the height of the letter **W** around the mark.
* Never stretch, recolour outside the palette, or place the neon green on a
  light background (contrast drops below WCAG AA).
* Minimum sizes: mark 24 px, lockup 320 px wide.
* If you fork the tool, keep the "by mrdineshpathro" line or replace it with
  your own credit — do not imply endorsement.
