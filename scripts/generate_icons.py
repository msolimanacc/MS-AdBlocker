#!/usr/bin/env python3
"""Generate crisp anti-aliased AdGuard-style shield PNG icons for MS-AdBlocker."""

from __future__ import annotations

from pathlib import Path
from PIL import Image, ImageDraw

SIZES = (16, 32, 48, 128)
ACTIVE_COLOR = (103, 178, 121, 255)   # AdGuard Emerald #67B279
ACTIVE_HIGHLIGHT = (128, 198, 145, 255)
PAUSED_COLOR = (142, 149, 158, 255)   # Slate Grey #8E959E
PAUSED_HIGHLIGHT = (165, 172, 180, 255)
CHECK_COLOR = (255, 255, 255, 255)


def _shield_polygon(scale_size: int, inset: float = 0.0) -> list[tuple[float, float]]:
    """Return shield vertices normalized to scale_size."""
    s = float(scale_size)
    p = inset * s
    top = 0.08 * s + p
    shoulder = 0.21 * s + p * 0.5
    mid = 0.52 * s
    bottom = 0.93 * s - p
    left = 0.14 * s + p
    right = 0.86 * s - p
    cx = 0.50 * s

    return [
        (cx, top),
        (right, shoulder),
        (right - 0.02 * s, mid),
        (0.75 * s - p * 0.4, 0.75 * s - p * 0.3),
        (cx, bottom),
        (0.25 * s + p * 0.4, 0.75 * s - p * 0.3),
        (left + 0.02 * s, mid),
        (left, shoulder),
    ]


def _draw_shield(size: int, active: bool) -> Image.Image:
    """Render an oversampled shield icon and downsample for crisp edges."""
    factor = 4
    big = size * factor
    img = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    main_fill = ACTIVE_COLOR if active else PAUSED_COLOR
    hi_fill = ACTIVE_HIGHLIGHT if active else PAUSED_HIGHLIGHT

    outer = _shield_polygon(big, inset=0.0)
    draw.polygon(outer, fill=main_fill)

    # Subtle left-half highlight facet matching AdGuard's shield geometry
    cx = big * 0.50
    left_facet = [pt for pt in outer if pt[0] <= cx + 0.5]
    if len(left_facet) >= 3:
        draw.polygon(left_facet, fill=hi_fill)

    # Crisp inner white glyph: checkmark when active, pause bars when paused
    stroke = max(factor, int(round(big * (0.105 if size <= 32 else 0.095))))
    if active:
        p1 = (big * 0.32, big * 0.50)
        p2 = (big * 0.45, big * 0.64)
        p3 = (big * 0.70, big * 0.37)
        draw.line([p1, p2, p3], fill=CHECK_COLOR, width=stroke, joint="curve")
        # Round end-caps for small-size sharpness
        r = stroke / 2.0
        for px, py in (p1, p2, p3):
            draw.ellipse((px - r, py - r, px + r, py + r), fill=CHECK_COLOR)
    else:
        bar_w = max(factor, int(round(big * 0.095)))
        bar_h = big * 0.30
        top_y = big * 0.34
        left_x = big * 0.365
        right_x = big * 0.635
        radius = bar_w // 2
        draw.rounded_rectangle(
            (left_x - bar_w / 2, top_y, left_x + bar_w / 2, top_y + bar_h),
            radius=radius,
            fill=CHECK_COLOR,
        )
        draw.rounded_rectangle(
            (right_x - bar_w / 2, top_y, right_x + bar_w / 2, top_y + bar_h),
            radius=radius,
            fill=CHECK_COLOR,
        )

    return img.resize((size, size), Image.Resampling.LANCZOS)


def generate_all_icons(out_dir: Path) -> list[Path]:
    """Generate active and paused PNG icons at 16, 32, 48, and 128 px."""
    out_dir.mkdir(parents=True, exist_ok=True)
    created: list[Path] = []
    for size in SIZES:
        active_path = out_dir / f"icon-{size}.png"
        _draw_shield(size, active=True).save(active_path, format="PNG")
        created.append(active_path)

        paused_path = out_dir / f"icon-paused-{size}.png"
        _draw_shield(size, active=False).save(paused_path, format="PNG")
        created.append(paused_path)
    return created


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    out_dir = root / "src" / "icons"
    created = generate_all_icons(out_dir)
    for path in created:
        with Image.open(path) as im:
            print(f"Generated {path.relative_to(root)} ({im.size[0]}x{im.size[1]})")


if __name__ == "__main__":
    main()
