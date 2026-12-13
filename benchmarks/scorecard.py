"""Draws the benchmark scorecard: six headline numbers, vulngo against the
specialist tool for each job, read from the score files.

usage: python scorecard.py RESULTS_DIR OUT_DIR
Writes OUT_DIR/scorecard-light.svg and OUT_DIR/scorecard-dark.svg.
"""
import glob
import json
import os
import re
import sys
from html import escape

THEMES = {
    "light": {"surface": "#ffffff", "tile": "#f6f8fa", "border": "#e3e6ea", "text": "#191919", "muted": "#5c5c5c",
              "mark": "#257de0", "good": "#006c10", "good_bg": "#e3f4e5", "same": "#4d4d4d", "same_bg": "#ececec"},
    "dark": {"surface": "#191919", "tile": "#222222", "border": "#333333", "text": "#efefef", "muted": "#a3a3a3",
             "mark": "#338ced", "good": "#6fdc7f", "good_bg": "#163a1d", "same": "#c4c4c4", "same_bg": "#333333"},
}
FONT = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"
HERE = os.path.dirname(os.path.abspath(__file__))


def fraction(text):
    found, total = text.split("/")
    return int(found), int(total)


def times(path):
    out = {}
    for line in open(path, encoding="utf-8"):
        name, _, value = line.strip().rpartition(" ")
        if name:
            out[name] = float(value)
    return out


def times_x(a, b):
    """How many times larger a is than b, as people say it: 2.4×, 3×, 40×."""
    r = a / b
    return f"{r:.0f}×" if r >= 10 or abs(r - round(r)) < 0.05 else f"{r:.1f}×"


def load_tiles(results):
    def read(path):
        raw = open(os.path.join(results, path), "rb").read()
        try:
            return json.loads(raw.decode("utf-8"))
        except UnicodeDecodeError:
            return json.loads(raw.decode("cp1252", errors="replace"))

    tiles = []

    wide = os.path.exists(os.path.join(results, "code/score-juice-wide.json"))
    code = read("code/score-juice-wide.json" if wide else "code/score-juice.json")
    v, total = fraction(code["vulngo"]["challenges_found"])
    s, _ = fraction(code["semgrep"]["challenges_found"])
    tiles.append(("Code vulnerabilities found", f"OWASP Juice Shop, {total} marked by its authors",
                  f"{v} / {total}", f"Semgrep{' (5 rule packs)' if wide else ''}: {s} / {total}", times_x(v, s) + " more", True))

    leaky = read("secrets/score-leaky.json")
    blind = json.load(open(os.path.join(HERE, "leaky-repo-blind.json"), encoding="utf-8"))
    v, total = fraction(leaky["vulngo"]["files"])
    g, _ = fraction(leaky["gitleaks"]["files"])
    bv, bg = fraction(blind["vulngo"]["files"])[0], fraction(blind["gitleaks"]["files"])[0]
    tiles.append(("Leaked credential files found", f"Leaky Repo, independent set (first blind run: {bv} vs {bg})",
                  f"{v} / {total}", f"gitleaks: {g} / {total}", times_x(v, g) + " more", True))

    umami = [f for f in read("code/vulngo-umami.json")["findings"] if not f["rule_id"].endswith(".summary")]
    semgrep_umami = read("code/semgrep-umami-wide.json" if wide else "code/semgrep-umami.json")["results"]
    tiles.append(("Alerts on a clean, well-kept app", f"Umami codebase; vulngo's {len(umami)} are real issues",
                  str(len(umami)), f"Semgrep{' (5 rule packs)' if wide else ''}: {len(semgrep_umami)}",
                  times_x(len(semgrep_umami), max(len(umami), 1)) + " fewer", True))

    t = times(os.path.join(results, "times.txt"))
    tools = ["gitleaks-juice-shop", "osv-juice-shop", "trivy-deps-juice-shop", "semgrep-juice",
             "trivy-config-juice-shop", "lighthouse-1", "zap-baseline"]
    specialists = sum(t[k] for k in tools)
    tiles.append(("Full launch check", "site and code of Juice Shop, one command",
                  f"{t['vulngo-full']:.0f} s", f"the six specialist tools: {specialists:.0f} s",
                  times_x(specialists, t["vulngo-full"]) + " faster", True))

    site = read("web/vulngo-site.json")
    summary = next(f["evidence"] for f in site["findings"] if f["rule_id"] == "vitals.summary")
    lcp = float(re.search(r"^/: LCP ([\d.]+) s", summary).group(1))
    lh = sorted(json.load(open(p, encoding="utf-8"))["audits"]["largest-contentful-paint"]["numericValue"] / 1000
                for p in glob.glob(os.path.join(results, "web/lighthouse-*.json")) if not p.endswith("-bp.json"))
    tiles.append(("Phone page speed (LCP)", "Juice Shop home page, with the same breakdown",
                  f"{lcp:.1f} s", f"Lighthouse: {lh[0]:.1f}–{lh[-1]:.1f} s", "same result", False))

    deps = read("deps/score-juice-shop.json")
    tiles.append(("Vulnerable packages found", "Juice Shop, 1,679 packages",
                  str(deps["vulngo"]["packages"]), f"osv-scanner: {deps['osv-scanner']['packages']} · Trivy: {deps['trivy']['packages']}",
                  "same as osv-scanner" if deps["vulngo"]["packages"] == deps["osv-scanner"]["packages"] else "", False))
    return tiles


def svg(tiles, theme):
    c = THEMES[theme]
    width, margin, gap = 760, 24, 14
    cols, tile_h = 2, 128
    tile_w = (width - 2 * margin - gap) / cols
    top = 92
    rows = (len(tiles) + cols - 1) // cols
    height = top + rows * tile_h + (rows - 1) * gap + 44
    desc = "; ".join(f"{label}: vulngo {value}, {vs}" for label, _, value, vs, _, _ in tiles)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-labelledby="t d" font-family="{FONT}">',
        '<title id="t">vulngo against the specialist tools</title>',
        f'<desc id="d">{escape(desc)}</desc>',
        f'<rect width="{width}" height="{height}" rx="10" fill="{c["surface"]}"/>',
        f'<text x="{margin}" y="40" font-size="21" font-weight="700" fill="{c["text"]}">vulngo against the specialist tools</text>',
        f'<text x="{margin}" y="64" font-size="13.5" fill="{c["muted"]}">One install, one command. Same machine, same targets, December 2026.</text>',
    ]
    for i, (label, sub, value, vs, badge, good) in enumerate(tiles):
        x = margin + (i % cols) * (tile_w + gap)
        y = top + (i // cols) * (tile_h + gap)
        out.append(f'<rect x="{x:.1f}" y="{y}" width="{tile_w:.1f}" height="{tile_h}" rx="10" fill="{c["tile"]}" stroke="{c["border"]}"/>')
        out.append(f'<text x="{x + 16:.1f}" y="{y + 27}" font-size="14" font-weight="600" fill="{c["text"]}">{escape(label)}</text>')
        out.append(f'<text x="{x + 16:.1f}" y="{y + 45}" font-size="11.5" fill="{c["muted"]}">{escape(sub)}</text>')
        # the value is vulngo's: a blue mark and the name carry that
        out.append(f'<rect x="{x + 16:.1f}" y="{y + 64}" width="4" height="30" rx="2" fill="{c["mark"]}"/>')
        out.append(f'<text x="{x + 28:.1f}" y="{y + 92}" font-size="34" font-weight="650" fill="{c["text"]}">{escape(value)}'
                   f'<tspan font-size="13" font-weight="600" fill="{c["muted"]}" dx="8">vulngo</tspan></text>')
        out.append(f'<text x="{x + 16:.1f}" y="{y + 115}" font-size="12.5" fill="{c["muted"]}">{escape(vs)}</text>')
        if badge:
            fg, bg = (c["good"], c["good_bg"]) if good else (c["same"], c["same_bg"])
            text = ("✓ " if good else "= ") + badge
            w = 22 + len(text) * 7.6  # 12.5px bold: about 7.6 px a character
            bx = x + tile_w - 16 - w
            out.append(f'<rect x="{bx:.1f}" y="{y + 68}" width="{w:.1f}" height="24" rx="12" fill="{bg}"/>')
            out.append(f'<text x="{bx + w / 2:.1f}" y="{y + 84.5}" font-size="12.5" font-weight="700" fill="{fg}" text-anchor="middle">{escape(text)}</text>')
    out.append(f'<text x="{margin}" y="{height - 18}" font-size="12" fill="{c["muted"]}">Every number, the method and where the other tools are better: benchmarks/README.md</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main():
    tiles = load_tiles(sys.argv[1])
    os.makedirs(sys.argv[2], exist_ok=True)
    for theme in THEMES:
        with open(os.path.join(sys.argv[2], f"scorecard-{theme}.svg"), "w", encoding="utf-8", newline="\n") as f:
            f.write(svg(tiles, theme))


if __name__ == "__main__":
    main()
