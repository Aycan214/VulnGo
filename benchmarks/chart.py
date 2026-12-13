"""Draws the benchmark chart for the README from the score files.

usage: python chart.py RESULTS_DIR OUT_DIR
Writes OUT_DIR/benchmark-light.svg and OUT_DIR/benchmark-dark.svg: for each
benchmark with a ground truth, the share of known issues vulngo found next to
the specialist tool's. The README shows the one matching the reader's theme.
"""
import json
import os
import sys
from html import escape

THEMES = {
    "light": {"surface": "#ffffff", "text": "#191919", "muted": "#666666", "grid": "#e6e6e6",
              "vulngo": "#257de0", "other": "#f47230"},
    "dark": {"surface": "#191919", "text": "#efefef", "muted": "#9c9c9c", "grid": "#333333",
             "vulngo": "#338ced", "other": "#e76624"},
}
FONT = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif"


def fraction(text):
    found, total = text.split("/")
    return int(found), int(total)


def load_rows(results):
    def read(path):
        return json.load(open(os.path.join(results, path), encoding="utf-8"))

    # Semgrep with its wider rule packs, its best free setup, when it ran
    wide = os.path.join(results, "code/score-juice-wide.json")
    code = read("code/score-juice-wide.json") if os.path.exists(wide) else read("code/score-juice.json")
    semgrep_label = "Semgrep (5 rule packs)" if os.path.exists(wide) else "Semgrep (p/default rules)"
    secrets = read("secrets/score.json")
    leaky = read("secrets/score-leaky.json")
    # the first, blind run on Leaky Repo, kept as a record next to this script
    blind = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "leaky-repo-blind.json"), encoding="utf-8"))
    deps = read("deps/score-juice-shop.json")
    overlap = deps["overlap"]
    union = deps["vulngo"]["packages"] + len(overlap["osv-scanner, not vulngo"]) + len(
        [p for p in overlap["trivy, not vulngo"] if p not in overlap["osv-scanner, not vulngo"]])
    return [
        ("OWASP Juice Shop: 22 vulnerabilities its authors marked in the code", semgrep_label,
         fraction(code["vulngo"]["challenges_found"]), fraction(code["semgrep"]["challenges_found"])),
        ("Leaky Repo, an independent set: 42 files with real credentials"
         + f" (vulngo's first, blind run: {fraction(blind['vulngo']['files'])[0]})", "gitleaks",
         fraction(leaky["vulngo"]["files"]), fraction(leaky["gitleaks"]["files"])),
        ("Planted secrets, our own test set: 21 real-format keys, 9 look-alike decoys", "gitleaks",
         fraction(secrets["vulngo"]["recall"]), fraction(secrets["gitleaks"]["recall"])),
        (f"OWASP Juice Shop: vulnerable npm packages any tool found ({union})", "osv-scanner",
         (deps["vulngo"]["packages"], union), (deps["osv-scanner"]["packages"], union)),
    ]


def bar(x, y, w, h, color):
    """A bar growing right from x: square at the baseline, 4px rounded end."""
    r = min(4, w / 2, h / 2)
    if w <= 0:
        return ""
    return (f'<path d="M{x:.1f},{y:.1f} h{w - r:.1f} a{r},{r} 0 0 1 {r},{r} v{h - 2 * r:.1f} '
            f'a{r},{r} 0 0 1 -{r},{r} h-{w - r:.1f} z" fill="{color}"/>')


def svg(rows, theme):
    c = THEMES[theme]
    width, left, right = 760, 24, 140
    plot = width - left - right
    bar_h, gap, row_gap = 18, 2, 30
    top = 96
    row_h = 22 + 2 * bar_h + gap + row_gap
    height = top + len(rows) * row_h + 20
    desc = "; ".join(f"{label}: vulngo {v[0]}/{v[1]}, {tool} {o[0]}/{o[1]}" for label, tool, v, o in rows)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
        f'role="img" aria-labelledby="t d" font-family="{FONT}">',
        f'<title id="t">Share of known issues found: vulngo and the specialist tool</title>',
        f'<desc id="d">{escape(desc)}</desc>',
        f'<rect width="{width}" height="{height}" rx="8" fill="{c["surface"]}"/>',
        f'<text x="{left}" y="34" font-size="17" font-weight="600" fill="{c["text"]}">Known issues found: vulngo next to the specialist tool</text>',
        f'<text x="{left}" y="56" font-size="13" fill="{c["muted"]}">Same machine, same targets, December 2026. Higher is better. Method and every number: benchmarks/README.md</text>',
    ]
    # legend
    lx = left
    for name, color in (("vulngo", c["vulngo"]), ("Specialist tool (named in each row)", c["other"])):
        out.append(f'<rect x="{lx}" y="68" width="12" height="12" rx="2" fill="{color}"/>')
        out.append(f'<text x="{lx + 18}" y="78.5" font-size="12.5" fill="{c["text"]}">{escape(name)}</text>')
        lx += 18 + len(name) * 7 + 22
    # recessive grid: 0, 50, 100 %
    grid_top, grid_bottom = top - 4, top + len(rows) * row_h - row_gap + 4
    for pct in (0, 50, 100):
        gx = left + plot * pct / 100
        out.append(f'<line x1="{gx:.1f}" y1="{grid_top}" x2="{gx:.1f}" y2="{grid_bottom}" stroke="{c["grid"]}" stroke-width="1"/>')
        out.append(f'<text x="{gx:.1f}" y="{grid_bottom + 15}" font-size="11" fill="{c["muted"]}" text-anchor="middle">{pct}%</text>')
    y = top
    for label, tool, v, o in rows:
        out.append(f'<text x="{left}" y="{y + 12}" font-size="13" font-weight="600" fill="{c["text"]}">{escape(label)}</text>')
        by = y + 22
        for (found, total), color, name in ((v, c["vulngo"], "vulngo"), (o, c["other"], tool)):
            w = plot * found / total
            out.append(bar(left, by, w, bar_h, color))
            out.append(f'<text x="{left + w + 6:.1f}" y="{by + 13.5}" font-size="12.5" fill="{c["text"]}">'
                       f'{found}/{total} <tspan fill="{c["muted"]}">{escape(name)}</tspan></text>')
            by += bar_h + gap
        y += row_h
    out.append("</svg>")
    return "\n".join(out) + "\n"


def main():
    rows = load_rows(sys.argv[1])
    os.makedirs(sys.argv[2], exist_ok=True)
    for theme in THEMES:
        with open(os.path.join(sys.argv[2], f"benchmark-{theme}.svg"), "w", encoding="utf-8", newline="\n") as f:
            f.write(svg(rows, theme))


if __name__ == "__main__":
    main()
