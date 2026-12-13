"""Scores code analysis against Juice Shop's own vulnerability markers.

usage: python score_sast.py truth.txt vulngo.json semgrep.json
truth.txt has "file:line challengeKey" for each line Juice Shop marks with
"vuln-code-snippet vuln-line". A challenge counts as found when a finding
names one of its marked lines (within 3 lines) in the same file.
"""
import json
import sys
from collections import defaultdict


def load_truth(path):
    truth = defaultdict(list)
    for row in open(path, encoding="utf-8"):
        loc, key = row.split()
        f, line = loc.rstrip(":").rsplit(":", 1)
        truth[key].append((f, int(line)))
    return truth


def vulngo(path):
    return [(f["url"], f.get("line") or 0) for f in json.load(open(path, encoding="utf-8"))["findings"]
            if not f["rule_id"].endswith(".summary")]


def semgrep(path):
    # Semgrep on Windows writes the system code page unless PYTHONUTF8=1.
    raw = open(path, "rb").read()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("cp1252", errors="replace")
    return [(r["path"].replace("\\", "/").lstrip("./"), r["start"]["line"]) for r in json.loads(text)["results"]]


def main():
    truth = load_truth(sys.argv[1])
    out = {}
    for name, loader, path in (("vulngo", vulngo, sys.argv[2]), ("semgrep", semgrep, sys.argv[3])):
        hits = loader(path)
        found = sorted(k for k, locs in truth.items()
                       if any(f == tf and abs(line - tl) <= 3 for f, line in hits for tf, tl in locs))
        marked = {(f, l) for locs in truth.values() for f, l in locs}
        on_marked = sum(1 for f, line in hits if any(f == tf and abs(line - tl) <= 3 for tf, tl in marked))
        out[name] = {"challenges_found": f"{len(found)}/{len(truth)}", "found": found,
                     "findings_total": len(hits), "findings_on_marked_lines": on_marked}
    json.dump(out, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
