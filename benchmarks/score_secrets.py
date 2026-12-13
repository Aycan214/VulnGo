"""Scores vulngo and gitleaks on the secrets corpus against its ground truth.

usage: python score_secrets.py truth.json vulngo.json gitleaks.json
A planted secret counts as found when a finding names its file within one
line, or names the file without a line (a file-level finding such as "this
.env is committed"); a history-only secret: its file, any line. A decoy reported the same
way is a false positive; findings on no planted line are "other".
"""
import json
import sys


def vulngo_hits(path):
    rep = json.load(open(path, encoding="utf-8"))
    return [(f["url"], f.get("line") or 0, f["rule_id"]) for f in rep["findings"] if not f["rule_id"].endswith(".summary")]


def gitleaks_hits(path):
    return [(f["File"].replace("\\", "/"), f["StartLine"], f["RuleID"]) for f in json.load(open(path, encoding="utf-8"))]


def score(truth, hits):
    found, missed, decoys_hit, used = [], [], [], set()
    for it in truth:
        match = [i for i, (f, line, _) in enumerate(hits)
                 if f == it["file"] and (it.get("history") or line == 0 or abs(line - it["line"]) <= 1)]
        used.update(match)
        if it["decoy"]:
            if match:
                decoys_hit.append(it["id"])
        elif match:
            found.append(it["id"])
        else:
            missed.append(it["id"])
    other = [hits[i] for i in range(len(hits)) if i not in used]
    return {"found": found, "missed": missed, "decoys_flagged": decoys_hit, "other_findings": other}


def main():
    truth = json.load(open(sys.argv[1], encoding="utf-8"))
    planted = sum(1 for t in truth if not t["decoy"])
    decoys = len(truth) - planted
    out = {}
    for name, loader, path in (("vulngo", vulngo_hits, sys.argv[2]), ("gitleaks", gitleaks_hits, sys.argv[3])):
        s = score(truth, loader(path))
        s["recall"] = f"{len(s['found'])}/{planted}"
        s["decoys"] = f"{len(s['decoys_flagged'])}/{decoys}"
        out[name] = s
    json.dump(out, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
