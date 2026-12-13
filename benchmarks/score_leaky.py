"""Scores secret scanners on Leaky Repo (github.com/Plazmaz/leaky-repo).

usage: python score_leaky.py leaky-repo/.leaky-meta/secrets.csv vulngo.json gitleaks.json
Leaky Repo's secrets.csv gives, for each file, the number of lines that are
a risk (a credential) and the number that are only informative (a host or a
user name). Two scores:
  files: files with at least one risk line that the tool reports at all;
  lines: risk lines found, counting at most one finding per risk line in a
         file (vulngo reports a committed .env or key file as one finding,
         so it is undercounted here).
Findings in .leaky-meta (the repository's own tooling) are left out; findings
in files without risk lines are listed as extra.
"""
import csv
import json
import sys
from collections import Counter


def load_truth(path):
    rows = [line for line in open(path, encoding="utf-8") if line.strip() and not line.startswith("#")]
    return {name: (int(risk), int(info)) for name, risk, info in csv.reader(rows)}


def vulngo(path):
    return Counter(f["url"] for f in json.load(open(path, encoding="utf-8"))["findings"]
                   if not f["rule_id"].endswith(".summary"))


def gitleaks(path):
    return Counter(r["File"].replace("\\", "/") for r in json.load(open(path, encoding="utf-8")))


def main():
    truth = load_truth(sys.argv[1])
    risk_files = {f for f, (risk, _) in truth.items() if risk}
    total_risk = sum(risk for risk, _ in truth.values())
    out = {}
    for name, loader, path in (("vulngo", vulngo, sys.argv[2]), ("gitleaks", gitleaks, sys.argv[3])):
        hits = Counter({f: n for f, n in loader(path).items() if not f.startswith(".leaky-meta/")})
        caught = sorted(f for f in risk_files if hits[f])
        out[name] = {
            "files": f"{len(caught)}/{len(risk_files)}",
            "lines": f"{sum(min(hits[f], truth[f][0]) for f in risk_files)}/{total_risk}",
            "missed_files": sorted(risk_files - set(caught)),
            "extra": {f: n for f, n in hits.items() if f not in risk_files},
            "findings": sum(hits.values()),
        }
    both = set(out["vulngo"]["missed_files"]) & set(out["gitleaks"]["missed_files"])
    out["either"] = f"{len(risk_files) - len(both)}/{len(risk_files)}"
    json.dump(out, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
