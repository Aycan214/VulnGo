"""Compares vulnerable packages found by vulngo, osv-scanner and Trivy.

usage: python score_deps.py vulngo.json osv.json trivy.json
Prints, per tool, the vulnerable packages (name@version) and how many
advisories, then the overlap between the tools.
"""
import json
import re
import sys


def vulngo(path):
    rep = json.load(open(path, encoding="utf-8"))
    pkgs, summary = {}, ""
    for f in rep["findings"]:
        if f["rule_id"] in ("deps.vulnerable", "deps.malicious"):
            m = re.match(r"(?:Vulnerable dependency|Malicious package): (.+) (\S+)$", f["title"])
            n = re.search(r"(\d+) known vulnerabilit", f.get("evidence") or "")
            if m:
                pkgs[f"{m.group(1).lower()}@{m.group(2)}"] = int(n.group(1)) if n else 1
        if f["rule_id"] == "deps.summary":
            summary = f.get("evidence", "")
    return pkgs, summary


def osv(path):
    rep = json.load(open(path, encoding="utf-8"))
    pkgs = {}
    for res in rep.get("results", []):
        for p in res.get("packages", []):
            if p.get("vulnerabilities"):
                key = f"{p['package']['name'].lower()}@{p['package']['version']}"
                pkgs[key] = max(pkgs.get(key, 0), len(p.get("groups") or p["vulnerabilities"]))
    return pkgs


def trivy(path):
    rep = json.load(open(path, encoding="utf-8"))
    pkgs = {}
    for res in rep.get("Results") or []:
        ids = {}
        for v in res.get("Vulnerabilities") or []:
            ids.setdefault(f"{v['PkgName'].lower()}@{v['InstalledVersion']}", set()).add(v["VulnerabilityID"])
        for k, s in ids.items():
            pkgs[k] = max(pkgs.get(k, 0), len(s))
    return pkgs


def main():
    v, summary = vulngo(sys.argv[1])
    o, t = osv(sys.argv[2]), trivy(sys.argv[3])
    out = {"vulngo_summary": summary}
    for name, pk in (("vulngo", v), ("osv-scanner", o), ("trivy", t)):
        out[name] = {"packages": len(pk), "advisories": sum(pk.values())}
    sv, so, st = set(v), set(o), set(t)
    out["overlap"] = {
        "all three": len(sv & so & st), "only vulngo": sorted(sv - so - st),
        "osv-scanner, not vulngo": sorted(so - sv), "trivy, not vulngo": sorted(st - sv),
    }
    json.dump(out, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
