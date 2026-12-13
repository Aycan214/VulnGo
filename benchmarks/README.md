# Benchmarks

**One install, one command, the whole launch check.** This is how vulngo does
against the specialist open-source tool for each job, on the same machine and
the same targets.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/scorecard-dark.svg">
  <img alt="vulngo against the specialist tools. Code vulnerabilities found in OWASP Juice Shop: vulngo 12 of 22, Semgrep with five rule packs 5. Leaked credential files found in Leaky Repo: vulngo 39 of 42, gitleaks 13 (first blind run 12 vs 13). Alerts on the clean Umami codebase: vulngo 2, both real, Semgrep 81. Full launch check of site and code: vulngo 26 seconds, the six specialist tools 147 seconds. Phone LCP: vulngo 6.7 s, Lighthouse 6.4 to 6.5 s. Vulnerable packages: vulngo 53, osv-scanner 53, Trivy 40." src="../docs/scorecard-light.svg" width="760">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../docs/benchmark-dark.svg">
  <img alt="Known issues found. OWASP Juice Shop's 22 marked code vulnerabilities: vulngo 12, Semgrep with five rule packs 5. Leaky Repo, an independent set, 42 files with real credentials: vulngo 39 (12 in its first, blind run), gitleaks 13. Planted secrets (our own test set, 21): vulngo 21, gitleaks 19. Vulnerable npm packages in Juice Shop (53): vulngo 53, osv-scanner 53." src="../docs/benchmark-light.svg" width="760">
</picture>

**Where the specialists are better:** Trivy goes deeper into Terraform
hardening, ZAP's full scan actively attacks forms (vulngo only reads, which is
why it is safe on production), and logic flaws need a person: no tool here
finds them.

Targets: [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) 20.5.0,
deliberately vulnerable, with its vulnerable lines marked by its authors;
[Umami](https://github.com/umami-software/umami) at `71b7be5`, a well-kept app,
to count noise; [Leaky Repo](https://github.com/Plazmaz/leaky-repo) at
`2e95135`, a public set of leaked credential files with its own answer key;
and a planted-secrets set from `benchmarks/secrets-corpus`. Run on 13 December
2026 on Windows 11; `benchmarks/run.sh` reproduces every number.

<details>
<summary><b>All results</b>: every number and tool version</summary>

| Job | Target | vulngo | Specialist tool |
|---|---|---|---|
| Code vulnerabilities | Juice Shop, 22 marked vulnerabilities | **12 / 22** found, 131 findings | Semgrep 1.189 with five rule packs (OWASP Top 10, JavaScript, TypeScript, nodejsscan, secrets): 5 / 22, 105 findings · with `p/default`: 4 / 22, 69 findings |
| Code findings on a clean project | Umami | 2, both real: the login token never expires, no error page | Semgrep: 81 with the five packs, 38 with `p/default` (14 of those are unpinned GitHub Actions, which vulngo reports under infrastructure) |
| Secrets | Leaky Repo: 42 files with credentials, 96 credential lines | **39 / 42** files, 50 / 96 lines (first, blind run: 12 / 42 files, 15 / 96 lines) | gitleaks 8.30: 13 / 42 files, 21 / 96 lines |
| Secrets | Our test set: 21 secrets, 9 decoys | **21 / 21**, 0 decoys flagged | gitleaks: 19 / 21, 0 decoys |
| Secrets on real projects | Juice Shop / Umami | 17 (passwords written in the code: the game's seeded users and its login checks; one RSA private key in three files) / 0 | gitleaks: 69 (58 in test files; of the other 11, vulngo finds the 7 real ones, the rest are public IDs) / 1 (in a test file) |
| Vulnerable dependencies | Juice Shop (1,679 packages) | 53 packages, 184 advisories | osv-scanner 2.7: 53 / 184 · Trivy 0.77: 40 / 133 |
| Vulnerable dependencies | Umami (1,148 packages) | 4 / 6 | osv-scanner: 4 / 6 · Trivy: 4 / 6 |
| Page speed (phone) | Juice Shop home page | LCP 6.7 s · CLS 0.06 · TBT 156 ms; the LCP element and its four phases (server 0.6 s, wait 5.1 s, download 0.6 s, render 0.0 s) | Lighthouse 13.8 (3 runs): LCP 6.4–6.5 s · CLS 0.065 · TBT 109–138 ms; LCP breakdown 0.57 / 5.16 / 0.82 / 0.03 s |
| Page speed advice | Juice Shop | unused JavaScript 192 KB and CSS 21 KB, fonts without `font-display`, image formats, sizes and missing dimensions, lazy loading, the LCP image found late | Lighthouse: unused JavaScript 162 KiB and CSS 21 KiB, the same font, image and LCP audits; main-thread work 2.3 s (vulngo reports it as Total Blocking Time) |
| Best practices | Juice Shop | covered by the security and runtime checks | Lighthouse best practices: 100 / 100 (only "no source maps", which vulngo treats the other way round: public source maps are a leak) |
| Accessibility and SEO | Juice Shop | all 4 issues Lighthouse fails on (button names, contrast, dialog name, links without an address), plus form labels, image alt text, focus visibility, link colour, hash routes, missing sitemap | Lighthouse: 4 failing audits |
| Passive security of the live site | Juice Shop | CSP, COOP and `Access-Control-Allow-Origin: *` (as ZAP), plus a Node.js stack trace on error pages, a public `/metrics`, the `/ftp` directory listing, Swagger UI, a missing Referrer-Policy; 24 s for all 31 site checks | OWASP ZAP 2.17 baseline, 58 s: CSP, COOP, `Access-Control-Allow-Origin: *`, COEP, `eval` in scripts, 3 informational |
| Infrastructure as code | Juice Shop | 50 findings: plain-HTTP load balancer, directory listings, workflow permissions, Dockerfile | Trivy config: 89, 82 of them AWS Terraform hardening (egress rules, flow logs, rule descriptions) |

All of it, site and code together, is one vulngo run: 51 checks in 26 seconds. The six
specialist tools took 147 seconds on the same targets, one after the other,
and need over 350 MB of installs plus ZAP's 3.5 GB Docker image.
</details>

<details>
<summary><b>Where the other tools are better</b>, in detail</summary>

- **Terraform depth.** Trivy has hundreds of cloud rules; vulngo checks what
  breaks a launch (open admin and database ports, public buckets and
  databases, missing encryption, plain HTTP). Open egress, VPC flow logs and
  rule descriptions are hardening, not launch blockers, and are left out on
  purpose.
- **Code analysis on other code.** vulngo reads code with patterns and a light
  flow analysis inside each function. Semgrep with a paid or larger rule set,
  or CodeQL, follows data across files. The ten Juice Shop vulnerabilities
  nobody here finds are logic flaws (a commented-out authorization line, a
  chatbot tool that trusts the discount the model sends, a passkey login that
  issues a session after a failed check): they need a person or a test, not a
  pattern.
- **Active testing.** ZAP's full scan attacks forms and parameters. vulngo
  never does: it only reads, which is why it is safe to run on production.
- **Some alerts by design.** ZAP also reports a missing COEP header, which
  only matters for cross-origin isolation, and `eval` inside bundled
  JavaScript; vulngo leaves both out. It reports `Access-Control-Allow-Origin: *`
  as information: browsers never send cookies with it.
</details>

<details>
<summary><b>What we fixed after the first run</b>: v0.2.0 against now</summary>

The first run (vulngo v0.2.0) lost the code and secrets parts and measured page
speed too optimistically. We fixed the causes, never a single benchmark case:
every change is a general rule, has its own test and was checked on Umami for
new noise. Leaky Repo was added afterwards as an outside check and showed the
largest gap, now closed the same way.

| | v0.2.0 | now | cause |
|---|---|---|---|
| Juice Shop code vulnerabilities | 0 / 22 | 12 / 22 | a rule kept 10 hits chosen by file name, so Juice Shop's code-fix examples pushed out the real lines; Angular's `this.sanitizer.bypassSecurityTrustHtml` was taken as sanitized; NoSQL filters, substring URL allow-lists, directory listings, spoofable rate limits, public `/metrics` and fast hashes behind a helper had no rule |
| Leaky Repo (independent) | 12 / 42 files | 39 / 42 | credentials files of tools (`.git-credentials`, `.netrc`, `.pgpass`, `.htpasswd`, Docker logins, `sftp-config.json` and other deploy plugins, FileZilla, DBeaver, `wp-config.php`, the Rails master key) weren't recognised, and weak values in them were dropped as "not random enough"; unquoted `key: value` settings in dotfiles weren't read; a value found in two files was reported once; PuTTY keys, Rails `secret_key_base` and SQL dumps with user data had no rule |
| Secrets test set | 18 / 21 | 21 / 21 | Twilio, Azure Storage and Google API key formats were missing |
| Secrets on Umami | 2 | 0 | identifiers such as `updateMyPassword` were taken for passwords |
| Umami code findings | 23 | 2 | Next.js admin routes protected by the project's own helpers (`canViewUsers(auth)`, `unauthorized()`), admin pages that only render UI and a browser form sending a password were reported |
| Phone LCP | 4.5 s | 6.6 s (Lighthouse 6.5 s) | vulngo used Lighthouse's network profile without the DevTools latency factor |
| Lighthouse's SEO and accessibility issues covered | 3 of 4 | 4 of 4 | links without a followable address were not checked |
| Juice Shop `/ftp` listing, Swagger UI | missed | found | Express's listing page and Swagger UI pages weren't recognised |
| Unused CSS | always 0 B | 21 KB (Lighthouse 21 KiB) | Chrome lists only the rules that matched; vulngo summed the unmatched ones |
| Why LCP is slow | a number | the element and four phases, as Lighthouse | not measured |
| A password compared with a literal in code (gitleaks found it) | missed | found | only assignments were read |
</details>

<details>
<summary><b>Method</b> and what to keep in mind</summary>

Each part runs both tools with their default or recommended settings and
scores their JSON output with the script named below. Exact commands are in
`run.sh`.

- **Code** (`score_sast.py`): Juice Shop marks each vulnerable line with
  `vuln-code-snippet vuln-line` and the challenge's name. A challenge counts as
  found when a finding names one of its lines, within 3 lines, in the same
  file. Juice Shop's fix examples (`data/static/codefixes`) and tests are left
  out of the truth. vulngo runs its code checks offline; Semgrep runs the
  registry's `p/default` rules, its documented starting point, and again with
  the five packs that fit this stack (`p/owasp-top-ten`, `p/javascript`,
  `p/typescript`, `p/nodejsscan`, `p/secrets`). One of Semgrep's five is a
  NoSQL warning two lines above a passkey flaw it doesn't describe; it is
  counted, since the scoring allows three lines.
- **Secrets** (`score_secrets.py`): the test set is a git repository with 21
  fake secrets in real formats (assembled at run time, so this repository
  holds no key) and 9 decoys: placeholders, example keys, test keys and
  environment lookups. One secret exists only in the history. A secret counts
  as found when a finding names its file within one line.
- **Leaky Repo** (`score_leaky.py`): its `secrets.csv` counts, per file, the
  lines that are a credential. A file counts as found when the tool reports
  anything in it; lines count at most one finding per credential line. vulngo
  reports a committed `.env` or a credentials file as one finding, so its
  line score is low by design. Leaky Repo's own tooling folder is left out.
- **Dependencies** (`score_deps.py`): every tool reads the same lockfiles;
  packages are compared by name and version. vulngo and osv-scanner both use
  the OSV database; Trivy uses its own.
- **Page speed**: Lighthouse runs three times in mobile mode with DevTools
  throttling, the mode that loads the page like vulngo does; vulngo runs once.
- **Live site**: Juice Shop runs in Docker; vulngo's site scan against
  OWASP ZAP's baseline scan (passive, one minute of spidering).

**What to keep in mind**

- **Leaky Repo's blind run is the independent number:** vulngo 12 / 42 files,
  gitleaks 13 / 42, a draw. The credential-file rules behind 39 / 42 came
  after that run; they recognise file formats any repository can leak and
  were checked for noise on Juice Shop, Umami and our own decoys, but a fresh
  set would test them fairly. The three files vulngo still misses hold
  weak values (`pass123`, `irc_pass`) in a PHP file, a JavaScript login call
  and a plain config file. Outside known credentials files vulngo leaves such
  values alone on purpose: there they are mostly examples.
- **The secrets test set is ours,** and three formats were added to vulngo
  after the first run missed them on it. Read 21 / 21 as "covers these
  formats", not as a general recall.
- **The code rules were written after seeing Juice Shop's misses.** They are
  general (no rule names a Juice Shop file or variable), each was tested on
  Umami for false alarms, and their tests use other code; still, a fresh
  target is the fairer test. Semgrep's paid rules and CodeQL weren't run.
- **Juice Shop is intentionally vulnerable;** most real code has far fewer
  findings. Umami shows the other side: what a tool reports on code that is
  probably fine.
- Times are wall-clock on one laptop and include each tool's start-up; they
  are in `results/times.txt` after a run.
</details>

## Run it yourself

```bash
# tools on PATH: gitleaks, osv-scanner, trivy, semgrep, lighthouse; Docker
benchmarks/run.sh                 # everything, about 10 minutes
benchmarks/run.sh secrets code    # some parts: secrets deps code iac web
python benchmarks/scorecard.py ../vulngo-bench/results docs   # redraw the scorecard
python benchmarks/chart.py ../vulngo-bench/results docs       # and the chart
```

Targets are cloned at the versions above into `../vulngo-bench`, results go to
`../vulngo-bench/results`.
