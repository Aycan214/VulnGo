# Changelog

All notable changes to vulngo are listed here. Versions follow
[Semantic Versioning](https://semver.org/); until 1.0, minor versions may
change flags or report fields.

## [Unreleased]

### Benchmarks
- `benchmarks/` compares vulngo with gitleaks, osv-scanner, Trivy, Semgrep,
  Lighthouse and OWASP ZAP on OWASP Juice Shop, Umami, Leaky Repo and a
  planted-secrets test set; `benchmarks/run.sh` reproduces every number and
  `scorecard.py` draws the README's scorecard. The fixes below came
  from the first run.

### Code checks
- A rule kept at most 10 hits, chosen by file name, so example and docs
  folders could hide real ones. Medium, high and critical rules now keep 25
  or 50, spread across folders, with sample folders last.
- New rules: `injection.nosql` (request data used as a MongoDB filter),
  `injection.weak-url-check` (redirect allow-lists checked with `includes`,
  `indexOf` or `startsWith`), `config.directory-listing` (serve-index, nginx
  `autoindex on`, Apache `Options Indexes`), `sessions.spoofable-rate-limit`
  (limiters keyed on X-Forwarded-For) and `routes.metrics-public`.
  `passwords.weak-hash` follows a helper that hashes with MD5 or SHA.
- Angular's `this.sanitizer.bypassSecurityTrustHtml(...)` is no longer taken
  as sanitized because of the receiver's name.
- Secrets: extensionless and config files (`deploy/aws-credentials`) are
  scanned; Twilio, Azure Storage and Google API keys are recognised; code
  identifiers such as `updateMyPassword` are no longer reported as passwords.
- New `secrets.credential-file`: credentials files of tools are reported
  even when the password in them is weak: `.git-credentials`, `.netrc`,
  `.pgpass`, `.htpasswd` and shadow files, Docker registry logins,
  `sftp-config.json` and other FTP/SFTP deploy plugins, JetBrains deployment
  servers, FileZilla, DBeaver, `.s3cfg`, `.pypirc`, `wp-config.php` and the
  Rails master key. New `secrets.database-dump` for SQL dumps with rows of a
  table holding passwords or e-mail addresses.
- Secrets: a password compared with a literal in code
  (`req.body.password === '...'`) is reported.
- Secrets: unquoted `key: value` settings in YAML, INI and dotfiles are read;
  a value copied into several files is reported in each; unencrypted PuTTY
  keys and Rails `secret_key_base` are recognised.
- Next.js admin routes count a project's own auth helpers (`unauthorized()`,
  `canViewUsers(auth)`); admin pages that load no data are not reported.
- Terraform: `infra.tf-open-port` reads only inbound rules and understands
  port ranges and "all ports" (an SSH rule limited to a private network plus
  open egress was reported before); `infra.tf-unencrypted` also reports EFS,
  EBS and RDS without an encryption setting and variables that resolve to
  false; new `infra.tf-http-listener` for HTTP load balancer listeners that
  don't redirect to HTTPS.

### Site checks
- Phone vitals use Lighthouse's mobile network profile as DevTools applies
  it (562.5 ms latency, 1.47 Mbps down, 675 kbps up), so LCP matches
  Lighthouse instead of looking better.
- New `seo.uncrawlable-links`: links without an address search engines can
  follow, with Lighthouse's exceptions.
- Express directory listings and `/ftp/`, `/logs/`, `/downloads/`, `/tmp/`
  are checked; Swagger UI and Redoc pages count as public API docs.
- A login form that exists only on a hash route (`/#/login`) makes missing
  headers medium, as a login form on a normal page does.
- `vitals.lcp-slow` names the LCP element and splits LCP into server
  response, the wait before its image loads, the download and the render
  after it, like Lighthouse's LCP breakdown, with the fix for the largest
  part (preload a CSS background, drop `loading="lazy"`, `fetchpriority`,
  a lighter image, server rendering).
- Unused CSS was always reported as 0 B: Chrome lists only the rules that
  matched, so the rest of each sheet now counts as unused (as in DevTools).
  Inline scripts and styles on hash-router pages no longer count as files.
- New `cors.any-origin` (info): responses any website may read
  (`Access-Control-Allow-Origin: *`).

## [v0.2.0] — 2026-12-12

### Security
- Login headers (`-H`, typically a session cookie) now reach only the target's
  own origin: before, a third-party link or a redirect to another site could
  receive them. The browser no longer sends them over plain HTTP to an HTTPS
  site.

### Scanning behind a login
- `-H @file` reads headers from a file and `VULNGO_HEADERS` from the
  environment, so session cookies stay out of the command line and shell
  history; vulngo warns when a credential is typed on the command line.
- `--auth-state` reads the storage state file Playwright saves after a login:
  the target's unexpired cookies join the requests, its localStorage (where
  many single-page apps keep their token) is set in the browser before the
  page's scripts run. Nothing goes to other sites.
- A logged-in scan leaves page screenshots out of the report (they can show
  account data; `--auth-screenshots` keeps them) and marks the HTML, Markdown
  and JSON reports confidential (`"authenticated": true`, JSON schema 1.1.0).
- README: a "Scan behind a login" section.

### Scanning
- Hash-router single-page apps (`/#/pricing`): their routes are rendered in
  the browser and checked for accessibility, contrast, WCAG and JavaScript
  errors like any other page; `seo.hash-routing` reports that search engines
  don't index them, with the router setting to change.
- Repo mode: the new `apispec` check compares the OpenAPI / Swagger file with
  the routes in the code (undocumented routes, stale spec paths, writes the
  spec leaves without authentication). It only reads files.
- Fixes for your stack: the framework, hosting and web server are detected
  from the code and the site, and fixes for security headers, debug mode,
  cookie flags, CORS, CSRF, HTTPS redirects, compression, caching and exposed
  files show that stack's exact setting. JSON reports list it as `stack`.
- Turkish reports: `--lang tr` (or `VULNGO_LANG=tr`, or `lang: tr` in the
  config file) translates all 294 rules, every check, the stack-specific fixes,
  the terminal, HTML and Markdown reports and the interactive mode. English
  stays the default; tests fail if a rule or text lacks a translation.

### Distribution
- GitHub Action `Aycan214/vulngo`: downloads the checked release for the
  runner, scans the site and the checkout, keeps one pull request comment up
  to date, uploads SARIF to code scanning, and fails at `fail-on` last. CI
  tests it with `uses: ./`.

### Fixed
- Repo mode reads the git history of a repository owned by another user
  (a folder mounted into a container, a WSL or network path) instead of
  reporting that git refused it; vulngo's git commands already disable
  everything a repository's config could run.

### Changed
- The module path is `github.com/Aycan214/vulngo`.
- golang.org/x/text upgraded to v0.45.0.

## [v0.1.0] — first public release

One command checks a site **and its source code** before launch and gives a
Launch Readiness Score (0–100) with a fix for every finding.

### Site scan
- **Security**: TLS and certificate chain, security headers and HSTS
  preload, cookies, CORS, exposed `.env` / `.git` / backups / logs / admin
  panels, secrets and source maps in frontend JavaScript, vulnerable
  JavaScript libraries (OSV), subdomain takeovers, storage buckets, debug
  and metrics endpoints, weak cipher suites.
- **Real browser** (Chrome, Edge, Chromium or Brave, or `vulngo
  install-browser`): Core Web Vitals on phone and desktop, contrast, axe-core
  WCAG audit, keyboard access, mobile layout, JavaScript errors, unused code,
  third-party CPU cost, tokens in localStorage, screenshots.
- **Privacy & legal**: trackers without consent, Reject button test
  (`--consent-test`), KVKK / GDPR notices, Turkish e-commerce duties,
  Impressum, cookie policy against real cookies.
- **SEO, content & launch**: noindex leftovers, canonicals, sitemaps,
  structured data, broken links, test content, payments still in test mode,
  development builds, forms without spam protection, site migration
  (`--old-urls`), staging vs production (`vulngo diff`), launch-day checklist.
- **Email & domain**: SPF, DMARC, DKIM, MTA-STS, CAA, DNSSEC, expiry.

### Repo mode (`vulngo repo <folder or GitHub link>`)
- Secrets in the code and the git history, vulnerable and malicious
  dependencies (OSV), licenses, CycloneDX SBOM (`--sbom`).
- Injection (SQL, command, path traversal, SSRF, open redirect, eval,
  deserialization) and XSS with light flow analysis inside functions.
- Password storage, logging, personal and card data, uploads, error
  handling, route protection, sessions, configuration.
- Firebase / Supabase rules, Docker, GitHub Actions, Kubernetes, Terraform.
- Pull request mode (`--diff-base`), SARIF import from CodeQL / Semgrep.

### Reports and CI
- Terminal, interactive TUI, HTML, JSON, SARIF (with code line annotations),
  Markdown, JUnit, readiness badge; quality gate (`--fail-on`), baselines,
  `.vulngo.yml` with accepted findings, GitHub step summary.

[v0.2.0]: https://github.com/Aycan214/vulngo/releases/tag/v0.2.0
[v0.1.0]: https://github.com/Aycan214/vulngo/releases/tag/v0.1.0
