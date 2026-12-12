# Changelog

All notable changes to vulngo are listed here. Versions follow
[Semantic Versioning](https://semver.org/); until 1.0, minor versions may
change flags or report fields.

## [v0.2.0] — unreleased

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
- Docker image `ghcr.io/aycan214/vulngo` (linux/amd64 and arm64) with
  Chromium and git, so every check runs where no browser is installed; it
  runs as a non-root user and works with `--read-only --tmpfs /tmp`. CI
  builds it and scans the demo site from a read-only container.

### Fixed
- Repo mode reads the git history of a repository owned by another user
  (a folder mounted into a container, a WSL or network path) instead of
  reporting that git refused it; vulngo's git commands already disable
  everything a repository's config could run.
- GitHub Action `Aycan214/vulngo`: downloads the checked release for the
  runner, scans the site and the checkout, keeps one pull request comment up
  to date, uploads SARIF to code scanning, and fails at `fail-on` last. CI
  tests it with `uses: ./`.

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
