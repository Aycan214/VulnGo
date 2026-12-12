package checks

import (
	"context"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Aycan214/vulngo/internal/i18n"
	"github.com/Aycan214/vulngo/internal/scanner"
)

// Framework-specific fixes: when vulngo knows the stack (from the repository's
// dependencies and hosting files, or from the site's headers, cookies and
// HTML), a finding's fix shows the exact setting for that stack instead of a
// list for every framework. The rule keeps the general advice.

// Stack names, in the order fixes are looked up: application frameworks
// first, then hosting platforms, then web servers.
const (
	stackNext      = "Next.js"
	stackNuxt      = "Nuxt"
	stackExpress   = "Express"
	stackLaravel   = "Laravel"
	stackDjango    = "Django"
	stackFlask     = "Flask"
	stackFastAPI   = "FastAPI"
	stackRails     = "Rails"
	stackSpring    = "Spring Boot"
	stackASPNet    = "ASP.NET Core"
	stackWordPress = "WordPress"
	stackVercel    = "Vercel"
	stackNetlify   = "Netlify"
	stackNginx     = "Nginx"
	stackApache    = "Apache"
)

var stackOrder = []string{stackNext, stackNuxt, stackExpress, stackLaravel, stackDjango, stackFlask, stackFastAPI,
	stackRails, stackSpring, stackASPNet, stackWordPress, stackVercel, stackNetlify, stackNginx, stackApache}

// AddFrameworkFixes detects the stack and rewrites the fix of findings that
// have a stack-specific one. It also records the stack on the report.
func AddFrameworkFixes(ctx context.Context, t *scanner.Target, rep *scanner.Report) {
	if t == nil || rep == nil {
		return
	}
	stacks := detectStacks(ctx, t)
	rep.Stack = stacks
	for i := range rep.Findings {
		fixes, ok := stackFixes[rep.Findings[i].RuleID]
		if !ok {
			continue
		}
		for _, s := range stacks {
			if fix, ok := fixes[s]; ok {
				rep.Findings[i].Remediation = fix.text() + i18n.Tf(" (fix for %s, detected by vulngo; the rule's general advice covers other setups)", s)
				break
			}
		}
	}
}

// fix is a stack-specific fix: an English text, or a fmt format with its
// arguments (the security header's name and value). Both are translated
// when the fix is applied, after --lang is known.
type fix struct {
	format string
	args   []any
}

func (f fix) text() string {
	if len(f.args) == 0 {
		return i18n.T(f.format)
	}
	return i18n.Tf(f.format, f.args...)
}

// plain wraps fixes that are fixed texts.
func plain(m map[string]string) map[string]fix {
	out := make(map[string]fix, len(m))
	for k, v := range m {
		out[k] = fix{format: v}
	}
	return out
}

var repoStacks = map[string]string{
	"next": stackNext, "nuxt": stackNuxt, "express": stackExpress, "laravel": stackLaravel, "django": stackDjango,
	"flask": stackFlask, "fastapi": stackFastAPI, "rails": stackRails, "spring": stackSpring, "aspnet": stackASPNet,
}

var (
	nextMarker  = regexp.MustCompile(`/_next/static/|__NEXT_DATA__|self\.__next_f`)
	nuxtMarker  = regexp.MustCompile(`/_nuxt/|window\.__NUXT__`)
	railsMarker = regexp.MustCompile(`<meta name="csrf-param" content="authenticity_token"`)
)

// detectStacks lists the stacks found in the repository and on the site, in
// stackOrder.
func detectStacks(ctx context.Context, t *scanner.Target) []string {
	found := map[string]bool{}
	if r, err := t.Codebase(ctx); err == nil && r != nil {
		for _, name := range r.Frameworks() {
			if s, ok := repoStacks[name]; ok {
				found[s] = true
			}
		}
		for _, f := range r.Files {
			switch base := path.Base(f.Path); {
			case base == "vercel.json":
				found[stackVercel] = true
			case base == "netlify.toml" || f.Path == "_headers" || strings.HasSuffix(f.Path, "/_headers"):
				found[stackNetlify] = true
			case base == "wp-config.php" || strings.Contains(f.Path, "wp-content/"):
				found[stackWordPress] = true
			case base == "nginx.conf" || strings.Contains(f.Path, "nginx/") && strings.HasSuffix(base, ".conf"):
				found[stackNginx] = true
			case base == ".htaccess":
				found[stackApache] = true
			}
		}
	}
	if !t.CodeOnly() {
		if resp, err := t.Main(ctx); err == nil && resp != nil {
			for s := range siteStacks(resp.Header, resp.Cookies, string(resp.Body)) {
				found[s] = true
			}
		}
	}
	var out []string
	for _, s := range stackOrder {
		if found[s] {
			out = append(out, s)
		}
	}
	return out
}

// siteStacks reads the stack from a response: headers, cookie names and
// markers in the HTML.
func siteStacks(h http.Header, cookies []*http.Cookie, body string) map[string]bool {
	found := map[string]bool{}
	powered := strings.ToLower(strings.Join(h.Values("X-Powered-By"), " "))
	server := strings.ToLower(h.Get("Server"))
	switch {
	case strings.Contains(powered, "next.js") || h.Get("X-Nextjs-Cache") != "" || nextMarker.MatchString(body):
		found[stackNext] = true
	case strings.Contains(powered, "nuxt") || nuxtMarker.MatchString(body):
		found[stackNuxt] = true
	case strings.Contains(powered, "express"):
		found[stackExpress] = true
	}
	if strings.Contains(powered, "asp.net") || h.Get("X-Aspnet-Version") != "" {
		found[stackASPNet] = true
	}
	if railsMarker.MatchString(body) || h.Get("X-Runtime") != "" && h.Get("X-Request-Id") != "" {
		found[stackRails] = true
	}
	if wpMarker.MatchString(body) {
		found[stackWordPress] = true
	}
	for _, c := range cookies {
		switch name := strings.ToLower(c.Name); {
		case name == "laravel_session" || strings.HasSuffix(name, "_session") && slices.ContainsFunc(cookies, func(c *http.Cookie) bool { return c.Name == "XSRF-TOKEN" }):
			found[stackLaravel] = true
		case name == "csrftoken" || name == "sessionid" && strings.Contains(body, "csrfmiddlewaretoken"):
			found[stackDjango] = true
		case strings.HasPrefix(name, ".aspnetcore."):
			found[stackASPNet] = true
		}
	}
	switch {
	case strings.Contains(server, "vercel") || h.Get("X-Vercel-Id") != "":
		found[stackVercel] = true
	case strings.Contains(server, "netlify") || h.Get("X-Nf-Request-Id") != "":
		found[stackNetlify] = true
	case strings.HasPrefix(server, "nginx"):
		found[stackNginx] = true
	case strings.HasPrefix(server, "apache"):
		found[stackApache] = true
	}
	return found
}

// headerFixes builds the per-stack fix for one security header: %[1]s is the
// header name, %[2]s its value, %[3]s the value escaped for JSON.
func headerFixes(name, value string, django string) map[string]fix {
	args := []any{name, value, strings.ReplaceAll(value, `"`, `\"`)}
	f := func(format string) fix { return fix{format: format, args: args} }
	return map[string]fix{
		stackNext:      f("In next.config.js add `async headers() { return [{ source: '/(.*)', headers: [{ key: '%[1]s', value: \"%[2]s\" }] }] }` (or set it in middleware.ts)."),
		stackNuxt:      f("In nuxt.config add `routeRules: { '/**': { headers: { '%[1]s': \"%[2]s\" } } }`, or install the nuxt-security module, which sends it by default."),
		stackExpress:   f("Add `app.use(require('helmet')())`: helmet sends %[1]s and the other security headers; tune them in its options."),
		stackLaravel:   f("Add a middleware that calls `$response->headers->set('%[1]s', \"%[2]s\");` and register it for the web group (`->withMiddleware()` in bootstrap/app.php on Laravel 11+, app/Http/Kernel.php before)."),
		stackDjango:    {format: django},
		stackFlask:     f("Use flask-talisman (`Talisman(app)`), which sends %[1]s and the other security headers, or set it in an `@app.after_request` hook."),
		stackFastAPI:   f("Add a middleware: `@app.middleware('http')` that sets `response.headers['%[1]s'] = \"%[2]s\"` before returning the response."),
		stackRails:     f("Set it in `config.action_dispatch.default_headers` (Rails sends several security headers by default; check they weren't removed)."),
		stackSpring:    f("Spring Security sends most security headers by default; configure them in `http.headers(...)` of your SecurityFilterChain instead of disabling them."),
		stackASPNet:    f("Add a middleware before the endpoints: `app.Use(async (ctx, next) => { ctx.Response.Headers[\"%[1]s\"] = \"%[2]s\"; await next(); });` or use NetEscapades.AspNetCore.SecurityHeaders."),
		stackWordPress: f("Set it at the web server (below) or with a security-headers plugin; WordPress itself sends almost none. Nginx: `add_header %[1]s \"%[2]s\" always;` Apache: `Header always set %[1]s \"%[2]s\"`."),
		stackVercel:    f("In vercel.json add `\"headers\": [{ \"source\": \"/(.*)\", \"headers\": [{ \"key\": \"%[1]s\", \"value\": \"%[3]s\" }] }]`."),
		stackNetlify:   f("In a `_headers` file in the publish folder add `/*` followed by an indented `%[1]s: %[2]s` line (or `[[headers]]` in netlify.toml)."),
		stackNginx:     f("In the server block add `add_header %[1]s \"%[2]s\" always;` (an add_header inside a location drops the server-level ones, so repeat it there)."),
		stackApache:    f("With mod_headers, add `Header always set %[1]s \"%[2]s\"` to the virtual host or .htaccess."),
	}
}

// debugFixes turns off debug mode / detailed errors in production.
var debugFixes = plain(map[string]string{
	stackNext:      "Deploy the production build: `next build && next start` (never `next dev`), with NODE_ENV=production.",
	stackNuxt:      "Deploy the production build (`nuxt build`, then `node .output/server/index.mjs`), never `nuxt dev`.",
	stackExpress:   "Run with NODE_ENV=production and end the middleware chain with an error handler that returns a generic message: `app.use((err, req, res, next) => res.status(500).json({ error: 'Internal error' }))`.",
	stackLaravel:   "Set `APP_DEBUG=false` and `APP_ENV=production` in the production .env, then run `php artisan config:cache`.",
	stackDjango:    "Set `DEBUG = False` in production settings (read it from the environment, e.g. `DEBUG = os.environ.get('DJANGO_DEBUG') == '1'`) and fill ALLOWED_HOSTS.",
	stackFlask:     "Don't run `app.run(debug=True)` or FLASK_DEBUG=1 in production; serve the app with gunicorn or waitress.",
	stackFastAPI:   "Don't pass `debug=True` to FastAPI() or `--reload` to uvicorn in production, and return generic messages from exception handlers.",
	stackRails:     "In config/environments/production.rb keep `config.consider_all_requests_local = false` and run with RAILS_ENV=production.",
	stackSpring:    "Set `server.error.include-stacktrace=never` and `server.error.include-message=never` in application.properties, and don't expose actuator endpoints publicly.",
	stackASPNet:    "Run with ASPNETCORE_ENVIRONMENT=Production; call `app.UseDeveloperExceptionPage()` only in Development and use `app.UseExceptionHandler(\"/error\")` otherwise.",
	stackWordPress: "In wp-config.php set `define('WP_DEBUG', false);` and `define('WP_DEBUG_DISPLAY', false);`.",
})

// cookieFixes sets Secure, HttpOnly and SameSite on the app's own cookies.
var cookieFixes = plain(map[string]string{
	stackNext:    "Set the flags where the cookie is created: `cookies().set(name, value, { secure: true, httpOnly: true, sameSite: 'lax' })`; with Auth.js/NextAuth keep `useSecureCookies` on (the default over HTTPS).",
	stackExpress: "express-session: `session({ cookie: { secure: true, httpOnly: true, sameSite: 'lax' } })` plus `app.set('trust proxy', 1)` behind a proxy; `res.cookie(name, value, { secure: true, httpOnly: true, sameSite: 'lax' })` for others.",
	stackLaravel: "In config/session.php: `'secure' => env('SESSION_SECURE_COOKIE', true)`, `'http_only' => true`, `'same_site' => 'lax'`; set SESSION_SECURE_COOKIE=true in production.",
	stackDjango:  "In settings: `SESSION_COOKIE_SECURE = True`, `CSRF_COOKIE_SECURE = True`, `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SAMESITE = 'Lax'`.",
	stackFlask:   "`app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax')`.",
	stackRails:   "`Rails.application.config.session_store :cookie_store, key: '_app_session', secure: Rails.env.production?, httponly: true, same_site: :lax` and `config.force_ssl = true`.",
	stackSpring:  "In application.properties: `server.servlet.session.cookie.secure=true`, `server.servlet.session.cookie.http-only=true`, `server.servlet.session.cookie.same-site=lax`.",
	stackASPNet:  "`options.Cookie.SecurePolicy = CookieSecurePolicy.Always; options.Cookie.HttpOnly = true; options.Cookie.SameSite = SameSiteMode.Lax;` in AddSession / ConfigureApplicationCookie.",
})

// corsFixes allow-lists origins instead of reflecting or allowing any.
var corsFixes = plain(map[string]string{
	stackNext:    "In the route handler or middleware.ts, send `Access-Control-Allow-Origin` only for origins in your own allow-list, never the request's Origin as-is.",
	stackExpress: "`app.use(cors({ origin: ['https://app.example.com'], credentials: true }))`: a fixed list, never `origin: true` or a function that accepts every origin.",
	stackLaravel: "In config/cors.php set `'allowed_origins' => ['https://app.example.com']` (not `['*']`) and keep `'supports_credentials'` false unless you need cookies cross-origin.",
	stackDjango:  "django-cors-headers: `CORS_ALLOWED_ORIGINS = ['https://app.example.com']` instead of `CORS_ALLOW_ALL_ORIGINS = True`.",
	stackFlask:   "flask-cors: `CORS(app, origins=['https://app.example.com'])` instead of the default `*`.",
	stackFastAPI: "`app.add_middleware(CORSMiddleware, allow_origins=['https://app.example.com'], allow_credentials=True)`: never `['*']` together with credentials.",
	stackRails:   "rack-cors: `allow do origins 'https://app.example.com'; resource '*', headers: :any, methods: [:get, :post] end` instead of `origins '*'`.",
	stackSpring:  "`@CrossOrigin(origins = \"https://app.example.com\")` or `CorsConfiguration.setAllowedOrigins(List.of(\"https://app.example.com\"))`; avoid `allowedOriginPatterns(\"*\")` with credentials.",
	stackASPNet:  "`builder.Services.AddCors(o => o.AddPolicy(\"site\", p => p.WithOrigins(\"https://app.example.com\")))`, not `AllowAnyOrigin()` or `SetIsOriginAllowed(_ => true)`.",
})

var stackFixes = map[string]map[string]fix{
	"headers.csp-missing": headerFixes("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'",
		"Install django-csp and set its policy (Django 6.0+ has SECURE_CSP built in); start with the report-only variant to see what the site loads."),
	"headers.clickjacking": headerFixes("X-Frame-Options", "DENY",
		"Keep `django.middleware.clickjacking.XFrameOptionsMiddleware` in MIDDLEWARE with `X_FRAME_OPTIONS = 'DENY'`."),
	"headers.nosniff-missing": headerFixes("X-Content-Type-Options", "nosniff",
		"Keep `django.middleware.security.SecurityMiddleware` in MIDDLEWARE with `SECURE_CONTENT_TYPE_NOSNIFF = True`."),
	"headers.referrer-policy-missing": headerFixes("Referrer-Policy", "strict-origin-when-cross-origin",
		"Set `SECURE_REFERRER_POLICY = 'strict-origin-when-cross-origin'` (SecurityMiddleware sends it)."),
	"headers.hsts-missing": headerFixes("Strict-Transport-Security", "max-age=31536000; includeSubDomains",
		"Set `SECURE_HSTS_SECONDS = 31536000` and `SECURE_HSTS_INCLUDE_SUBDOMAINS = True` (SecurityMiddleware sends it)."),
	"headers.hsts-weak": headerFixes("Strict-Transport-Security", "max-age=31536000; includeSubDomains",
		"Set `SECURE_HSTS_SECONDS = 31536000` and `SECURE_HSTS_INCLUDE_SUBDOMAINS = True`."),
	"disclosure.powered-by": plain(map[string]string{
		stackNext:      "Set `poweredByHeader: false` in next.config.js.",
		stackExpress:   "Call `app.disable('x-powered-by')` (helmet does it too).",
		stackLaravel:   "Set `expose_php = Off` in php.ini (PHP adds the header, not Laravel).",
		stackASPNet:    "Remove it in web.config: `<httpProtocol><customHeaders><remove name=\"X-Powered-By\" /></customHeaders></httpProtocol>` (IIS adds it).",
		stackWordPress: "Set `expose_php = Off` in php.ini (PHP adds the header).",
	}),
	"disclosure.server-version": plain(map[string]string{
		stackASPNet: "Turn off Kestrel's header: `builder.WebHost.ConfigureKestrel(o => o.AddServerHeader = false);`.",
		stackNginx:  "Add `server_tokens off;` to the http block.",
		stackApache: "Set `ServerTokens Prod` and `ServerSignature Off` in the main configuration.",
	}),
	"disclosure.debug-mode":             debugFixes,
	"disclosure.stack-trace":            debugFixes,
	"config.debug-enabled":              debugFixes,
	"errors.stack-exposed":              debugFixes,
	"errors.message-exposed":            debugFixes,
	"cookies.secure-missing":            cookieFixes,
	"cookies.httponly-missing":          cookieFixes,
	"cookies.samesite-missing":          cookieFixes,
	"sessions.cookie-flags":             cookieFixes,
	"cors.origin-reflected":             corsFixes,
	"cors.origin-reflected-credentials": corsFixes,
	"config.cors-any-origin":            corsFixes,
	"config.cors-credentials":           corsFixes,
	"sessions.csrf-disabled": plain(map[string]string{
		stackExpress: "Protect cookie-based forms and APIs with a CSRF token (csrf-csrf or a double-submit cookie) and SameSite=Lax session cookies; csurf is deprecated.",
		stackLaravel: "Keep the routes out of the CSRF exceptions (`validateCsrfTokens(except: [...])` in bootstrap/app.php on Laravel 11+, `$except` in VerifyCsrfToken before); only third-party webhooks belong there.",
		stackDjango:  "Remove `@csrf_exempt` and keep `django.middleware.csrf.CsrfViewMiddleware`; exempt only webhooks that verify a signature.",
		stackRails:   "Keep `protect_from_forgery with: :exception` in ApplicationController; skip it only for token-authenticated API controllers.",
		stackSpring:  "Don't call `csrf(c -> c.disable())` for browser sessions; disable it only on stateless, token-authenticated API chains.",
		stackASPNet:  "Keep antiforgery validation (`[ValidateAntiForgeryToken]` / `app.UseAntiforgery()`); don't add `[IgnoreAntiforgeryToken]` to cookie-authenticated endpoints.",
	}),
	"tls.no-https-redirect": plain(map[string]string{
		stackLaravel: "Redirect at the web server (below), or force it in a middleware: `if (! $request->secure()) return redirect()->secure($request->getRequestUri(), 301);`.",
		stackDjango:  "Set `SECURE_SSL_REDIRECT = True` (and `SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')` behind a proxy).",
		stackRails:   "Set `config.force_ssl = true` in config/environments/production.rb.",
		stackSpring:  "`http.requiresChannel(c -> c.anyRequest().requiresSecure())`, or redirect at the proxy.",
		stackASPNet:  "Call `app.UseHttpsRedirection();` (and `app.UseHsts();` in production).",
		stackNginx:   "Add a port-80 server: `server { listen 80; server_name example.com; return 301 https://$host$request_uri; }`.",
		stackApache:  "In the port-80 virtual host: `Redirect permanent / https://example.com/` (or `RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]`).",
	}),
	"performance.compression-missing": plain(map[string]string{
		stackExpress: "Add `app.use(require('compression')())`, or compress at the proxy in front of Node.",
		stackSpring:  "Set `server.compression.enabled=true` (and `server.compression.mime-types` for JSON, CSS and JavaScript).",
		stackASPNet:  "`builder.Services.AddResponseCompression(o => o.EnableForHttps = true);` and `app.UseResponseCompression();`.",
		stackNginx:   "`gzip on; gzip_types text/css application/javascript application/json image/svg+xml;` (plus the brotli module if available).",
		stackApache:  "Enable mod_deflate: `AddOutputFilterByType DEFLATE text/html text/css application/javascript application/json image/svg+xml`.",
	}),
	"performance.cache-headers-missing": plain(map[string]string{
		stackExpress: "Serve build files with `express.static('dist', { maxAge: '1y', immutable: true })` when their names contain a hash.",
		stackVercel:  "In vercel.json add a header rule for hashed assets: `{ \"source\": \"/assets/(.*)\", \"headers\": [{ \"key\": \"Cache-Control\", \"value\": \"public, max-age=31536000, immutable\" }] }`.",
		stackNetlify: "In `_headers`: `/assets/*` followed by `Cache-Control: public, max-age=31536000, immutable`.",
		stackNginx:   "`location ~* \\.(?:js|css|woff2|png|jpg|jpeg|webp|avif|svg)$ { expires 1y; add_header Cache-Control \"public, immutable\"; }` for hashed files.",
		stackApache:  "With mod_expires: `ExpiresActive On`, `ExpiresByType text/css \"access plus 1 year\"`, `ExpiresByType application/javascript \"access plus 1 year\"`.",
	}),
	"exposure.directory-listing": plain(map[string]string{
		stackNginx:  "Turn off `autoindex` (`autoindex off;`, the default) where it is on.",
		stackApache: "Add `Options -Indexes` to the virtual host or .htaccess.",
	}),
	"exposure.env-file": plain(map[string]string{
		stackNginx:  "Block dotfiles: `location ~ /\\.(?!well-known) { deny all; }`, and keep .env outside the web root.",
		stackApache: "Block dotfiles: `<FilesMatch \"^\\.\">Require all denied</FilesMatch>`, and keep .env outside the web root.",
	}),
	"exposure.git": plain(map[string]string{
		stackNginx:  "Block dotfiles: `location ~ /\\.(?!well-known) { deny all; }`, and deploy without the .git folder.",
		stackApache: "Add `RedirectMatch 404 /\\.git` (or a FilesMatch rule for dotfiles), and deploy without the .git folder.",
	}),
}
