package checks

import (
	"fmt"
	"strings"
	"testing"
)

// The rules and fixes found by benchmarking against Semgrep, gitleaks and
// Trivy on OWASP Juice Shop, Umami and a planted-secrets corpus.

func TestNoSQLAndWeakURLChecks(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"routes/login.js": `router.post('/login', async (req, res) => {
  const user = await User.findOne({ email: req.body.email, password: hash(req.body.password) })
  const safe = await User.findOne({ email: String(req.body.email) })
  await Review.updateMany({ _id: req.body.id }, { $set: { message: req.body.message } })
})
`,
		"app/views.py": "def get(request):\n    return db.users.find_one({\"name\": request.json[\"name\"]})\n",
		"routes/redirect.js": `const allowedUrls = ['https://github.com/juice-shop']
function isRedirectAllowed (url) {
  let allowed = false
  for (const allowedUrl of allowedUrls) {
    allowed = allowed || url.includes(allowedUrl)
  }
  return allowed
}
`,
		"src/sso.tsx": `// only allow relative paths: a valid redirect
const ok = url.startsWith('/') && !url.startsWith('//') && !url.includes(':')
`,
	})
	got := byRule(runCode(t, dir, Injection()))
	if loc := locations(got["injection.nosql"]); loc != "app/views.py:2 routes/login.js:2 routes/login.js:4" {
		t.Errorf("nosql (String() casts are fine): %q", loc)
	}
	if loc := locations(got["injection.weak-url-check"]); loc != "routes/redirect.js:5" {
		t.Errorf("weak url check (relative-path checks are the safe pattern): %q", loc)
	}
}

func TestConfigSessionAndRouteRules(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"server.js": `const serveIndex = require('serve-index')
app.use('/ftp', serveIndex('ftp', { icons: true }))
app.get('/metrics', metrics.handler)
app.get('/prometheus', requireAuth, metrics.handler)
const loginLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  keyGenerator ({ headers, ip }) { return headers['X-Forwarded-For'] ?? ip }
})
const okLimiter = rateLimit({ keyGenerator: (req) => req.ip })
`,
		"main.go":           "package main\n\nfunc main() {\n\thttp.Handle(\"/metrics\", promhttp.Handler())\n}\n",
		"deploy/nginx.conf": "server {\n  # autoindex on;\n  location /files/ {\n    autoindex on;\n  }\n}\n",
		"public/.htaccess":  "Options +Indexes +FollowSymLinks\n",
		"docs/example.conf": "autoindex off;\n",
	})
	got := byRule(runCode(t, dir, Config(), Sessions(), Routes()))
	if loc := locations(got["config.directory-listing"]); loc != "deploy/nginx.conf:4 public/.htaccess:1 server.js:2" {
		t.Errorf("directory listing (comments and autoindex off are fine): %q", loc)
	}
	if loc := locations(got["sessions.spoofable-rate-limit"]); loc != "server.js:7" {
		t.Errorf("spoofable rate limit (req.ip is fine): %q", loc)
	}
	if loc := locations(got["routes.metrics-public"]); loc != "main.go:4 server.js:3" {
		t.Errorf("public metrics (a guarded route is fine): %q", loc)
	}
}

func TestWrappedWeakPasswordHash(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"lib/insecurity.ts": `import crypto from 'node:crypto'
export const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')
export const hmac = (data: string) => crypto.createHmac('sha256', key).update(data).digest('hex')
`,
		"routes/changePassword.ts": "await user.update({ password: security.hash(newPassword) })\nconst sig = security.hmac(password)\n",
		"routes/basket.ts":         "const id = security.hash(basket.id)\n",
	})
	got := byRule(runCode(t, dir, Passwords()))
	var weak []string
	for _, f := range got["passwords.weak-hash"] {
		weak = append(weak, f.Location())
		if f.URL == "routes/changePassword.ts" && !strings.Contains(f.Evidence, "lib/insecurity.ts:2") {
			t.Errorf("evidence must point at the helper: %s", f.Evidence)
		}
	}
	if strings.Join(weak, " ") != "routes/changePassword.ts:1" {
		t.Errorf("weak hash through a helper (HMAC and non-password data are fine): %q", weak)
	}
}

func TestNextAdminGuardsAndPages(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"src/app/api/admin/users/route.ts": `export async function GET(request: Request) {
  const { auth, error } = await parseRequest(request)
  if (!(await canViewUsers(auth))) {
    return unauthorized()
  }
  return json(await getUsers())
}
`,
		"src/app/api/admin/stats/route.ts":             "export async function GET() {\n  return Response.json(await db.stats.findMany())\n}\n",
		"src/app/(main)/admin/users/page.tsx":          "import { UsersPage } from './UsersPage'\nexport default function () {\n  return <UsersPage />\n}\n",
		"src/app/(main)/admin/users/[userId]/page.tsx": "export default async function ({ params }) {\n  const { userId } = await params\n  return <UserPage userId={userId} />\n}\n",
		"src/app/(main)/admin/orders/page.tsx":         "export default async function () {\n  const orders = await prisma.order.findMany()\n  return <Orders orders={orders} />\n}\n",
	})
	var got []string
	for _, f := range byRule(runCode(t, dir, Routes()))["routes.unauthenticated"] {
		got = append(got, f.URL)
	}
	if want := "src/app/(main)/admin/orders/page.tsx src/app/api/admin/stats/route.ts"; strings.Join(got, " ") != want {
		t.Errorf("unguarded admin files: got %q, want %q (auth helpers count; pages without data are UI only)", got, want)
	}
}

func TestHitsSpreadAcrossFoldersSamplesLast(t *testing.T) {
	var sample strings.Builder
	for i := 0; i < 70; i++ {
		fmt.Fprintf(&sample, "db.query(\"SELECT * FROM t WHERE id = \" + req.params.id%d)\n", i)
	}
	dir := writeRepo(t, map[string]string{
		"examples/demo.js": sample.String(),
		"routes/search.js": "models.sequelize.query(`SELECT * FROM Products WHERE name LIKE '%${req.query.q}%'`)\n",
		"routes/login.js":  "models.sequelize.query(`SELECT * FROM Users WHERE email = '${req.body.email}'`)\n",
	})
	hits := byRule(runCode(t, dir, SQL()))["sql.string-built"]
	loc := locations(hits)
	if !strings.Contains(loc, "routes/search.js:1") || !strings.Contains(loc, "routes/login.js:1") {
		t.Errorf("real hits must not be cut by sample files: %d hits, %.200s", len(hits), loc)
	}
	if len(hits) > maxSevereHitsPerRule {
		t.Errorf("cap: %d hits", len(hits))
	}
	if len(hits) > 0 && strings.HasPrefix(hits[0].URL, "examples/") {
		t.Errorf("sample folders come last: %s", hits[0].Location())
	}
}

func TestAngularSanitizerBypassIsRawHTML(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"frontend/src/app/search-result/search-result.component.ts": "this.searchValue = this.sanitizer.bypassSecurityTrustHtml(queryParam)\n",
		"frontend/src/app/about/about.component.ts":                 "this.html = this.sanitizer.bypassSecurityTrustHtml(DOMPurify.sanitize(text))\n",
	})
	if loc := locations(byRule(runCode(t, dir, XSS()))["xss.raw-html"]); loc != "frontend/src/app/search-result/search-result.component.ts:1" {
		t.Errorf("the receiver's name is not sanitizing; DOMPurify is: %q", loc)
	}
}

func TestMoreSecretFormatsAndCredentialFiles(t *testing.T) {
	hexKey := strings.Repeat("a1b2c3d4", 4)
	azure := strings.Repeat("Ab9+", 21) + "Q1"
	dir := writeRepo(t, map[string]string{
		"src/sms.js":         "const twilio = new Twilio('SK" + hexKey + "', secret)\n",
		"src/storage.cs":     "var conn = \"DefaultEndpointsProtocol=https;AccountName=shop;AccountKey=" + azure + "==;EndpointSuffix=core.windows.net\";\n",
		"src/maps.js":        "const mapsKey = 'AIza" + strings.Repeat("Sy9x", 8) + "Q1w'\n",
		"deploy/credentials": "[default]\naws_access_key_id = " + fakeAWS + "\n",
		"src/form.js":        "const password = 'updateMyPassword'\n",
	})
	got := byRule(runCode(t, dir, Secrets()))
	hard := map[string]string{}
	for _, f := range got["secrets.hardcoded"] {
		hard[f.URL] = f.Severity.String()
	}
	for file, sev := range map[string]string{"src/sms.js": "high", "src/storage.cs": "critical", "src/maps.js": "low", "deploy/credentials": "high"} {
		if hard[file] != sev {
			t.Errorf("%s: got %q, want %s (all: %v)", file, hard[file], sev, hard)
		}
	}
	if loc := locations(got["secrets.generic-credential"]); loc != "" {
		t.Errorf("an identifier is not a password: %q", loc)
	}
}

func TestPasswordFormInTheBrowserIsNotStorage(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"src/components/DisableModal.tsx": "export function DisableModal() {\n  const { mutateAsync: disable } = useUpdateQuery('/2fa/disable')\n  const submit = async (data) => { await disable({ password: data.password, token }) }\n}\n",
		"src/api/users.ts":                "await User.create({ email, password: data.password })\n",
	})
	if loc := locations(byRule(runCode(t, dir, Passwords()))["passwords.plaintext"]); loc != "src/api/users.ts:1" {
		t.Errorf("a browser form sends the password, it doesn't store it: %q", loc)
	}
}
