package checks

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Aycan214/vulngo/internal/browser"
	"github.com/Aycan214/vulngo/internal/scanner"
)

// A hash-router SPA: the server sends one HTML for every route and the
// browser shows /#/about. Its routes are crawled in the browser, checked by
// the visitor-facing checks, and reported as invisible to search engines.
func TestHashRouterRoutes(t *testing.T) {
	if testing.Short() {
		t.Skip("browser tests are skipped with -short")
	}
	if _, err := browser.Find(""); err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	app := `<!doctype html><html lang="en"><head><title>Shop</title><meta name="viewport" content="width=device-width"></head><body>
<nav><a href="#/">Home</a> <a href="#/about">About</a> <a href="#main">Skip</a> <a href="#/logout">Log out</a> <a href="#/login">Log in</a></nav><main id="main"></main>
<script>
const views = {
  "/": "<h1>Welcome</h1><p>Hello.</p>",
  "/about": "<h1>About us</h1><img src='/team.png'><a href='#/team'>Team</a>",
  "/team": "<h1>Team</h1><p>Our people.</p>",
  "/logout": "<h1>Bye</h1>",
  "/login": "<h1>Log in</h1><form><label>Email <input type='email' name='email'></label><label>Password <input type='password' name='password'></label></form>",
};
function show() { document.querySelector("main").innerHTML = views[location.hash.slice(1) || "/"] || "<h1>Not found</h1>"; }
addEventListener("hashchange", show); show();
</script></body></html>`
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits = append(hits, r.URL.Path)
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, app)
	}))
	defer srv.Close()

	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 10 * time.Second, MaxPages: 5, Browser: "on"})
	if err != nil {
		t.Fatal(err)
	}
	got := ruleIDs(runChecks(t, target, Accessibility(), SEO(), Headers()))
	// The login form exists only at /#/login, so missing headers are medium.
	if f, ok := got["headers.csp-missing"]; !ok || f.Severity != scanner.SeverityMedium || !strings.Contains(f.Evidence, "/#/login") {
		t.Errorf("a login form on a hash route makes the site sensitive: %v %s %q", ok, f.Severity, f.Evidence)
	}
	if f, ok := got["accessibility.img-alt-missing"]; !ok || !strings.Contains(f.Evidence+f.URL, "#/about") {
		t.Errorf("the image on /#/about must be found: %v %+v", ok, f)
	}
	f, ok := got["seo.hash-routing"]
	if !ok || !strings.Contains(f.Evidence, "/#/about") || !strings.Contains(f.Evidence, "/#/team") {
		t.Errorf("hash routing: %v %q", ok, f.Evidence)
	}
	if strings.Contains(f.Evidence, "logout") || strings.Contains(f.Evidence, "#main") {
		t.Errorf("logout links and anchors are not routes: %q", f.Evidence)
	}
}
