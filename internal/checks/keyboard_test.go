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

func TestKeyboardAccess(t *testing.T) {
	if testing.Short() {
		t.Skip("browser tests are skipped with -short")
	}
	if _, err := browser.Find(""); err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	var nav strings.Builder
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&nav, `<a href="/p%d">Item %d</a> `, i, i)
	}
	pages := map[string]string{
		// No outlines anywhere, no skip link, and a widget that swallows Tab.
		"/": `<html><head><title>Bad</title><style>*:focus{outline:none} a{color:#00e;text-decoration:none}</style></head><body>
<header><nav>` + nav.String() + `</nav></header><main><h1>Shop</h1><button id="chat">Chat</button><a href="/good">Good page</a></main>
<script>document.getElementById('chat').addEventListener('keydown', e => { if (e.key === 'Tab') e.preventDefault(); });</script></body></html>`,
		// Visible focus styles and a skip link.
		"/good": `<html><head><title>Good</title><style>a:focus-visible,button:focus-visible{outline:3px solid #000}</style></head><body>
<a href="#main" class="skip">Skip to content</a><header><nav>` + nav.String() + `</nav></header><main id="main"><button>Buy</button></main></body></html>`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := pages[r.URL.Path]
		if !ok {
			body = `<html><head><title>P</title></head><body><a href="/">Home</a></body></html>`
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, body)
	}))
	defer srv.Close()

	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 10 * time.Second, MaxPages: 3, Browser: "on"})
	if err != nil {
		t.Fatal(err)
	}
	got := ruleIDs(runChecks(t, target, Keyboard()))
	if f, ok := got["keyboard.focus-invisible"]; !ok || !strings.Contains(f.Evidence, `"Item 1"`) || strings.Contains(f.Evidence, `"Buy"`) {
		t.Errorf("focus indicator: %v %q", ok, f.Evidence)
	}
	if f, ok := got["keyboard.trap"]; !ok || !strings.Contains(f.Evidence, "Chat") {
		t.Errorf("keyboard trap: %v %q", ok, f.Evidence)
	}
	if f, ok := got["keyboard.skip-link"]; !ok || strings.Contains(f.Evidence, "/good") {
		t.Errorf("skip link (only the first page lacks it): %v %q", ok, f.Evidence)
	}
}

func TestTokenInLocalStorage(t *testing.T) {
	if testing.Short() {
		t.Skip("browser tests are skipped with -short")
	}
	if _, err := browser.Find(""); err != nil {
		t.Skipf("no browser installed: %v", err)
	}
	jwt := "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "c2lnbmF0dXJlLXZhbHVlLXg"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><head><title>App</title></head><body><h1>App</h1><script>
localStorage.setItem('access_token', %q); localStorage.setItem('theme', 'dark'); sessionStorage.setItem('cart', '[]');
localStorage.setItem('session_id', 'k3J9xQ2mP7vR8wT1zY5bN4cL6');
sessionStorage.setItem('yt-remote-session-name', JSON.stringify({data: 'Living Room TV', expiration: 1702845231000, creation: 1702845231000}));
localStorage.setItem('auth_redirect', '/account/settings/profile');
</script></body></html>`, jwt)
	}))
	defer srv.Close()
	target, _ := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 10 * time.Second, MaxPages: 1, Browser: "on"})
	got := ruleIDs(runChecks(t, target, Cookies()))
	f, ok := got["cookies.token-in-storage"]
	if !ok || f.Severity != scanner.SeverityMedium || !strings.Contains(f.Evidence, "localStorage.access_token (JWT)") || strings.Contains(f.Evidence, "theme") || strings.Contains(f.Evidence, "eyJ") {
		t.Errorf("token in storage: %v %s %q", ok, f.Severity, f.Evidence)
	}
	// A random session id is a token; a device name or a path under a
	// token-like key (YouTube's Chromecast "yt-remote-session-name") is not.
	if !strings.Contains(f.Evidence, "localStorage.session_id") {
		t.Errorf("a random session id under session_id must be reported: %q", f.Evidence)
	}
	for _, notToken := range []string{"yt-remote-session-name", "auth_redirect"} {
		if strings.Contains(f.Evidence, notToken) {
			t.Errorf("%s holds no token and must not be reported: %q", notToken, f.Evidence)
		}
	}
}
