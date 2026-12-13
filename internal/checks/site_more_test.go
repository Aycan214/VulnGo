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

// Site fixes found by benchmarking against Lighthouse and OWASP ZAP on
// OWASP Juice Shop.

func TestExpressListingSwaggerAndUncrawlableLinks(t *testing.T) {
	page := `<!doctype html><html lang="en"><head><title>Shop</title><meta name="description" content="A shop"></head><body>
<nav><a href="/products">Products</a> <a tabindex="0" aria-label="Open help">Help</a> <a href="javascript:void(0)">Menu</a>
<a role="button" href="javascript:void(0)">Toggle</a> <a name="top"></a> <a href="mailto:shop@example.com">Mail</a> <a href="" id="x">Empty with id</a></nav>
<h1>Shop</h1></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/products":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, page)
		case "/ftp/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!DOCTYPE html><html><head><title>listing directory /ftp/</title></head><body><a href="/ftp/acquisitions.md">acquisitions.md</a></body></html>`)
		case "/api-docs/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<!DOCTYPE html><html><head><title>Swagger UI</title></head><body><div id="swagger-ui"></div><script src="./swagger-ui-bundle.js"></script></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 5 * time.Second, MaxPages: 3})
	if err != nil {
		t.Fatal(err)
	}
	rep := runChecks(t, target, Exposure(), SEO())
	var listing, docs []string
	var links []scanner.Finding
	for _, f := range rep.Findings {
		switch f.RuleID {
		case "exposure.directory-listing":
			listing = append(listing, f.URL)
		case "exposure.api-docs":
			docs = append(docs, f.URL)
		case "seo.uncrawlable-links":
			links = append(links, f)
		}
	}
	if len(listing) != 1 || !strings.HasSuffix(listing[0], "/ftp/") {
		t.Errorf("Express serve-index listing at /ftp/: %v", listing)
	}
	if len(docs) != 1 || !strings.HasSuffix(docs[0], "/api-docs/") {
		t.Errorf("Swagger UI at /api-docs/: %v", docs)
	}
	// Help (clickable, no href) and Menu (javascript:void) count, once each
	// although both pages carry the menu; a role, a name anchor, mailto: and
	// an empty href with an id are Lighthouse's exceptions.
	if len(links) != 1 || !strings.HasPrefix(links[0].Evidence, "2 link(s)") || !strings.Contains(links[0].Evidence, `"Help"`) || !strings.Contains(links[0].Evidence, `"Menu"`) {
		t.Errorf("uncrawlable links: %+v", links)
	}
}

func TestShortURLKeepsHashRoutes(t *testing.T) {
	for in, want := range map[string]string{
		"https://shop.example/#/login": "/#/login",
		"https://shop.example/about":   "/about",
		"https://shop.example/#main":   "/",
	} {
		if got := shortURL(in); got != want {
			t.Errorf("shortURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLCPAttributionNamesThePhaseAndTheFix(t *testing.T) {
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	run := func(v browser.Vitals) []vitalsRun {
		return []vitalsRun{{url: "https://shop.example/", page: &browser.Page{Vitals: v}}}
	}
	cases := []struct {
		name string
		v    browser.Vitals
		want []string
	}{
		{"css background found late", browser.Vitals{LCP: ms(6300), LCPElement: "div.hero", LCPURL: "https://shop.example/img/hero.avif",
			LCPPhases: [4]time.Duration{ms(565), ms(5156), ms(822), ms(25)}},
			[]string{"div.hero with the background image /img/hero.avif", "wait before the resource loads 5.2 s", "CSS background", `rel="preload"`}},
		{"lazy hero image", browser.Vitals{LCP: ms(4000), LCPElement: `<img src="/hero.jpg">`, LCPURL: "https://shop.example/hero.jpg", LCPLazy: true,
			LCPPhases: [4]time.Duration{ms(300), ms(2500), ms(900), ms(300)}},
			[]string{`loading="lazy"`}},
		{"image added by JavaScript", browser.Vitals{LCP: ms(4000), LCPElement: `<img src="/hero.jpg">`, LCPURL: "https://shop.example/hero.jpg", LCPDiscovered: "script",
			LCPPhases: [4]time.Duration{ms(300), ms(2500), ms(900), ms(300)}},
			[]string{"only after JavaScript runs"}},
		{"heavy image", browser.Vitals{LCP: ms(4000), LCPElement: `<img src="/hero.jpg">`, LCPURL: "https://shop.example/hero.jpg", LCPHighPriority: true,
			LCPPhases: [4]time.Duration{ms(300), ms(200), ms(3000), ms(500)}},
			[]string{"resource download 3.0 s", "WebP or AVIF"}},
		{"text drawn late", browser.Vitals{LCP: ms(3500), LCPElement: `h1 "Handmade mugs"`,
			LCPPhases: [4]time.Duration{ms(400), 0, 0, ms(3100)}},
			[]string{"server response 0.4 s, render after loading 3.1 s", "render it on the server"}},
		{"slow server", browser.Vitals{LCP: ms(3500), LCPElement: `h1 "Handmade mugs"`,
			LCPPhases: [4]time.Duration{ms(2800), 0, 0, ms(700)}},
			[]string{"cache the HTML"}},
	}
	for _, c := range cases {
		got := lcpAttribution(run(c.v))
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q lacks %q", c.name, got, w)
			}
		}
	}
	if got := lcpAttribution(run(browser.Vitals{LCP: ms(3000)})); got != "" {
		t.Errorf("no attribution without an element: %q", got)
	}
}

func TestCORSAnyOriginIsInfo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"products": []}`)
	}))
	defer srv.Close()
	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	got := ruleIDs(runChecks(t, target, CORS()))
	if f, ok := got["cors.any-origin"]; !ok || f.Severity != scanner.SeverityInfo || !strings.Contains(f.Evidence, "Access-Control-Allow-Origin: *") {
		t.Errorf("CORS *: %v %+v", ok, f)
	}
	if _, ok := got["cors.origin-reflected"]; ok {
		t.Errorf("* is not a reflected origin")
	}
}
