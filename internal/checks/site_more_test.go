package checks

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
