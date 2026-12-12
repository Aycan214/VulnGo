package checks

import (
	"regexp"

	"context"
	"github.com/Aycan214/vulngo/internal/i18n"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Aycan214/vulngo/internal/scanner"
)

func TestSiteStacks(t *testing.T) {
	h := http.Header{}
	h.Set("X-Powered-By", "Next.js")
	h.Set("Server", "Vercel")
	got := siteStacks(h, nil, `<script src="/_next/static/chunks/main.js"></script>`)
	if !got[stackNext] || !got[stackVercel] || len(got) != 2 {
		t.Errorf("next on vercel: %v", got)
	}
	h = http.Header{}
	h.Set("Server", "nginx/1.25.3")
	got = siteStacks(h, []*http.Cookie{{Name: "XSRF-TOKEN"}, {Name: "shop_session"}}, "<html></html>")
	if !got[stackLaravel] || !got[stackNginx] {
		t.Errorf("laravel behind nginx: %v", got)
	}
	got = siteStacks(http.Header{}, []*http.Cookie{{Name: "csrftoken"}}, "")
	if !got[stackDjango] {
		t.Errorf("django: %v", got)
	}
}

// A detected stack replaces the generic fix with its own setting; a finding
// without a fix for that stack keeps the general one.
func TestFrameworkFixes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Express")
		w.Header().Set("Server", "nginx")
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>shop</body></html>"))
	}))
	defer srv.Close()
	target, err := scanner.NewTarget(srv.URL, scanner.Options{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	rep := &scanner.Report{Findings: []scanner.Finding{
		scanner.NewFinding(ruleDisclosureFor("disclosure.powered-by"), srv.URL, "X-Powered-By: Express", ""),
		scanner.NewFinding(ruleDisclosureFor("disclosure.server-version"), srv.URL, "Server: nginx/1.25", ""),
		{RuleID: "seo.title-missing", Remediation: "general"},
	}}
	AddFrameworkFixes(context.Background(), target, rep)
	if strings.Join(rep.Stack, ",") != "Express,Nginx" {
		t.Errorf("stack: %v", rep.Stack)
	}
	if f := rep.Findings[0].Remediation; !strings.Contains(f, "app.disable('x-powered-by')") || !strings.Contains(f, "fix for Express") {
		t.Errorf("express fix: %q", f)
	}
	// Express has no Server-header fix, so the next stack (Nginx) gives it.
	if f := rep.Findings[1].Remediation; !strings.Contains(f, "server_tokens off;") || !strings.Contains(f, "fix for Nginx") {
		t.Errorf("nginx fix: %q", f)
	}
	if rep.Findings[2].Remediation != "general" {
		t.Errorf("a rule without stack fixes must keep its text: %q", rep.Findings[2].Remediation)
	}
}

// Every rule with stack fixes exists, and every fix is non-empty.
func TestFrameworkFixRulesExist(t *testing.T) {
	_, _, ui := i18n.Catalog("tr")
	known := map[string]bool{}
	for _, c := range All() {
		for _, r := range c.Rules() {
			known[r.ID] = true
		}
	}
	for id, fixes := range stackFixes {
		if !known[id] {
			t.Errorf("stack fixes for unknown rule %s", id)
		}
		for s, f := range fixes {
			if strings.TrimSpace(f.format) == "" || !slicesContains(stackOrder, s) {
				t.Errorf("%s: bad fix for %q", id, s)
			}
			// Every fix has Turkish text with the same fmt verbs.
			tr, ok := ui[f.format]
			if !ok || tr == "" {
				t.Errorf("%s / %s: no Turkish text for %q", id, s, f.format)
			} else if a, b := fixVerbs.FindAllString(f.format, -1), fixVerbs.FindAllString(tr, -1); strings.Join(a, " ") != strings.Join(b, " ") && len(f.args) > 0 {
				t.Errorf("%s / %s: verbs %v, Turkish has %v", id, s, a, b)
			}
		}
	}
}

func ruleDisclosureFor(id string) scanner.Rule {
	for _, r := range Disclosure().Rules() {
		if r.ID == id {
			return r
		}
	}
	panic(id)
}

func slicesContains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

var fixVerbs = regexp.MustCompile(`%\[\d+\][a-z]`)
