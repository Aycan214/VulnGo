package scanner

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// AuthState is the part of a Playwright storage state file (what
// `context.storageState({path})` or `npx playwright codegen --save-storage`
// writes after a login) that belongs to the scanned site.
type AuthState struct {
	Cookie       string            // "name=value; ..." for the target
	LocalStorage map[string]string // the target origin's localStorage
}

type playwrightState struct {
	Cookies []struct {
		Name    string  `json:"name"`
		Value   string  `json:"value"`
		Domain  string  `json:"domain"`
		Expires float64 `json:"expires"` // Unix seconds; -1 = session cookie
		Secure  bool    `json:"secure"`
	} `json:"cookies"`
	Origins []struct {
		Origin       string `json:"origin"`
		LocalStorage []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"localStorage"`
	} `json:"origins"`
}

// LoadAuthState reads a Playwright storage state file and keeps only what
// the target would get in a browser: its unexpired cookies and its origin's
// localStorage. Error messages never quote the file's values.
func LoadAuthState(path string, target *url.URL, now time.Time) (AuthState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return AuthState{}, fmt.Errorf("auth state: %w", err)
	}
	return ParseAuthState(data, target, now)
}

// ParseAuthState is LoadAuthState for data already in memory.
func ParseAuthState(data []byte, target *url.URL, now time.Time) (AuthState, error) {
	var st playwrightState
	if err := json.Unmarshal(data, &st); err != nil {
		return AuthState{}, errors.New("auth state: not a Playwright storage state file (expected JSON with \"cookies\" and \"origins\")")
	}
	host := strings.ToLower(target.Hostname())
	var parts, domains []string
	for _, c := range st.Cookies {
		if c.Name == "" {
			continue
		}
		if d := strings.ToLower(c.Domain); !slices.Contains(domains, d) {
			domains = append(domains, d)
		}
		if c.Expires > 0 && time.Unix(int64(c.Expires), 0).Before(now) {
			continue
		}
		if c.Secure && !strings.EqualFold(target.Scheme, "https") {
			continue
		}
		if cookieDomainMatches(host, c.Domain) {
			parts = append(parts, c.Name+"="+c.Value)
		}
	}
	out := AuthState{Cookie: strings.Join(parts, "; ")}
	for _, o := range st.Origins {
		ou, err := url.Parse(o.Origin)
		if err != nil || !sameOriginURL(ou, target) {
			continue
		}
		for _, item := range o.LocalStorage {
			if out.LocalStorage == nil {
				out.LocalStorage = map[string]string{}
			}
			out.LocalStorage[item.Name] = item.Value
		}
	}
	if out.Cookie == "" && len(out.LocalStorage) == 0 {
		msg := fmt.Sprintf("auth state: nothing in it applies to %s (no unexpired cookie or localStorage for this origin)", target.Host)
		if len(domains) > 0 {
			msg += "; its cookies are for: " + strings.Join(domains, ", ")
		}
		return AuthState{}, errors.New(msg)
	}
	return out, nil
}

// cookieDomainMatches applies the browser rule: ".example.com" covers the
// domain and its subdomains, "example.com" (host-only) only itself.
func cookieDomainMatches(host, domain string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	if wild, ok := strings.CutPrefix(d, "."); ok {
		return host == wild || strings.HasSuffix(host, "."+wild)
	}
	return host == d
}

func sameOriginURL(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Hostname(), b.Hostname()) && effectivePort(a) == effectivePort(b)
}
