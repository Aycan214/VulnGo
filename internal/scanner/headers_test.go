package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// The user's -H headers (session cookies, tokens) must reach only the target
// origin: never a third-party link, a redirect to another site, or another
// port or scheme of the same host.
func TestUserHeadersStayOnTarget(t *testing.T) {
	var mu sync.Mutex
	seen := map[string][]string{} // server name -> secrets it received
	record := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			for _, h := range []string{"Cookie", "Authorization", "X-Api-Token"} {
				if v := r.Header.Get(h); v != "" {
					seen[name] = append(seen[name], h+"="+v)
				}
			}
		}
	}
	other := httptest.NewServer(record("other"))
	defer other.Close()
	targetMux := http.NewServeMux()
	targetMux.HandleFunc("/", record("target"))
	targetMux.HandleFunc("/away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/landing", http.StatusFound)
	})
	target := httptest.NewServer(targetMux)
	defer target.Close()

	tg, err := NewTarget(target.URL, Options{Timeout: 5 * time.Second, Headers: map[string]string{
		"Cookie":        "session=secret1",
		"Authorization": "Bearer secret2",
		"X-Api-Token":   "secret3",
	}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, u := range []string{target.URL + "/page", other.URL + "/external-link", target.URL + "/away"} {
		if _, err := tg.Do(ctx, Request{URL: u}); err != nil {
			t.Fatalf("%s: %v", u, err)
		}
	}
	if got := seen["other"]; len(got) > 0 {
		t.Errorf("third-party server received the user's headers: %v", got)
	}
	if got := seen["target"]; len(got) != 3 {
		t.Errorf("target should receive all 3 headers, got %v", got)
	}
}
