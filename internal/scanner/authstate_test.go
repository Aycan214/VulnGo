package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const stateJSON = `{
  "cookies": [
    {"name": "sid", "value": "S1", "domain": "app.example.com", "path": "/", "expires": -1, "secure": true},
    {"name": "pref", "value": "dark", "domain": ".example.com", "path": "/", "expires": 4102444800, "secure": false},
    {"name": "old", "value": "X", "domain": "app.example.com", "path": "/", "expires": 1000, "secure": false},
    {"name": "other", "value": "Y", "domain": "shop.example.com", "path": "/", "expires": -1, "secure": false},
    {"name": "ads", "value": "Z", "domain": ".tracker.test", "path": "/", "expires": -1, "secure": false}
  ],
  "origins": [
    {"origin": "https://app.example.com", "localStorage": [{"name": "sb-token", "value": "JWT"}]},
    {"origin": "https://shop.example.com", "localStorage": [{"name": "cart", "value": "1"}]}
  ]
}`

func TestParseAuthState(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	u, _ := url.Parse("https://app.example.com/dashboard")
	st, err := ParseAuthState([]byte(stateJSON), u, now)
	if err != nil {
		t.Fatal(err)
	}
	if st.Cookie != "sid=S1; pref=dark" {
		t.Errorf("cookie = %q (expired, other-host and third-party cookies must be left out)", st.Cookie)
	}
	if len(st.LocalStorage) != 1 || st.LocalStorage["sb-token"] != "JWT" {
		t.Errorf("localStorage = %v", st.LocalStorage)
	}

	// A secure cookie never goes to a plain-HTTP target.
	plain, _ := url.Parse("http://app.example.com/")
	if st, err := ParseAuthState([]byte(stateJSON), plain, now); err != nil || st.Cookie != "pref=dark" || len(st.LocalStorage) != 0 {
		t.Errorf("http target: %+v %v", st, err)
	}

	// Nothing for this site: say which domains the file has, never a value.
	elsewhere, _ := url.Parse("https://unrelated.test/")
	_, err = ParseAuthState([]byte(stateJSON), elsewhere, now)
	if err == nil || !strings.Contains(err.Error(), "app.example.com") || strings.Contains(err.Error(), "S1") {
		t.Errorf("unrelated target: %v", err)
	}
	if _, err := ParseAuthState([]byte("not json S1"), u, now); err == nil || strings.Contains(err.Error(), "S1") {
		t.Errorf("bad file: %v", err)
	}
}

func TestTargetUsesAuthState(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Header.Get("Cookie"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	state := `{"cookies": [
	  {"name": "sid", "value": "S1", "domain": "` + u.Hostname() + `", "expires": -1, "secure": true},
	  {"name": "pref", "value": "dark", "domain": "` + u.Hostname() + `", "expires": -1, "secure": false},
	  {"name": "ads", "value": "Z", "domain": ".tracker.test", "expires": -1}
	], "origins": [{"origin": "` + srv.URL + `", "localStorage": [{"name": "sb-token", "value": "JWT"}]}]}`
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	tg, err := NewTarget(srv.URL, Options{Timeout: 5 * time.Second, AuthStateFile: path, Headers: map[string]string{"cookie": "manual=1"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tg.Do(context.Background(), Request{URL: "/"}); err != nil {
		t.Fatal(err)
	}
	// sid is secure (HTTPS only) and the test server is HTTP.
	if len(got) != 1 || got[0] != "manual=1; pref=dark" {
		t.Errorf("Cookie sent = %q", got)
	}
	if !tg.Authenticated() || tg.LocalStorage()["sb-token"] != "JWT" {
		t.Errorf("authenticated=%v localStorage=%v", tg.Authenticated(), tg.LocalStorage())
	}
}
