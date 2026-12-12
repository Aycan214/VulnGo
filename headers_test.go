package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHeaderFlagFileAndEnv(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "auth.txt")
	secret := "session=" + "abc123"
	if err := os.WriteFile(file, []byte("# staging login\r\nCookie: "+secret+"\r\n\r\nX-Tenant: shop\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &headerFlag{}
	if err := h.Set("@" + file); err != nil {
		t.Fatal(err)
	}
	if h.values["Cookie"] != secret || h.values["X-Tenant"] != "shop" {
		t.Fatalf("file headers: %v", h.values)
	}
	if h.inlineSecret != "" {
		t.Errorf("a header file is not an inline secret: %q", h.inlineSecret)
	}

	// The environment fills gaps but never overrides -H.
	if err := h.addLines("x-tenant: other\nAuthorization: Bearer t0k", "VULNGO_HEADERS", false); err != nil {
		t.Fatal(err)
	}
	if h.values["X-Tenant"] != "shop" || h.values["Authorization"] != "Bearer t0k" {
		t.Errorf("env merge: %v", h.values)
	}

	inline := &headerFlag{}
	if err := inline.Set("Authorization: Bearer x"); err != nil {
		t.Fatal(err)
	}
	if inline.inlineSecret != "Authorization" {
		t.Errorf("inline credential not noticed: %q", inline.inlineSecret)
	}
	if err := inline.Set("Accept-Language: tr"); err != nil || inline.inlineSecret != "Authorization" {
		t.Errorf("plain header: %v %q", err, inline.inlineSecret)
	}
}

// A malformed line is reported by its number, never by its content: the
// content is usually a secret.
func TestHeaderErrorsHideValues(t *testing.T) {
	secret := "session" + "=s3cr3tvalue"
	h := &headerFlag{}
	err := h.Set("Cookie " + secret)
	if err == nil || strings.Contains(err.Error(), "s3cr3t") {
		t.Errorf("inline error: %v", err)
	}
	err = h.addLines("Accept: */*\n"+secret, "VULNGO_HEADERS", false)
	if err == nil || strings.Contains(err.Error(), "s3cr3t") || !strings.Contains(err.Error(), "line 2") {
		t.Errorf("env error: %v", err)
	}
}
