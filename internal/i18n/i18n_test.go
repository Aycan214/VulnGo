package i18n

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestCatalogLoads(t *testing.T) {
	if err := LoadError(); err != nil {
		t.Fatal(err)
	}
	rules, checks, ui := Catalog("tr")
	if len(rules) == 0 || len(checks) == 0 || len(ui) == 0 {
		t.Fatalf("empty Turkish catalog: %d rules, %d checks, %d ui", len(rules), len(checks), len(ui))
	}
}

func TestSetLang(t *testing.T) {
	defer func() { _ = SetLang("en") }()
	if err := SetLang("de"); err == nil {
		t.Error("an unknown language must be refused")
	}
	if err := SetLang("TR"); err != nil || Lang() != "tr" {
		t.Fatalf("SetLang(TR): %v %s", err, Lang())
	}
	if T("Launch readiness") != "Yayına hazırlık" || Tf("%d checks", 3) != "3 kontrol" {
		t.Errorf("translations: %q %q", T("Launch readiness"), Tf("%d checks", 3))
	}
	if T("no translation for this") != "no translation for this" {
		t.Error("a missing text must stay English")
	}
	_ = SetLang("en")
	if T("Launch readiness") != "Launch readiness" {
		t.Error("English must not be translated")
	}
}

var (
	callRe     = regexp.MustCompile(`i18n\.Tf?\(("(?:[^"\\]|\\.)*")`)
	templateRe = regexp.MustCompile(`\{\{tf? ("(?:[^"\\]|\\.)*")`)
	verbRe     = regexp.MustCompile(`%[-+# 0]*\d*(?:\.\d+)?[a-zA-Z%]`)
)

// Every text the code passes to T or Tf has a Turkish entry with the same
// fmt verbs in the same order.
func TestEveryUITextIsTranslated(t *testing.T) {
	_, _, ui := Catalog("tr")
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "examples") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, re := range []*regexp.Regexp{callRe, templateRe} {
			for _, m := range re.FindAllStringSubmatch(string(src), -1) {
				key, err := strconv.Unquote(m[1])
				if err != nil {
					t.Errorf("%s: %v", path, err)
					continue
				}
				tr, ok := ui[key]
				if !ok || tr == "" {
					t.Errorf("%s: no Turkish text for %q", path, key)
					continue
				}
				if a, b := verbRe.FindAllString(key, -1), verbRe.FindAllString(tr, -1); strings.Join(a, " ") != strings.Join(b, " ") {
					t.Errorf("%q: verbs %v, Turkish has %v", key, a, b)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
