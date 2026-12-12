package checks

import (
	"testing"

	"github.com/Aycan214/vulngo/internal/i18n"
)

// Every rule and check has a complete Turkish translation, and the catalog
// has nothing for rules or checks that no longer exist.
func TestTurkishCatalogIsComplete(t *testing.T) {
	rules, checks, _ := i18n.Catalog("tr")
	knownRules, knownChecks := map[string]bool{}, map[string]bool{}
	for _, c := range All() {
		knownChecks[c.ID()] = true
		if tc, ok := checks[c.ID()]; !ok || tc.Name == "" || tc.Description == "" {
			t.Errorf("check %s has no Turkish name and description", c.ID())
		}
		for _, r := range c.Rules() {
			knownRules[r.ID] = true
			tr, ok := rules[r.ID]
			if !ok || tr.Title == "" || tr.Description == "" || tr.Remediation == "" {
				t.Errorf("rule %s has no complete Turkish text", r.ID)
			}
		}
	}
	for id := range rules {
		if !knownRules[id] {
			t.Errorf("Turkish text for unknown rule %s", id)
		}
	}
	for id := range checks {
		if !knownChecks[id] {
			t.Errorf("Turkish text for unknown check %s", id)
		}
	}
}
