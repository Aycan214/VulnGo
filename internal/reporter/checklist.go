package reporter

import (
	"github.com/Aycan214/vulngo/internal/i18n"
	"github.com/Aycan214/vulngo/internal/scanner"
)

// LaunchChecklist returns the steps to take on launch day, adapted to what
// the scan found. vulngo can't do these itself (submit forms, switch DNS,
// watch real visitors), so the report reminds of them.
func LaunchChecklist(rep *scanner.Report) []string {
	has := map[string]bool{}
	for _, f := range rep.Findings {
		has[f.RuleID] = true
	}
	ran := map[string]bool{}
	for _, c := range rep.Checks {
		ran[c.ID] = c.Status == scanner.StatusOK
	}
	var steps []string
	add := func(s string) { steps = append(steps, s) }

	if has["seo.noindex"] || has["seo.robots-disallow-all"] {
		add(i18n.T("Remove the staging noindex / robots.txt block before going live (see the SEO findings)."))
	}
	if has["migration.dns-ttl"] {
		add(i18n.T("Lower the DNS TTL to 300 seconds at least one TTL period before switching servers."))
	}
	if has["migration.missing-redirects"] {
		add(i18n.T("Add the missing redirects for old URLs before launch (see Site migration)."))
	}
	if has["secrets.hardcoded"] || has["history.secret"] || has["secrets.env-committed"] || has["history.env-file"] || has["docker.secret-in-image"] {
		add(i18n.T("Revoke and replace every key vulngo found in the code, the git history or the image: deleting it from the code doesn't make it stop working."))
	}
	if has["deps.vulnerable"] {
		add(i18n.T("Upgrade the vulnerable dependencies, run the tests and commit the new lockfile."))
	}
	if has["docker.db-port-exposed"] {
		add(i18n.T("On the server, check from outside that database ports are closed (Docker opens published ports past ufw/firewalld)."))
	}
	if rep.Repo != "" && len(rep.Pages) == 0 {
		add(i18n.T("Scan the deployed site together with the code: vulngo https://your-site --repo . (one report, live and code findings cross-checked)."))
	}
	add(i18n.T("Go live (switch DNS), then run vulngo again against the live address, without --resolve."))
	if ran["migration"] && !has["migration.missing-redirects"] {
		add(i18n.T("Keep the old URL list and re-run with --old-urls after every redirect change."))
	}
	if has["seo.sitemap-missing"] {
		add(i18n.T("Create a sitemap, then submit it in Google Search Console and Bing Webmaster Tools."))
	} else {
		add(i18n.T("Submit the sitemap in Google Search Console and Bing Webmaster Tools."))
	}
	if has["indexing.search-console"] {
		add(i18n.T("Verify the domain in Google Search Console (DNS TXT record) to see indexing errors after launch."))
	}
	if has["indexing.analytics-missing"] {
		add(i18n.T("Install analytics, or you won't know whether launch brought visitors."))
	} else {
		add(i18n.T("Open the analytics real-time view and check that visits arrive."))
	}
	if has["endpoints.error-monitoring-missing"] {
		add(i18n.T("Set up error monitoring before launch, then watch it for the first hours."))
	} else {
		add(i18n.T("Watch error monitoring and server logs for the first hours."))
	}
	add(i18n.T("Submit every form once (contact, sign-up, password reset): vulngo never submits forms, so it can't tell whether they deliver."))
	if has["legal.shop-info-missing"] || has["legal.distance-sales-missing"] || has["markup.product-schema-missing"] {
		add(i18n.T("Place one real order end to end (payment, confirmation e-mail, invoice), then refund it."))
	}
	add(i18n.T("Check that backups run and that you can restore them; set up uptime monitoring and certificate and domain expiry alerts."))
	return steps
}
