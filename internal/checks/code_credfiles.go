package checks

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/Aycan214/vulngo/internal/codebase"
	"github.com/Aycan214/vulngo/internal/scanner"
)

// Credential files of tools (git, netrc, PostgreSQL, Docker, FTP and SFTP
// deploy plugins, FileZilla, mail clients, WordPress, Rails) and database
// dumps. Their format says they hold a login, so a weak value counts too:
// "admin" in a committed .pgpass is a real password, only a bad one.

var (
	ruleSecretCredentialFile = scanner.Rule{
		ID: "secrets.credential-file", Title: "Credentials file of a tool is committed", Severity: scanner.SeverityHigh, CWE: "CWE-522", OWASP: "A07:2021",
		Description: "A file in which a tool stores logins is in the repository: git or netrc credentials, a PostgreSQL password file, a Docker registry login, the server password of an FTP/SFTP deploy plugin or FileZilla, password hashes (.htpasswd, shadow), WordPress' database password and keys, or the Rails master key. Anyone with the code can log in to that server or registry, and the file stays in the git history.",
		Remediation: "Remove the file from git and add it to .gitignore, change the password or revoke the token, and keep such files in your home folder or a secret manager. Deleting the file is not enough: the old commit still holds it.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"},
	}
	ruleSecretDatabaseDump = scanner.Rule{
		ID: "secrets.database-dump", Title: "Database dump with user data is committed", Severity: scanner.SeverityHigh, CWE: "CWE-538", OWASP: "A05:2021",
		Description: "An SQL dump with rows of a table holding passwords or e-mail addresses is in the repository. Everyone with the code has your users' data and password hashes, which can be cracked offline; under GDPR/KVKK this is a personal data breach.",
		Remediation: "Remove the dump from git and from the history (git filter-repo), keep backups in encrypted storage outside the repository, and use schema migrations and fake seed data for development.",
	}
)

// credentialFormat is one tool's credentials file: which files, the line that
// holds a login, and what to call it.
type credentialFormat struct {
	file     func(p, base string) bool
	entry    *regexp.Regexp
	what     string
	severity scanner.Severity
}

func named(names ...string) func(p, base string) bool {
	return func(_, base string) bool {
		for _, n := range names {
			if strings.EqualFold(base, n) {
				return true
			}
		}
		return false
	}
}

var credentialFormats = []credentialFormat{
	{named(".git-credentials"), regexp.MustCompile(`(?m)^\s*https?://[^\s:/]+:\S+@[^\s@/]+`), "git credentials (user and password in a URL)", scanner.SeverityHigh},
	{named(".netrc", "_netrc"), regexp.MustCompile(`(?m)\bpassword\s+\S+`), "netrc login", scanner.SeverityHigh},
	{named(".pgpass", "pgpass.conf"), regexp.MustCompile(`(?m)^[^#\s][^:\n]*:[^:\n]*:[^:\n]*:[^:\n]*:\S+`), "PostgreSQL password file", scanner.SeverityHigh},
	{func(_, base string) bool { return base == ".htpasswd" || strings.HasSuffix(base, "passwd") },
		regexp.MustCompile(`(?m)^[\w.@-]+:(?:\$(?:apr1|1|2[aby]|5|6|y)\$[^\s:]+|\{SHA\}[^\s:]+)`), "password hashes", scanner.SeverityHigh},
	{named("shadow", "shadow-"), regexp.MustCompile(`(?m)^[\w.-]+:(?:\$[^:\n]+|):\d*:`), "shadow file (password hashes or accounts without a password)", scanner.SeverityHigh},
	{func(p, base string) bool { return base == ".dockercfg" || strings.HasSuffix(p, ".docker/config.json") },
		regexp.MustCompile(`"auth"\s*:\s*"[A-Za-z0-9+/=]{12,}"`), "Docker registry login", scanner.SeverityHigh},
	{named(".esmtprc", ".msmtprc", ".fetchmailrc", ".muttrc"), regexp.MustCompile(`(?mi)^\s*(?:set\s+\w*pass\w*\s*=\s*\S+|password\s+"?[^"\s]+)`), "mail client password", scanner.SeverityHigh},
	{named("sftp-config.json", ".ftpconfig", ".remote-sync.json", "deployment-config.json", "sftp.json", "ftp-sync.json", ".ftppass", "ftpconfig.json"),
		regexp.MustCompile(`"(?:password|pass|passphrase)"\s*:\s*"[^"]+"`), "FTP/SFTP deploy password", scanner.SeverityHigh},
	{func(p, _ string) bool { return strings.HasSuffix(p, ".idea/WebServers.xml") },
		regexp.MustCompile(`[\s<]password="[^"]+"`), "IDE deployment password", scanner.SeverityHigh},
	{named("filezilla.xml", "sitemanager.xml", "recentservers.xml"), regexp.MustCompile(`<Pass\b[^>]*>[^<]+</Pass>`), "FileZilla saved password", scanner.SeverityHigh},
	{func(_, base string) bool {
		return strings.Contains(base, "data-sources") && strings.HasSuffix(base, ".xml")
	},
		regexp.MustCompile(`[\s<]password="[^"]+"`), "DBeaver saved connection password", scanner.SeverityHigh},
	{named(".s3cfg"), regexp.MustCompile(`(?m)^\s*secret_key\s*=\s*\S+`), "s3cmd secret key", scanner.SeverityHigh},
	{named(".pypirc"), regexp.MustCompile(`(?m)^\s*password\s*[:=]\s*\S+`), "PyPI upload password", scanner.SeverityHigh},
	{named("wp-config.php"), regexp.MustCompile(`define\(\s*['"](?:DB_PASSWORD|(?:AUTH|SECURE_AUTH|LOGGED_IN|NONCE)_(?:KEY|SALT))['"]\s*,\s*['"][^'"]+['"]`), "WordPress database password and keys", scanner.SeverityHigh},
	{func(p, _ string) bool {
		return strings.HasSuffix(p, "config/master.key") || railsCredentialKey.MatchString(p)
	},
		regexp.MustCompile(`^\s*[0-9a-f]{32}\s*$`), "Rails master key (decrypts config/credentials.yml.enc)", scanner.SeverityCritical},
}

var (
	railsCredentialKey = regexp.MustCompile(`(?:^|/)config/credentials/[\w-]+\.key$`)
	// placeholderEntry: wp-config-sample.php and its kin. Files in example
	// and docs folders are skipped as a whole.
	placeholderEntry = regexp.MustCompile(`(?i)password_here|put your unique phrase here|changeme|your[_-](?:password|secret|key|token)`)
)

// credentialFileFindings reports the credential files in the repository; the
// paths it reports are returned so the generic search skips them.
func credentialFileFindings(r *codebase.Repo) ([]scanner.Finding, map[string]bool) {
	var findings []scanner.Finding
	covered := map[string]bool{}
	for _, f := range r.Files {
		if f.Test || f.Size > codebase.MaxFileSize || strings.Contains(strings.ToLower(f.Path), "sample") || sampleDir.MatchString(f.Path) {
			continue
		}
		base := path.Base(f.Path)
		for _, cf := range credentialFormats {
			if !cf.file(f.Path, base) {
				continue
			}
			text := f.Text()
			entries, first := 0, -1
			for _, loc := range cf.entry.FindAllStringIndex(text, 200) {
				if placeholderEntry.MatchString(text[loc[0]:loc[1]]) {
					continue
				}
				entries++
				if first < 0 {
					first = loc[0]
				}
			}
			if entries == 0 {
				continue
			}
			covered[f.Path] = true
			fd := scanner.NewCodeFinding(ruleSecretCredentialFile, f.Path, f.Line(first),
				fmt.Sprintf("%s: %d entr%s in %s%s", cf.what, entries, plural(entries, "y", "ies"), f.Path, fileNote(r, f)), cf.what)
			fd.Severity = cf.severity
			findings = append(findings, fd)
			break
		}
	}
	return findings, covered
}

var (
	sqlDumpHeader = regexp.MustCompile(`(?im)^--\s*(?:MySQL dump|MariaDB dump|PostgreSQL database dump|Dump of table|phpMyAdmin SQL Dump)|^-- Table structure for table`)
	sqlInsert     = regexp.MustCompile(`(?i)\bINSERT\s+INTO\b`)
	sqlUserColumn = regexp.MustCompile("(?i)[`\"\\s(,](?:password|passwd|password_hash|pass_hash|pwd|email|e_mail|email_address)[`\"\\s),]")
	sqlRow        = regexp.MustCompile(`\),\s*\(|(?i)\bINSERT\s+INTO\b`)
	sqlSchemaPath = regexp.MustCompile(`(?i)(?:^|/)(?:migrations?|migrate|schema|seeds?|seeders|fixtures?|tests?|__tests__|spec|examples?|samples?|docs?)/|schema\.sql$|seed`)
)

// databaseDumpFindings reports SQL dumps with rows of a users-like table.
func databaseDumpFindings(r *codebase.Repo) []scanner.Finding {
	var findings []scanner.Finding
	for _, f := range r.Files {
		if f.Test || f.Size > codebase.MaxFileSize || strings.ToLower(path.Ext(f.Path)) != ".sql" || sqlSchemaPath.MatchString(f.Path) {
			continue
		}
		text := f.Text()
		inserts := sqlInsert.FindAllStringIndex(text, -1)
		if len(inserts) == 0 || !sqlUserColumn.MatchString(text) {
			continue
		}
		rows := len(sqlRow.FindAllStringIndex(text, -1))
		if !sqlDumpHeader.MatchString(text) && rows < 3 {
			continue
		}
		findings = append(findings, scanner.NewCodeFinding(ruleSecretDatabaseDump, f.Path, f.Line(inserts[0][0]),
			fmt.Sprintf("%s: about %d row(s) inserted into tables with password or e-mail columns%s", f.Path, rows, fileNote(r, f)), ""))
	}
	return findings
}
