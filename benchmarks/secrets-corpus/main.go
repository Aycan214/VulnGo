// Command secrets-corpus writes a git repository with planted secrets and
// decoys for the secrets benchmark, plus a ground-truth file listing them.
//
//	go run ./benchmarks/secrets-corpus -out /tmp/corpus -truth /tmp/truth.json
//
// Every secret has a real provider's format but random characters: none of
// them works anywhere. They are assembled at run time so this source file
// contains no key a scanner (or GitHub push protection) would match.
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// item is one planted secret or decoy: the tool should (or, for a decoy,
// must not) report the given file and line.
type item struct {
	ID      string `json:"id"`
	Kind    string `json:"kind"`
	File    string `json:"file"`
	Line    int    `json:"line"`
	Decoy   bool   `json:"decoy"`
	History bool   `json:"history,omitempty"` // only in an earlier commit
}

var rng = rand.New(rand.NewPCG(2026, 12)) // fixed seed: the same corpus every run

func pick(n int, alphabet string) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rng.IntN(len(alphabet))]
	}
	return string(b)
}

const (
	upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	hex   = "0123456789abcdef"
	b32   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	b64   = alnum + "+/"
)

func main() {
	out := flag.String("out", "secrets-corpus", "directory to create (must not exist)")
	truth := flag.String("truth", "secrets-truth.json", "where to write the ground truth (outside -out)")
	flag.Parse()
	if _, err := os.Stat(*out); err == nil {
		log.Fatalf("%s already exists", *out)
	}

	var items []item
	files := map[string][]string{}
	// add appends lines to a file and records the planted value's line.
	add := func(id, kind, file string, decoy bool, lines ...string) {
		start := len(files[file])
		files[file] = append(files[file], lines...)
		for i, l := range lines {
			if strings.Contains(l, "<<") { // marker: the line holding the value
				files[file][start+i] = strings.ReplaceAll(l, "<<", "")
				items = append(items, item{ID: id, Kind: kind, File: file, Line: start + i + 1, Decoy: decoy})
			}
		}
	}

	awsKey := "AKIA" + pick(16, b32)
	add("aws", "AWS access key", "deploy/aws-credentials", false,
		"[default]", "<<aws_access_key_id = "+awsKey, "aws_secret_access_key = "+pick(40, b64))
	add("github-pat", "GitHub token", "scripts/release.sh", false,
		"#!/bin/sh", "set -e", "<<export GITHUB_TOKEN="+"gh"+"p_"+pick(36, alnum), "gh release create \"$1\"")
	add("github-fine", "GitHub fine-grained token", "scripts/sync.py", false,
		"import requests", "", "<<TOKEN = \""+"github"+"_pat_"+pick(22, alnum)+"_"+pick(59, alnum)+"\"",
		"requests.get(\"https://api.github.com/user\", headers={\"Authorization\": f\"Bearer {TOKEN}\"})")
	add("stripe-live", "Stripe live secret key", "src/payments/stripe.js", false,
		"const Stripe = require('stripe')", "<<const stripe = Stripe('"+"sk_"+"live_"+pick(24, alnum)+"')", "module.exports = stripe")
	add("slack-bot", "Slack bot token", "src/notify/slack.ts", false,
		"import { WebClient } from '@slack/web-api'", "<<const token = '"+"xo"+"xb-"+pick(11, "0123456789")+"-"+pick(13, "0123456789")+"-"+pick(24, alnum)+"'",
		"export const slack = new WebClient(token)")
	add("slack-webhook", "Slack webhook URL", "config/alerts.yml", false,
		"alerts:", "<<  webhook: https://hooks.slack.com/"+"services/T"+pick(8, upper)+"/B"+pick(10, upper)+"/"+pick(24, alnum))
	add("openai", "OpenAI API key", "src/ai/client.py", false,
		"from openai import OpenAI", "<<client = OpenAI(api_key=\""+"sk-"+"proj-"+pick(30, alnum)+"T3Blbk"+"FJ"+pick(30, alnum)+"\")")
	add("google-api", "Google API key", "web/maps.html", false,
		"<!doctype html>", "<<<script src=\"https://maps.googleapis.com/maps/api/js?key="+"AI"+"za"+pick(35, alnum)+"\"></script>")
	pem := []string{"<<-----BEGIN RSA " + "PRIVATE KEY-----"}
	for i := 0; i < 8; i++ {
		pem = append(pem, pick(64, b64))
	}
	pem = append(pem, "-----END RSA "+"PRIVATE KEY-----")
	add("private-key", "Private key", "deploy/server.key", false, pem...)
	add("db-url", "Database URL with password", "src/db.js", false,
		"const { Pool } = require('pg')", "<<const pool = new Pool({ connectionString: 'postgres"+"://app:"+pick(18, alnum)+"@db.internal:5432/app' })", "module.exports = pool")
	add("sendgrid", "SendGrid key", "src/mail.js", false,
		"const sg = require('@sendgrid/mail')", "<<sg.setApiKey('"+"S"+"G."+pick(22, alnum)+"."+pick(43, alnum)+"')")
	add("npm", "npm token", ".npmrc", false, "registry=https://registry.npmjs.org/", "<<//registry.npmjs.org/:_authToken="+"np"+"m_"+pick(36, alnum))
	add("mailgun", "Mailgun key", "src/mailgun.php", false, "<?php", "<<$mailgunKey = 'key-"+pick(32, hex)+"';")
	add("shopify", "Shopify token", "integrations/shopify.rb", false, "require 'shopify_api'", "<<ShopifyAPI::Context.setup(api_key: 'app', api_secret_key: '"+"shp"+"at_"+pick(32, hex)+"')")
	add("twilio", "Twilio API key", "src/sms.go", false, "package sms", "", "<<const twilioKey = \""+"S"+"K"+pick(32, hex)+"\"")
	add("dotenv", ".env with secrets", ".env", false, "NODE_ENV=production", "<<JWT_SECRET="+pick(40, alnum), "DB_PASSWORD="+pick(20, alnum))
	add("config-password", "Password in config", "config/database.yml", false,
		"production:", "  adapter: postgresql", "  username: app", "<<  password: \""+pick(12, alnum)+"!"+pick(6, alnum)+"\"")
	jwtHead := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	jwtBody := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"supabase","ref":"` + strings.ToLower(pick(20, upper)) + `","role":"service_role","iat":1767225600,"exp":2082758400}`))
	add("supabase", "Supabase service_role key", "src/supabase.ts", false,
		"import { createClient } from '@supabase/supabase-js'", "<<const supabase = createClient('https://"+strings.ToLower(pick(20, upper))+".supabase.co', '"+jwtHead+"."+jwtBody+"."+pick(43, alnum)+"')")
	add("gitlab", "GitLab token", "ci/deploy.sh", false, "#!/bin/sh", "<<curl --header \"PRIVATE-TOKEN: "+"gl"+"pat-"+pick(20, alnum)+"\" https://gitlab.com/api/v4/projects")
	add("azure-storage", "Azure storage key", "src/Storage.cs", false,
		"namespace App;", "<<public static class Storage { public const string Conn = \"DefaultEndpointsProtocol=https;AccountName=appdata;AccountKey="+pick(86, b64)+"==;EndpointSuffix=core.windows.net\"; }")

	// Decoys: they look like secrets but are not; a good scanner stays quiet.
	add("decoy-placeholder", "placeholder key", "docs/SETUP.md", true,
		"# Setup", "", "<<Set `STRIPE_SECRET_KEY="+"sk_"+"live_XXXXXXXXXXXXXXXXXXXXXXXX` in your environment.")
	add("decoy-aws-example", "AWS documentation example", "docs/aws.md", true,
		"Example from the AWS docs:", "<<aws_access_key_id = AKIA"+"IOSFODNN7EXAMPLE", "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/"+"bPxRfiCYEXAMPLEKEY")
	add("decoy-env-example", "empty .env.example", ".env.example", true,
		"<<STRIPE_SECRET_KEY=", "DATABASE_URL=postgres://user:password@localhost:5432/app")
	add("decoy-env-read", "password read from the environment", "src/settings.js", true,
		"<<module.exports = { password: process.env.DB_PASSWORD, apiKey: process.env.API_KEY }")
	add("decoy-your-key", "YOUR_API_KEY placeholder", "README.md", true,
		"# Demo app", "", "<<OPENAI_API_KEY=your-api-key-here npm start")
	add("decoy-uuid", "UUID constant", "src/ids.ts", true, "<<export const TENANT_ID = '550e8400-e29b-41d4-a716-446655440000'")
	add("decoy-integrity", "lockfile integrity hash", "package-lock.json", true,
		"{", "  \"packages\": {", "    \"node_modules/left-pad\": {", "      \"version\": \"1.3.0\",",
		"<<      \"integrity\": \"sha512-"+pick(86, b64)+"==\"", "    }", "  }", "}")
	add("decoy-commit", "git commit hash", "src/version.go", true, "package version", "", "<<const Commit = \""+pick(40, hex)+"\"")
	add("decoy-data-uri", "base64 image", "web/styles.css", true, "<<.logo { background: url(data:image/png;base64,iVBORw0KGgo"+pick(120, b64)+"); }")

	write := func(rel string, lines []string) {
		p := filepath.Join(*out, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			log.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
			log.Fatal(err)
		}
	}
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", *out, "-c", "user.name=bench", "-c", "user.email=bench@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		if b, err := cmd.CombinedOutput(); err != nil {
			log.Fatalf("git %v: %v\n%s", args, err, b)
		}
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		log.Fatal(err)
	}
	git("init", "-q", "-b", "main")

	// A secret that only lives in the history: committed, then removed.
	legacy := []string{"// old payment code", "const key = '" + "sk_" + "live_" + pick(24, alnum) + "'", "module.exports = key"}
	write("src/legacy.js", legacy)
	git("add", "-A")
	git("commit", "-q", "-m", "Add legacy payment module")
	items = append(items, item{ID: "history-stripe", Kind: "Stripe key only in git history", File: "src/legacy.js", Line: 2, History: true})
	if err := os.Remove(filepath.Join(*out, "src", "legacy.js")); err != nil {
		log.Fatal(err)
	}
	for rel, lines := range files {
		write(rel, lines)
	}
	git("add", "-A")
	git("commit", "-q", "-m", "Application code")

	data, _ := json.MarshalIndent(items, "", "  ")
	if err := os.WriteFile(*truth, data, 0o644); err != nil {
		log.Fatal(err)
	}
	planted, decoys := 0, 0
	for _, it := range items {
		if it.Decoy {
			decoys++
		} else {
			planted++
		}
	}
	fmt.Printf("wrote %s: %d planted secrets, %d decoys (ground truth: %s)\n", *out, planted, decoys, *truth)
}
