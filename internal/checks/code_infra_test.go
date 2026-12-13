package checks

import (
	"strings"
	"testing"
)

func TestInfraFiles(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		".github/workflows/pr.yml": `name: PR
on:
  pull_request_target:
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: tj-actions/changed-files@v44
      - uses: some/action@0123456789abcdef0123456789abcdef01234567
      - run: echo "Title: ${{ github.event.pull_request.title }}"
      - name: deploy
        run: |
          echo building
          echo ${{ secrets.DEPLOY_KEY }} | base64
      - env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE"
`,
		".github/workflows/ok.yml": "name: ok\non: push\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n",
		"k8s/deploy.yaml": `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      hostNetwork: true
      containers:
        - name: web
          image: shop/web:1.2.0
          securityContext:
            privileged: true
---
apiVersion: v1
kind: Secret
metadata:
  name: db
stringData:
  password: hunter2hunter2
`,
		"k8s/good.yaml": "kind: Deployment\nspec:\n  template:\n    spec:\n      securityContext:\n        runAsNonRoot: true\n      containers:\n        - name: a\n          resources:\n            limits:\n              memory: 256Mi\n",
		"main.tf": `resource "aws_s3_bucket_acl" "uploads" {
  bucket = aws_s3_bucket.uploads.id
  acl    = "public-read"
}
resource "aws_security_group" "db" {
  ingress {
    from_port   = 5432
    to_port     = 5432
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group" "web" {
  ingress {
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_db_instance" "main" {
  publicly_accessible = true
  storage_encrypted   = false
}
`,
	})
	got := byRule(runCode(t, dir, Infra()))
	expect := func(rule string, want ...string) {
		t.Helper()
		if loc := locations(got[rule]); loc != strings.Join(want, " ") {
			t.Errorf("%s: got %q, want %q", rule, loc, strings.Join(want, " "))
		}
	}
	expect("infra.gha-pwn-request", ".github/workflows/pr.yml:10")
	expect("infra.gha-script-injection", ".github/workflows/pr.yml:13")
	expect("infra.gha-secret-echo", ".github/workflows/pr.yml:17")
	expect("infra.gha-unpinned-action", ".github/workflows/pr.yml:11")
	expect("infra.gha-permissions", ".github/workflows/pr.yml")
	if len(got["infra.k8s-privileged"]) != 2 || len(got["infra.k8s-root"]) != 1 || len(got["infra.k8s-no-limits"]) != 1 || len(got["infra.k8s-secret-committed"]) != 1 {
		t.Errorf("k8s: privileged %v root %v limits %v secret %v", locations(got["infra.k8s-privileged"]), locations(got["infra.k8s-root"]), locations(got["infra.k8s-no-limits"]), locations(got["infra.k8s-secret-committed"]))
	}
	for _, f := range got["infra.k8s-root"] {
		if f.URL != "k8s/deploy.yaml" {
			t.Errorf("good.yaml runs as non-root: %s", f.Location())
		}
	}
	expect("infra.tf-public-bucket", "main.tf:3")
	expect("infra.tf-public-db", "main.tf:20")
	expect("infra.tf-unencrypted", "main.tf:21")
	if f := got["infra.tf-open-port"]; len(f) != 1 || !strings.Contains(f[0].Evidence, "5432 (PostgreSQL)") {
		t.Errorf("open port (443 is fine): %v", f)
	}
}

func TestTerraformNetworkAndEncryption(t *testing.T) {
	dir := writeRepo(t, map[string]string{
		"infra/main.tf": `resource "aws_security_group" "app" {
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["10.0.0.0/8"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group" "wide" {
  ingress {
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_security_group_rule" "range" {
  type        = "ingress"
  from_port   = 3300
  to_port     = 3400
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}
resource "aws_efs_file_system" "data" {
  creation_token = "data"
}
resource "aws_efs_file_system" "fromvar" {
  encrypted = var.efs_encrypted
}
resource "aws_ebs_volume" "unknown" {
  encrypted = var.not_declared
}
resource "aws_lb_listener" "http" {
  port     = 80
  protocol = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
resource "aws_lb_listener" "redirect" {
  port     = 80
  protocol = "HTTP"
  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}
`,
		"infra/variables.tf":     "variable \"efs_encrypted\" {\n  type    = bool\n  default = true\n}\n",
		"infra/terraform.tfvars": "efs_encrypted = false\n",
	})
	got := byRule(runCode(t, dir, Infra()))
	var open []string
	for _, f := range got["infra.tf-open-port"] {
		open = append(open, f.Evidence)
	}
	if len(open) != 2 || !strings.Contains(open[0], "aws_security_group.wide opens every port") || !strings.Contains(open[1], "3306 (MySQL)") {
		t.Errorf("open ports (egress and a private SSH rule are fine): %q", open)
	}
	if loc := locations(got["infra.tf-unencrypted"]); loc != "infra/main.tf:29 infra/main.tf:33" {
		t.Errorf("unencrypted (default off, tfvars false; an unknown variable is skipped): %q", loc)
	}
	if loc := locations(got["infra.tf-http-listener"]); loc != "infra/main.tf:40" {
		t.Errorf("HTTP listener (the redirect one is fine): %q", loc)
	}
}

func TestHostingHeaders(t *testing.T) {
	plain := writeRepo(t, map[string]string{"index.html": "<h1>hi</h1>", "netlify.toml": "[build]\n  publish = \".\"\n"})
	if f := byRule(runCode(t, plain, Config()))["config.no-security-headers"]; len(f) != 1 || !strings.Contains(f[0].Evidence, "netlify.toml") {
		t.Errorf("static site without headers: %v", f)
	}
	withHeaders := writeRepo(t, map[string]string{"index.html": "<h1>hi</h1>", "netlify.toml": "[[headers]]\n  for = \"/*\"\n  [headers.values]\n    X-Frame-Options = \"DENY\"\n"})
	if f := byRule(runCode(t, withHeaders, Config()))["config.no-security-headers"]; len(f) != 0 {
		t.Errorf("headers set in netlify.toml count: %v", f)
	}
}
