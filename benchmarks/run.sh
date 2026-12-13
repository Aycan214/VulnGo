#!/usr/bin/env bash
# Reproduces the numbers in benchmarks/README.md.
#
#   benchmarks/run.sh                  # every part
#   benchmarks/run.sh secrets code     # some parts: secrets deps code iac web
#
# Tools are taken from PATH unless set: GITLEAKS, OSV_SCANNER, TRIVY, SEMGREP,
# LIGHTHOUSE, PYTHON. The web part needs Docker (Juice Shop and OWASP ZAP run
# in containers) and Chrome or Edge for Lighthouse (CHROME_PATH).
# Everything is written under WORK (default: ../vulngo-bench next to the
# repository); targets are cloned at fixed versions.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
WORK=${WORK:-$(cd "$ROOT/.." && pwd)/vulngo-bench}
GITLEAKS=${GITLEAKS:-gitleaks}
OSV_SCANNER=${OSV_SCANNER:-osv-scanner}
TRIVY=${TRIVY:-trivy}
SEMGREP=${SEMGREP:-semgrep}
LIGHTHOUSE=${LIGHTHOUSE:-lighthouse}
PYTHON=${PYTHON:-python3}
export PYTHONUTF8=1 # Semgrep and the scorers write UTF-8 on Windows too

JUICE_VERSION=20.5.0
UMAMI_COMMIT=71b7be542490e6b7b342e4cf6873af592fbc1833
LEAKY_COMMIT=2e951359cac53addbee56437da3ffb546e3dfe24
PARTS=${*:-secrets deps code iac web}

T=$WORK/targets
R=$WORK/results
VULNGO=$WORK/vulngo
mkdir -p "$T" "$R"/{secrets,deps,code,iac,web}

say() { printf '\n== %s\n' "$*"; }
# timed NAME CMD...: runs CMD and appends "NAME seconds" to $R/times.txt.
timed() {
	local name=$1 start end
	shift
	start=$(date +%s.%N)
	"$@"
	end=$(date +%s.%N)
	echo "$name $("$PYTHON" -c "print(round($end - $start, 1))")" >>"$R/times.txt"
}
py() { "$PYTHON" "$@"; }
# hostpath gives Docker a path it can mount (C:/... under Git Bash).
hostpath() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi; }

say "building vulngo"
(cd "$ROOT" && go build -o "$VULNGO" .)
"$VULNGO" --version

say "targets"
if [ ! -d "$T/juice-shop" ]; then
	git clone -q --depth 1 --branch "v$JUICE_VERSION" https://github.com/juice-shop/juice-shop "$T/juice-shop"
fi
if [ ! -d "$T/umami" ]; then
	git clone -q https://github.com/umami-software/umami "$T/umami"
	git -C "$T/umami" checkout -q "$UMAMI_COMMIT"
fi
if [ ! -d "$T/leaky-repo" ]; then
	git clone -q https://github.com/Plazmaz/leaky-repo "$T/leaky-repo"
	git -C "$T/leaky-repo" checkout -q "$LEAKY_COMMIT"
fi
if [ ! -d "$T/secrets-corpus" ]; then
	(cd "$ROOT" && go run ./benchmarks/secrets-corpus -out "$T/secrets-corpus" -truth "$T/secrets-truth.json")
fi
# Juice Shop marks its vulnerable lines with "vuln-code-snippet vuln-line"
# (first challenge name on the line). Its coding-challenge fixtures and the
# fix snippets shown in the game are left out.
grep -rn --include='*.ts' --include='*.js' 'vuln-code-snippet vuln-line' "$T/juice-shop" |
	grep -v -e '/data/static/codefixes/' -e '/lib/codingChallenges.ts' -e '/node_modules/' -e '/test/' |
	sed -E "s|^$T/juice-shop/||; s|^([^:]+):([0-9]+):.*vuln-line ([A-Za-z0-9]+).*|\1:\2 \3|" | sort >"$T/juice-sast-truth.txt"
echo "juice shop: $(wc -l <"$T/juice-sast-truth.txt") marked lines"

: >"$R/times.txt"

for part in $PARTS; do
	case $part in
	secrets)
		say "secrets: vulngo vs gitleaks"
		for t in secrets-corpus leaky-repo juice-shop umami; do
			timed "vulngo-secrets-$t" sh -c "'$VULNGO' repo '$T/$t' --only secrets,history --offline --no-tui --output-format json --output-file - >'$R/secrets/vulngo-$t.json' 2>/dev/null || true"
			timed "gitleaks-$t" "$GITLEAKS" detect --source "$T/$t" --report-format json --report-path "$R/secrets/gitleaks-$t.json" --no-banner --exit-code 0 --log-level error
		done
		py "$HERE/score_secrets.py" "$T/secrets-truth.json" "$R/secrets/vulngo-secrets-corpus.json" "$R/secrets/gitleaks-secrets-corpus.json" >"$R/secrets/score.json"
		cat "$R/secrets/score.json"
		py "$HERE/score_leaky.py" "$T/leaky-repo/.leaky-meta/secrets.csv" "$R/secrets/vulngo-leaky-repo.json" "$R/secrets/gitleaks-leaky-repo.json" >"$R/secrets/score-leaky.json"
		cat "$R/secrets/score-leaky.json"
		;;
	deps)
		say "dependencies: vulngo vs osv-scanner vs Trivy"
		for t in juice-shop umami; do
			timed "vulngo-deps-$t" sh -c "'$VULNGO' repo '$T/$t' --only deps --no-tui --output-format json --output-file - >'$R/deps/vulngo-$t.json' 2>/dev/null || true"
			timed "osv-$t" sh -c "'$OSV_SCANNER' scan source -r '$T/$t' --format json >'$R/deps/osv-$t.json' 2>/dev/null || true"
			timed "trivy-deps-$t" "$TRIVY" fs --quiet --scanners vuln --format json --output "$R/deps/trivy-$t.json" "$T/$t"
			py "$HERE/score_deps.py" "$R/deps/vulngo-$t.json" "$R/deps/osv-$t.json" "$R/deps/trivy-$t.json" >"$R/deps/score-$t.json"
			cat "$R/deps/score-$t.json"
		done
		;;
	code)
		say "code: vulngo vs Semgrep on Juice Shop's marked lines; noise on Umami"
		CODE=sql,injection,xss,passwords,sessions,input,errors,routes,logging,pii,secrets,config
		timed vulngo-code-juice sh -c "'$VULNGO' repo '$T/juice-shop' --only $CODE --offline --no-tui --output-format json --output-file - >'$R/code/vulngo-juice.json' 2>/dev/null || true"
		timed semgrep-juice sh -c "cd '$T/juice-shop' && '$SEMGREP' scan --config p/default --metrics off --json --quiet -o '$R/code/semgrep-juice.json' . >/dev/null 2>&1 || true"
		# Semgrep's wider registry packs for this stack, the strongest free setup.
		WIDE="--config p/owasp-top-ten --config p/javascript --config p/typescript --config p/nodejsscan --config p/secrets"
		timed semgrep-wide-juice sh -c "cd '$T/juice-shop' && '$SEMGREP' scan $WIDE --metrics off --json --quiet -o '$R/code/semgrep-juice-wide.json' . >/dev/null 2>&1 || true"
		py "$HERE/score_sast.py" "$T/juice-sast-truth.txt" "$R/code/vulngo-juice.json" "$R/code/semgrep-juice.json" >"$R/code/score-juice.json"
		py "$HERE/score_sast.py" "$T/juice-sast-truth.txt" "$R/code/vulngo-juice.json" "$R/code/semgrep-juice-wide.json" >"$R/code/score-juice-wide.json"
		cat "$R/code/score-juice.json" "$R/code/score-juice-wide.json"
		"$VULNGO" repo "$T/umami" --only $CODE --offline --no-tui --output-format json --output-file - >"$R/code/vulngo-umami.json" 2>/dev/null || true
		(cd "$T/umami" && "$SEMGREP" scan --config p/default --metrics off --json --quiet -o "$R/code/semgrep-umami.json" . >/dev/null 2>&1 || true)
		(cd "$T/umami" && "$SEMGREP" scan $WIDE --metrics off --json --quiet -o "$R/code/semgrep-umami-wide.json" . >/dev/null 2>&1 || true)
		;;
	iac)
		say "infrastructure as code: vulngo vs Trivy config"
		for t in juice-shop umami; do
			timed "vulngo-iac-$t" sh -c "'$VULNGO' repo '$T/$t' --only docker,infra,config --offline --no-tui --output-format json --output-file - >'$R/iac/vulngo-$t.json' 2>/dev/null || true"
			timed "trivy-config-$t" "$TRIVY" config --quiet --format json --output "$R/iac/trivy-$t.json" "$T/$t"
		done
		;;
	web)
		say "live site: Juice Shop $JUICE_VERSION in Docker; vulngo vs Lighthouse and OWASP ZAP"
		docker network create bench >/dev/null 2>&1 || true
		if ! docker ps --format '{{.Names}}' | grep -qx juice; then
			docker run -d --rm --name juice --network bench -p 127.0.0.1:3000:3000 "bkimminich/juice-shop:v$JUICE_VERSION" >/dev/null
			sleep 20
		fi
		URL=http://127.0.0.1:3000
		timed vulngo-site sh -c "'$VULNGO' $URL --no-tui --output-format json --output-file - >'$R/web/vulngo-site.json' 2>/dev/null || true"
		# the whole launch check: site and code in one run
		timed vulngo-full sh -c "'$VULNGO' $URL --repo '$T/juice-shop' --no-tui --output-format json --output-file - >'$R/vulngo-full.json' 2>/dev/null || true"
		for run in 1 2 3; do
			timed "lighthouse-$run" sh -c "'$LIGHTHOUSE' $URL/ --quiet --only-categories=performance,accessibility,seo,best-practices --form-factor=mobile --throttling-method=devtools --output=json --output-path='$R/web/lighthouse-$run.json' --chrome-flags='--headless=new' >/dev/null 2>&1 || true"
		done
		chmod a+w "$R/web" 2>/dev/null || true # ZAP writes its report as its own user
		timed zap-baseline sh -c "MSYS_NO_PATHCONV=1 docker run --rm --network bench -v '$(hostpath "$R/web"):/zap/wrk:rw' zaproxy/zap-stable zap-baseline.py -t http://juice:3000 -J zap.json -m 1 -I >'$R/web/zap.log' 2>&1 || true"
		;;
	*)
		echo "unknown part: $part (secrets deps code iac web)" >&2
		exit 2
		;;
	esac
done

say "times (seconds)"
cat "$R/times.txt"
