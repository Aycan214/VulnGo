#!/usr/bin/env bash
# Runs vulngo and saves its exit code; the action's last step applies it, so
# the comment and the code-scanning upload happen even when the gate fails.
set -uo pipefail

out="$RUNNER_TEMP/vulngo-report"
rm -rf "$out"
mkdir -p "$out"

url="${INPUT_URL:-}"
repo="${INPUT_REPO:-auto}"
if [ "$repo" = auto ]; then
  repo=""
  # Scan the code too when the workflow checked it out.
  if [ -n "$(ls -A "${GITHUB_WORKSPACE:-.}" 2>/dev/null)" ]; then
    repo="${GITHUB_WORKSPACE:-.}"
  fi
fi
if [ -z "$url" ] && [ -z "$repo" ]; then
  echo "::error::Nothing to scan: set url, or check out the code (actions/checkout) before this step."
  echo "exit-code=2" >> "$GITHUB_OUTPUT"
  exit 0
fi

args=()
if [ -n "$url" ]; then
  args+=("$url")
  [ -n "$repo" ] && args+=(--repo "$repo")
else
  args+=(repo "$repo")
fi
case "${INPUT_FAIL_ON:-}" in
  "" | none) ;;
  *) args+=(--fail-on "$INPUT_FAIL_ON") ;;
esac
formats=json,markdown
[ "${INPUT_SARIF:-}" = true ] && formats=json,markdown,sarif
read -r -a extra <<< "${INPUT_ARGS:-}"

vulngo "${args[@]}" --no-tui --output-format "$formats" --output-dir "$out" ${extra[@]+"${extra[@]}"}
code=$?

{
  echo "exit-code=$code"
  echo "report-dir=$out"
  if [ -f "$out/vulngo-report.json" ]; then
    echo "score=$(jq -r '.readiness.score' "$out/vulngo-report.json")"
    echo "verdict=$(jq -r '.readiness.verdict' "$out/vulngo-report.json")"
  fi
  [ -f "$out/vulngo-report.md" ] && echo "markdown=$out/vulngo-report.md"
  [ -f "$out/vulngo-report.sarif" ] && echo "sarif=$out/vulngo-report.sarif"
} >> "$GITHUB_OUTPUT"
exit 0
