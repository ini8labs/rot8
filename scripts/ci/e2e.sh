#!/bin/sh
# shellcheck disable=SC2016 # the jq filters in single quotes use jq's own $variables
# End-to-end check of a built rot8 binary, the way a user runs it:
#   1. scan examples/demo-repo and check the three report files with jq
#   2. start `rot8 serve` on a free port, sign in with the local email link and create an agent key
#   3. scan again with --upload, then read the scan back from the dashboard with curl
#
#   ROT8_BIN=target/release/rot8 scripts/ci/e2e.sh
#
# Needs curl and jq. Talks only to 127.0.0.1. Runs with its own empty HOME, so it never uses this
# machine's saved connection. E2E_OUT=<dir> keeps every output there (for CI artifacts); otherwise
# a temporary folder is used and removed.
set -eu

cd "$(dirname "$0")/../.."
BIN=${ROT8_BIN:-target/release/rot8}
case "$BIN" in /*) ;; *) BIN="$PWD/$BIN" ;; esac
DEMO="$PWD/examples/demo-repo"

fail() { echo "e2e: FAIL: $*" >&2; exit 1; }
ok() { echo "e2e: ok   $*"; }
# expect <what> <jq filter> <file> [jq options...]: the filter must be true for the file
expect() {
  what=$1; filter=$2; file=$3; shift 3
  jq -e "$@" "$filter" "$file" >/dev/null || fail "$what: $filter on $file"
  ok "$what"
}

[ -x "$BIN" ] || fail "no rot8 binary at $BIN (build it, or set ROT8_BIN)"
for tool in curl jq; do command -v "$tool" >/dev/null 2>&1 || fail "$tool is needed"; done

if [ -n "${E2E_OUT:-}" ]; then
  work=$E2E_OUT; keep=1
  # only ever empty a folder this script made (it leaves a marker), never one that holds other files
  if [ -d "$work" ] && [ -n "$(ls -A "$work")" ] && [ ! -f "$work/.rot8-e2e" ]; then
    fail "E2E_OUT=$work is not empty and was not made by this script; refusing to delete it"
  fi
  rm -rf "$work"; mkdir -p "$work"; : >"$work/.rot8-e2e"
  work=$(cd "$work" && pwd)
else
  work=$(mktemp -d); keep=0
fi
pid=""
cleanup() {
  status=$?
  if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
  if [ "$status" -ne 0 ] && [ -f "$work/serve.log" ]; then echo "--- rot8 serve output" >&2; cat "$work/serve.log" >&2; fi
  if [ "$keep" -eq 0 ]; then rm -rf "$work"; fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# a clean environment: no saved connection, no ROT8_* settings, no mail or Google sign-in
mkdir -p "$work/home"
HOME="$work/home"; XDG_CONFIG_HOME="$work/home/.config"
export HOME XDG_CONFIG_HOME
unset ROT8_URL ROT8_KEY ROT8_DOMAIN ROT8_BASE_URL ROT8_RESEND_KEY ROT8_MAIL_FROM ROT8_GOOGLE_CLIENT_ID ROT8_GOOGLE_CLIENT_SECRET

# ------------------------------------------------------------------ 1. a scan and its reports
version=$("$BIN" --version)
case "$version" in "rot8 "*) ok "$version" ;; *) fail "unexpected --version: $version" ;; esac

"$BIN" scan --repos "$DEMO" --out "$work/out" --no-upload >"$work/scan.log" 2>&1 || { cat "$work/scan.log" >&2; fail "the scan failed"; }
for f in rot8-report.json rot8-report.html rot8-cbom.json; do
  [ -s "$work/out/$f" ] || fail "the scan did not write $f"
done
ok "the scan wrote rot8-report.json, rot8-report.html and rot8-cbom.json"

report="$work/out/rot8-report.json"
cbom="$work/out/rot8-cbom.json"
expect "the report names the demo repository" '.mode == "scan" and .target == $t' "$report" --arg t "$DEMO"
expect "counts add up to the locks" '(.counts | .now + .next + .later + .vendor + .safe) == (.locks | length) and (.locks | length) > 0' "$report"
expect "findings are merged into fewer locks" '.findings > (.locks | length)' "$report"
expect "the score is 0 to 99" '.score >= 0 and .score < 100' "$report"
expect "rotate-now locks are ranked 1, 2, ..." '[.locks[] | select(.priority == "Now") | .rank] == [range(1; .counts.now + 1)]' "$report"
expect "the nginx edge config is the first lock, a quick win" '.locks[0].title == "api.example.internal" and .locks[0].fix == "Quick win"' "$report"
expect "the CA committed twice is one lock" 'any(.locks[]; .title == "Example Internal Root CA" and .priority == "Now" and (.places | length) == 2)' "$report"
expect "the hybrid post-quantum config is safe" 'any(.locks[]; .title == "status.example.internal" and .priority == "Safe")' "$report"
expect "the CBOM is CycloneDX 1.6" '.bomFormat == "CycloneDX" and .specVersion == "1.6"' "$cbom"
expect "the CBOM has one component per lock" '(.components | length) == ($r[0].locks | length)' "$cbom" --slurpfile r "$report"
grep -qF "<title>Rot8 · $DEMO</title>" "$work/out/rot8-report.html" || fail "the HTML report has no title for the demo repository"
ok "the HTML report is titled after the demo repository"

# ------------------------------------------------------------------ 2. a local dashboard
free_port() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
  else
    awk 'BEGIN { srand(); print 20000 + int(rand() * 40000) }'
  fi
}
# another process can take the free port before serve binds it: up to 3 attempts on new ports
attempt=0
while :; do
  attempt=$((attempt + 1))
  port=$(free_port)
  base="http://127.0.0.1:$port"
  ROT8_BASE_URL="$base" "$BIN" serve --port "$port" --data "$work/dashboard.db" >"$work/serve.log" 2>&1 &
  pid=$!
  tries=0
  up=0
  while [ "$tries" -le 30 ]; do
    if curl -fsS -o /dev/null "$base/" 2>/dev/null; then up=1; break; fi
    kill -0 "$pid" 2>/dev/null || break
    tries=$((tries + 1))
    sleep 1
  done
  [ "$up" -eq 1 ] && break
  kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; pid=""
  [ "$attempt" -lt 3 ] || fail "rot8 serve did not answer after 3 attempts"
done
ok "rot8 serve answers on $base"

# sign in: with no mail service on a local address, the page shows the link that would have been sent
jar="$work/cookies.txt"
curl -fsS -c "$jar" --data-urlencode "email=ci@example.com" --data-urlencode "next=/app" "$base/auth/email" >"$work/signin.html"
link=$(grep -o "$base/auth/email/verify?token=[0-9a-f]*" "$work/signin.html" | head -n 1)
[ -n "$link" ] || fail "no local sign-in link on the page"
curl -fsS -o /dev/null -c "$jar" -b "$jar" "$link"
where=$(curl -fsS -o /dev/null -w '%{redirect_url}' -b "$jar" "$base/app")
view=$(printf '%s\n' "$where" | sed -n 's#.*/app/w/\([0-9a-f]*\)/start$#\1#p')
[ -n "$view" ] || fail "signing in did not create a workspace (redirect: $where)"
ok "signed in; workspace $view"

curl -fsS -b "$jar" --data-urlencode "label=ci" "$base/app/w/$view/agents/new" >"$work/agents.html"
key=$(grep -o 'r8k_[0-9a-f]\{32\}' "$work/agents.html" | head -n 1)
[ -n "$key" ] || fail "no agent key on the agents page"
ok "created an agent key"

# ------------------------------------------------------------------ 3. upload and read it back
"$BIN" scan --repos "$DEMO" --out "$work/out2" --upload "$base" --key "$key" --yes >"$work/upload.log" 2>&1 || { cat "$work/upload.log" >&2; fail "the upload scan failed"; }
grep -qF "Uploaded. Dashboard: $base/app/w/$view" "$work/upload.log" || { cat "$work/upload.log" >&2; fail "the scan did not report its upload"; }
ok "the scan uploaded to the dashboard"

curl -fsS -b "$jar" "$base/app/w/$view/status" >"$work/status.json"
expect "the dashboard has one finished scan" '.scans == 1 and .live == null' "$work/status.json"
curl -fsS -b "$jar" "$base/app/w/$view/scans" >"$work/scans.html"
grep -qF "1 uploaded" "$work/scans.html" || fail "the scans page does not list the upload"
grep -qF "$DEMO" "$work/scans.html" || fail "the scans page does not name the demo repository"
ok "the scans page lists the upload"
curl -fsS -b "$jar" -o "$work/dashboard-cbom.json" "$base/app/w/$view/cbom"
expect "the dashboard CBOM matches the uploaded report" '(.components | length) == ($r[0].locks | length)' "$work/dashboard-cbom.json" --slurpfile r "$work/out2/rot8-report.json"
curl -fsS -H "Authorization: Bearer $key" "$base/api/workspace" >"$work/workspace.json"
expect "the agent key names its workspace" '.dashboard == $d' "$work/workspace.json" --arg d "/app/w/$view"

if "$BIN" scan --repos "$DEMO" --out "$work/out3" --upload "$base" --key r8k_00000000000000000000000000000000 --yes >"$work/refused.log" 2>&1; then
  fail "an upload with an unknown key exited 0"
fi
grep -qF "unknown upload key" "$work/refused.log" || fail "a refused upload does not say why"
curl -fsS -b "$jar" "$base/app/w/$view/status" >"$work/status.json"
expect "a refused upload stores nothing" '.scans == 1' "$work/status.json"

echo "e2e: all checks passed"
