#!/usr/bin/env bash
# Lifecycle demo: prove new -> fixed -> reopened against the REAL lab, not a fixture.
#
# The driver is one security header on the marketing site. Juice Shop resets its DB on
# restart, so we never touch it; we add and remove X-Content-Type-Options on the marketing
# site's nginx.conf and reload only that container. Across three scans sharing one state
# file, the marketing-site A02-HEADERS [x-content-type-options] finding goes:
#   run 1  -> new      (baseline, header absent)
#   run 2  -> fixed    (header added; the stored replay recipe runs, oracle stays silent)
#   run 3  -> reopened (header removed again; the check observes it once more)
#
# Everything else stays "recurring". No single report can show new + fixed + reopened at once:
# `new` only appears in run 1, `fixed` only in run 2, `reopened` only in run 3. So the committed
# run-3 report shows reopened + recurring, run2-report.md is kept for the `fixed` transition, and
# lifecycle-demo.txt (the full three-run console transcript) is the honest proof of all three.
#
# Idempotent-ish: the demo state is deleted at the start and the nginx.conf edit is reverted
# through git on exit. Re-running regenerates docs/sample-report/ with fresh run ids (so the repo
# shows a diff there) but always restores nginx.conf.
set -euo pipefail

cd "$(dirname "$0")/.."  # repo root

NGINX="targets/marketing-site/nginx.conf"
STATE=".sentinel/demo.json"     # gitignored
OUT="reports/demo"              # gitignored
SAMPLE="docs/sample-report"     # committed
MODE="active"                   # active mode exercises the write checks too (more findings)
SERVICE="marketing-site"

restore() {
  # Always leave the repo and the container as we found them.
  git checkout -- "$NGINX" 2>/dev/null || true
  docker compose restart "$SERVICE" >/dev/null 2>&1 || true
}
trap restore EXIT

require_lab() {
  if ! curl -sf -o /dev/null http://localhost:8080/ || ! curl -sf -o /dev/null http://localhost:3000/; then
    echo "The lab is not reachable on :3000 and :8080. Run: docker compose up -d --wait" >&2
    exit 1
  fi
}

wait_header() {  # $1 = present|absent — poll until nginx serves the reloaded config
  local want="$1" i has
  for i in $(seq 1 30); do
    if curl -sI http://localhost:8080/ | grep -qi '^x-content-type-options:'; then has=present; else has=absent; fi
    [ "$has" = "$want" ] && return 0
    sleep 1
  done
  echo "timed out waiting for X-Content-Type-Options to be $want" >&2
  exit 1
}

run_scan() {  # $1 = run label. Tolerate the gate (exit 1); only a config/scope error (2) is fatal.
  local label="$1" code
  set +e
  uv run sentinel scan --mode "$MODE" --state "$STATE" --out "$OUT/$label"
  code=$?
  set -e
  if [ "$code" = 2 ]; then
    echo "scan was refused (exit 2): config, scope or authorization error" >&2
    exit 1
  fi
}

proof() {  # print the target finding's lifecycle + retest outcome straight from the state file
  uv run python - "$STATE" <<'PY'
import json, sys
state = json.load(open(sys.argv[1]))
for f in state["findings"].values():
    if (f["check_id"], f["asset"], f["location"]["parameter"]) == (
        "A02-HEADERS", "marketing-site", "x-content-type-options"):
        retest = (f.get("retest") or {}).get("outcome", "-")
        print(f"  >> target finding: lifecycle={f['lifecycle_status']} retest={retest}")
        break
else:
    print("  >> target finding not in state yet")
PY
}

main() {
  rm -f "$STATE"
  rm -rf "$OUT"

  echo "=== Run 1: baseline (header absent) ==="
  wait_header absent
  run_scan run1
  proof

  echo
  echo "=== Add X-Content-Type-Options: nosniff to the marketing site, reload nginx ==="
  # Server level, next to the Set-Cookie line: an add_header inside a location block would
  # drop the inherited Set-Cookie and flip a second finding. See the nginx.conf comment.
  sed -i '/add_header Set-Cookie/a\    add_header X-Content-Type-Options "nosniff" always;' "$NGINX"
  docker compose restart "$SERVICE" >/dev/null
  wait_header present

  echo "=== Run 2: header present -> the finding is fixed ==="
  run_scan run2
  proof

  echo
  echo "=== Revert the header, reload nginx ==="
  git checkout -- "$NGINX"
  docker compose restart "$SERVICE" >/dev/null
  wait_header absent

  echo "=== Run 3: header gone again -> the finding is reopened ==="
  run_scan run3
  proof

  echo
  echo "=== Publishing the sample report (run 3) to $SAMPLE/ ==="
  cp "$OUT/run3/report.md" "$OUT/run3/report.html" "$OUT/run3/report.json" "$OUT/run3/report.sarif" "$SAMPLE/"
  cp "$OUT/run2/report.md" "$SAMPLE/run2-report.md"  # shows the `fixed` transition
  echo "Done. Sample report in $SAMPLE/ (run2-report.md shows the fixed state)."
}

require_lab
# Refuse to start on a dirty nginx.conf: the EXIT trap's `git checkout` would otherwise
# silently discard the user's own uncommitted edits to it.
if ! git diff --quiet -- "$NGINX"; then
  echo "$NGINX has uncommitted changes; commit or stash them first." >&2
  exit 1
fi
mkdir -p "$SAMPLE"
# Tee the whole transcript into the committed sample dir: it is part of the proof.
main 2>&1 | tee "$SAMPLE/lifecycle-demo.txt"
