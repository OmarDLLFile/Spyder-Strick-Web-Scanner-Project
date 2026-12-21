#!/usr/bin/env bash
# Automated Spyder-Strick benchmark against a local OWASP Juice Shop.
#
# Starts a FRESH Juice Shop container bound to 127.0.0.1 only (the app is
# deliberately vulnerable — never publish it on a LAN interface), waits for
# HTTP 200, records the image digest + Spyder commit, then runs TWO scans:
#   1. unauthenticated  -> reports/juice-shop-benchmark-<ts>/unauthenticated/
#   2. authenticated    -> reports/juice-shop-benchmark-<ts>/authenticated/
# Finally ONE combined report (combined-report.json/html/csv) merges all
# findings across auth states with attack paths recomputed.
# For (2) a random lab user is registered and logged in automatically; the
# generated password and token live only in this process's memory/environment
# and are never printed, logged or written to a report. If registration or
# login fails, the unauthenticated results are kept and the failure is
# reported. The container is always stopped on exit.
#
# Optional: export SPYDER_AUTH_TOKEN=<lab test token> to skip registration
# and use that token for the authenticated scan instead.
# Overrides: JUICE_SHOP_IMAGE, JUICE_SHOP_PORT, SPYDER_PYTHON.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

IMAGE="${JUICE_SHOP_IMAGE:-bkimminich/juice-shop}"
CONTAINER="${JUICE_SHOP_CONTAINER:-spyder-juice-shop-benchmark}"
PORT="${JUICE_SHOP_PORT:-3000}"
TARGET="http://127.0.0.1:${PORT}"

if [[ -n "${SPYDER_PYTHON:-}" ]]; then
    PYTHON="${SPYDER_PYTHON}"
elif [[ -x ".venv/bin/python" ]]; then
    PYTHON=".venv/bin/python"
else
    PYTHON="python3"
fi

for tool in docker curl; do
    if ! command -v "${tool}" >/dev/null 2>&1; then
        echo "[!] ${tool} is not installed or not on PATH." >&2
        exit 1
    fi
done
if ! docker info >/dev/null 2>&1; then
    echo "[!] Docker daemon is not reachable (is the service running / are you in the docker group?)." >&2
    exit 1
fi
if [[ ! -f "main.py" ]]; then
    echo "[!] main.py not found in ${REPO_ROOT} — run this from the Spyder-Strick checkout." >&2
    exit 1
fi

cleanup() {
    docker rm -f "${CONTAINER}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[+] Pulling ${IMAGE} ..."
docker pull "${IMAGE}"

# Fresh container every run so benchmark results stay repeatable.
cleanup
echo "[+] Starting Juice Shop on ${TARGET} (loopback only) ..."
docker run -d --rm --name "${CONTAINER}" -p "127.0.0.1:${PORT}:3000" "${IMAGE}" >/dev/null

echo "[+] Waiting for HTTP 200 ..."
ready=0
for _ in $(seq 1 60); do
    if curl -fsS -o /dev/null "${TARGET}/" 2>/dev/null; then
        ready=1
        break
    fi
    sleep 2
done
if [[ "${ready}" -ne 1 ]]; then
    echo "[!] Juice Shop did not answer HTTP 200 on ${TARGET} in time. Last logs:" >&2
    docker logs --tail 30 "${CONTAINER}" >&2 || true
    exit 1
fi
echo "[+] Juice Shop is up: ${TARGET}"

TIMESTAMP="$(date +%Y%m%d-%H%M%S)"
OUT_DIR="reports/juice-shop-benchmark-${TIMESTAMP}"
mkdir -p "${OUT_DIR}"
docker image inspect "${IMAGE}" --format '{{index .RepoDigests 0}}' \
    > "${OUT_DIR}/juice-shop-image.txt" 2>/dev/null \
    || docker image inspect "${IMAGE}" --format '{{.Id}}' > "${OUT_DIR}/juice-shop-image.txt"
git rev-parse HEAD > "${OUT_DIR}/spyder-commit.txt" 2>/dev/null \
    || echo "unknown (not a git checkout)" > "${OUT_DIR}/spyder-commit.txt"
echo "[+] Image:  $(cat "${OUT_DIR}/juice-shop-image.txt")"
echo "[+] Commit: $(cat "${OUT_DIR}/spyder-commit.txt")"
echo "[+] Reports: ${OUT_DIR}"

run_scan() {
    local label="$1" out_dir="$2" token="${3:-}"
    mkdir -p "${out_dir}"
    local args=(
        main.py
        -u "${TARGET}"
        --authorize
        --depth 3
        --intensity high
        --workers 10
        --delay 0.1
        --max-requests 5000
        --output-dir "${out_dir}"
    )
    if [[ -n "${token}" ]]; then
        args+=(--auth "Bearer ${token}")
    fi
    echo "[+] ${label} scan -> ${out_dir}"
    "${PYTHON}" "${args[@]}" 2>&1 | tee "${out_dir}/benchmark-console.log"
}

print_summary() {
    local label="$1" out_dir="$2"
    echo
    echo "========== Benchmark Summary: ${label} =========="
    "${PYTHON}" - "${out_dir}" <<'PY'
import glob, json, os, sys
out_dir = sys.argv[1]
reports = sorted(glob.glob(os.path.join(out_dir, "report_*.json")))
if not reports:
    print("No JSON report was produced.")
    raise SystemExit(1)
with open(reports[-1], encoding="utf-8") as fh:
    data = json.load(fh)
counts = data.get("severity_counts", {})
print(f"Report:            {reports[-1]}")
print(f"Unique findings:   {data.get('total_findings', 0)}")
print(f"Occurrences:       {data.get('total_occurrences', data.get('total_findings', 0))}")
print("Severity:          " + ", ".join(
    f"{name}={counts.get(name, 0)}" for name in ("critical", "high", "medium", "low", "info")))
print(f"Attack paths:      {len(data.get('attack_paths', []))}")
for finding in data.get("findings", []):
    print(f"  [{finding.get('severity', '?'):8}] {finding.get('type', '?')} "
          f"x{finding.get('occurrence_count', 1)} "
          f"({finding.get('method', 'GET')} {finding.get('endpoint_template', finding.get('url', ''))})")
PY
}

# 1) Unauthenticated scan — always runs, always kept.
run_scan "Unauthenticated" "${OUT_DIR}/unauthenticated"
print_summary "unauthenticated" "${OUT_DIR}/unauthenticated"

# 2) Authenticated scan — register a random lab user and log in, unless a
#    token was supplied. Credentials stay in memory; only the token is
#    captured from the helper's stdout into a shell variable.
AUTH_TOKEN="${SPYDER_AUTH_TOKEN:-}"
if [[ -z "${AUTH_TOKEN}" ]]; then
    echo "[+] Registering a random lab user for the authenticated scan ..."
    AUTH_TOKEN="$("${PYTHON}" - "${TARGET}" <<'PY'
import json, secrets, sys, urllib.error, urllib.request

target = sys.argv[1]
email = f"spyder-{secrets.token_hex(6)}@example.local"
password = "Sp-" + secrets.token_urlsafe(18)

def call(method, path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(
        target + path, data=data, method=method,
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read() or b"{}")
        except Exception:
            return exc.code, {}

# Minimal registration first; add a security question only if required.
status, _ = call("POST", "/api/Users",
                 {"email": email, "password": password, "passwordRepeat": password})
if status not in (200, 201):
    q_status, questions = call("GET", "/api/SecurityQuestions")
    items = questions.get("data") if isinstance(questions, dict) else None
    if q_status == 200 and items:
        status, _ = call("POST", "/api/Users", {
            "email": email, "password": password, "passwordRepeat": password,
            "securityQuestion": items[0],
            "securityAnswer": secrets.token_hex(8),
        })
if status not in (200, 201):
    print(f"registration failed (HTTP {status})", file=sys.stderr)
    raise SystemExit(1)

status, body = call("POST", "/rest/user/login",
                    {"email": email, "password": password})
token = ""
if isinstance(body, dict):
    token = (body.get("authentication") or {}).get("token") or ""
if status != 200 or not token:
    print(f"login failed (HTTP {status})", file=sys.stderr)
    raise SystemExit(1)
sys.stdout.write(token)  # captured by the shell; never logged
PY
    )" || AUTH_TOKEN=""
fi

if [[ -n "${AUTH_TOKEN}" ]]; then
    run_scan "Authenticated" "${OUT_DIR}/authenticated" "${AUTH_TOKEN}"
    print_summary "authenticated" "${OUT_DIR}/authenticated"
    # 3) Workflow probes: mass assignment, two-user BOLA, JWT checks.
    #    Token passes via environment only, never argv/logs/reports.
    echo "[+] Workflow probes (mass assignment / BOLA / JWT) ..."
    SPYDER_AUTH_TOKEN="${AUTH_TOKEN}" "${PYTHON}" scripts/workflow_probes.py \
        "${TARGET}" "${OUT_DIR}/workflow-probes.json" "${OUT_DIR}" \
        || echo "[!] Workflow probes failed; scan results are kept." >&2
else
    echo "[!] Authenticated scan skipped: lab-user registration/login failed." >&2
    echo "[!] Unauthenticated results are kept in ${OUT_DIR}/unauthenticated" >&2
fi
unset AUTH_TOKEN

# 3b) DOM XSS probe: real headless browser (selenium), execution-flag
#     proof only. Skips cleanly with a recorded reason when no
#     Chrome/Chromium + chromedriver is available; never downloads a
#     driver silently and never fails the benchmark.
echo "[+] DOM XSS probe (headless browser) ..."
"${PYTHON}" scripts/dom_xss_probe.py \
    "${TARGET}" "${OUT_DIR}/dom-xss-probe.json" "${OUT_DIR}" \
    || echo "[!] DOM XSS probe failed; scan results are kept." >&2

ls -lh "${OUT_DIR}" "${OUT_DIR}/unauthenticated" 2>/dev/null || true
# 4) ONE combined report merging unauthenticated + authenticated +
#    workflow-probe findings (individual reports are kept). Printed last.
"${PYTHON}" scripts/combined_report.py "${OUT_DIR}" \
    || echo "[!] Combined report failed; individual reports are kept." >&2
echo "[+] Done. Juice Shop container will now be stopped."
