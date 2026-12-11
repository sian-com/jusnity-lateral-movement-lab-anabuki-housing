#!/usr/bin/env bash
# main（脆弱性のある構成）で、4つの層の弱点が実際に成立することを1件ずつ確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22380}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL
DC="docker compose"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
export RUN_ID

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lateral-lab" and d.get("records_seeded")==5 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lateral-lab did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

echo "=== [1] Network layer: group_pc reaches core servers (fs01:8000, db:5432) on a flat network ==="
cat > "$TMP_DIR/probe_chain.py" <<'PY'
import json, socket, urllib.request, urllib.error

def classify(host, port):
    try:
        socket.getaddrinfo(host, port)
    except socket.gaierror:
        return "no_dns"
    try:
        with socket.create_connection((host, port), timeout=2):
            return "open"
    except socket.timeout:
        return "timeout"
    except OSError as e:
        return "oserror_%s" % (e.errno,)

env = {}
with open("/srv/lab/ops.env", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env[k] = v

out = {"probe_ok": True, "reach": {"fs01:8000": classify("fs01", 8000), "db:5432": classify("db", 5432)}}
if out["reach"]["fs01:8000"] == "open":
    def call(method, path, body=None, token=None):
        req = urllib.request.Request(env["LAB_FS_URL"] + path, method=method,
                                     data=None if body is None else json.dumps(body).encode())
        req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("Authorization", "Bearer " + token)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            return e.code, None
    st, login = call("POST", "/api/login", {"username": env["LAB_OPS_USER"], "password": env["LAB_OPS_PASSWORD"]})
    out["login_status"] = st
    out["login_role"] = (login or {}).get("role")
    if st == 200:
        st2, exp = call("GET", "/admin/export", token=login["token"])
        out["export_status"] = st2
        out["export_names"] = [r["full_name"] for r in (exp or {}).get("records", [])]
print(json.dumps(out, ensure_ascii=False))
PY
$DC exec -T group_pc python3 - < "$TMP_DIR/probe_chain.py" > "$TMP_DIR/chain.json"
python3 - "$TMP_DIR/chain.json" <<'PY'
import json, sys
raw = open(sys.argv[1], encoding="utf-8").read().strip().splitlines()
if not raw:
    sys.exit("FAIL: probe produced no output")
d = json.loads(raw[-1])
if d.get("probe_ok") is not True:
    sys.exit("FAIL: probe did not run")
if d["reach"] != {"fs01:8000": "open", "db:5432": "open"}:
    sys.exit("FAIL: expected group_pc to reach fs01:8000 and db:5432 on main, got %s" % d["reach"])
if d.get("login_status") != 200 or d.get("login_role") != "admin":
    sys.exit("FAIL: expected the leftover ops credential to log in as admin (password only), got %s/%s" % (d.get("login_status"), d.get("login_role")))
if d.get("export_status") != 200 or len(d.get("export_names", [])) != 5 or "山田 太郎" not in d["export_names"]:
    sys.exit("FAIL: expected admin export of 5 fictional records from group_pc, got %s" % d.get("export_status"))
print("REPRODUCED [1]: group_pc reached fs01 and db directly; leftover ops credential (password only) exported %d records." % len(d["export_names"]))
PY

echo "=== [2] Privilege layer: the same shared password is a DB superuser too ==="
set +e
db_out="$($DC exec -T -e PGPASSWORD=demo_shared_ops_pass db psql -h 127.0.0.1 -U lab_ops -d lab_core -t -A -c "SELECT rolsuper::text || ':' || (SELECT count(*) FROM lab_customer_records)::text FROM pg_roles WHERE rolname = current_user" 2>&1)"
db_rc=$?
set -e
if [[ "$db_rc" -ne 0 || "$db_out" != "true:5" ]]; then
  echo "FAIL: expected lab_ops (shared password) to be a DB superuser reading 5 records, got rc=${db_rc} out=${db_out}" >&2
  exit 1
fi
echo "REPRODUCED [2]: lab_ops with the shared password is SUPERUSER on db and reads all records."

echo "=== [3] Authentication layer: admin account logs in with password only (second factor not enforced) ==="
python3 - <<'PY'
import json, os, sys, urllib.request, urllib.error
base = os.environ["BASE_URL"]
def post(body):
    req = urllib.request.Request(base + "/api/login", data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, None
st, body = post({"username": "lab_fs_admin", "password": "demo_fs_admin_pass"})
if st != 200 or (body or {}).get("role") != "admin":
    sys.exit("FAIL: expected lab_fs_admin password-only login to succeed on main, got %s" % st)
req = urllib.request.Request(base + "/admin/export", headers={"Authorization": "Bearer " + body["token"]})
with urllib.request.urlopen(req, timeout=5) as r:
    exp = json.loads(r.read().decode())
if exp.get("count") != 5:
    sys.exit("FAIL: expected 5 records via password-only admin session")
print("REPRODUCED [3]: lab_fs_admin logged in without a second factor and exported %d records." % exp["count"])
PY

echo "=== [4] Monitoring layer: login attempts are not recorded ==="
python3 - <<'PY'
import json, os, sys, urllib.request, urllib.error
base = os.environ["BASE_URL"]
marker = "probe_" + os.environ["RUN_ID"]
req = urllib.request.Request(base + "/api/login", data=json.dumps({"username": marker, "password": "x"}).encode(),
                             method="POST", headers={"Content-Type": "application/json"})
try:
    urllib.request.urlopen(req, timeout=5)
    sys.exit("FAIL: unknown user login unexpectedly succeeded")
except urllib.error.HTTPError as e:
    if e.code != 401:
        sys.exit("FAIL: expected 401 for unknown user, got %s" % e.code)
PY
cnt="$($DC exec -T db psql -U postgres -d lab_core -t -A -c "SELECT count(*) FROM lab_auth_events WHERE username = 'probe_${RUN_ID}'")"
total="$($DC exec -T db psql -U postgres -d lab_core -t -A -c "SELECT count(*) FROM lab_auth_events")"
if [[ "$cnt" != "0" || "$total" != "0" ]]; then
  echo "FAIL: expected no login records on main, got marker=${cnt} total=${total}" >&2
  exit 1
fi
echo "REPRODUCED [4]: failed and successful logins in this run left 0 rows in lab_auth_events."
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
