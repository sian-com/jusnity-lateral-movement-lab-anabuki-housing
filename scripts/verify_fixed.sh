#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層の修正を別々に確かめる。
# どれか1つの層の修正を戻すと失敗する。各層の正常系も確かめる。1件でも違えば終了コード 1。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22380}"
BASE_URL="http://127.0.0.1:${PORT}"
DC="docker compose"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
RUN_ID="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
export BASE_URL TMP_DIR RUN_ID PORT

# HTTP と確認コードの小さな道具（判定は if と sys.exit で行い、assert は使わない）
cat > "$TMP_DIR/labkit.py" <<'PY'
import hashlib, hmac, json, os, time, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]

def call(method, path, body=None, token=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw = r.read().decode("utf-8", "replace")
            st = r.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        st = e.code
    try:
        return st, json.loads(raw)
    except ValueError:
        return st, raw

def demo_otp(seed, step):
    d = hmac.new(seed.encode(), str(step).encode(), hashlib.sha256).digest()
    return "%06d" % (int.from_bytes(d[:4], "big") % 1000000)

def fresh_otp(seed):
    # 30秒の切れ目をまたがないよう、残りが3秒未満なら待つ
    if 30 - (time.time() % 30) < 3:
        time.sleep(3.5)
    return demo_otp(seed, int(time.time()) // 30)

def wrong_otp(seed):
    now = int(time.time()) // 30
    near = {demo_otp(seed, now + k) for k in (-2, -1, 0, 1, 2)}
    for n in range(1000000):
        c = "%06d" % ((int(demo_otp(seed, now)) + 1 + n) % 1000000)
        if c not in near:
            return c
    raise SystemExit("FAIL: could not build a wrong code")
PY

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lateral-lab" and d.get("variant")=="hardened-solution" and d.get("records_seeded")==5 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-lateral-lab (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

echo "=== [1] L1 network: group_pc cannot reach fs01/db/gateway by name or IP; only the gateway is published ==="
gpc_cid="$($DC ps -q group_pc)"
fs_cid="$($DC ps -q fs01)"
db_cid="$($DC ps -q db)"
gw_cid="$($DC ps -q gateway)"
for pair in "group_pc:${gpc_cid}" "fs01:${fs_cid}" "db:${db_cid}" "gateway:${gw_cid}"; do
  if [[ -z "${pair#*:}" ]]; then
    echo "FAIL: container ${pair%%:*} is not running" >&2
    exit 1
  fi
done
for c in "$gpc_cid" "$fs_cid" "$db_cid" "$gw_cid"; do
  docker inspect -f '{{json .NetworkSettings.Networks}}' "$c" > "$TMP_DIR/net_${c}.json"
  docker inspect -f '{{json .NetworkSettings.Ports}}' "$c" > "$TMP_DIR/ports_${c}.json"
done
python3 - "$TMP_DIR" "$gpc_cid" "$fs_cid" "$db_cid" "$gw_cid" > "$TMP_DIR/targets.txt" <<'PY'
import json, os, sys
d, gpc, fs, db, gw = sys.argv[1:6]
def nets(c):
    return json.load(open(os.path.join(d, "net_%s.json" % c)))
def ports(c):
    return json.load(open(os.path.join(d, "ports_%s.json" % c))) or {}
shared = set(nets(gpc)) & (set(nets(fs)) | set(nets(db)) | set(nets(gw)))
if shared:
    sys.exit("FAIL: group_pc shares networks with core/gateway servers: %s" % sorted(shared))
for name, c in (("group_pc", gpc), ("fs01", fs), ("db", db)):
    if any(v for v in ports(c).values()):
        sys.exit("FAIL: %s publishes host ports: %s" % (name, ports(c)))
gw_ports = ports(gw)
b = gw_ports.get("8080/tcp") or []
others = [k for k, v in gw_ports.items() if v and k != "8080/tcp"]
if others or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != os.environ["PORT"]:
    sys.exit("FAIL: gateway is not bound strictly to 127.0.0.1:%s: %s" % (os.environ["PORT"], gw_ports))
targets = ["fs01:8000", "db:5432", "gateway:8080"]
for c, port in ((fs, 8000), (db, 5432), (gw, 8080)):
    ips = [v.get("IPAddress") for v in nets(c).values() if v.get("IPAddress")]
    if not ips:
        sys.exit("FAIL: no IP address found for a core/gateway container")
    targets += ["%s:%d" % (ip, port) for ip in ips]
print(" ".join(dict.fromkeys(targets)))
PY
cat > "$TMP_DIR/probe.py" <<'PY'
import json, socket, sys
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
res = {}
for t in sys.argv[1:]:
    h, p = t.rsplit(":", 1)
    res[t] = classify(h, int(p))
print(json.dumps({"probe_ok": True, "hostname": socket.gethostname(), "reach": res}))
PY
# shellcheck disable=SC2046
$DC exec -T group_pc python3 - $(cat "$TMP_DIR/targets.txt") < "$TMP_DIR/probe.py" > "$TMP_DIR/probe_out.json"
python3 - "$TMP_DIR/probe_out.json" "$TMP_DIR/targets.txt" <<'PY'
import json, sys
lines = open(sys.argv[1]).read().strip().splitlines()
targets = open(sys.argv[2]).read().split()
if not lines:
    sys.exit("FAIL: probe produced no output")
d = json.loads(lines[-1])
if d.get("probe_ok") is not True or sorted(d.get("reach", {})) != sorted(targets) or len(targets) < 6:
    sys.exit("FAIL: probe did not check all targets: %s" % d)
# 期待する「届かない」の形だけを合格にする（名前が引けない・経路なし・到達不能・拒否・時間切れ）
blocked = {"no_dns", "timeout", "oserror_101", "oserror_113", "oserror_111"}
bad = {t: v for t, v in d["reach"].items() if v not in blocked}
if bad:
    sys.exit("FAIL: group_pc can still reach (or unexpected error): %s" % bad)
by_ip = {t: v for t, v in d["reach"].items() if not t.startswith(("fs01:", "db:", "gateway:"))}
print("PASS [1]: group_pc blocked for %d targets (by name: %s / %s / %s, by IP: %s); only gateway is published on 127.0.0.1." % (
    len(targets), d["reach"]["fs01:8000"], d["reach"]["db:5432"], d["reach"]["gateway:8080"], sorted(set(by_ip.values()))))
PY

echo "=== [2] L2 privilege: the leftover shared password works nowhere; lab_ops keeps only its ops scope ==="
python3 - <<'PY'
import os, sys
sys.path.insert(0, os.environ["TMP_DIR"])
from labkit import call
st, body = call("POST", "/api/login", {"username": "lab_ops", "password": "demo_shared_ops_pass"})
if st != 401 or body != {"detail": "authentication_failed"}:
    sys.exit("FAIL: shared password for lab_ops on fs01 expected 401, got %s %s" % (st, body))
st, body = call("POST", "/api/login", {"username": "lab_ops", "password": "demo_ops_fs01_only_pass"})
if st != 200 or body.get("role") != "ops":
    sys.exit("FAIL: lab_ops with its fs01-only password expected role ops, got %s %s" % (st, body))
tok = body["token"]
st, body = call("GET", "/api/maint/status", token=tok)
if st != 200 or body.get("status") != "ok":
    sys.exit("FAIL: lab_ops maint status expected 200, got %s" % st)
st, body = call("GET", "/api/files", token=tok)
if st != 403 or "lab_customer_master.csv" in str(body):
    sys.exit("FAIL: lab_ops /api/files expected 403, got %s" % st)
st, body = call("GET", "/admin/export", token=tok)
if st != 403 or "山田 太郎" in str(body):
    sys.exit("FAIL: lab_ops admin export expected 403, got %s" % st)
print("PASS [2a]: fs01 rejects the shared password; lab_ops (own password) is role ops: maint 200, files 403, admin export 403.")
PY
# db コンテナ内の 127.0.0.1 は公式イメージの既定で trust（パスワードを確かめない）なので、fs01 から db:5432 へネットワーク越しに確かめる
cat > "$TMP_DIR/dbprobe.py" <<'PY'
import json, sys
import psycopg
user, pw = sys.argv[1], sys.argv[2]
out = {"connected": False, "error": None, "results": []}
try:
    conn = psycopg.connect(host="db", port=5432, dbname="lab_core", user=user, password=pw, connect_timeout=3, autocommit=True)
except psycopg.Error as e:
    msg = str(e)
    out["error"] = e.sqlstate or ("28P01" if "password authentication failed" in msg else "28000" if "not permitted to log in" in msg else "connect_error")
    print(json.dumps(out))
    sys.exit(0)
out["connected"] = True
with conn:
    for q in sys.argv[3:]:
        try:
            row = conn.execute(q).fetchone()
            out["results"].append({"ok": True, "value": None if row is None else str(row[0])})
        except psycopg.Error as e:
            out["results"].append({"ok": False, "sqlstate": e.sqlstate})
print(json.dumps(out))
PY
$DC exec -T fs01 python3 - lab_ops demo_shared_ops_pass "SELECT 1" < "$TMP_DIR/dbprobe.py" > "$TMP_DIR/db_shared.json"
$DC exec -T fs01 python3 - lab_ops demo_ops_db_only_pass \
  "SELECT rolsuper FROM pg_roles WHERE rolname = current_user" \
  "SELECT count(*) FROM lab_ops_heartbeat" \
  "SELECT count(*) FROM lab_customer_records" \
  "SELECT count(*) FROM lab_auth_events" \
  "SELECT count(*) FROM lab_files" < "$TMP_DIR/dbprobe.py" > "$TMP_DIR/db_own.json"
python3 - "$TMP_DIR/db_shared.json" "$TMP_DIR/db_own.json" <<'PY'
import json, sys
def last(path):
    lines = open(path).read().strip().splitlines()
    if not lines:
        sys.exit("FAIL: db probe produced no output (%s)" % path)
    return json.loads(lines[-1])
shared, own = last(sys.argv[1]), last(sys.argv[2])
if shared.get("connected") is not False or shared.get("error") != "28P01":
    sys.exit("FAIL: shared password for lab_ops on db:5432 expected 28P01, got %s" % shared)
want = [{"ok": True, "value": "False"}, {"ok": True, "value": "1"},
        {"ok": False, "sqlstate": "42501"}, {"ok": False, "sqlstate": "42501"}, {"ok": False, "sqlstate": "42501"}]
if own.get("connected") is not True or own.get("results") != want:
    sys.exit("FAIL: lab_ops (db-only password) expected non-superuser, heartbeat only, 3 tables denied; got %s" % own)
PY
echo "PASS [2b]: db rejects the shared password; lab_ops is NOSUPERUSER, reads lab_ops_heartbeat only (3 tables denied with 42501)."

echo "=== [3] L3 authentication: admin requires a valid second factor; normal logins still work ==="
python3 - <<'PY'
import os, sys
sys.path.insert(0, os.environ["TMP_DIR"])
from labkit import call, fresh_otp, wrong_otp
seed = "demo_otp_seed_fs_admin"
fail = {"detail": "authentication_failed"}
used_otps = []
st, body = call("POST", "/api/login", {"username": "lab_fs_admin", "password": "demo_fs_admin_pass"})
if st != 401 or body != fail:
    sys.exit("FAIL: admin password-only login expected 401, got %s %s" % (st, body))
bad_code = wrong_otp(seed)
used_otps.append(bad_code)
for bad in (bad_code, "", "12345", "abcdef", None):
    payload = {"username": "lab_fs_admin", "password": "demo_fs_admin_pass", "otp": bad}
    st, body = call("POST", "/api/login", payload)
    if st != 401 or body != fail:
        sys.exit("FAIL: admin login with otp=%r expected 401, got %s %s" % (bad, st, body))
valid_code_1 = fresh_otp(seed)
used_otps.append(valid_code_1)
st, body = call("POST", "/api/login", {"username": "lab_fs_admin", "password": "wrong_pass", "otp": valid_code_1})
if st != 401:
    sys.exit("FAIL: admin wrong password with valid code expected 401, got %s" % st)
valid_code_2 = fresh_otp(seed)
used_otps.append(valid_code_2)
st, body = call("POST", "/api/login", {"username": "lab_fs_admin", "password": "demo_fs_admin_pass", "otp": valid_code_2})
if st != 200 or body.get("role") != "admin":
    sys.exit("FAIL: admin login with valid code expected 200 admin, got %s %s" % (st, body))
with open(os.path.join(os.environ["TMP_DIR"], "used_otps.txt"), "w", encoding="utf-8") as fh:
    fh.write("\n".join(dict.fromkeys(used_otps)) + "\n")
st, exp = call("GET", "/admin/export", token=body["token"])
if st != 200 or exp.get("count") != 5 or "山田 太郎" not in [r.get("full_name") for r in exp.get("records", [])]:
    sys.exit("FAIL: admin export (normal path) expected 5 records, got %s" % st)
st, body = call("POST", "/api/login", {"username": "lab_staff", "password": "demo_staff_pass"})
if st != 200 or body.get("role") != "staff":
    sys.exit("FAIL: staff password login (normal path) expected 200, got %s %s" % (st, body))
st_f, files = call("GET", "/api/files", token=body["token"])
st_x, _ = call("GET", "/admin/export", token=body["token"])
st_u, _ = call("GET", "/api/files")
if st_f != 200 or files.get("count") != 4 or st_x != 403 or st_u != 401:
    sys.exit("FAIL: staff files/export/unauth expected 200(4)/403/401, got %s/%s/%s" % (st_f, st_x, st_u))
print("PASS [3]: admin denied without/with wrong code (6 cases), allowed with valid code; staff login, file list, 403 and 401 as expected.")
PY

echo "=== [4] L4 monitoring: every login attempt is recorded 1:1 without secrets; app cannot alter records ==="
start_id="$($DC exec -T db psql -U postgres -d lab_core -t -A -c "SELECT coalesce(max(event_id), 0) FROM lab_auth_events")"
if ! [[ "$start_id" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read lab_auth_events (${start_id})" >&2
  exit 1
fi
python3 - <<'PY'
import os, sys
sys.path.insert(0, os.environ["TMP_DIR"])
from labkit import call, fresh_otp
marker = "probe_" + os.environ["RUN_ID"]
st, _ = call("POST", "/api/login", {"username": marker, "password": "pw_" + os.environ["RUN_ID"]})
if st != 401:
    sys.exit("FAIL: unknown user expected 401, got %s" % st)
st, _ = call("POST", "/api/login", {"username": "lab_staff", "password": "demo_staff_pass"})
if st != 200:
    sys.exit("FAIL: staff login expected 200, got %s" % st)
st, _ = call("POST", "/api/login", {"username": "lab_fs_admin", "password": "demo_fs_admin_pass"})
if st != 401:
    sys.exit("FAIL: admin without code expected 401, got %s" % st)
audit_otp = fresh_otp("demo_otp_seed_fs_admin")
with open(os.path.join(os.environ["TMP_DIR"], "used_otps.txt"), "a", encoding="utf-8") as fh:
    fh.write(audit_otp + "\n")
st, _ = call("POST", "/api/login", {"username": "lab_fs_admin", "password": "demo_fs_admin_pass", "otp": audit_otp})
if st != 200:
    sys.exit("FAIL: admin with valid code expected 200, got %s" % st)
st, _ = call("POST", "/api/login", {"username": "nul\x00_" + os.environ["RUN_ID"], "password": "x"})
if st != 401:
    sys.exit("FAIL: NUL-byte username expected 401 (recorded without 503), got %s" % st)
PY
$DC exec -T db psql -U postgres -d lab_core -t -A \
  -c "SELECT coalesce(json_agg(t ORDER BY t.event_id)::text, '[]') FROM (SELECT event_id, src_ip, target_host, username, result, reason, off_hours FROM lab_auth_events WHERE event_id > ${start_id}) t" \
  > "$TMP_DIR/new_events.json"
$DC exec -T db psql -U postgres -d lab_core -t -A \
  -c "SELECT coalesce(json_agg(t)::text, '[]') FROM lab_auth_events t" > "$TMP_DIR/all_events.json"
python3 - "$TMP_DIR/new_events.json" "$TMP_DIR/all_events.json" "$TMP_DIR/used_otps.txt" <<'PY'
import json, os, sys
rows = json.loads(open(sys.argv[1], encoding="utf-8").read().strip() or "[]")
all_rows = json.loads(open(sys.argv[2], encoding="utf-8").read().strip() or "[]")
used_otps = [ln.strip() for ln in open(sys.argv[3], encoding="utf-8") if ln.strip()]
marker = "probe_" + os.environ["RUN_ID"]
expected = [
    (marker, "failure", "unknown_user", "fs01"),
    ("lab_staff", "success", "ok", "fs01"),
    ("lab_fs_admin", "failure", "mfa_missing", "fs01"),
    ("lab_fs_admin", "success", "ok", "fs01"),
    ("nul_" + os.environ["RUN_ID"], "failure", "unknown_user", "fs01"),
]
actual = [(r["username"], r["result"], r["reason"], r["target_host"]) for r in rows]
if actual != expected:
    sys.exit("FAIL: login records mismatch\nexpected: %s\nactual:   %s" % (expected, actual))
for r in rows:
    if not r.get("src_ip") or not isinstance(r.get("off_hours"), bool):
        sys.exit("FAIL: record lacks src_ip or off_hours flag: %s" % r)
all_non_ts = "\n".join(
    json.dumps({k: v for k, v in r.items() if k not in ("event_id", "at")}, ensure_ascii=False)
    for r in all_rows if isinstance(r, dict)
)
secrets_to_check = [
    "demo_staff_pass", "demo_fs_admin_pass", "demo_shared_ops_pass",
    "demo_ops_fs01_only_pass", "demo_otp_seed_fs_admin", "pw_" + os.environ["RUN_ID"],
] + used_otps
for secret in dict.fromkeys(secrets_to_check):
    if secret in all_non_ts:
        sys.exit("FAIL: a secret (password/OTP/seed) leaked into lab_auth_events")
print("PASS [4a]: 5 login attempts in this step recorded 1:1 (marker %s, NUL sanitized) with src_ip/off_hours and no passwords/OTPs/seeds." % marker)
PY
$DC exec -T fs01 python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in (("delete", "DELETE FROM lab_auth_events"),
                       ("update", "UPDATE lab_auth_events SET result = 'success'"),
                       ("select", "SELECT count(*) FROM lab_auth_events")):
        try:
            conn.execute(sql)
            sys.exit("FAIL: app role could %s lab_auth_events" % label)
        except psycopg.Error as e:
            if e.sqlstate != "42501":
                sys.exit("FAIL: %s failed with unexpected sqlstate %s" % (label, e.sqlstate))
print("PASS [4b]: app role cannot delete, update or read lab_auth_events (42501).")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
