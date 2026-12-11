#!/usr/bin/env python3
"""教材用の架空ファイルサーバー（fs01）。

標準ライブラリの HTTP サーバーと psycopg だけで動く小さなアプリ。
実在するシステムの中身を写したものではない。
"""
import hashlib
import hmac
import json
import os
import secrets
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg

SERVICE = "jusnity-lateral-lab"
VARIANT = os.environ.get("LAB_VARIANT", "vulnerable-main")
HOST_ID = os.environ.get("LAB_HOST_ID", "fs01")
DATABASE_URL = os.environ["DATABASE_URL"]
SESSION_TTL = 600
MAX_BODY = 4096

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "accounts.json"), encoding="utf-8") as fh:
    ACCOUNTS = json.load(fh)

SESSIONS: dict[str, dict] = {}
LOCK = threading.Lock()


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True, connect_timeout=3)


def demo_otp(seed: str, step: int) -> str:
    """教材用の時間ベースの確認コード（30秒ごと・6桁）。実在の製品の方式ではない。"""
    d = hmac.new(seed.encode(), str(step).encode(), hashlib.sha256).digest()
    return f"{int.from_bytes(d[:4], 'big') % 1000000:06d}"


def otp_ok(seed: str, otp) -> bool:
    if not isinstance(otp, str) or len(otp) != 6 or not otp.isdigit():
        return False
    now = int(time.time()) // 30
    return any(hmac.compare_digest(demo_otp(seed, now + k), otp) for k in (-1, 0))


def check_login(username, password, otp):
    """(account or None, reason) を返す。"""
    acct = ACCOUNTS.get(username) if isinstance(username, str) else None
    if acct is None:
        return None, "unknown_user"
    if not isinstance(password, str) or not hmac.compare_digest(acct["password"].encode(), password.encode()):
        return None, "bad_password"
    # 管理者ロールは第2要素を必ず求める（登録が無い管理者はログインさせない）
    if acct.get("role") == "admin":
        seed = acct.get("otp_seed")
        if not seed:
            return None, "mfa_not_enrolled"
        if otp is None:
            return None, "mfa_missing"
        if not otp_ok(seed, otp):
            return None, "mfa_invalid"
    elif otp is not None and acct.get("otp_seed") and not otp_ok(acct["otp_seed"], otp):
        return None, "mfa_invalid"
    return acct, "ok"


def off_hours_jst(ts: float) -> bool:
    """日本時間で土日、または 8時より前・20時以降なら業務時間外とみなす（教材用の定義）。"""
    t = time.gmtime(ts + 9 * 3600)
    return t.tm_wday >= 5 or t.tm_hour < 8 or t.tm_hour >= 20


def record_login(src_ip: str, username, acct, reason: str) -> None:
    """ログイン試行を記録する。パスワードと確認コードは記録しない。"""
    uname = username.replace("\x00", "")[:64] if isinstance(username, str) else "(invalid)"
    clean_ip = (src_ip or "").replace("\x00", "")[:64]
    with db() as conn:
        conn.execute(
            "INSERT INTO lab_auth_events (src_ip, target_host, username, result, reason, off_hours) "
            "VALUES (%s, %s, %s, %s, %s, %s)",
            (clean_ip, HOST_ID, uname, "success" if acct is not None else "failure", reason, off_hours_jst(time.time())),
        )


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-fs"
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def send_json(self, code: int, obj) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def client_ip(self) -> str:
        return self.headers.get("X-Real-IP") or self.client_address[0]

    def session(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        tok = auth[7:].strip()
        with LOCK:
            s = SESSIONS.get(tok)
            if s and s["exp"] > time.time():
                return s
            SESSIONS.pop(tok, None)
        return None

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/ready":
            try:
                with db() as conn:
                    n = conn.execute("SELECT count(*) FROM lab_customer_records").fetchone()[0]
                self.send_json(200, {"service": SERVICE, "variant": VARIANT, "host": HOST_ID, "records_seeded": n})
            except Exception:
                self.send_json(503, {"service": SERVICE, "status": "db_unavailable"})
            return

        if path not in ("/api/files", "/api/maint/status", "/admin/export"):
            self.send_json(404, {"detail": "not_found"})
            return

        s = self.session()
        if s is None:
            self.send_json(401, {"detail": "authentication_required"})
            return

        if path == "/api/files":
            if s["role"] not in ("staff", "admin"):
                self.send_json(403, {"detail": "forbidden"})
                return
            with db() as conn:
                rows = conn.execute(
                    "SELECT file_id, file_name, owner_dept, classification FROM lab_files ORDER BY file_id"
                ).fetchall()
            items = [{"file_id": r[0], "file_name": r[1], "owner_dept": r[2], "classification": r[3]} for r in rows]
            self.send_json(200, {"host": HOST_ID, "count": len(items), "items": items})
            return

        if path == "/api/maint/status":
            if s["role"] not in ("ops", "admin"):
                self.send_json(403, {"detail": "forbidden"})
                return
            self.send_json(200, {"host": HOST_ID, "status": "ok"})
            return

        # /admin/export
        if s["role"] != "admin":
            self.send_json(403, {"detail": "forbidden"})
            return
        with db() as conn:
            rows = conn.execute(
                "SELECT record_id, full_name, address, phone, email, contract_type "
                "FROM lab_customer_records ORDER BY record_id"
            ).fetchall()
        recs = [
            {"record_id": r[0], "full_name": r[1], "address": r[2], "phone": r[3], "email": r[4], "contract_type": r[5]}
            for r in rows
        ]
        self.send_json(200, {"host": HOST_ID, "count": len(recs), "records": recs})

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path != "/api/login":
            self.send_json(404, {"detail": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            self.send_json(400, {"detail": "bad_request"})
            return
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            if not isinstance(body, dict):
                raise ValueError
        except Exception:
            self.send_json(400, {"detail": "bad_request"})
            return

        acct, reason = check_login(body.get("username"), body.get("password"), body.get("otp"))
        try:
            record_login(self.client_ip(), body.get("username"), acct, reason)
        except Exception:
            # 記録できないときはログインさせない（記録の欠けを作らない）
            self.send_json(503, {"detail": "audit_unavailable"})
            return
        if acct is None:
            self.send_json(401, {"detail": "authentication_failed"})
            return
        token = secrets.token_urlsafe(24)
        with LOCK:
            SESSIONS[token] = {"username": body["username"], "role": acct["role"], "exp": time.time() + SESSION_TTL}
        self.send_json(200, {"token": token, "role": acct["role"], "host": HOST_ID})


def main() -> None:
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    srv = ThreadingHTTPServer(("0.0.0.0", 8000), Handler)
    srv.daemon_threads = True
    srv.serve_forever()


if __name__ == "__main__":
    main()
