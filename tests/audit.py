"""Exercise the real server with isolated SQLite, Unix IPC and two local HTTP sinks."""

import base64
import hashlib
import hmac
import http.server
import json
import os
import signal
import socket
import sqlite3
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "target/debug/outpost-server"
received = []
online = threading.Event()


class Receiver(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        received.append((self.path, self.headers, body))
        self.send_response(200 if online.is_set() else 503)
        self.end_headers()


def wait(check):
    for _ in range(150):
        if check():
            return
        time.sleep(0.1)
    raise AssertionError("audit condition timed out")


def start(env):
    proc = subprocess.Popen([BINARY], env=env, stderr=subprocess.PIPE, text=True)
    line = proc.stderr.readline().strip()
    assert line.startswith("Outpost http://127.0.0.1:"), line
    return proc, line.split()[1]


def stop(proc):
    proc.send_signal(signal.SIGINT)
    assert proc.wait(timeout=10) == 0
    logs = proc.stderr.read()
    assert "test-key" not in logs and "private-path" not in logs, logs


def api(path, data=None):
    req = urllib.request.Request(
        origin + path,
        data=None if data is None else json.dumps(data).encode(),
        headers={"Content-Type": "application/json", "X-Outpost-Console": "1"},
    )
    with urllib.request.urlopen(req, timeout=4) as r:
        return json.loads(r.read() or b"null")


def check_submission_limits(db_path):
    def submit(count, error=None):
        try:
            api("/api/v1/applications", {
                "targets": ",".join(f"192.0.2.{n}" for n in range(1, count + 1)),
                "reason": "quota", "hours": 1, "accepted_version": "v1",
            })
            assert error is None, error
        except urllib.error.HTTPError as e:
            assert (e.code, e.read().decode()) == error

    submit(129, (400, "tooManyTargets"))
    # The revoked target from the first submission still masks older rules.
    for _ in range(7):
        submit(128)
    submit(127)
    submit(1, (429, "targetQuotaExceeded"))
    with sqlite3.connect(db_path) as db:
        db.execute("""UPDATE applications SET accepted_at=accepted_at-86401,
                      submitted_at=submitted_at-86401, expires_at=expires_at-86401""")
    for _ in range(20):
        submit(1)
    submit(1, (429, "submissionRateLimit"))


def audit():
    return api("/api/v1/audit")


def send_batch(path, ident, start):
    rows = []
    for action in ["allow", "deny"]:
        bucket = {
            "start": start,
            "seconds": 1200,
            "destination": "192.0.2.88",
            "user_id": 1,
            "action": action,
        }
        rows.append({"bucket": bucket, "packets": 2, "bytes": 120})
    raw = json.dumps({"id": f"{ident:032x}", "rows": rows, "dropped_packets": 1}).encode()
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(5)
        s.connect(str(path))
        s.sendall(struct.pack(">I", len(raw)) + raw)
        assert s.recv(1) == b"\1"


def verify():
    kinds = set()
    for path, headers, body in received:
        if path == "/private-path":
            ts = headers["X-Outpost-Timestamp"].encode()
            mac = hmac.new(b"test-key", ts + b"." + body, "sha256").hexdigest()
            assert headers["X-Outpost-Signature"] == "sha256=" + mac
            event = json.loads(body)
            assert headers["Idempotency-Key"] == event["event"].replace(".", "-1-")
            assert event["targets"] == ["192.0.2.88/32"]
            assert event["reason"] == "审计测试"
            assert (event["invalidated_at"] is None) == (
                event["event"] == "application.submitted"
            )
            kinds.add(event["event"])
        else:
            assert path == "/logstores/test-store/shards/lb"
            assert headers["Content-Type"] == "application/x-protobuf"
            assert headers["x-log-compresstype"] == "lz4"
            assert int(headers["x-log-bodyrawsize"]) > 0
            digest = hashlib.md5(body).hexdigest().upper()
            assert digest == headers["Content-MD5"]
            assert headers["x-log-signaturemethod"] == "hmac-sha256"
            canonical = "".join(
                f"{k.lower()}:{v}\n"
                for k, v in sorted(headers.items())
                if k.lower().startswith(("x-log-", "x-acs-"))
            )
            text = f"POST\n{digest}\napplication/x-protobuf\n{headers['Date']}\n{canonical}{path}"
            signature = hmac.new(b"test-key", text.encode(), "sha256").digest()
            assert (
                headers["Authorization"]
                == "LOG test-id:" + base64.b64encode(signature).decode()
            )
            kinds.add("sls")
    assert kinds == {"application.submitted", "application.revoked", "sls"}


with (
    tempfile.TemporaryDirectory() as tmp,
    http.server.HTTPServer(("127.0.0.1", 0), Receiver) as receiver,
):
    threading.Thread(target=receiver.serve_forever, daemon=True).start()
    root = Path(tmp)
    (root / "secret").write_text("test-key\n")
    endpoint = f"http://127.0.0.1:{receiver.server_port}"
    env = {k: v for k, v in os.environ.items() if not k.startswith("OUTPOST_")}
    env.update(
        OUTPOST_PORT="0",
        OUTPOST_DATA_DIR=tmp,
        OUTPOST_WEBHOOK_URL=endpoint + "/private-path",
        OUTPOST_WEBHOOK_SECRET_FILE=str(root / "secret"),
        OUTPOST_SLS_ENDPOINT=endpoint,
        OUTPOST_SLS_LOGSTORE="test-store",
        OUTPOST_SLS_ACCESS_KEY_ID="test-id",
        OUTPOST_SLS_ACCESS_KEY_SECRET_FILE=str(root / "secret"),
    )
    incomplete = subprocess.run(
        [BINARY],
        check=False,
        env={**env, "OUTPOST_SLS_LOGSTORE": ""},
        capture_output=True,
        timeout=5,
    )
    assert incomplete.returncode != 0 and b"test-key" not in incomplete.stderr
    proc, origin = start(env)
    try:
        for path in ["/healthz", "/livez", "/readyz"]:
            api(path)
        assert audit()["pending"] == 0
        try:
            api(
                "/api/v1/applications",
                {
                    "targets": "127.0.0.1",
                    "reason": "invalid",
                    "hours": 1,
                    "accepted_version": "v1",
                },
            )
            raise AssertionError("invalid rule accepted")
        except urllib.error.HTTPError as e:
            assert e.code == 400
        assert audit()["pending"] == 0
        api(
            "/api/v1/applications",
            {
                "targets": "192.0.2.88",
                "reason": "审计测试",
                "hours": 1,
                "accepted_version": "v1",
            },
        )
        api("/api/v1/applications/1/revoke", {})
        # Simulate 240 gateway flushes and one replay within a 20-minute window.
        start_at = int(time.time()) // 1200 * 1200
        first = 0xfedcba9876543210fedcba9876543210
        for ident in [first, first, *range(1, 240)]:
            send_batch(root / "outpost.audit.sock", ident, start_at)
        summary = audit()
        assert summary["dropped_packets"] == 240
        assert summary["pending"] == 6, summary
        assert len(summary["flows"]) == 2
        assert all(r["packets"] == 480 and r["bytes"] == 28800 for r in summary["flows"])
        assert (
            len(api("/api/v1/audit?action=deny&user_id=1&dest_ip=192.0.2.88")["flows"])
            == 1
        )
        assert not api("/api/v1/audit?user_id=2")["flows"]
        # The four application events are immediate. No flow has been sent.
        wait(lambda: audit()["retrying"] == 4)
        db_path = root / "outpost.sqlite3"
        with sqlite3.connect(db_path) as db:
            assert db.execute("SELECT COUNT(*) FROM audit_outbox").fetchone() == (4,)
            assert db.execute(
                "SELECT due_at, packets, bytes FROM audit_sls_pending"
            ).fetchall() == [(start_at + 1210, 480, 28800)] * 2
    finally:
        stop(proc)
    # Restart with an open window, then advance only the test queue deadlines.
    ipc = root / "ipc"
    ipc.mkdir(mode=0o750)
    env["OUTPOST_GATEWAY_SOCKET_DIR"] = str(ipc)
    proc, origin = start(env)
    try:
        with socket.socket(socket.AF_UNIX) as stream:
            stream.settimeout(3)
            stream.connect(str(ipc / "outpost.policy.sock"))
            with stream.makefile("rb") as frame:
                size, = struct.unpack(">I", frame.read(4))
                policy = json.loads(frame.read(size))
            assert policy["scope"] == "full" and policy["version"] == 1
            assert policy["part"] == 0 and not policy["more"]
            assert policy["device_rows"] == []
            assert policy["audit_window"] == 1200
            target, = policy["target_rows"]
            assert set(target) == {"application_id", "user_id", "network", "prefix",
                                   "expires_at", "invalidated_at"}
            assert target["invalidated_at"] is not None
            ack = b'{"type":"ack","version":1}'
            stream.sendall(struct.pack(">I", len(ack)) + ack)
        for name in ["outpost.audit.sock", "outpost.policy.sock"]:
            assert (ipc / name).stat().st_mode & 0o777 == 0o660
        with sqlite3.connect(db_path) as db:
            db.execute("UPDATE audit_sls_pending SET due_at=unixepoch()")
        wait(lambda: audit()["retrying"] == 6)
        flow_sql = "SELECT event_id, payload FROM audit_outbox WHERE event_id LIKE 'flow-%' ORDER BY id"
        with sqlite3.connect(db_path) as db:
            frozen = db.execute(flow_sql).fetchall()
        flow_ids = {event_id for event_id, _ in frozen}
        events = [json.loads(payload) for _, payload in frozen]
        assert len(events) == 2 and {e["action"] for e in events} == {"allow", "deny"}
        batch_key = base64.urlsafe_b64encode(first.to_bytes(16, "big")).decode().rstrip("=")
        assert flow_ids == {f"flow-{batch_key}-0", f"flow-{batch_key}-1"}
        assert all(
            e["event"] == "traffic.delta" and e["window_start"] == start_at
            and e["window_seconds"] == 1200 and e["packets"] == 480
            and e["bytes"] == 28800 and e["user_id"] == 1 and e["dest_ip"] == "192.0.2.88"
            for e in events
        )
        # A late increment cannot change a payload that SLS may already have accepted.
        send_batch(ipc / "outpost.audit.sock", 240, start_at)
        with sqlite3.connect(db_path) as db:
            assert db.execute(flow_sql).fetchall() == frozen
            late_ids = {row[0] for row in db.execute("SELECT event_id FROM audit_sls_pending")}
            assert len(late_ids) == 2 and late_ids.isdisjoint(flow_ids)
            assert db.execute(
                "SELECT packets, bytes FROM audit_sls_pending"
            ).fetchall() == [(2, 120)] * 2
        online.set()
        wait(lambda: audit()["pending"] == 2 and audit()["retrying"] == 0)
        before = len(received)
        with sqlite3.connect(db_path) as db:
            db.execute("UPDATE audit_sls_pending SET due_at=unixepoch()")
        wait(lambda: audit()["pending"] == 0)
        assert [p for p, _, _ in received[before:]] == ["/logstores/test-store/shards/lb"]
        verify()
        assert len(audit()["flows"]) == 2
        check_submission_limits(db_path)
        with sqlite3.connect(root / "outpost.sqlite3") as db:
            db.execute("DELETE FROM console_settings")
        try:
            api("/readyz")
            raise AssertionError("missing settings must fail readiness")
        except urllib.error.HTTPError as e:
            assert e.code == 503
        api("/livez")
    finally:
        stop(proc)
        receiver.shutdown()
print("Audit delivery, signing, deduplication, restart and readiness passed")
